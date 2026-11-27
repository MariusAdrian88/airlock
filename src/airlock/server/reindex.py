"""``reindex``: rebuild the derived index of a project in the background (DESIGN 5, 6 admin table).

Scopes:

- ``stale``: only the derived parts whose version key changed (resource, .NET, C++, Delphi / IDR and Qt
  tables, missing functions, links, features) and the decompiles whose function version or analysis profile
  moved on. The collector fixups are checked while Ghidra runs.
- ``analyzers``: every framework analyzer (``stale`` parts plus resources, .NET, C++, Delphi / IDR, Qt) is
  rerun from the stored artifact and the existing Ghidra project.
- ``all``: the extraction tables (functions, edges, strings, imports, exports) are read again from the
  Ghidra project, then everything ``analyzers`` does.

Notes, specs and agent features are never touched. The work runs on one background thread per process
(jobs wait for each other); ``index_status`` shows the progress.
"""

from __future__ import annotations

import itertools
import logging
import threading
import time
import weakref
from dataclasses import dataclass, field
from typing import Any, Callable

from airlock import logs
from airlock.index.store import USABLE_STATES, Binary, Store
from airlock.projects import read_manifest
from airlock.server.bulk import SKIP_GROUPS
from airlock.server import cpp, delphi, dotnet, features, fnfix, idr, linking, peres, qt
from airlock.worker.protocol import WorkerError

log = logging.getLogger("airlock")

SCOPES = ("stale", "all", "analyzers")
KEEP_JOBS = 5            # finished jobs kept for index_status


@dataclass
class ReindexJob:
    id: str
    project: str
    scope: str
    binaries: list[int]
    labels: list[str] = field(default_factory=list)      # the planned steps, in run order
    kinds: list[str] = field(default_factory=list)
    state: str = "queued"                                # queued | running | done | failed
    done: int = 0
    step: str = ""
    facts: list[str] = field(default_factory=list)
    failed: int = 0
    started: float = field(default_factory=time.monotonic)
    ended: float | None = None
    finished: threading.Event = field(default_factory=threading.Event)

    @property
    def total(self) -> int:
        return len(self.labels)


class _Reg:
    def __init__(self) -> None:
        self.jobs: list[ReindexJob] = []
        self.lock = threading.Lock()
        self.run = threading.Lock()                      # one job at a time
        self.seq = itertools.count(1)


_REGS: "weakref.WeakKeyDictionary[Any, _Reg]" = weakref.WeakKeyDictionary()
_REGS_LOCK = threading.Lock()


def registry(ix: Any) -> _Reg:
    with _REGS_LOCK:
        reg = _REGS.get(ix)
        if reg is None:
            reg = _REGS[ix] = _Reg()
        return reg


def jobs_of(ix: Any, project: str) -> list[ReindexJob]:
    reg = registry(ix)
    with reg.lock:
        return [j for j in reg.jobs if j.project == project]


def status_lines(ix: Any, project: str) -> list[str]:
    """Lines for ``index_status``: unfinished jobs and the last finished ones."""
    out = []
    for j in jobs_of(ix, project):
        head = f"  reindex {j.id} ({j.scope}, {len(j.binaries)} binar{'y' if len(j.binaries) == 1 else 'ies'})"
        if j.state in ("queued", "running"):
            out.append(f"{head}: {j.state}, step {min(j.done + 1, j.total)}/{j.total}"
                       + (f" {j.step}" if j.step and j.state == "running" else "")
                       + f", {round(time.monotonic() - j.started)}s")
        else:
            tail = f", {j.failed} failed" if j.failed else ""
            out.append(f"{head}: {j.state}, {j.done}/{j.total} steps{tail} in "
                       f"{round((j.ended or j.started) - j.started)}s")
        out += [f"    {f}" for f in j.facts[:6]]
    return out


# -- planning ---------------------------------------------------------------------------

Step = tuple[str, str, Callable[[Store], bool]]     # (kind, binary or '', run)


def _ready(ix: Any, st: Store, b: Binary) -> bool:
    return ix.get_status(st, b.id)[0] in USABLE_STATES


def _idle(ix: Any, project: str, b: Binary) -> bool:
    return ix.job_for(project, b.id) is None


def _group_of(ix: Any, project: str, b: Binary) -> str | None:
    try:
        man = read_manifest(ix.paths(project).manifest)
    except (OSError, ValueError):
        return None
    return next((f.get("group") for f in man.get("files") or [] if f.get("sha256") == b.sha256), None)


def _decomp_open(st: Store, b: Binary) -> bool:
    """True when the background pass still has functions to decompile (missing or stale rows)."""
    return st.decomp_current_count(b.id, b.analysis_profile or "unknown") < st.decomp_target_count(b.id)


def build(ix: Any, project: str, st: Store, bins: list[Binary], scope: str) -> tuple[list[Step], list[str]]:
    """The steps of a job and the facts that hold for it (parts that cannot be rebuilt here)."""
    cfg = ix.config
    paths = ix.paths(project)
    art = lambda b: paths.artifacts / b.sha256                       # noqa: E731
    deep = scope in ("all", "analyzers")
    steps: list[Step] = []
    facts: list[str] = []
    ids = {b.id for b in bins}

    def others(b: Binary) -> list[int]:
        return [x.id for x in ix.store(project).list_binaries() if x.id != b.id and _ready(ix, ix.store(project), x)]

    # 1. the extraction tables, read again from the Ghidra project (scope all)
    if scope == "all":
        for b in bins:
            if b.format == "dotnet":
                facts.append(f"{b.name}: managed-only, it has no Ghidra program; its tables are rebuilt from the metadata.")
            elif not st.get_meta(f"program:{b.id}"):
                facts.append(f"{b.name}: no Ghidra program in the project; the extraction tables need a full "
                             "re-analysis and stay as they are.")
            else:
                steps.append(("re-read", b.name, lambda s, b=b: reread(ix, project, s, b)))
    # 2. invalidate the version keys of the analyzers (scope analyzers, all)
    if deep:
        steps.append(("invalidate", "analyzer versions", lambda s: invalidate(s, [b.id for b in bins])))
    # 3. collector fixups need Ghidra: scope stale runs them when a stored collector version differs from the
    # worker's (known from the last check), the other scopes always
    current = st.get_meta("collector_worker")
    old = [b for b in bins if current and st.get_meta(f"collector:{b.id}") not in (None, current)]
    if deep or old:
        steps.append(("fixups", "collector", lambda s: bool(ix.refresh_fixups(project, s, only=ids))))
    # 4. the analyzers
    for b in bins:
        if deep or peres.stale(st, b.id):
            steps.append(("resources", b.name, lambda s, b=b: peres.ensure(s, b, art(b))))
        if b.toolchain == "dotnet" and (deep or dotnet.stale(st, b.id)):
            steps.append((".NET", b.name, lambda s, b=b: _dotnet(ix, project, s, b, art(b))))
        if deep or cpp.stale(st, b.id):
            steps.append(("C++", b.name, lambda s, b=b: cpp.ensure(s, b, art(b))))
        if delphi.is_delphi(b) and (deep or delphi.stale(st, b.id)
                                    or idr.stale(st, b, cfg.idr_kb_dir, cfg.delphi_sigdb_dir, cfg.warp_dir)):
            steps.append(("Delphi", b.name, lambda s, b=b: delphi.ensure(
                s, b, art(b), cfg.idr_kb_dir, cfg.delphi_sigdb_dir, cfg.warp_dir)))
        if qt.is_qt(b) and (deep or qt.stale(st, b.id)):
            steps.append(("Qt", b.name, lambda s, b=b: qt.ensure(s, b, art(b))))
    # 5. functions Ghidra missed (needs the tables above), the Qt methods, links, features
    for b in bins:
        if st.get_meta(f"program:{b.id}") and fnfix.stale(st, b.id):
            steps.append(("missing functions", b.name, lambda s, b=b: _missing(ix, project, s, b)))
        if qt.is_qt(b) and st.get_meta(f"program:{b.id}") and (deep or qt.dispatch_pending(st, b.id)):
            steps.append(("Qt dispatch", b.name, lambda s, b=b: bool(qt.resolve(ix, project, s, b)[0])))
    relink = linking.needs_relink(st)
    if relink:
        steps.append(("relink", "", lambda s: _relink(ix, project, s)))
    if deep:
        for b in bins:
            steps.append(("links", b.name, lambda s, b=b: _links(s, b, others(b))))
    if deep or features.stale(st) or any(k in ("resources", ".NET", "C++", "Delphi", "Qt", "missing functions",
                                              "relink") for k, _n, _f in steps):
        steps.append(("features", "and map", lambda s: _features(ix, project, s)))
    # 6. decompiles of the functions whose version or profile moved on
    todo = [b for b in bins if (_group_of(ix, project, b) or "") not in SKIP_GROUPS
            and (_decomp_open(st, b) or st.counts(b.id)["decomp_stale"])]
    if ix.bulk.enabled and (todo or scope == "all"):
        steps.append(("decompile", "queue", lambda s: _decompile(ix, project, s, bins)))
    return steps, facts


# -- steps ------------------------------------------------------------------------------

def invalidate(st: Store, ids: list[int]) -> bool:
    """Make the analyzer tables of ``ids`` stale (meta version keys), plus the feature index."""
    from airlock.server import dotnet as dn
    with st.db:
        for i in ids:
            for key in (cpp.meta_key(i), delphi.meta_key(i), dn._meta_key(i), peres._meta_key(i),
                        qt.meta_key(i), qt.dispatch_key(i), f"{idr.VERSION_META}:{i}", f"delphi_names:{i}",
                        f"dn_ilmap:{i}"):
                if st.get_meta(key) is not None:
                    st.set_meta(key, "")
        st.set_meta(features.FEATURES_VERSION_META, "")
    return True


def _dotnet(ix: Any, project: str, st: Store, b: Binary, artifact: Any) -> bool:
    done = dotnet.ensure(st, b, artifact)
    if done:
        st.link_cross_binary(b.id, [x.id for x in st.list_binaries() if x.id != b.id and _ready(ix, st, x)])
        if b.format != "dotnet" and st.get_meta(f"program:{b.id}"):      # mixed mode: native methods
            ix.bind_native_methods(project, st, b)
    return done


def _missing(ix: Any, project: str, st: Store, b: Binary) -> bool:
    made = ix.create_missing_functions(project, st, b)
    if made:
        art = ix.paths(project).artifacts / b.sha256
        if b.toolchain == "dotnet":
            dotnet.ensure(st, b, art, force=True)
            ix.bind_native_methods(project, st, b)
        cfg = ix.config
        delphi.ensure(st, b, art, cfg.idr_kb_dir, cfg.delphi_sigdb_dir, cfg.warp_dir)   # IDR names: new functions
    return bool(made)


def _relink(ix: Any, project: str, st: Store) -> bool:
    linking.relink_project(st, ix.paths(project).artifacts)
    return True


def _links(st: Store, b: Binary, others: list[int]) -> bool:
    st.link_cross_binary(b.id, others)
    try:
        linking.link_dynamic_for(st, b.id, others)
    except Exception as e:  # noqa: BLE001  dynamic links are an extra
        log.warning("dynamic links of %s: %s", b.name, e)
    return True


def _features(ix: Any, project: str, st: Store) -> bool:
    ready = linking.ready_ids(st)
    if ready:
        ix._fire_ready(project, ready[0], "reindex")      # feature derivation + both PROJECT.md files
    return bool(ready)


def _decompile(ix: Any, project: str, st: Store, bins: list[Binary]) -> bool:
    n = 0
    for b in bins:
        b = st.get_binary_by_id(b.id) or b            # the analysis profile may have changed
        if _ready(ix, st, b) and _decomp_open(st, b):
            n += int(ix.bulk.schedule(project, b.id, _group_of(ix, project, b)))
    return bool(n)


def reread(ix: Any, project: str, st: Store, b: Binary) -> bool:
    """Read the extraction tables of one binary again from its Ghidra program. The functions are upserted (ids,
    decompiles and notes of unchanged rows stay), the edges, strings, imports and exports are replaced.
    Agent data (notes, specs, agent features) is not in these tables."""
    from airlock.server.indexer import (PAGE_SIZE, map_edge_rows, map_export_rows, map_function_rows,
                                        map_import_rows, map_string_rows)
    program = st.get_meta(f"program:{b.id}")
    if not program:
        return False
    ix.ensure_open(project, wait_s=0)
    ix.bulk.cancel(project, b.id)

    def pages(kind: str) -> tuple[list[str], list[list[Any]]]:
        cols: list[str] = []
        rows: list[list[Any]] = []
        offset = 0
        while True:
            r = ix.worker.request("extract", {"program": program, "kind": kind, "offset": offset,
                                              "limit": PAGE_SIZE[kind], "project": str(ix.paths(project).ghidra)},
                                  timeout=900)
            cols = r["columns"]
            rows += r["rows"]
            if r.get("done") or r.get("next_offset") is None:
                return cols, rows
            offset = r["next_offset"]

    got = {k: pages(k) for k in ("imports", "exports", "strings")}      # read first, write after
    managed = b.toolchain == "dotnet"
    with st.db:
        if not managed:                    # a mixed-mode binary keeps its metadata strings and imports
            for t in ("string", "import", "export"):
                st.db.execute(f"DELETE FROM {t} WHERE binary_id=?", (b.id,))
    if not managed:
        st.insert_strings(b.id, map_string_rows(*got["strings"]))
        st.insert_imports(b.id, map_import_rows(*got["imports"]))
        st.insert_exports(b.id, map_export_rows(*got["exports"]))
    else:
        ix._add_new_strings(st, b.id, program)
    ix.reextract_code(st, b, program)                  # functions (upsert), edges, links, search index
    if managed:
        dotnet.ensure(st, b, ix.paths(project).artifacts / b.sha256, force=True)
        ix.bind_native_methods(project, st, b)
    return True


# -- running ---------------------------------------------------------------------------------

def start(ix: Any, project: str, bins: list[Binary], scope: str) -> tuple[ReindexJob | None, list[str]]:
    """Plan the job and run it in the background. ``(None, facts)`` when nothing needs rebuilding."""
    st = ix.store(project)
    steps, facts = build(ix, project, st, bins, scope)
    if not steps:
        return None, facts
    reg = registry(ix)
    job = ReindexJob(f"r{next(reg.seq)}", project, scope, [b.id for b in bins],
                     [f"{k} {n}".strip() for k, n, _f in steps], kinds=[k for k, _n, _f in steps], facts=list(facts))
    with reg.lock:
        reg.jobs.append(job)
        finished = [j for j in reg.jobs if j.state in ("done", "failed")]
        for old in finished[:-KEEP_JOBS]:
            reg.jobs.remove(old)
    threading.Thread(target=_run, args=(ix, job, steps, reg), name=f"airlock-reindex-{job.id}",
                     daemon=True).start()
    return job, facts


def _run(ix: Any, job: ReindexJob, steps: list[Step], reg: _Reg) -> None:
    plog = logs.project_log(ix.paths(job.project).logs)
    with reg.run:
        job.state = "running"
        st = ix.store(job.project)           # this thread's connection
        plog.info("reindex %s (%s): %d steps", job.id, job.scope, len(steps))
        for kind, name, fn in steps:
            label = f"{kind} {name}".strip()
            job.step = label
            try:
                fn(st)
            except WorkerError as e:
                job.failed += 1
                job.facts.append(f"{label}: error {e.code}: {e.message}")
                plog.warning("reindex %s step '%s': %s", job.id, label, e)
            except Exception as e:  # noqa: BLE001  one step must not stop the others
                job.failed += 1
                job.facts.append(f"{label}: failed: {type(e).__name__}: {e}")
                plog.warning("reindex %s step '%s' failed: %s", job.id, label, e)
            job.done += 1
        job.step = ""
        job.state = "failed" if job.failed == job.total else "done"
        job.ended = time.monotonic()
        plog.info("reindex %s: %s, %d of %d steps failed", job.id, job.state, job.failed, job.total)
        job.finished.set()


def summary(job: ReindexJob) -> str:
    """The step kinds of a job as ``resources 2, C++ 1, features and map``."""
    kinds: dict[str, int] = {}
    for k in job.kinds:
        kinds[k] = kinds.get(k, 0) + 1
    return ", ".join(f"{k} {n}" if n > 1 else k for k, n in kinds.items())

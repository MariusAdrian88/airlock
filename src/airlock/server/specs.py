"""Spec storage logic (DESIGN 6 spec tools, 9 clean-room model). Server side; no Ghidra.

Dirty side: the ``spec`` / ``spec_provenance`` / ``audit`` tables of the project index.
Clean side: only the published files in ``clean\\specs`` (``specs.json`` + one Markdown file per
topic). Nothing here lets a clean call open the index.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from airlock.index.store import Store
from airlock.projects import ProjectPaths, atomic_write_text
from airlock.server import specfilter
from airlock.server.selectors import resolve_function, split_binary_target

STATUSES = ("draft", "reviewed", "final")
METHODS = ("decompile", "file_diff", "resources", "observation")
MAX_BODY = 200_000
MAX_TITLE = 160
_TOPIC = re.compile(r"^[a-z0-9][a-z0-9._-]*(?:/[a-z0-9][a-z0-9._-]*)*$")
_RESERVED = {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1, 10)), *(f"lpt{i}" for i in range(1, 10))}
_GENERATED = ("specs.json", "audit-summary.md")


class PublishConflict(Exception):
    """Publication cannot safely update the clean spec folder."""


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def err(code: str, what: str, nxt: str = "") -> str:
    return f"error {code}: {what}." + (f" {nxt}." if nxt else "")


def check_topic(topic: str) -> str | None:
    t = topic.strip()
    if (not t or len(t) > 120 or not _TOPIC.match(t)
            or _reserved_path(t)
            or any(seg.split(".")[0] in _RESERVED or seg.endswith(".") for seg in t.split("/"))):
        return err("bad_topic", f"'{topic}' is not a valid topic",
                   "topics are lowercase path segments, e.g. file-format/document/record-header")
    return None


def _reserved_path(topic: str) -> bool:
    return f"{topic}.md".split("/", 1)[0] in _GENERATED


# -- sources ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Source:
    binary_id: int | None
    function_id: int | None
    address: int | None
    method: str
    note: str = ""          # prose given as a source: kept with the observation


FORMS = ("accepted sources: binary!function, binary!0xADDRESS, [decompile|file_diff|resources|observation:]"
         "binary!function, or a method word alone such as 'observation'; separate items with commas")
MAX_NOTE = 300


def _parse_item(st: Store, item: str) -> Source | str | None:
    """One source item: a Source, an error line, or None when it is not a source form at all (prose)."""
    method, rest = "", item
    head, sep, tail = item.partition(":")
    if sep and head.strip().lower() in METHODS:
        method, rest = head.strip().lower(), tail.strip()
    elif item.lower() in METHODS:
        method, rest = item.lower(), ""
    if not rest:
        return Source(None, None, None, method)
    bname, bare = split_binary_target(st, rest)
    bins = st.find_binaries(bname) if bname else st.list_binaries()
    if len(bins) != 1:
        return None if " " in item else err("bad_source", f"source '{item}' does not name one binary", FORMS)
    res = resolve_function(st, bins[0].id, bare)
    if not res.ok:
        if method and method != "decompile":
            return Source(None, None, None, method)
        if " " in item:
            return None
        why = (res.error or "").partition(": ")[2].rstrip(".")
        return err("bad_source", f"source '{item}': {why}", FORMS)
    fn = res.function
    return Source(bins[0].id, fn.id, fn.entry, method or "decompile")


def parse_sources(st: Store, text: str) -> list[Source] | str:
    """``[method:]binary!function-or-address`` items, or a bare method word; or an error line.

    Items split on newlines, ``;`` and ``,``. A line that is not a source form and holds spaces is prose:
    the whole line (commas kept) is stored as an ``observation`` carrying its text."""
    lines = [x.strip() for x in re.split(r"[\n;]+", text or "") if x.strip()]
    if not lines:
        return err("sources_required", "spec_write needs sources", FORMS)
    out: list[Source] = []
    for line in lines:
        got: list[Source] = []
        prose = False
        for frag in (x.strip() for x in line.split(",") if x.strip()):
            r = _parse_item(st, frag)
            if isinstance(r, str):
                return r
            if r is None:
                prose = True
                break
            got.append(r)
        if prose:
            out.append(Source(None, None, None, "observation", " ".join(line.split())[:MAX_NOTE]))
        else:
            out += got
    if not out:
        return err("sources_required", "spec_write needs sources", FORMS)
    return list(dict.fromkeys(out))


def image_ranges(st: Store) -> list[tuple[int, int]]:
    rows = []
    for b in st.list_binaries():
        top = max(
            st.db.execute("SELECT COALESCE(MAX(entry),0) FROM function WHERE binary_id=? AND space='ram'",
                          (b.id,)).fetchone()[0],
            st.db.execute("SELECT COALESCE(MAX(address),0) FROM string WHERE binary_id=?",
                          (b.id,)).fetchone()[0])
        rows.append((b.image_base or 0, top))
    return specfilter.image_ranges(rows)


def image_bytes(st: Store) -> specfilter.ImageBytes | None:
    """The stored copies of the analysed binaries, or None when the project has none or one is missing (the
    filter then refuses every byte run)."""
    arts = st.path.parent / "artifacts"
    files = [arts / b.sha256 for b in st.list_binaries()]
    if not files or not all(f.is_file() for f in files):
        return None
    return specfilter.ImageBytes(files)


# -- dirty side: database ---------------------------------------------------------------------

def audit(st: Store, role: str, tool: str, args: str, kind: str, detail: str) -> None:
    st.db.execute("INSERT INTO audit(at, profile, tool, args_digest, result_kind, detail) "
                  "VALUES (?,?,?,?,?,?)",
                  (now(), role, tool, hashlib.sha256(args.encode("utf-8")).hexdigest()[:16], kind, detail))


def write_spec(st: Store, role: str, topic: str, title: str, body: str, status: str,
               sources: list[Source]) -> tuple[int, int, bool]:
    """(id, version, created). An identical rewrite of the latest version creates nothing."""
    provenance = list(dict.fromkeys(
        (s.binary_id, s.function_id, s.address, f"{s.method}: {s.note}" if s.note else s.method)
        for s in sources
    ))
    with st.priority(), st.db:     # background writers (indexer, decompile pass) pause between transactions
        if not st.db.in_transaction:
            st.db.execute("BEGIN IMMEDIATE")  # reserve the next version before reading the latest revision
        last = st.db.execute("SELECT id, version, title, body, status FROM spec WHERE topic=? "
                             "ORDER BY version DESC LIMIT 1", (topic,)).fetchone()
        if last and (last["title"], last["body"], last["status"]) == (title, body, status):
            saved = st.db.execute("SELECT binary_id, function_id, address, method FROM spec_provenance "
                                  "WHERE spec_id=?", (last["id"],))
            if {tuple(r) for r in saved} == set(provenance):
                audit(st, role, "spec_write", f"{topic}\n{body}", "unchanged", f"{topic} v{last['version']}")
                return last["id"], last["version"], False
        ver = (last["version"] if last else 0) + 1
        ts = now()
        cur = st.db.execute("INSERT INTO spec(topic, title, body, status, version, author, created_at, "
                            "updated_at) VALUES (?,?,?,?,?,?,?,?)",
                            (topic, title, body, status, ver, role, ts, ts))
        sid = cur.lastrowid
        st.db.executemany("INSERT INTO spec_provenance(spec_id, binary_id, function_id, address, method) "
                          "VALUES (?,?,?,?,?)",
                          [(sid, *source) for source in provenance])
        audit(st, role, "spec_write", f"{topic}\n{body}", "ok", f"{topic} v{ver} {status}")
        return sid, ver, True


def latest(st: Store, prefix: str = "") -> list[dict]:
    rows = st.db.execute(
        "SELECT s.id, s.topic, s.title, s.status, s.version, s.updated_at FROM spec s "
        "JOIN (SELECT topic, MAX(version) v FROM spec GROUP BY topic) m "
        "ON m.topic=s.topic AND m.v=s.version ORDER BY s.topic").fetchall()
    return [dict(r) for r in rows if r["topic"].startswith(prefix)]


def get_spec(st: Store, topic: str = "", sid: int = 0, version: int = 0) -> dict | None:
    if sid:
        r = st.db.execute("SELECT * FROM spec WHERE id=?", (sid,)).fetchone()
    elif version:
        r = st.db.execute("SELECT * FROM spec WHERE topic=? AND version=?", (topic, version)).fetchone()
    else:
        r = st.db.execute("SELECT * FROM spec WHERE topic=? ORDER BY version DESC LIMIT 1",
                          (topic,)).fetchone()
    return dict(r) if r else None


# -- published files (clean side) ------------------------------------------------------------

def published(pp: ProjectPaths, *, strict: bool = False) -> list[dict]:
    """specs.json entries (topic, title, version, status, file); [] if none."""
    path = pp.specs / "specs.json"
    try:
        if strict:
            _check_destination(path, directory=False)
        data = json.loads(path.read_text("utf-8-sig"))
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as e:
        if strict:
            raise PublishConflict(f"cannot read '{path}': {e}. Restore a readable spec index and retry") from e
        return []
    items = data.get("specs") if isinstance(data, dict) else data
    entries = []
    if isinstance(items, list):
        entries = [i for i in items if isinstance(i, dict) and isinstance(i.get("topic"), str)]
    if strict and (not isinstance(items, list) or len(entries) != len(items)
                   or len({e["topic"] for e in entries}) != len(entries)
                   or any(not _valid_index_entry(e) for e in entries)):
        raise PublishConflict(f"invalid spec index '{path}'. Repair or restore it and retry")
    return entries


def _valid_index_entry(entry: dict) -> bool:
    topic = entry["topic"]
    rel = entry.get("file")
    if rel is None or rel == "":
        rel = f"{topic}.md"
    if not isinstance(rel, str) or not rel.endswith(".md"):
        return False
    for path in (topic, rel):
        if not _TOPIC.fullmatch(path) or any(
                seg.split(".")[0] in _RESERVED or seg.endswith(".") for seg in path.split("/")):
            return False
    # Older reserved topics are discarded during publication and may have incomplete metadata.
    if _reserved_path(topic):
        return True
    version = entry.get("version")
    return (isinstance(entry.get("title"), str) and isinstance(entry.get("status"), str)
            and ((type(version) is int and version > 0)
                 or (isinstance(version, str) and re.fullmatch(r"[1-9][0-9]*", version))))


def read_published(pp: ProjectPaths, topic: str) -> tuple[dict, str] | None:
    """(entry, body) of a published topic. The path comes from the index entry, never the caller."""
    for e in published(pp):
        if e["topic"] == topic:
            path = (pp.specs / str(e.get("file") or f"{topic}.md")).resolve()
            try:
                path.relative_to(pp.specs.resolve())
                if path.stat().st_nlink > 1:      # a hard link may point at a dirty file
                    return None
                text = path.read_text("utf-8")
            except (OSError, ValueError):
                return None
            return e, strip_front_matter(text)
    return None


def strip_front_matter(text: str) -> str:
    if text.startswith("---\n"):
        end = text.find("\n---\n", 4)
        if end >= 0:
            return text[end + 5:].lstrip("\n")
    return text


def _atomic(path: Path, text: str) -> None:
    atomic_write_text(path, text, newline="\n")


def render_file(s: dict) -> str:
    head = ["---", f"topic: {s['topic']}", f"title: {json.dumps(s['title'], ensure_ascii=False)}",
            f"version: {s['version']}", f"status: {s['status']}", "---", ""]
    return "\n".join(head) + s["body"].rstrip("\n") + "\n"


def approve(st: Store, prefix: str = "", dry_run: bool = False) -> list[dict]:
    """Person's step (CLI only): set the latest 'reviewed' specs under ``prefix`` to 'final'.
    Returns the specs (with body) that were, or with ``dry_run`` would be, approved."""
    ranges, image = image_ranges(st), image_bytes(st)
    out = []
    for c in latest(st, prefix):
        if c["status"] != "reviewed" or _reserved_path(c["topic"]):
            continue
        full = get_spec(st, c["topic"], version=c["version"])
        assert full is not None
        if specfilter.check(full["title"], ranges, image) or specfilter.check(full["body"], ranges, image):
            continue
        out.append(full)
        if not dry_run:
            with st.db:
                st.db.execute("UPDATE spec SET status='final', updated_at=? WHERE id=?", (now(), full["id"]))
                record_approval(st, full)
    return out


def record_approval(st: Store, full: dict, via: str = "") -> None:
    """The audit row of a person's approval (CLI, or the client's elicitation: ``via``)."""
    audit(st, "person", "spec_approve", f"{full['topic']}\n{full['body']}", "approved",
          f"{full['topic']} v{full['version']}" + (f" {via}" if via else ""))


def unpublished_final(st: Store, pp: ProjectPaths, prefix: str = "") -> list[dict]:
    """Latest specs (with body) that are final but not published at that version."""
    pub = {e["topic"]: e for e in published(pp, strict=True)}
    ranges, image = image_ranges(st), image_bytes(st)
    out = []
    for c in latest(st, prefix):
        if c["status"] != "final" or _reserved_path(c["topic"]):
            continue
        full = get_spec(st, c["topic"], version=c["version"])
        if (full is not None and not _matches_published(pp, full, pub.get(c["topic"]))
                and not (specfilter.check(full["title"], ranges, image)
                         or specfilter.check(full["body"], ranges, image))):
            out.append(full)
    return out


def _matches_published(pp: ProjectPaths, full: dict, entry: dict | None) -> bool:
    rel = f"{full['topic']}.md"
    if (entry is None or entry.get("version") != full["version"] or entry.get("file", rel) != rel
            or entry.get("title") != full["title"] or entry.get("status") != "final"):
        return False
    try:
        return (pp.specs / rel).read_text("utf-8") == render_file(full)
    except (OSError, ValueError):
        return False


def _approve_publication(st: Store, prefix: str, approved: list[dict]) -> list[dict]:
    accepted = {s["id"]: s for s in approved}
    confirmed = []
    with st.db:
        st.db.execute("BEGIN IMMEDIATE")
        ranges, image = image_ranges(st), image_bytes(st)
        for c in latest(st, prefix):
            if c["id"] not in accepted or c["status"] not in ("reviewed", "final"):
                continue
            full = get_spec(st, sid=c["id"])
            if full is None or full != accepted[c["id"]] or _reserved_path(full["topic"]):
                continue
            if specfilter.check(full["title"], ranges, image) or specfilter.check(full["body"], ranges, image):
                continue
            if full["status"] == "reviewed":
                ts = now()
                st.db.execute("UPDATE spec SET status='final', updated_at=? WHERE id=?", (ts, full["id"]))
                full.update(status="final", updated_at=ts)
            record_approval(st, full)
            confirmed.append(full)
    return confirmed


def publish(st: Store, pp: ProjectPaths, role: str, prefix: str,
            approved: list[dict] | None = None) -> tuple[list[dict], int, int, list[str]]:
    """Write the final latest specs under ``prefix`` to clean\\specs.

    Returns (published, skipped_not_final, withdrawn, refused_topics). Specs under the prefix that are
    no longer final are withdrawn (file and index entry removed). The filter runs again here, so a row
    stored before a filter fix cannot pass: a failing spec is refused and, if published earlier,
    withdrawn. When a review is required, ``approved`` holds the exact rows the person saw.
    Provenance, addresses and notes never leave the index."""
    with st.priority():
        # Commit the exact approvals before installing any files, even if an export fails partway.
        if approved:
            approved = _approve_publication(st, prefix, approved)
        with st.db:
            # Recheck the latest rows under the lock held through filesystem updates.
            st.db.execute("BEGIN IMMEDIATE")
            return _publish(st, pp, role, prefix, approved)


def _check_destination(path: Path, *, directory: bool) -> None:
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return
    except OSError as e:
        raise PublishConflict(f"cannot inspect '{path}': {e}") from e
    valid = stat.S_ISDIR(mode) and not path.is_junction() if directory else stat.S_ISREG(mode)
    if not valid:
        expected = "a directory" if directory else "a generated file"
        raise PublishConflict(f"'{path}' blocks {expected}, move or rename it and retry")


def _check_destinations(root: Path, destinations: list[str]) -> None:
    files: set[Path] = set()
    directories: set[Path] = set()
    for rel in destinations:
        path = Path(rel)
        if path in files:
            raise PublishConflict(f"two published files share '{path}' and need distinct destinations")
        files.add(path)
        directories.update(parent for parent in path.parents if parent != Path("."))
    for path in sorted(files & directories):
        child = next(p for p in sorted(files) if path in p.parents)
        raise PublishConflict(f"'{path}' is a spec file and also a directory required by '{child}'")
    _check_destination(root, directory=True)
    for path in sorted(directories, key=lambda p: (len(p.parts), p)):
        _check_destination(root / path, directory=True)
    for path in sorted(files):
        _check_destination(root / path, directory=False)


def _publish(st: Store, pp: ProjectPaths, role: str, prefix: str,
             approved: list[dict] | None) -> tuple[list[dict], int, int, list[str]]:
    cur = latest(st, prefix)
    have = published(pp, strict=True)
    old = {e["topic"]: e for e in have if e["topic"].startswith(prefix) or _reserved_path(e["topic"])}
    keep = [e for e in have if e["topic"] not in old]
    accepted = {s["id"]: s for s in approved or []}
    final = []
    refused: list[str] = []
    ranges, image = image_ranges(st), image_bytes(st)
    for c in cur:
        if _reserved_path(c["topic"]):
            refused.append(c["topic"])
            continue
        if c["status"] != "final":
            continue
        full = get_spec(st, sid=c["id"])
        assert full is not None
        if specfilter.check(full["title"], ranges, image) or specfilter.check(full["body"], ranges, image):
            refused.append(c["topic"])
            continue
        if approved is not None and full != accepted.get(c["id"]):
            if _matches_published(pp, full, old.get(c["topic"])):
                keep.append(old.pop(c["topic"]))
            continue
        final.append(full)
    skipped = len(cur) - len(final) - len(refused) - sum(e["topic"].startswith(prefix) for e in keep)
    new_topics = {s["topic"] for s in final}
    gone = [e for t, e in old.items() if t not in new_topics]
    to_remove = [e.get("file") or f"{e['topic']}.md" for e in gone if not _reserved_path(e["topic"])]
    to_remove = [rel for rel in to_remove if rel not in _GENERATED]
    destinations = [*_GENERATED, *(e.get("file") or f"{e['topic']}.md" for e in keep),
                    *(f"{s['topic']}.md" for s in final)]
    for path in sorted({Path(rel) for rel in to_remove} & {Path(rel) for rel in destinations}):
        raise PublishConflict(f"'{path}' would be removed and kept. Repair the spec index and retry")
    _check_destinations(pp.specs, destinations)
    pp.specs.mkdir(parents=True, exist_ok=True)
    entries = list(keep)
    for s in final:
        rel = f"{s['topic']}.md"
        _atomic(pp.specs / rel, render_file(s))
        entries.append({"topic": s["topic"], "title": s["title"], "version": s["version"],
                        "status": s["status"], "file": rel})
    for rel in to_remove:
        _remove(pp, rel)
    entries.sort(key=lambda e: e["topic"])
    _atomic(pp.specs / "specs.json", json.dumps({"specs": entries}, indent=1, ensure_ascii=False) + "\n")
    for s in final:
        audit(st, role, "spec_export", f"{s['topic']}\n{s['body']}", "published",
              f"{s['topic']} v{s['version']}")
    audit(st, role, "spec_export", prefix, "ok",
          f"published {len(final)} withdrawn {len(gone)} skipped {skipped}")
    _atomic(pp.specs / "audit-summary.md", audit_summary(st))
    return final, skipped, len(gone), refused


def _remove(pp: ProjectPaths, rel: str) -> None:
    root = pp.specs.resolve()
    p = root / rel
    try:
        resolved = p.resolve()
        resolved.relative_to(root)
    except ValueError:
        return
    if p != resolved or not p.is_file():
        return
    p.unlink(missing_ok=True)
    d = p.parent
    while d != root and d.is_dir() and not any(d.iterdir()):
        d.rmdir()
        d = d.parent


def audit_summary(st: Store) -> str:
    rows = st.db.execute("SELECT profile, tool, COUNT(*) n, MIN(at) a, MAX(at) b FROM audit "
                         "GROUP BY profile, tool ORDER BY profile, tool").fetchall()
    out = ["# Audit summary", "", "| profile | tool | calls |", "|---|---|---|"]
    out += [f"| {r['profile']} | {r['tool']} | {r['n']} |" for r in rows]
    if rows:
        out += ["", f"Date range: {min(r['a'] for r in rows)} to {max(r['b'] for r in rows)}"]
    return "\n".join(out) + "\n"

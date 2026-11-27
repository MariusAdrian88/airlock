"""The project map (DESIGN 4 "Project map and feature index"): seven fixed sections, regenerated
by airlock into ``dirty\\PROJECT.md``; the clean map (``clean\\PROJECT.md``) holds the project
name, the purpose and the published specs only. Server side, no Ghidra.

Every line carries the identifiers needed for the next call (binary, function, 0x address,
feature key, topic).
"""

from __future__ import annotations

import logging
import os
import re
import sqlite3
import threading
from pathlib import Path, PurePosixPath
from typing import Any

import json5

from airlock import logs
from airlock.index.store import CODE_SQL, DN_METHOD_HI, DN_METHOD_LO, USABLE_STATES, Store
from airlock.projects import ProjectPaths, atomic_write_text, read_manifest
from airlock.server import clusters as cl
from airlock.server import features as fx
from airlock.server.selectors import fmt_addr
from airlock.server.delphi import ui_line as delphi_ui_line
from airlock.server.qt import ui_line as qt_ui_line
from airlock.server.uijoin import ui_line

log = logging.getLogger("airlock")

SECTIONS = ("Purpose", "Binaries", "Relations", "Features", "Subsystems", "Knowledge", "Frontier",
            "Where to write")
SUBSYSTEMS_TOP = 10
FIRST_SECTIONS = ("Purpose", "Binaries", "Features")   # what project_open returns
FRONTIER_TOP = 10
_MB = 1 << 20
PURPOSE_KEY = "purpose"
_COM_EXPORTS = ("DllRegisterServer", "DllGetClassObject", "DllCanUnloadNow", "DllUnregisterServer")


# -- helpers -----------------------------------------------------------------------

def plural(n: int, word: str) -> str:
    return f"{n} {word}" + ("" if n == 1 else "s")


def get_purpose(store: Store) -> str:
    return store.get_meta(PURPOSE_KEY) or ""


def set_purpose(store: Store, text: str) -> None:
    with store.db:
        store.set_meta(PURPOSE_KEY, " ".join(text.split()))


def load_manifest(pp: ProjectPaths) -> dict[str, Any]:
    try:
        return read_manifest(pp.manifest)
    except (OSError, ValueError):
        return {}


def _file_for(man: dict[str, Any], name: str, sha: str) -> dict[str, Any]:
    files = [f for f in man.get("files") or [] if isinstance(f, dict)]
    for f in files:
        if f.get("sha256") == sha:
            return f
    low = name.lower()
    return next((f for f in files if PurePosixPath(str(f.get("path", "")).replace("\\", "/")).name.lower()
                 == low), {})


def _status(store: Store, bid: int) -> str:
    return store.get_meta(f"status:{bid}") or "queued"


def _table_exists(store: Store, name: str) -> bool:
    return store.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                            (name,)).fetchone() is not None


def _fn_label(store: Store, binary_name: str, psize: int, space: str, entry: int,
              name: str | None, ns: str | None) -> str:
    q = f"{ns}::{name}" if ns else (name or "?")
    return f"{q} ({fmt_addr(entry, psize, space)}) in {binary_name}"


# -- sections ------------------------------------------------------------------------

def _binaries(store: Store, man: dict[str, Any]) -> list[Any]:
    return list(store.list_binaries())


def purpose_lines(pp: ProjectPaths, store: Store, man: dict[str, Any]) -> list[str]:
    src = man.get("source") or {}
    text = get_purpose(store) or "(not set)"
    out = [text]
    bits = [f"root {src.get('root_exe', '?')}"]
    if src.get("path"):
        bits.insert(0, f"source {src['path']}")
    if man.get("selected_option"):
        bits.append(f"option {man['selected_option']}")
    out.append(" | ".join(bits))
    return out


def _roles(store: Store, man: dict[str, Any], bins: list[Any]) -> dict[int, str]:
    root = str((man.get("source") or {}).get("root_exe", "")).replace("\\", "/")
    root_name = PurePosixPath(root).name.lower()
    imported_by: dict[int, list[str]] = {}
    names = {b.id: b.name for b in bins}
    for r in store.db.execute("SELECT DISTINCT src_binary, dst_binary FROM xedge"):
        imported_by.setdefault(r["dst_binary"], []).append(names.get(r["src_binary"], "?"))
    out: dict[int, str] = {}
    for b in bins:
        f = _file_for(man, b.name, b.sha256)
        group = f.get("group") or "other"
        exps = [e["name"] for e in store.exports_of(b.id) if e["name"]]
        com = [n for n in exps if n in _COM_EXPORTS]
        used = sorted(set(imported_by.get(b.id, [])))
        if b.name.lower() == root_name:
            role = "main program"
        elif group == "runtime":
            role = "runtime library (excluded from features)"
        elif com:
            role = f"COM server: exports {', '.join(com[:2])}"
        elif group == "own_plugin":
            role = f"plugin: exports {', '.join(exps[:3])}" if exps else "plugin"
            if used:
                role += f"; used by {', '.join(used[:3])}"
        elif b.name.lower().endswith((".dll", ".ocx")):
            role = f"library: {len(exps)} exports"
            role += f", used by {', '.join(used[:3])}" if used else ", no import from the project"
        else:
            role = "separate executable"
        out[b.id] = role
    return out


def binaries_lines(pp: ProjectPaths, store: Store, man: dict[str, Any]) -> list[str]:
    bins = _binaries(store, man)
    if not bins:
        return ["(no binary imported yet)"]
    roles = _roles(store, man, bins)
    out = []
    for b in bins:
        f = _file_for(man, b.name, b.sha256)
        st = _status(store, b.id)
        states = store.count_by_name_state(b.id)
        total = sum(states.values())
        named = total - states.get("auto", 0)
        code = f.get("code_size")
        tool = " ".join(x for x in (b.toolchain, b.toolchain_ver) if x) or "?"
        out.append(" | ".join([
            b.name, f.get("group") or "other", st,
            f"code {code / _MB:.1f} MB" if code else "code ?",
            f"functions {named}/{total} named" if total else "functions -",
            tool, roles[b.id]]))
        ui = ui_line(store, b.id) or delphi_ui_line(store, b.id) or qt_ui_line(store, b.id)
        if ui:
            out.append(f"  {ui}")
    return out


def relations_lines(pp: ProjectPaths, store: Store, man: dict[str, Any]) -> list[str]:
    bins = {b.id: b for b in store.list_binaries()}
    out = []
    for r in store.db.execute(
            "SELECT src_binary, dst_binary, COUNT(DISTINCT src_addr) AS n FROM xedge "
            "WHERE kind='import' "
            "GROUP BY src_binary, dst_binary ORDER BY n DESC, src_binary, dst_binary"):
        s, d = bins.get(r["src_binary"]), bins.get(r["dst_binary"])
        if s and d:
            out.append(f"{s.name} -> {d.name}: {r['n']} imports")
    for r in store.db.execute(
            "SELECT src_binary, dst_binary, "
            "COUNT(DISTINCT CASE WHEN kind='dynlib' THEN src_addr END) AS nl, "
            "COUNT(DISTINCT CASE WHEN kind='dynamic' THEN src_addr END) AS ng FROM xedge "
            "WHERE kind IN ('dynamic','dynlib') AND COALESCE(evidence,'') NOT LIKE '%interface name%' "
            "AND COALESCE(evidence,'') NOT LIKE 'LoadLibrary by %' "
            "GROUP BY src_binary, dst_binary "
            "ORDER BY nl DESC, ng DESC, src_binary, dst_binary"):
        s, d = bins.get(r["src_binary"]), bins.get(r["dst_binary"])
        if s and d:
            via = [f"{r['nl']} via LoadLibrary"] if r["nl"] else []
            if r["ng"]:
                via.append(f"{r['ng']} via GetProcAddress")
            out.append(f"{s.name} -> {d.name}: {', '.join(via)} (dynamic)")
    for r in store.db.execute(
            "SELECT src_binary, dst_binary, COUNT(DISTINCT evidence) AS n, "
            "MAX(CASE WHEN evidence LIKE '%folder scan%' THEN 1 ELSE 0 END) AS scan FROM xedge "
            "WHERE kind='dynamic' AND evidence LIKE '%interface name%' "
            "GROUP BY src_binary, dst_binary ORDER BY n DESC, src_binary, dst_binary"):
        s, d = bins.get(r["src_binary"]), bins.get(r["dst_binary"])
        if s and d:
            out.append(f"{s.name} -> {d.name}: {r['n']} interface names via GetProcAddress "
                       f"({'folder scan' if r['scan'] else 'run-time path'}, plugin interface)")
    for r in store.db.execute(
            "SELECT e.binary_id AS b, COUNT(*) AS n FROM feature_entry e WHERE e.feature_key='plugins' "
            "AND e.depth=0 AND e.reason LIKE 'calls LoadLibrary%' GROUP BY e.binary_id"):
        if r["b"] in bins:
            out.append(f"{bins[r['b']].name}: {r['n']} functions call LoadLibrary (dynamic loading, "
                       "feature plugins)")
    for b in bins.values():
        names = [e["name"] for e in store.exports_of(b.id) if e["name"]]
        com = [n for n in names if n in _COM_EXPORTS]
        if com:
            out.append(f"{b.name}: COM registration exports {', '.join(com)}.")
        elif names and (_file_for(man, b.name, b.sha256).get("group") == "own_plugin"):
            out.append(f"{b.name}: plugin interface exports {', '.join(names[:6])}"
                       + (f" (+{len(names) - 6} more)" if len(names) > 6 else "") + ".")
    return out or ["(no relations between the project's binaries yet.)"]


def features_lines(store: Store) -> list[str]:
    rows = fx.stats(store)
    if not rows:
        return ["(no features derived yet. They appear when a binary is ready.)"]
    out = []
    drop = fx.dropped(store)
    for r in rows:
        tag = " [agent]" if r["source"] == "agent" else ""
        out.append(f"{r['key']}{tag} | {r['title']} | {fx.size_text(r, drop.get(r['key'], 0))} | "
                   f"{fx.coverage(r['n'], r['named'])}")
    return out


def subsystems_lines(pp: ProjectPaths, store: Store, runtime: set[int] | None = None) -> list[str]:
    """Section 4b: the top call-graph clusters (dirty map only)."""
    try:
        lines = cl.cluster_summary_lines(cl.clusters_for(pp, store, runtime=runtime), limit=SUBSYSTEMS_TOP)
    except Exception as e:  # noqa: BLE001  the map is an extra
        logs.project_log(pp.logs).warning("subsystems section failed for %s: %s", pp.name, e)
        return ["(subsystems unavailable.)"]
    return lines or ["(no subsystem map yet: needs a ready binary outside the runtime group.)"]


def knowledge_lines(pp: ProjectPaths, store: Store) -> list[str]:
    notes = specs = 0
    topics: list[str] = []
    if _table_exists(store, "note"):
        try:
            notes = int(store.db.execute("SELECT COUNT(*) FROM note").fetchone()[0])
        except sqlite3.Error:
            pass
    if _table_exists(store, "spec"):
        try:
            rows = store.db.execute("SELECT topic, status FROM spec ORDER BY topic").fetchall()
            specs = len(rows)
            topics += [f"{r['topic']}: spec {r['status']}" for r in rows[:8]]
        except sqlite3.Error:
            pass
    out = [f"notes {notes} | specs {specs} | published specs {len(published_specs(pp))} | "
           "open questions 0"]
    out += [f"topic {t}" for t in topics]
    names = store.db.execute(
        "SELECT b.name AS bn, b.pointer_size AS ps, f.space, f.entry, f.name, f.namespace FROM function f "
        "JOIN binary b ON b.id=f.binary_id WHERE f.name_state='user' ORDER BY f.id DESC LIMIT 5").fetchall()
    if names:
        out.append("recently named: " + "; ".join(
            _fn_label(store, r["bn"], r["ps"] or 4, r["space"], r["entry"], r["name"], r["namespace"])
            for r in names))
    else:
        out.append("recently named: none yet")
    out.append("Detail: spec_list, annotate(...) adds notes; a feature key is a topic prefix.")
    return out


FRONTIER_POOL = 120      # candidates per ranking: the most called per binary, then scored on their evidence


def _ui_hints(store: Store, bid: int, entry: int, cache: dict[int, Any]) -> list[str]:
    """UI links of a function (message map handler of a menu item / control, DFM or Qt handler): short texts."""
    out: list[str] = []
    try:
        if store.db.execute("SELECT 1 FROM msgmap_entry WHERE binary_id=? AND handler=? LIMIT 1",
                            (bid, entry)).fetchone():
            from airlock.server.uijoin import UiIndex
            if bid not in cache:
                cache[bid] = UiIndex(store, bid)
            out += cache[bid].handler_hints(entry)[:1]
        from airlock.server import delphi, qt
        out += delphi.hints_for(store, bid, entry)[:1] + qt.hints_for(store, bid, entry)[:1]
    except Exception:  # noqa: BLE001  evidence is an extra
        return out
    return [h for h in out if h]


def frontier_candidates(store: Store, runtime_ids: set[int], binary_id: int | None = None) -> tuple[list[dict[str, Any]], int]:
    """(ranked unnamed called functions, how many unnamed called functions exist). One ranking for the
    project map (its first ``FRONTIER_TOP``) and the ``frontier`` tool: the ``FRONTIER_POOL`` most called
    functions of the usable binaries (``binary_id`` limits it to one), each scored on callers plus
    evidence (strings, imports, UI links)."""
    pool: list[dict[str, Any]] = []
    total = 0
    for b in store.list_binaries():
        if (binary_id is not None and b.id != binary_id) or b.id in runtime_ids                 or _status(store, b.id) not in USABLE_STATES:
            continue
        where = ("e.binary_id=? AND e.dst_fn IS NOT NULL "
                 "AND e.src_fn IS NOT NULL AND e.src_fn<>e.dst_fn AND e.kind IN (" + CODE_SQL + ") "
                 "AND f.name_state='auto' AND f.name GLOB 'FUN_[0-9a-fA-F]*' "   # still a Ghidra default name
                 "AND f.is_thunk=0 AND f.is_external=0 AND f.space='ram' "
                 "AND f.entry NOT BETWEEN ? AND ?")        # managed methods carry real names
        args = (b.id, DN_METHOD_LO, DN_METHOD_HI - 1)
        total += int(store.db.execute(
            f"SELECT COUNT(DISTINCT f.id) FROM edge e JOIN function f ON f.id=e.dst_fn WHERE {where}",
            args).fetchone()[0])
        for r in store.db.execute(
                "SELECT f.id, f.space, f.entry, f.name, f.namespace, COUNT(DISTINCT e.src_fn) AS c "
                f"FROM edge e JOIN function f ON f.id=e.dst_fn WHERE {where} "
                "GROUP BY f.id ORDER BY c DESC, f.entry LIMIT ?", (*args, FRONTIER_POOL)):
            pool.append({"binary": b, "id": r["id"], "space": r["space"], "entry": r["entry"],
                         "name": r["name"], "ns": r["namespace"], "callers": r["c"]})
    pool.sort(key=lambda p: (-p["callers"], p["binary"].id, p["entry"]))
    pool = pool[:FRONTIER_POOL]
    ui_cache: dict[int, Any] = {}
    for p in pool:
        p["strings"] = [r["value"] for r in store.db.execute(
            "SELECT DISTINCT s.value FROM edge e JOIN string s ON s.binary_id=e.binary_id AND "
            "s.address=e.dst_addr WHERE e.src_fn=? AND e.kind IN ('read','data','write') "
            "ORDER BY length(s.value) DESC LIMIT 2", (p["id"],))]
        p["imports"] = [r["name"] for r in store.db.execute(
            "SELECT name FROM (SELECT i.name AS name FROM edge e JOIN import i ON "
            "i.binary_id=e.binary_id AND i.address=e.dst_addr WHERE e.src_fn=? AND "
            f"e.kind IN ({CODE_SQL}) AND i.name IS NOT NULL "
            "UNION SELECT t.name FROM edge e JOIN function t ON t.id=e.dst_fn WHERE e.src_fn=? "
            f"AND t.is_thunk=1 AND e.kind IN ({CODE_SQL})) ORDER BY name LIMIT 3",
            (p["id"], p["id"]))]
        p["callees"] = int(store.db.execute(
            "SELECT COUNT(DISTINCT dst_fn) FROM edge WHERE src_fn=? AND dst_fn IS NOT NULL "
            f"AND dst_fn<>src_fn AND kind IN ({CODE_SQL})", (p["id"],)).fetchone()[0])
        p["ui"] = _ui_hints(store, p["binary"].id, p["entry"], ui_cache)
        p["score"] = p["callers"] + (3 if p["strings"] or p["imports"] else 0) + (2 if p["ui"] else 0)
    pool.sort(key=lambda p: (-p["score"], p["binary"].id, p["entry"]))
    return pool, total


def frontier_rows(store: Store, runtime_ids: set[int], top: int = FRONTIER_TOP) -> list[dict[str, Any]]:
    """The first ``top`` of ``frontier_candidates`` (the map section)."""
    return frontier_candidates(store, runtime_ids)[0][:top]


def frontier_evidence(p: dict[str, Any]) -> list[str]:
    return ([fx._short(s, 28) for s in p["strings"]] + [f"calls {n}" for n in p["imports"]]
            + [f"ui {h}" for h in p.get("ui", [])])


def frontier_lines(store: Store, runtime_ids: set[int]) -> list[str]:
    rows = frontier_rows(store, runtime_ids)
    if not rows:
        return ["(no unnamed called functions yet; needs a ready binary.)"]
    out = []
    for p in rows:
        b = p["binary"]
        ev = frontier_evidence(p)
        out.append(f"{_fn_label(store, b.name, b.pointer_size or 4, p['space'], p['entry'], p['name'], p['ns'])}"
                   f" | {p['callers']} caller{'s' if p['callers'] != 1 else ''}" + (f" | {'; '.join(ev)}" if ev else ""))
    return out


def write_lines(pp: ProjectPaths) -> list[str]:
    return [f"Your own files: {pp.dirty / 'work'} (create it). Never write inside {pp.data}.",
            "Names, types, comments: rename / retype / comment / annotate (they update Ghidra).",
            "Specs for the clean side: spec_write(topic, ...). Features: feature_define. "
            "Purpose: project_describe."]


# -- frameworks (overview) --------------------------------------------------------------

FRAMEWORKS: tuple[tuple[str, str, str, tuple[str, ...]], ...] = (
    ("Delphi", "dl_class", "classes", ("delphi_classes", "delphi_forms", "delphi_events")),
    ("Qt", "qt_class", "classes", ("qt_metaobjects",)),
    ("MFC", "msgmap_entry", "message map entries", ("mfc_message_maps", "dialogs", "menus")),
    (".NET", "dn_type", "types", ("dotnet_types", "dotnet_decompile", "dotnet_events")),
    ("C++ RTTI", "rtti_class", "classes", ("rtti_classes", "vtable")),
    ("Win32 resources", "res_dialog", "dialogs", ("dialogs", "menus", "string_tables")),
)


def framework_lines(store: Store, tools: list[str] | None = None, disabled_sets: list[str] | None = None,
                    disabled_tools: list[str] | None = None) -> list[str]:
    """One line per detected framework with its tools; says how to enable tools the profile hides."""
    from airlock.config.catalog import CATALOG
    out: list[str] = []
    for fw, table, noun, names in FRAMEWORKS:
        try:
            n = int(store.db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
        except sqlite3.Error:
            continue
        if not n:
            continue
        line = f"{fw} ({n} {noun}): {', '.join(names)}"
        if tools is not None:
            off = [t for t in names if t not in tools]
            if off:
                sets = sorted({CATALOG[t].set for t in off if CATALOG[t].set in (disabled_sets or [])})
                tl = [t for t in off if t in (disabled_tools or [])]
                fix = []
                if sets:
                    rest = [x for x in (disabled_sets or []) if x not in sets]
                    fix.append(f"airlock config --set disabled_sets {','.join(rest) or '[]'}")
                if tl:
                    rest = [x for x in (disabled_tools or []) if x not in tl]
                    fix.append(f"airlock config --set disabled_tools {','.join(rest) or '[]'}")
                line += f" | not exposed by this server's config: {', '.join(off)}"
                if fix:
                    line += f" (user fix: {' and '.join(fix)}, then a server restart)"
        out.append(line)
    return out


def dirty_sections(pp: ProjectPaths, store: Store, man: dict[str, Any] | None = None,
                   only: tuple[str, ...] | None = None) -> dict[str, list[str]]:
    man = load_manifest(pp) if man is None else man
    runtime_ids: list[set[int]] = []

    def runtime() -> set[int]:
        if not runtime_ids:
            runtime_ids.append(fx.manifest_inputs(pp, store, man)[0])
        return runtime_ids[0]

    build = {
        "Purpose": lambda: purpose_lines(pp, store, man),
        "Binaries": lambda: binaries_lines(pp, store, man),
        "Relations": lambda: relations_lines(pp, store, man),
        "Features": lambda: features_lines(store),
        "Subsystems": lambda: subsystems_lines(pp, store, runtime()),
        "Knowledge": lambda: knowledge_lines(pp, store),
        "Frontier": lambda: frontier_lines(store, runtime()),
        "Where to write": lambda: write_lines(pp),
    }
    return {k: f() for k, f in build.items() if only is None or k in only}


def render_dirty(pp: ProjectPaths, store: Store, only: tuple[str, ...] | None = None,
                 heading: bool = True, man: dict[str, Any] | None = None) -> list[str]:
    secs = dirty_sections(pp, store, man, only)
    out = [f"# {pp.name} (dirty map)"] if heading else []
    for name in SECTIONS:
        if name in secs:
            out += [f"## {name}", *secs[name]]
    return out


# -- clean map --------------------------------------------------------------------------

def published_specs(pp: ProjectPaths) -> list[dict[str, str]]:
    """Published specs as dicts topic, title, version, status (specs.json, else the .md names)."""
    idx = pp.specs / "specs.json"
    items: list[Any] = []
    if idx.is_file():
        try:
            data = json5.loads(idx.read_text("utf-8-sig"))
            items = data.get("specs", []) if isinstance(data, dict) else data
        except ValueError:
            items = []
    out = []
    if isinstance(items, list) and items:
        for it in items:
            if isinstance(it, dict):
                out.append({k: str(it.get(k, "")) for k in ("topic", "title", "version", "status")})
        return out
    if pp.specs.is_dir():
        for p in sorted(pp.specs.glob("*.md")):
            out.append({"topic": p.stem, "title": "", "version": "", "status": ""})
    return out


def scrub_clean(text: str, names: list[str]) -> str:
    """Remove addresses and binary file names from a free text going into the clean map."""
    text = re.sub(r"\b0x[0-9A-Fa-f]{3,}\b", "[address removed]", text)
    for n in sorted({x for x in names if x}, key=len, reverse=True):
        text = re.sub(re.escape(n), "[binary]", text, flags=re.I)
        stem = Path(n).stem
        if len(stem) >= 3:
            text = re.sub(r"\b" + re.escape(stem) + r"\.(?:exe|dll|ocx|sys)\b", "[binary]", text, flags=re.I)
    return text


def scrub_dirty_path(text: str, pp: ProjectPaths) -> str:
    """Remove the dirty folder's path (either slash style) from a free text going into the clean map."""
    forms = {str(pp.dirty), str(pp.dirty.resolve()), _short_path(pp.dirty)}
    for d in sorted({x for x in forms if x}, key=len, reverse=True):
        for form in {d, d.replace("\\", "/")}:
            text = re.sub(re.escape(form) + r"[\\/]?", "[path removed]", text, flags=re.I)
    # relative forms: ..\dirty\x, ./dirty/x, dirty\x
    text = re.sub(r"(?:\.{1,2}[\\/])+dirty\b[\\/]?|(?<![\w.-])dirty[\\/]", "[path removed]", text, flags=re.I)
    return text


def _short_path(p: Path) -> str:
    """The Windows 8.3 form of an existing path, else ''."""
    if os.name != "nt" or not p.exists():
        return ""
    try:
        import ctypes
        buf = ctypes.create_unicode_buffer(1024)
        n = ctypes.windll.kernel32.GetShortPathNameW(str(p), buf, 1024)  # type: ignore[attr-defined]
        return buf.value if 0 < n < 1024 else ""
    except Exception:  # noqa: BLE001  an extra scrub form; its absence is not an error
        return ""


def migrate_clean_maps(root: Path) -> list[str]:
    """Server start: for every project under ``root`` whose clean\\PROJECT.md holds a purpose that fails the
    filter, put "(not set yet)" there. Reads and writes clean files only (no index). Returns the names."""
    from airlock.projects import find_project, list_projects
    fixed = []
    for name in list_projects(root):
        pp = find_project(root, name)
        if pp is None:
            continue
        try:
            f = pp.clean / "PROJECT.md"
            lines = f.read_text("utf-8").splitlines()
            a = lines.index("## Purpose") + 1
            b = lines.index("## Specs") if "## Specs" in lines else len(lines)
            text = " ".join(x.strip() for x in lines[a:b] if x.strip())
            if text and text != "(not set yet)" and not _purpose_ok(text, []):
                _write_atomic(f, [*lines[:a], "(not set yet)", *lines[b:]])
                fixed.append(name)
        except (OSError, ValueError):
            continue
    return fixed


def _purpose_ok(text: str, ranges: list[tuple[int, int]]) -> bool:
    """The purpose reaches the clean side, so it passes the same filter as a spec."""
    from airlock.server import specfilter
    return specfilter.check_text(text, ranges) is None


def saved_purpose(pp: ProjectPaths) -> str:
    """The purpose paragraph from clean\\PROJECT.md: a clean session reads clean files only, never the index."""
    try:
        lines = (pp.clean / "PROJECT.md").read_text("utf-8").splitlines()
        a = lines.index("## Purpose") + 1
        b = lines.index("## Specs") if "## Specs" in lines else len(lines)
    except (OSError, ValueError):
        return ""
    text = " ".join(x.strip() for x in lines[a:b] if x.strip())
    return "" if text == "(not set yet)" else text


def render_clean(pp: ProjectPaths, store: Store | None, man: dict[str, Any] | None = None) -> list[str]:
    names: list[str] = []
    purpose = ""
    ranges: list[tuple[int, int]] = []
    if store is not None:
        from airlock.server import specs as sp
        purpose = get_purpose(store)
        names = [b.name for b in store.list_binaries()]
        ranges = sp.image_ranges(store)
    else:
        purpose = saved_purpose(pp)         # a clean session: clean files only
    man = load_manifest(pp) if man is None else man
    names += [PurePosixPath(str(f.get("path", "")).replace("\\", "/")).name
              for f in man.get("files") or [] if isinstance(f, dict)]
    if purpose and not _purpose_ok(purpose, ranges):
        purpose = ""                        # old row or edited file: the filter drops it
    out = [f"# {pp.name} (clean map)", "## Purpose",
           scrub_clean(scrub_dirty_path(purpose, pp), names) if purpose else "(not set yet)", "## Specs"]
    specs = published_specs(pp)
    if not specs:
        out.append("(no published specs yet)")
    for s in specs:
        out.append(" | ".join(x for x in (s["topic"], s["title"], f"v{s['version']}" if s["version"] else "",
                                          s["status"]) if x))
    return out


# -- files ----------------------------------------------------------------------------------

_write_lock = threading.Lock()     # one map write at a time per process


def _write_atomic(path: Path, lines: list[str]) -> None:
    atomic_write_text(path, "\n".join(lines) + "\n")


def write_maps(pp: ProjectPaths, store: Store, man: dict[str, Any] | None = None,
               mermaid: bool = False) -> None:
    """Regenerate dirty\\PROJECT.md and clean\\PROJECT.md; with ``mermaid`` (defaults.mermaid) also the
    charts in dirty\\diagrams\\. Never raises (a map is an extra)."""
    try:
        with _write_lock:
            man = load_manifest(pp) if man is None else man
            _write_atomic(pp.dirty / "PROJECT.md", render_dirty(pp, store, man=man))
            _write_atomic(pp.clean / "PROJECT.md", render_clean(pp, store, man))
            if mermaid:
                from airlock.server import diagrams
                diagrams.write_mermaid_set(pp, store)
    except Exception as e:  # noqa: BLE001
        logs.project_log(pp.logs).warning("could not write PROJECT.md for %s: %s", pp.name, e)

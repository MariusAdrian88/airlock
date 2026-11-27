"""type_search and type_inspect ops: the data types of the program's DataTypeManager.

The manager holds the types of the program and the ones Ghidra copied in from applied archives. Read-only.

type_search(program, query) -> {"total": N, "rows": [[path, kind, size], ...]}  (sorted by path, at most MAX_ROWS)
  query: case-insensitive substring of the type name or path; `*` and `?` make it a glob over name or path.
type_inspect(program, name | address, space) ->
  {"kind": "type", "type": T}                                   one type
  {"kind": "ambiguous", "candidates": [[path, kind], ...]}      a name that matches several types
  {"kind": "not_found", "candidates": [path, ...]}              near names (at most 5)
  T = {"path", "kind", "size", "align", "members": [[offset, size, type, name, comment], ...],
       "values": [[name, value], ...], "target": str, "base": T | None, "sig": str, "at": int | None}
  kind: struct, union, enum, typedef, funcdef, pointer, array, builtin, other.
  `address`: the data type of the data that contains the address (``at`` is the data's start).
"""

from __future__ import annotations

import difflib
import fnmatch
from typing import Any

from airlock.worker.main import op
from airlock.worker.protocol import WorkerError

from . import session as S
from .annotate import _address
from .decompile import check_open
from .session import guarded

MAX_ROWS = 20000
MAX_CANDIDATES = 5
MAX_MEMBERS = 4000


def _kind(dt: Any) -> str:
    from ghidra.program.model.data import (Array, BuiltInDataType, Enum, FunctionDefinition,  # type: ignore
                                           Pointer, Structure, TypeDef, Union)
    for cls, name in ((Structure, "struct"), (Union, "union"), (Enum, "enum"), (TypeDef, "typedef"),
                      (FunctionDefinition, "funcdef"), (Pointer, "pointer"), (Array, "array"),
                      (BuiltInDataType, "builtin")):
        if isinstance(dt, cls):
            return name
    return "other"


def _path(dt: Any) -> str:
    return str(dt.getDataTypePath().getPath())


def _size(dt: Any) -> int:
    try:
        return int(dt.getLength())
    except Exception:  # noqa: BLE001  a dynamic type
        return -1


def _all_types(dtm: Any):
    it = dtm.getAllDataTypes()
    while it.hasNext():
        dt = it.next()
        yield dt


def _search(args: dict[str, Any], program: Any) -> dict[str, Any]:
    q = str(args.get("query") or "").strip().lower()
    glob = "*" in q or "?" in q
    rows: list[list[Any]] = []
    total = 0
    for dt in _all_types(program.getDataTypeManager()):
        k = _kind(dt)
        if k in ("pointer", "array"):      # derived types: one per use, no name worth searching
            continue
        p = _path(dt)
        if q:
            low, nm = p.lower(), str(dt.getName()).lower()
            if glob:
                if not (fnmatch.fnmatchcase(nm, q) or fnmatch.fnmatchcase(low, q)):
                    continue
            elif q not in low:
                continue
        total += 1
        if len(rows) < MAX_ROWS:
            rows.append([p, k, _size(dt)])
    rows.sort(key=lambda r: (r[0].lower(), r[0]))
    return {"total": total, "rows": rows}


def _type_name(dt: Any) -> str:
    try:
        return str(dt.getDisplayName())
    except Exception:  # noqa: BLE001
        return str(dt.getName())


def _describe(dt: Any, depth: int) -> dict[str, Any]:
    k = _kind(dt)
    out: dict[str, Any] = {"path": _path(dt), "kind": k, "size": _size(dt), "align": None,
                           "members": [], "values": [], "target": "", "base": None, "sig": "", "at": None}
    try:
        out["align"] = int(dt.getAlignment())
    except Exception:  # noqa: BLE001
        pass
    if k in ("struct", "union"):
        for c in list(dt.getDefinedComponents())[:MAX_MEMBERS]:
            name = c.getFieldName() or c.getDefaultFieldName()
            cm = str(c.getComment() or "").replace("\n", " ").strip()
            ctype = _type_name(c.getDataType())
            if c.isBitFieldComponent():
                bf = c.getDataType()
                ctype = f"{_type_name(bf.getBaseDataType())}:{int(bf.getBitSize())}"
            out["members"].append([int(c.getOffset()), int(c.getLength()), ctype, str(name), cm])
    elif k == "enum":
        names = sorted(dt.getNames(), key=lambda n: (int(dt.getValue(n)), str(n)))
        out["values"] = [[str(n), int(dt.getValue(n))] for n in names]
    elif k == "typedef":
        tgt = dt.getDataType()
        out["target"] = _path(tgt) if tgt is not None else ""
        if tgt is not None and depth > 0 and _kind(tgt) not in ("pointer", "array", "builtin", "typedef"):
            out["base"] = _describe(tgt, depth - 1)
        elif tgt is not None and _kind(tgt) in ("pointer", "array", "builtin", "typedef"):
            out["base"] = {"path": _path(tgt), "kind": _kind(tgt), "size": _size(tgt), "align": None,
                           "members": [], "values": [], "target": _target_name(tgt), "base": None, "sig": "",
                           "at": None}
    elif k == "funcdef":
        out["sig"] = str(dt.getPrototypeString())
    elif k in ("pointer", "array"):
        out["target"] = _target_name(dt)
    return out


def _target_name(dt: Any) -> str:
    k = _kind(dt)
    if k == "pointer":
        t = dt.getDataType()
        return _type_name(t) if t is not None else "void"
    if k == "array":
        return f"{_type_name(dt.getDataType())}[{int(dt.getNumElements())}]"
    if k == "typedef":
        return _type_name(dt.getDataType())
    return ""


def _by_name(program: Any, name: str) -> tuple[list[Any], list[str]]:
    """(types whose name or path equals `name` case-insensitively, near names)."""
    dtm = program.getDataTypeManager()
    want = name.lower().lstrip("/")
    exact: list[Any] = []
    names: dict[str, str] = {}
    for dt in _all_types(dtm):
        if _kind(dt) in ("pointer", "array"):
            continue
        nm = str(dt.getName())
        p = _path(dt)
        if nm.lower() == want or p.lower().lstrip("/") == want:
            exact.append(dt)
        names.setdefault(nm.lower(), p)
    if exact:
        return exact, []
    near = difflib.get_close_matches(want.rsplit("/", 1)[-1], list(names), n=MAX_CANDIDATES, cutoff=0.6)
    if len(near) < MAX_CANDIDATES:
        for n in sorted(names):
            if want.rsplit("/", 1)[-1] in n and n not in near:
                near.append(n)
                if len(near) >= MAX_CANDIDATES:
                    break
    return [], [names[n] for n in near[:MAX_CANDIDATES]]


def _inspect(args: dict[str, Any], program: Any) -> dict[str, Any]:
    if args.get("address") is not None:
        addr = _address(program, args.get("space"), args["address"])
        data = program.getListing().getDataContaining(addr)
        if data is None:
            raise WorkerError("not_found", f"no data is defined at {addr}")
        dt = data.getDataType()
        out = _describe(dt, 1)
        out["at"] = S.addr_int(data.getAddress())
        return {"kind": "type", "type": out}
    name = str(args.get("name") or "").strip()
    if not name:
        raise WorkerError("bad_args", "name or address is needed")
    dtm = program.getDataTypeManager()
    if name.startswith("/"):
        dt = dtm.getDataType(name)
        if dt is not None:
            return {"kind": "type", "type": _describe(dt, 1)}
    hits, near = _by_name(program, name)
    if not hits:
        return {"kind": "not_found", "candidates": near}
    if len(hits) > 1:
        hits.sort(key=lambda d: _path(d))
        return {"kind": "ambiguous", "candidates": [[_path(d), _kind(d)] for d in hits]}
    return {"kind": "type", "type": _describe(hits[0], 1)}


@op("type_search")
@guarded
def type_search(args: dict[str, Any]) -> dict[str, Any]:
    """type_search(program, query): data types whose name or path matches (substring or glob)."""
    e = S.ready_entry(args.get("program"))
    with e.lock.read():
        check_open(e)
        return _search(args, e.program)


@op("type_inspect")
@guarded
def type_inspect(args: dict[str, Any]) -> dict[str, Any]:
    """type_inspect(program, name | address, space): the layout of one data type."""
    e = S.ready_entry(args.get("program"))
    with e.lock.read():
        check_open(e)
        return _inspect(args, e.program)

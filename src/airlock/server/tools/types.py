"""types set: type_inspect, type_search (the data types of the Ghidra project; read-only).

The worker reads the program's DataTypeManager (worker/ghidra_ops/types.py); this module formats one item
per line and cuts to the token budget with a cursor.
"""

from __future__ import annotations

from typing import Any

from airlock.server.budget import CursorError, fit_lines, resume_lines
from airlock.server.context import ServerContext
from airlock.server.indexer import IndexerError, worker_error
from airlock.server.registry import tool
from airlock.server.selectors import parse_address
from airlock.server.tools.common import bind_binary, budget_for
from airlock.worker.protocol import WorkerError

DEFAULT_LIMIT = 20
SHOWN_CANDIDATES = 12


def _call(ctx: ServerContext, op: str, binary: str, extra: dict[str, Any]):
    """(result, None) or (None, error line)."""
    bd = bind_binary(ctx, binary)
    if isinstance(bd, str):
        return None, bd
    ix = ctx.indexer
    try:
        ix.ensure_open(bd.project)
        r = ctx.worker.request(op, {"program": ix.program_of(bd.store, bd.binary), **extra}, timeout=300)
    except (WorkerError, IndexerError) as e:
        return None, (e.message if isinstance(e, IndexerError) else _line(e))
    return (bd, r), None


def _line(e: WorkerError) -> str:
    if e.code in ("not_found", "bad_args"):
        return f"error {e.code}: {e.message.rstrip('. ')}."
    return worker_error(e)


def _page(lines: list[str], bud: int, name: str, args: dict, cursor: str, limit: int) -> str:
    if cursor:
        try:
            return resume_lines(cursor, bud, "code", tool=name, args=args, max_lines=limit)[0]
        except CursorError as e:
            return e.message
    return fit_lines(lines, bud, "code", tool=name, args=args, max_lines=limit)[0]


def _hex(n: int) -> str:
    return "?" if n < 0 else f"0x{n:x}"


@tool("type_search", "Search data types by name or path (substring, or * and ? wildcards): path, kind, size.")
def type_search(ctx: ServerContext, query: str = "", limit: int = DEFAULT_LIMIT, binary: str = "",
                cursor: str = "", budget: int = 0) -> str:
    args = {"binary": binary, "query": query, "limit": limit}
    bud = budget_for(ctx, budget)
    if cursor:
        return _page([], bud, "type_search", args, cursor, max(1, limit))
    if limit < 1:
        return "error bad_args: limit must be at least 1."
    got, err = _call(ctx, "type_search", binary, {"query": query})
    if err:
        return err
    rows, total = got[1]["rows"], int(got[1]["total"])
    if not rows:
        return f"no data type matches '{query}'."
    lines = [f"{total} data types match '{query}'" + (f" (first {len(rows)} listed)" if total > len(rows) else "")]
    lines += [f"{p}  {k}  {_hex(s)}" for p, k, s in rows]
    return fit_lines(lines, bud, "code", tool="type_search", args=args, max_lines=limit + 1)[0]


def _member_lines(t: dict[str, Any]) -> list[str]:
    out = []
    for off, size, ty, name, cm in t["members"]:
        out.append(f"+0x{off:x}  {_hex(size)}  {ty}  {name}" + (f"  ; {cm}" if cm else ""))
    return out


def _body(t: dict[str, Any]) -> list[str]:
    k = t["kind"]
    if k in ("struct", "union"):
        return _member_lines(t) or ["(no members)"]
    if k == "enum":
        return [f"{n} = {v} (0x{v & 0xFFFFFFFFFFFFFFFF:x})" if v < 0 else f"{n} = {v} (0x{v:x})"
                for n, v in t["values"]] or ["(no values)"]
    if k == "funcdef":
        return [t["sig"]]
    return []


def _layout(t: dict[str, Any], psize: int) -> list[str]:
    head = f"{t['path']}  {t['kind']}  size {_hex(t['size'])}"
    if t.get("align") and t["kind"] in ("struct", "union"):
        head += f"  align {t['align']}"
    if t.get("at") is not None:
        head += f"  at 0x{t['at']:0{psize * 2}x}"
    if t["kind"] in ("typedef", "pointer", "array"):
        head += f"  -> {t['target']}"
    lines = [head] + _body(t)
    base = t.get("base")
    if base:
        lines.append(f"-> {base['path']}  {base['kind']}  size {_hex(base['size'])}"
                     + (f"  align {base['align']}" if base.get("align") and base["kind"] in ("struct", "union") else "")
                     + (f"  -> {base['target']}" if base["kind"] in ("pointer", "array", "typedef") else ""))
        lines += _body(base)
    return lines


@tool("type_inspect", "Show the layout of a data type (struct, union, enum, typedef, function type) by name, path or the address of data.")
def type_inspect(ctx: ServerContext, name: str = "", address: str = "", binary: str = "",
                 cursor: str = "", budget: int = 0) -> str:
    args = {"binary": binary, "name": name, "address": address}
    bud = budget_for(ctx, budget)
    if cursor:
        return _page([], bud, "type_inspect", args, cursor, 0)
    nm, ad = name.strip(), address.strip()
    if not nm and not ad:
        return "error bad_args: name or address is empty: a type name, a path or an address is needed."
    extra: dict[str, Any] = {}
    if not ad and parse_address(nm) is not None:
        nm, ad = "", name.strip()
    if ad:
        pa = parse_address(ad)
        if pa is None:
            return f"error bad_args: '{ad}' is not an address (0x... expected)."
        extra = {"address": pa[1], "space": pa[0]}
    else:
        extra = {"name": nm}
    got, err = _call(ctx, "type_inspect", binary, extra)
    if err:
        return err
    bd, r = got
    if r["kind"] == "not_found":
        c = r["candidates"]
        return f"error not_found: no data type '{nm}'." + (f" near names: {', '.join(c)}." if c else "")
    if r["kind"] == "ambiguous":
        c = r["candidates"]
        shown = ", ".join(f"{p} ({k})" for p, k in c[:SHOWN_CANDIDATES])
        more = f" (+{len(c) - SHOWN_CANDIDATES} more)" if len(c) > SHOWN_CANDIDATES else ""
        return f"error ambiguous: '{nm}' matches {len(c)} data types: {shown}{more}."
    return fit_lines(_layout(r["type"], bd.psize), bud, "code", tool="type_inspect", args=args)[0]

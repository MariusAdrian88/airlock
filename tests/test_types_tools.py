"""type_search / type_inspect: formatting, paging, not_found, ambiguous (fake worker, no Ghidra)."""

from __future__ import annotations

import pytest

from airlock.server.tools import types as tt
from airlock.worker.protocol import WorkerError
from test_tools import ctx  # noqa: F401  (fixture)

POINT = {"path": "/demo/POINT", "kind": "struct", "size": 8, "align": 4, "target": "", "base": None,
         "sig": "", "at": None, "values": [],
         "members": [[0, 4, "int", "x", ""], [4, 4, "int", "y", "row"]]}


def _worker(ctx, handler):
    real = ctx.worker.request

    def request(op, args=None, timeout=0):
        if op in ("type_search", "type_inspect"):
            ctx.worker.calls.append((op, args))
            return handler(op, args)
        return real(op, args, timeout)
    ctx.worker.request = request


def test_type_search_pages_with_total(ctx):  # noqa: F811
    rows = [[f"/demo/T{i:02d}", "struct", 4 * i] for i in range(30)]
    _worker(ctx, lambda op, a: {"total": 30, "rows": rows})
    first = tt.type_search(ctx, "t", limit=5)
    ls = first.splitlines()
    assert ls[0] == "30 data types match 't'" and ls[1] == "/demo/T00  struct  0x0"
    assert len(ls) == 7 and ls[-1].startswith("… 25 more lines. cursor=")
    cur = ls[-1].split("cursor=")[1]
    assert tt.type_search(ctx, "t", limit=5, cursor=cur).splitlines()[0] == "/demo/T05  struct  0x14"


def test_type_inspect_layouts(ctx):  # noqa: F811
    enum = {**POINT, "path": "/demo/Color", "kind": "enum", "members": [], "align": 4,
            "values": [["RED", 0], ["BLUE", 2]]}
    tdef = {**POINT, "path": "/demo/PPOINT", "kind": "typedef", "target": "/demo/POINT", "members": [],
            "base": POINT}
    answers = {"point": {"kind": "type", "type": POINT}, "color": {"kind": "type", "type": enum},
               "ppoint": {"kind": "type", "type": tdef},
               "t": {"kind": "ambiguous", "candidates": [["/a/T", "struct"], ["/b/T", "enum"]]},
               "poin": {"kind": "not_found", "candidates": ["/demo/POINT"]}}
    _worker(ctx, lambda op, a: answers[a["name"]] if "name" in a else
            {"kind": "type", "type": {**POINT, "at": a["address"]}})
    assert tt.type_inspect(ctx, "point").splitlines() == [
        "/demo/POINT  struct  size 0x8  align 4", "+0x0  0x4  int  x", "+0x4  0x4  int  y  ; row"]
    assert tt.type_inspect(ctx, "color").splitlines()[1:] == ["RED = 0 (0x0)", "BLUE = 2 (0x2)"]
    out = tt.type_inspect(ctx, "ppoint").splitlines()
    assert out[0].endswith("-> /demo/POINT") and out[1].startswith("-> /demo/POINT  struct") and len(out) == 4
    assert tt.type_inspect(ctx, "t") == (
        "error ambiguous: 't' matches 2 data types: /a/T (struct), /b/T (enum).")
    assert tt.type_inspect(ctx, "poin") == "error not_found: no data type 'poin'. near names: /demo/POINT."
    assert "at 0x00403000" in tt.type_inspect(ctx, address="0x403000").splitlines()[0]
    assert tt.type_inspect(ctx).startswith("error bad_args:")


def test_type_inspect_worker_not_found(ctx):  # noqa: F811
    def boom(op, a):
        raise WorkerError("not_found", "no data is defined at 00403000")
    _worker(ctx, boom)
    assert tt.type_inspect(ctx, address="0x403000") == "error not_found: no data is defined at 00403000."

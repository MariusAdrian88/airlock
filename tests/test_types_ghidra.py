"""type_search / type_inspect against the real worker (JVM + Ghidra, minutes).

    pytest -q -m ghidra --binary=<path-to-exe> tests/test_types_ghidra.py

Fresh project in a temp folder. Asserts generic properties of any PE: Ghidra adds the PE header types.
"""

from __future__ import annotations

import dataclasses
import time

import pytest

from airlock.config.loader import load_config
from airlock.server.context import ServerContext
from airlock.server.tools import admin, core, types as tt
from airlock.server.tools.common import bind_binary
from airlock.worker.client import WorkerClient

pytestmark = pytest.mark.ghidra
READY_WAIT_S = 1800


@pytest.fixture(scope="module")
def world(binary_path, tmp_path_factory):
    cfg = dataclasses.replace(load_config(), data_dir=tmp_path_factory.mktemp("data"),
                              projects_root=tmp_path_factory.mktemp("projects"))
    cfg.defaults["bulk_decompile"] = "lazy"
    ctx = ServerContext(config=cfg, worker=WorkerClient(cfg))
    try:
        out = core.open_binary(ctx, "typ", binary_path)
        assert "error" not in out.splitlines()[0], out
        deadline = time.monotonic() + READY_WAIT_S
        status = ""
        while time.monotonic() < deadline:
            status = admin.index_status(ctx)
            if " ready:" in status or " error:" in status:
                break
            time.sleep(2)
        assert " ready:" in status, status
        yield ctx
    finally:
        ctx.worker.stop()


def test_search_and_inspect(world):
    ctx = world
    out = tt.type_search(ctx, "image_dos_header")
    ls = out.splitlines()
    assert ls[0].startswith("1 data types match") or " data types match " in ls[0], out
    assert any(l.split("  ")[0].endswith("/IMAGE_DOS_HEADER") and l.split("  ")[1] == "struct" for l in ls[1:]), out
    assert tt.type_search(ctx, "image_dos_h*r").count("IMAGE_DOS_HEADER") >= 1
    lay = tt.type_inspect(ctx, "IMAGE_DOS_HEADER").splitlines()
    assert lay[0].split("  ")[1] == "struct" and any(" e_magic" in l for l in lay[1:]), lay
    assert lay[1].startswith("+0x0  0x2  "), lay[1]
    assert tt.type_inspect(ctx, "IMAGE_DOS_HEADR").startswith("error not_found:")
    assert "IMAGE_DOS_HEADER" in tt.type_inspect(ctx, "IMAGE_DOS_HEADR")      # near name as data
    # the data at the image base (the DOS header) has that type
    bd = bind_binary(ctx, "")
    at = tt.type_inspect(ctx, address=f"0x{bd.binary.image_base:x}")
    assert "IMAGE_DOS_HEADER" in at.splitlines()[0] and " at 0x" in at.splitlines()[0], at
    print("\n" + tt.type_search(ctx, "image_", limit=8) + "\n" + "\n".join(lay[:8]))


def _first_of_kind(ctx, kind, queries, ok=lambda lines: True):
    """First data type of `kind` (whose inspect output passes `ok`) that type_search finds; the types
    come from the program at run time. Some archive enums are empty placeholders, hence `ok`."""
    seen = set()
    for q in queries:
        for l in tt.type_search(ctx, q, limit=200).splitlines()[1:]:
            parts = l.split("  ")
            if len(parts) >= 2 and parts[1] == kind and parts[0] not in seen:
                seen.add(parts[0])
                if ok(tt.type_inspect(ctx, parts[0]).splitlines()):
                    return parts[0]
    return None


def test_inspect_enum_typedef_funcdef(world):
    ctx = world
    queries = ["*", "*_TYPE", "*MODE*", "*FLAGS*", "*PROC*", "*HANDLER*", "*ROUTINE*", "*FUNC*", "LP*", "P*", "*_t", "*E"]
    out = []
    for kind in ("enum", "typedef", "funcdef"):
        path = _first_of_kind(ctx, kind, queries, (lambda ls: len(ls) > 1 and " = " in ls[1]) if kind == "enum" else (lambda ls: True))
        assert path, f"no {kind} found by type_search"
        ls = tt.type_inspect(ctx, path).splitlines()
        assert not ls[0].startswith("error"), ls
        assert ls[0].startswith(path + "  " + kind + "  size "), ls[0]
        if kind == "enum":
            assert len(ls) > 1 and " = " in ls[1], ls
        elif kind == "typedef":
            assert "  -> " in ls[0], ls[0]
        else:
            assert len(ls) == 2 and "(" in ls[1], ls
        out += ls[:5]
    print("\n" + "\n".join(out))

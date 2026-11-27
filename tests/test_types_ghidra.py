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

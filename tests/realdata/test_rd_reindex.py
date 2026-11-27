"""reindex and frontier on WinMTR (MFC, 64-bit): the real worker rebuilds the derived tables."""

from __future__ import annotations

import pytest

from airlock.server import reindex as rx
from airlock.server.registry import IMPLEMENTED

pytestmark = pytest.mark.realdata
TARGET = "winmtr"


def _call(ctx, name, **kw):
    return IMPLEMENTED[name].fn(ctx, **kw)


def _wait(ctx):
    job = rx.jobs_of(ctx.indexer, ctx.indexer.projects()[0])[-1]
    assert job.finished.wait(1200)
    return job


def test_frontier_then_reindex_all(target_world):
    ctx, _, _ = target_world
    ix = ctx.indexer
    project = ix.projects()[0]
    st = ix.store(project)
    b = st.list_binaries()[0]
    out = _call(ctx, "frontier", limit=8)
    print("\nFRONTIER\n" + out)
    assert out.startswith("frontier: ") and "[WinMTR64.exe] 0x" in out
    counts, notes = st.counts(b.id), st.count_notes()
    res = _call(ctx, "reindex", scope="all")
    print("\nREINDEX\n" + res)
    assert res.startswith("reindex r1 queued: scope all")
    job = _wait(ctx)
    print("\nSTATUS\n" + "\n".join(rx.status_lines(ix, project)))
    assert job.state == "done" and job.failed == 0, job.facts
    after = st.counts(b.id)
    assert after["functions"] == counts["functions"] and after["edges"] > 0 and st.count_notes() == notes

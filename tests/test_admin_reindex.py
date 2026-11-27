"""reindex and frontier (admin set): fake worker, synthetic rows."""

from __future__ import annotations

import pytest

from airlock.server import features as fx
from airlock.server import projectmap as pm
from airlock.server import reindex as rx
from airlock.server.registry import IMPLEMENTED
from test_features import build
from test_tools import FakeWorker, fill, make_ctx


def call(ctx, name, **kw):
    return IMPLEMENTED[name].fn(ctx, **kw)


class FixupWorker(FakeWorker):
    def request(self, op, args=None, timeout=0):
        if op == "apply_fixups":
            self.calls.append((op, args or {}))
            return {"skipped": True, "collector": 1}
        return super().request(op, args, timeout)


@pytest.fixture
def proj(tmp_path):
    ctx = make_ctx(tmp_path)
    pp = ctx.indexer.paths("proj", create=True)
    st = ctx.indexer.store("proj")
    bins = build(st)
    for b in bins:
        ctx.indexer.set_status(st, b, "ready")
        pp.artifacts.mkdir(parents=True, exist_ok=True)
        (pp.artifacts / st.get_binary_by_id(b).sha256).write_bytes(b"not a pe")
    fx.derive_project(pp, st)
    return ctx, pp, st, bins


def _wait(ctx, project="proj"):
    jobs = rx.jobs_of(ctx.indexer, project)
    assert jobs and jobs[-1].finished.wait(60)
    return jobs[-1]


def test_frontier_agrees_with_the_map_and_pages(proj):
    ctx, pp, st, (app, lib, rt) = proj
    out = call(ctx, "frontier", limit=2).splitlines()
    assert out[0].startswith("frontier: ") and " ranked of " in out[0]
    assert out[1].startswith("[app.exe] 0x00401100 FUN_a | score ") and "callers 1" in out[1]
    assert "FUN_rt" not in "\n".join(out)                        # runtime library excluded, as in the map
    assert out[-1].startswith("… ") and "cursor=" in out[-1]
    names = [ln.split("] ", 1)[1].split(" ")[1] for ln in out[1:3]]
    ranked = [p["name"] for p in pm.frontier_rows(st, {rt})]
    assert names == ranked[:2]
    cur = out[-1].split("cursor=")[1]
    nxt = call(ctx, "frontier", limit=2, cursor=cur).splitlines()
    assert nxt[0].startswith("[") and "frontier:" not in nxt[0]
    only = call(ctx, "frontier", binary="app.exe")
    assert "[app.exe]" in only and "[lib.dll]" not in only
    assert call(ctx, "frontier", binary="nope.exe").startswith("error not_found")


def test_reindex_stale_queues_only_stale_parts(proj):
    ctx, pp, st, _ = proj
    out = call(ctx, "reindex")
    assert out.startswith("reindex r1 queued: scope stale, 3 binaries") and "resources" in out
    assert ".NET" not in out and "Delphi" not in out and "Qt" not in out
    job = _wait(ctx)
    assert job.state == "done" and job.failed == 0 and job.done == job.total
    assert "reindex r1 (stale, 3 binaries): done" in "\n".join(rx.status_lines(ctx.indexer, "proj"))
    again = call(ctx, "reindex")                                 # everything is current now
    assert again.startswith("reindex stale: nothing to rebuild in 3 binaries")
    # one version key moves on: only that part is queued
    with st.db:
        st.set_meta("resources_version:1", "0")
    out = call(ctx, "reindex", binary="app.exe")
    assert "resources" in out and "C++" not in out and "1 binary" in out
    _wait(ctx)
    with st.db:                                                  # the worker's collector moved on
        st.set_meta("collector_worker", "2")
        st.set_meta("collector:1", "1")
    assert "fixups" in call(ctx, "reindex", binary="app.exe")
    _wait(ctx)


def test_reindex_all_keeps_notes_and_specs(tmp_path):
    ctx = make_ctx(tmp_path)
    ctx.worker = ctx.indexer.worker = FixupWorker()
    ctx.worker.project_path = str(ctx.indexer.paths("proj").ghidra)
    bid = fill(ctx)
    st = ctx.indexer.store("proj")
    pp = ctx.indexer.paths("proj")
    pp.artifacts.mkdir(parents=True, exist_ok=True)
    (pp.artifacts / st.get_binary_by_id(bid).sha256).write_bytes(b"not a pe")
    st.add_note(bid, "ram", 0x401200, "does the thing", "t", "high", "me", "2026-01-01T00:00:00Z")
    with st.db:
        st.db.execute("INSERT INTO spec(topic, title, body, status) VALUES ('t','T','body','draft')")
    before = st.counts(bid)
    out = call(ctx, "reindex", scope="all")
    assert out.startswith("reindex r1 queued: scope all, 1 binary") and "re-read" in out
    job = _wait(ctx)
    assert job.failed == 0, job.facts
    assert st.counts(bid)["functions"] == before["functions"] and st.counts(bid)["edges"] == before["edges"]
    assert st.count_notes() == 1
    assert st.db.execute("SELECT COUNT(*) FROM spec").fetchone()[0] == 1
    assert ctx.worker.count("extract") >= 5 * 2 and ctx.worker.count("apply_fixups") >= 1
    assert "reindex r1 (all, 1 binary): done" in "\n".join(rx.status_lines(ctx.indexer, "proj"))


def test_reindex_errors_and_missing_program(proj):
    ctx, pp, st, _ = proj
    assert call(ctx, "reindex", scope="bogus").startswith("error bad_scope:")
    assert call(ctx, "reindex", binary="nope.exe").startswith("error not_found:")
    out = call(ctx, "reindex", scope="all")                      # the built binaries have no Ghidra program
    assert "no Ghidra program in the project" in out and "full re-analysis" in out
    _wait(ctx)

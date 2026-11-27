"""Short write transactions: spec_write must not wait for the background writers (recon item 10)."""
import threading
import time

from airlock.index import store as store_mod
from airlock.index.store import Store
from airlock.server import specs as sp


def _fill(st, nf=30, ns=40):
    bid = st.upsert_binary("a" * 64, "a.exe")
    st.insert_functions(bid, [{"entry": 0x401000 + i * 0x40, "name": f"FUN_{i}", "name_state": "auto", "size": 0x30}
                              for i in range(nf)])
    st.insert_strings(bid, [(0x500000 + i * 16, "ascii", f"string value {i}") for i in range(ns)])
    st.insert_edges(bid, [(0x401004 + (i % nf) * 0x40, 0x401000 + ((i * 7) % nf) * 0x40, "call") for i in range(90)])
    return bid


def test_chunked_rebuild_and_link_give_the_same_rows(tmp_path, monkeypatch):
    st = Store(tmp_path / "i.sqlite")
    bid = _fill(st)
    st.rebuild_fts(bid)
    before = sorted(tuple(r) for r in st.db.execute("SELECT kind, ref_id, text FROM fts"))
    st.link_edges(bid)
    edges = sorted(tuple(r) for r in st.db.execute("SELECT rowid, src_fn, dst_fn FROM edge"))
    monkeypatch.setattr(store_mod, "WRITE_CHUNK", 7)      # many chunks, old rows deleted in chunks too
    st.rebuild_fts(bid)
    st.rebuild_fts(bid)
    st.link_edges(bid)
    assert sorted(tuple(r) for r in st.db.execute("SELECT kind, ref_id, text FROM fts")) == before
    assert sorted(tuple(r) for r in st.db.execute("SELECT rowid, src_fn, dst_fn FROM edge")) == edges


def test_background_writer_yields_to_spec_write(tmp_path, monkeypatch):
    path = tmp_path / "i.sqlite"
    st = Store(path)
    bid = _fill(st, 400, 400)
    monkeypatch.setattr(store_mod, "WRITE_CHUNK", 20)
    stop = threading.Event()
    holds = []

    def bg():
        s2 = Store(path)
        while not stop.is_set():
            s2.rebuild_fts(bid)
            s2.link_edges(bid)
        s2.close()

    th = threading.Thread(target=bg)
    th.start()
    try:
        time.sleep(0.2)
        for n in range(5):
            t = time.monotonic()
            sp.write_spec(st, "dirty", f"t/{n}", "title", f"body {n}", "draft",
                          [sp.Source(None, None, None, "observation", "x")])
            holds.append(time.monotonic() - t)
            time.sleep(0.05)
    finally:
        stop.set()
        th.join()
    assert max(holds) < 1.0, holds


def test_yield_waits_only_for_a_registered_writer(tmp_path):
    st = Store(tmp_path / "i.sqlite")
    t = time.monotonic()
    st.yield_to_priority()
    assert time.monotonic() - t < 0.05
    with st.priority():
        t = time.monotonic()
        st.yield_to_priority(max_s=0.1)
        assert time.monotonic() - t >= 0.09

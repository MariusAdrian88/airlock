"""Run 2 friction fixes (server side): data is never made a function (A), hexdump reads program addresses (B),
long DFM string properties (C), byte runs that are not in the program (D), a restarted driver (E)."""

from __future__ import annotations

import struct

import pytest

from airlock.config.catalog import CATALOG
from airlock.server import cpp, delphi, registry, roles, specfilter, targets as tg
from airlock.server.context import ServerContext
from test_r9d import _setup
from test_tools import fill, make_ctx

registry.load_tool_modules()


# -- A: a read never makes a function of data ------------------------------------------------

def _image(monkeypatch, base, at, blob):
    """One executable section whose bytes at ``at`` are ``blob`` (code-like filler elsewhere)."""
    body = bytearray(b"\x55\x8b\xec\x90" * 0x800)
    body[at - (base + 0x1000):at - (base + 0x1000) + len(blob)] = blob
    img = cpp.Image(4, base, [cpp.Section(base + 0x1000, bytes(body), True, 0x2000)])
    monkeypatch.setattr(cpp.Image, "from_pe", classmethod(lambda cls, p: img))


def test_table_of_addresses_in_code_is_no_function(tmp_path, monkeypatch):
    ctx, st, bid, base, addr = _setup(tmp_path, monkeypatch)
    _image(monkeypatch, base, addr, b"".join(struct.pack("<I", base + 0x1780 + 4 * i) for i in range(6)))
    st.insert_edges(bid, [(base + 0x1780 + 2, addr, "data")])
    st.link_edges(bid)
    out = tg.resolve_target(ctx, "", f"0x{addr:08x}", (tg.FUNCTION,))
    assert isinstance(out, str) and "\n" not in out
    assert out.startswith(f"error not_found: no function at 0x{addr:08x}; it is data (a table of 6 addresses)")
    assert "referenced from Helper 0x" in out and f"hexdump address=0x{addr:08x}" in out
    assert ctx.worker.calls == []                        # nothing was sent to Ghidra


def test_memory_operand_target_is_no_function(tmp_path, monkeypatch):
    ctx, st, bid, base, addr = _setup(tmp_path, monkeypatch)       # the bytes there look like code
    st.insert_edges(bid, [(base + 0x1780 + 2, addr, "read"), (base + 0x1780 + 8, addr, "write")])
    st.link_edges(bid)
    out = tg.resolve_target(ctx, "", f"0x{addr:08x}", (tg.FUNCTION,))
    assert isinstance(out, str) and "it is data (accessed by code: read/write)" in out and "Helper" in out
    assert ctx.worker.calls == []


def test_zero_filled_record_is_no_function(tmp_path, monkeypatch):
    ctx, st, bid, base, addr = _setup(tmp_path, monkeypatch)
    _image(monkeypatch, base, addr, b"\0" * 32)
    out = tg.resolve_target(ctx, "", f"0x{addr:08x}", (tg.FUNCTION,))
    assert isinstance(out, str) and "it is data (zero-filled bytes), with no references" in out


def test_code_with_a_call_reference_is_still_created(tmp_path, monkeypatch):
    ctx, st, bid, base, addr = _setup(tmp_path, monkeypatch)
    _image(monkeypatch, base, addr, struct.pack("<II", base + 0x1780, base + 0x1790))   # looks like a table
    st.insert_edges(bid, [(base + 0x1780 + 2, addr, "call")])
    st.link_edges(bid)
    t = tg.resolve_target(ctx, "", f"0x{addr:08x}", (tg.FUNCTION,))
    assert isinstance(t, tg.FunctionTarget) and "create_functions" in ctx.worker.calls


# -- B: hexdump of a program address ---------------------------------------------------------

@pytest.fixture
def dctx(tmp_path, monkeypatch):
    c = make_ctx(tmp_path)
    fill(c)
    c.session = roles.SessionState(roles.DIRTY, c.indexer.paths("proj"))
    art = c.indexer.paths("proj").artifacts
    art.mkdir(parents=True, exist_ok=True)
    (art / ("ab" * 32)).write_bytes(b"MZ")
    code = cpp.Section(0x401000, b"\x55\x8b\xec\xc3" * 0x400, True, 0x1000)
    data = cpp.Section(0x403000, b"Hello\0\0\0" + struct.pack("<II", 0x401100, 7) + b"\xff" * 4, False, 0x1000)
    img = cpp.Image(4, 0x400000, [code, data])
    monkeypatch.setattr(cpp.Image, "from_pe", classmethod(lambda cls, p: img))
    return c


def test_hexdump_address_reads_initialised_data(dctx):
    out = registry.call(dctx, "hexdump", address="0x403000", length=32).splitlines()
    assert out[0].startswith("app.exe 0x00403000-0x00403020, section at 0x00403000 data")
    assert out[1] == "0x00403000  48 65 6c 6c 6f 00 00 00 00 11 40 00 07 00 00 00  |Hello.....@.....|"
    assert out[2].startswith("0x00403010  ff ff ff ff 00 00 00 00")      # the zero-filled virtual tail


def test_hexdump_address_by_function_name_and_file_offset_mode_kept(dctx):
    out = registry.call(dctx, "hexdump", address="OnFoo", length=16).splitlines()
    assert out[1].startswith("0x00401100  55 8b ec c3")
    assert registry.call(dctx, "hexdump", address="0x500000").startswith("error not_found: 0x00500000 is outside")
    assert registry.call(dctx, "hexdump", path="app.exe", length=2).splitlines()[1].startswith("0x00000000  4d 5a")


# -- C: DFM string properties ----------------------------------------------------------------

def test_filter_property_is_never_cut_and_other_strings_keep_1000():
    flt = "|".join(f"Format number {i} (*.f{i})|*.f{i}" for i in range(30))
    assert len(flt) > 600
    comp = delphi.Component("TSaveDialog", "SaveDialog", props=[
        delphi.Prop("Filter", "str", flt), delphi.Prop("Description", "str", "x" * 900),
        delphi.Prop("Note", "str", "y" * 1500)])
    text = delphi.props_summary(comp)
    assert f"Filter='{flt}'" in text and "x" * 900 in text
    assert "y" * 1000 not in text and "y" * 999 + chr(8230) in text


# -- D: byte runs ----------------------------------------------------------------------------

REAL = bytes(range(0x30, 0x30 + 40)) + bytes([0xde, 0xad, 0xbe, 0xef]) * 5       # bytes of the "program"
SYNTH = " ".join(f"{(i * 7 + 3) & 0xff:02x}" for i in range(32))                  # not in the image


@pytest.fixture
def img(tmp_path):
    f = tmp_path / "prog.bin"
    f.write_bytes(b"MZ" + b"\0" * 64 + REAL + b"\0" * 64)
    return specfilter.ImageBytes([f])


def test_filter_allows_runs_that_are_not_in_the_image(img):
    assert specfilter.check(f"vector in: {SYNTH}", None, img) is None
    assert specfilter.check("in 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10 11 -> 99 98 97 96 95 94 93 92 91 90 "
                            "8f 8e 8d 8c 8b 8a 89", None, img) is None
    assert specfilter.check("pad " + "00" * 40, None, img) is None                  # padding is no content


def test_filter_refuses_runs_from_the_image(img):
    real = " ".join(f"{b:02x}" for b in REAL[:20])
    out = specfilter.check(f"header: {real}", None, img)
    assert out.startswith("error spec_has_bytes:") and "occurs in the program image" in out
    assert specfilter.check("x " + REAL[:24].hex(), None, img).startswith("error spec_has_bytes:")
    # a window of 16 real bytes inside a longer synthetic run
    mixed = SYNTH + " " + " ".join(f"{b:02x}" for b in REAL[4:24])
    assert "occurs in the program image" in specfilter.check(mixed, None, img)
    # little-endian dwords written as words
    words = " ".join(struct.pack(">I", struct.unpack("<I", REAL[i:i + 4])[0]).hex() for i in range(0, 24, 4))
    assert specfilter.check(words, None, img) is not None


def test_filter_limits_size_and_without_image_refuses_all(img):
    big = " ".join(f"{(i * 7 + 3) & 0xff:02x}" for i in range(300))
    assert "the limit is 256" in specfilter.check(big, None, img)
    assert specfilter.check(SYNTH).startswith("error spec_has_bytes:")           # no image known: as before


def test_spec_write_uses_the_stored_image(dctx):
    f = dctx.indexer.paths("proj").artifacts / ("ab" * 32)
    f.write_bytes(b"MZ" + REAL)
    ok = registry.call(dctx, "spec_write", topic="t/v", title="V", body=f"Test input: {SYNTH}.", sources="observation")
    assert ok.startswith("spec "), ok
    real = " ".join(f"{b:02x}" for b in REAL[:20])
    bad = registry.call(dctx, "spec_write", topic="t/w", title="W", body=f"Header: {real}.", sources="observation")
    assert bad.startswith("error spec_has_bytes:") and "occurs in the program image" in bad


# -- E: a new process --------------------------------------------------------------------------

def test_every_project_tool_names_the_projects_in_a_new_process(dctx):
    fresh = ServerContext(config=dctx.config, worker=dctx.worker)
    bound = [n for n in CATALOG if n in registry.IMPLEMENTED and n not in roles.UNBOUND_TOOLS]
    assert "hexdump" in bound and "spec_write" in bound and "function" in bound
    for n in bound:
        out = registry.call(fresh, n)
        assert out == "error unbound: no project is open. projects: proj.", (n, out)


# -- A (worker): a trial routine that runs into non-instructions is data -----------------------

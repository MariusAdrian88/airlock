"""Delphi RTL call shapes on a real 32-bit Delphi program of our own (tests/data/rtltest.dpr, MIT; the exe is its
compile, 30 KB), against the real worker: SetLength with 2 and 3 dimensions, ordered and equal compares of AnsiStrings
(`<`, `>=`, `=`), a nested procedure that reads and writes two locals of its parent.

    pytest -q -m ghidra --binary=<any file>

`--binary` only switches the Ghidra tests on here; the analysed file is always tests/data/rtltest.exe.
"""

from __future__ import annotations

import re
import shutil
import sys
from pathlib import Path

import pytest


pytestmark = pytest.mark.ghidra
DATA = Path(__file__).parent / "data"

# the functions of rtltest.exe (addresses are fixed: the exe is committed)
SETLEN_2D, SETLEN_3D = "0x00405a08", "0x00405a38"        # MakeGrid, MakeCube
LESS, AT_LEAST, SAME = "0x00405a70", "0x00405a9c", "0x00405ac8"       # S1 < S2, S1 >= S2, S1 = S2
NESTED, PARENT = "0x00405af4", "0x00405b10"              # Add (nested in Accumulate), Accumulate


@pytest.fixture(scope="module")
def ctx(binary_path, tmp_path_factory):
    sys.path.insert(0, str(Path(__file__).parent / "realdata"))
    import rdsupport as rd                                  # noqa: PLC0415  one helper set for the real-data suite and this
    work = tmp_path_factory.mktemp("rtl").resolve()
    exe = work / "in" / "rtltest.exe"
    exe.parent.mkdir()
    shutil.copy(DATA / "rtltest.exe", exe)
    c = rd.make_ctx(work)
    try:
        rd.open_project(c, {"name": "rtltest"}, exe, 1)
        yield c
    finally:
        c.worker.stop()
        sys.path.remove(str(Path(__file__).parent / "realdata"))


def _fn(ctx, at: str) -> str:
    from airlock.server.tools import core
    return core.function(ctx, at, budget=8000)


def test_set_length_shows_every_dimension(ctx):
    two, three = _fn(ctx, SETLEN_2D), _fn(ctx, SETLEN_3D)
    assert re.search(r"FUN_\w+\([^;]*,2,param_1,param_2\);", two), two                  # (array, typeinfo, dims, len1, len2)
    assert re.search(r"FUN_\w+\([^;]*,3,param_1,param_2,param_3\);", three), three


def test_ordered_compare_of_ansistrings_reads_the_flags(ctx):
    less, at_least, same = _fn(ctx, LESS), _fn(ctx, AT_LEAST), _fn(ctx, SAME)
    assert re.search(r"cmpflags (\w+);", less) and re.search(r"return \w+\.cf;", less), less         # jb after @LStrCmp
    assert re.search(r"= !\w+\.cf;", at_least), at_least                                              # jnb: not below
    assert "cmpflags" not in same and re.search(r"bool bVar\d;", same), same                           # equality: a bool


def test_nested_procedure_reads_and_writes_parent_locals_and_the_parent_says_so(ctx):
    child, parent = _fn(ctx, NESTED), _fn(ctx, PARENT)
    assert "parent_frame" in child and len(re.findall(r"ADJ\(parent_frame\)->local_\w+ = ", child)) == 2, child
    assert "has nested procedures" in parent and "FUN_00405af4" in parent, parent

"""Tile Studio 2.55 (Delphi 32-bit), source: github Wiering/Tile-Studio, Main.pas.

Facts: ReadConfigFile reads `ts.tsc`; WriteConfigFile (called from FormClose) writes it back and has no
Ghidra function after the first analysis. Round 10 checks (T2) on this program: on-demand creation at a
string address, an interior address, direct call targets of the fix pass. Tests run in file order: the
creation tests must come before anything that creates the writer function.
"""

from __future__ import annotations

import re

import pytest

from airlock.server.tools import core

pytestmark = pytest.mark.realdata
TARGET = "tilestudio"
WRITER = 0x004C1984         # TMainForm.WriteConfigFile (Main.pas); no function in the first index
STRING_IN_WRITER = 0x004C1DF8   # the string "[Settings]" inside the writer's code


def _store(ctx):
    st = ctx.indexer.store("tilestudio")
    return st, st.list_binaries()[0].id


def test_first_index_leaves_few_direct_call_targets_without_a_function(target_world):
    """R4: the fix pass runs more rounds (the calls of the functions it creates); what stays are call
    targets inside an instruction (6 of 97 on the first measure). First in the file: on-demand creation
    below only lowers the count."""
    from airlock.server import fnfix
    ctx, _, _ = target_world
    st, bid = _store(ctx)
    left = fnfix._call_targets(st, bid)
    assert len(left) <= 10, [hex(a) for a in left]


def test_config_file_string_is_read_by_one_function(target_world):
    """Source: CONFIG_FILE = 'ts.tsc', used by ReadConfigFile (round 10 n5)."""
    ctx, _, _ = target_world
    out = core.strings(ctx, "ts.tsc")
    line = next(x for x in out.splitlines() if x.startswith("0x004c1924"))
    assert '"ts.tsc"' in line and "<- " in line and "(no refs)" not in line, out


def test_on_demand_at_a_string_gives_the_string_line_and_no_function(target_world):
    """R2: the address holds the string "[Settings]" (code bytes of WriteConfigFile): the answer names
    the string and its reader, and no function is made there."""
    ctx, _, _ = target_world
    st, bid = _store(ctx)
    out = core.function(ctx, f"0x{STRING_IN_WRITER:08x}")
    assert out.startswith(f'error not_found: no function at 0x{STRING_IN_WRITER:08x}; it is the string "[Settings]"'), out
    assert st.function_at(bid, STRING_IN_WRITER) is None


def test_delphi_rtl_helpers_are_named_and_their_calls_show_the_arguments(target_world):
    """Recon fixes 1 and 2 (the binary is Delphi 2006/2007 code, no knowledge base of its own): the System
    helpers have names (``syskb7`` first), ``SetLength`` of a dynamic array shows the length the caller pushes,
    a string compare returns its flags as a bool, a nested procedure names its frame link."""
    from airlock.server import idr
    ctx, _, _ = target_world
    st, bid = _store(ctx)
    names = idr.hits(st, bid)                   # display names come from these (libnames relabels at the tool layer)
    for addr, name in ((0x404e30, "System.@LStrAsg"), (0x4052fc, "System.@LStrCopy"), (0x40533c, "System.@LStrDelete"),
                       (0x4051e8, "System.@LStrCmp"), (0x406004, "System.@DynArraySetLength")):
        assert names.get(addr) == name, (hex(addr), names.get(addr))
    assert names[0x40509c].startswith("System.@LStrLen")
    for addr, name in ((0x4050e8, "System.@LStrCat3"),          # 116 bytes that Ghidra split into 48 + 67 (long proc, size check off)
                       (0x40529c, "System.@LStrToPChar"), (0x405040, "System.@LStrFromString")):   # tiny rules
        assert names.get(addr) == name, (hex(addr), names.get(addr))
    setlen = core.function(ctx, "0x004093b4")                       # two `SetLength(x, 1)` of a dynamic array
    assert re.search(r"FUN_00406004\(&\w+,&\w+,1,1\)", setlen), setlen
    cmp_ = core.function(ctx, "0x00421d2c")                         # `if S = Name`: LStrCmp, then JZ
    assert re.search(r"bVar\d = FUN_004051e8\(", cmp_) and re.search(r"if \(bVar\d\) break;", cmp_), cmp_
    nested = core.function(ctx, "0x004ae4e4")                       # tsp_read_i32, nested in the loader
    assert "parent_frame" in nested and "param_4" not in nested, nested


def test_form_fields_property_values_and_handler_names(target_world):
    """Recon fixes 4 and 5: a field offset of the main form is labelled with its component, the forms show
    DFM property values (the Filter order of the dialogs), and an event handler that is still FUN_ shows its
    method name in `callgraph`, `xrefs` and `function`."""
    from airlock.server import registry
    from airlock.server.tools import delphi as dt
    ctx, _, _ = target_world
    st, bid = _store(ctx)
    call = lambda name, *a, **k: registry.call(ctx, name, *a, **k)      # noqa: E731  with the display names
    code = call("function", "0x004ae5bc")
    assert re.search(r"local_\d+\[0x19c\]/\*OpenDialog\*/", code), code     # 0x19c * 4 = 0x670: TMainForm.OpenDialog
    tree = dt.delphi_forms(ctx, form="TMainForm", budget=20000)
    assert re.search(r"ExportMapDialog: TSaveDialog Filter='Maps \(8 bit, 0 based\)\|\*\.\*\|", tree), tree
    assert "Icon.Data=<766 bytes>" in tree
    assert st.function_at(bid, 0x004ae5bc).name.startswith("FUN_")        # no rename in a fresh index
    assert call("xrefs", "0x004ae5bc").startswith("xrefs to TMainForm.Open1Click (0x004ae5bc)")
    assert call("callgraph", "0x004ae5bc").startswith("callees of TMainForm.Open1Click (0x004ae5bc)")


def test_delphi_ordering_compare_returns_all_flags(target_world):
    """Open item "ordered compares": `@PStrCmp` (0x403244, one call, `JBE` after it) returns CF, ZF, SF and OF as
    a `cmpflags`, so the `jbe` reads the compare result; `@LStrCmp` (only `jz`/`jnz` consumers) stays a bool."""
    ctx, _, _ = target_world
    ordered = core.function(ctx, "0x00472620")
    assert re.search(r"\w+ = FUN_00403244\(", ordered) and re.search(r"if \(!\w+\.cf && !\w+\.zf\)", ordered), ordered
    equal = core.function(ctx, "0x00421d2c")
    assert re.search(r"bVar\d = FUN_004051e8\(", equal), equal


def test_delphi_nested_procedure_reads_parent_locals_by_name(target_world):
    """Open item "parent locals": a nested procedure's `parent_frame` points into a structure of the parent's
    stack frame, so `parent_frame + -0x14c` shows the parent's variable; a rename of that variable follows."""
    from airlock.server import registry
    registry.load_tool_modules()        # registry.call needs the tool modules; other tests may not have loaded them
    ctx, _, _ = target_world
    nested = core.function(ctx, "0x004ae4e4")                       # tsp_read_i32 inside tsp_load (0x4ae5bc)
    m = re.search(r"ADJ\(parent_frame\)->(\w+)", nested)
    assert m and "parent_frame + -0x" not in nested and "field_0x" not in nested, nested
    old = m.group(1)
    done = registry.call(ctx, "rename", old, "bytesReadTest", kind="local", function="0x004ae5bc")
    assert done.startswith("renamed"), done
    assert "ADJ(parent_frame)->bytesReadTest" in core.function(ctx, "0x004ae4e4")      # the child follows the rename

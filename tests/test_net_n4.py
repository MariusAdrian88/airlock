""".NET N4: field offsets of sequential-layout types and enum member names in the IL listing."""
from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from airlock.server import dotnet as dn
from airlock.server.tools import dotnet as dt
from test_dotnet import CSC, add_managed, make_dn_ctx

SOURCE = """
using System.Runtime.InteropServices;
namespace N {
  public enum Mode { None = 0, Fast = 2, Slow = 5 }
  [StructLayout(LayoutKind.Sequential)] public struct P { public byte A; public int B; public short C; public long D; }
  [StructLayout(LayoutKind.Sequential, Pack=1)] public struct Packed { public byte A; public int B; }
  public struct Outer { public byte A; public P Inner; public Mode M; }
  public struct Handle { public byte A; public System.IntPtr H; }
  public struct HasRef { public string S; public int I; }
  public struct Generic<T> { public int I; }
  public static class Use {
    public static void Take(Mode m) {}
    public static void Num(int x) {}
    public static int Run(Mode m) { Take(Mode.Fast); Num(2); if (m == Mode.Slow) return 1; return 0; }
  }
}
"""


@pytest.fixture(scope="module")
def dll(tmp_path_factory) -> Path:
    if not CSC.is_file():
        pytest.skip("needs the .NET Framework C# compiler")
    d = tmp_path_factory.mktemp("n4")
    (d / "n.cs").write_text(SOURCE, encoding="utf-8")
    r = subprocess.run([str(CSC), "/nologo", "/target:library", "/platform:x64", "/out:n.dll", "n.cs"],
                       cwd=d, capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    return d / "n.dll"


def test_sequential_layout_offsets(tmp_path, dll):
    p = dn.parse_file(dll)
    tname = {t.token: t.name for t in p.types}
    got = {}
    for f in p.meta.fields:
        got.setdefault(tname[f[1]], {})[f[2]] = f[5]
    assert got["N.P"] == {"A": 0, "B": 4, "C": 8, "D": 16}
    assert got["N.Packed"] == {"A": 0, "B": 1}
    assert got["N.Outer"]["Inner"] == 8 and got["N.Outer"]["M"] == 32      # P is 24 bytes, 8-aligned
    assert got["N.Handle"] == {"A": 0, "H": 8}                             # PE32+: 8-byte pointers
    assert got["N.HasRef"] == {"S": None, "I": None}                       # a reference: auto layout, no offsets
    assert got["N.Generic`1"] == {"I": None}
    size = {tname[x[0]]: x[3] for x in p.meta.layouts}
    assert size["N.P"] == 24 and size["N.Packed"] == 5 and size["N.Outer"] == 40 and size["N.Handle"] == 16
    assert "N.HasRef" not in size
    ctx = make_dn_ctx(tmp_path)
    add_managed(ctx, dll, "n.dll")
    out = dt.dotnet_types(ctx, kind="field", query="N.P").splitlines()
    assert any(ln.startswith("struct N.P sequential size=24") for ln in out), out
    assert any("+0x10 long D" in ln for ln in out)


def test_enum_member_names_in_the_il_listing(dll):
    p = dn.parse_file(dll, calls=False)
    run = next(m.token for m in p.methods if m.name == "Run")
    lines, err = dn.il_listing(dll, run)
    assert err is None
    assert any(ln.endswith("ldc.i4.2 // Mode.Fast") for ln in lines), lines      # argument of Take(Mode)
    assert any(ln.endswith("ldc.i4.5 // Mode.Slow") for ln in lines), lines      # compared with an enum argument
    plain = [ln for ln in lines if "ldc.i4.2" in ln and "//" not in ln]
    assert len(plain) == 1, lines                                                 # Num(int): no name

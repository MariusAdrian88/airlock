"""Field offsets and sizes of sequential-layout types (DESIGN.md section 11 ".NET").

Explicit layouts carry their offsets in the FieldLayout table. A sequential type (every C# struct) has
none: the runtime lays the fields out in declaration order, each at its alignment, and this module
does the same sum. It answers only where the rules are certain; otherwise the type gets no offsets:

* a field that is a reference (class, string, array, object, generic parameter or instance): the runtime
  turns such a type into an auto layout;
* a generic type, a class with a base other than System.Object, a nested value type that is not
  known (another assembly, except the few corlib structs below);
* a pointer-sized field when the target is not known (PE32 AnyCPU runs as 4 or 8 bytes);
* an 8-byte field at the default packing on a 32-bit target (the runtime's rule differs by version).

Alignment of a field is min(natural alignment, pack); the default pack is 8. The size is the end of the
last field rounded up to the largest field alignment, or ClassLayout's size when that is larger.
"""
from __future__ import annotations

from typing import Any

from airlock.server import dotnet as dn

# element type -> (size, alignment); None size = pointer size
_PRIM = {0x02: (1, 1), 0x03: (2, 2), 0x04: (1, 1), 0x05: (1, 1), 0x06: (2, 2), 0x07: (2, 2), 0x08: (4, 4),
         0x09: (4, 4), 0x0A: (8, 8), 0x0B: (8, 8), 0x0C: (4, 4), 0x0D: (8, 8)}
_PTR_TYPES = (0x0F, 0x18, 0x19, 0x1B)               # ptr, native int, native uint, function pointer

_CORLIB = {"System.Guid": (16, 4), "System.DateTime": (8, 8), "System.TimeSpan": (8, 8),
           "System.Decimal": (16, 8), "System.Single": (4, 4), "System.Double": (8, 8),
           "System.Int32": (4, 4), "System.UInt32": (4, 4), "System.Int64": (8, 8), "System.UInt64": (8, 8),
           "System.Int16": (2, 2), "System.UInt16": (2, 2), "System.Byte": (1, 1), "System.SByte": (1, 1),
           "System.Boolean": (1, 1), "System.Char": (2, 2)}
_CORLIB_ASM = ("mscorlib", "System.Runtime", "System.Private.CoreLib", "netstandard", "System.Runtime.Extensions")


def _up(v: int, a: int) -> int:
    return (v + a - 1) // a * a


class _Layouts:
    def __init__(self, md: Any, parsed: Any, ptr: int | None, class_layout: dict[int, tuple[int | None, int | None]]) -> None:
        self.md, self.p, self.ptr, self.cl = md, parsed, ptr, class_layout
        self.tdefs = md.TypeDef.rows
        self.fields = md.Field.rows if md.Field is not None else []
        self.memo: dict[int, tuple[int, int, dict[int, int]] | None] = {}
        self.busy: set[int] = set()

    # -- one field type -> (size, alignment) -------------------------------------------------

    def _elem(self, r: dn._Blob) -> tuple[int, int] | None:
        t = r.byte()
        if t in _PRIM:
            return _PRIM[t]
        if t in _PTR_TYPES:
            if t == 0x1B:                        # function pointer: its signature follows, not worth reading
                return None
            if t == 0x0F:                        # PTR: skip the pointee
                dn._type(r, self.p.res.names, 1)
            return None if self.ptr is None else (self.ptr, self.ptr)
        if t == 0x11:                            # VALUETYPE
            enc = r.uint()
            tag, rid = enc & 3, enc >> 2
            if tag == 0:
                got = self.of_type(rid)
                return None if got is None else (got[0], got[1])
            if tag == 1:
                full, asm = self.p.res.tref(rid)
                if asm is not None and asm in _CORLIB_ASM:
                    if full in ("System.IntPtr", "System.UIntPtr"):
                        return None if self.ptr is None else (self.ptr, self.ptr)
                    return _CORLIB.get(full)
                if asm is None:                  # a type of this very module
                    tdef = self.p.res.by_name.get(full)
                    got = self.of_type(tdef & 0xFFFFFF) if tdef else None
                    return None if got is None else (got[0], got[1])
            return None
        return None                              # a reference type, an array, a generic parameter ...

    def _enum_underlying(self, i: int) -> tuple[int, int] | None:
        for f in (self.tdefs[i - 1].FieldList or []):
            r = self.fields[f.row_index - 1]
            if r.Name == "value__" and r.Signature is not None:
                b = dn._Blob(bytes(r.Signature.value))
                try:
                    if b.byte() & 0x0F != 6:
                        return None
                    t = b.byte()
                except ValueError:
                    return None
                return _PRIM.get(t)
        return None

    # -- one type -> (size, alignment, {field row id: offset}) -------------------------------

    def of_type(self, i: int) -> tuple[int, int, dict[int, int]] | None:
        if i in self.memo:
            return self.memo[i]
        if i in self.busy or not 0 < i <= len(self.tdefs):
            return None
        self.busy.add(i)
        try:
            got = self._compute(i)
        except (ValueError, IndexError, AttributeError):
            got = None
        self.busy.discard(i)
        self.memo[i] = got
        return got

    def _compute(self, i: int) -> tuple[int, int, dict[int, int]] | None:
        r = self.tdefs[i - 1]
        t = self.p.types[i - 1]
        if t.kind == "enum":
            u = self._enum_underlying(i)
            return None if u is None else (u[0], u[1], {})
        if "`" in t.name or t.kind == "interface":
            return None
        if getattr(r.Flags, "tdExplicitLayout", False) or not getattr(r.Flags, "tdSequentialLayout", False):
            return None
        if t.kind == "class" and t.base not in (None, "System.Object"):
            return None
        pack, class_size = self.cl.get(i, (None, None))
        eff = pack or 8
        cur, widest = 0, 1
        offs: dict[int, int] = {}
        for f in (r.FieldList or []):
            fr = self.fields[f.row_index - 1]
            if getattr(fr.Flags, "fdStatic", False):
                continue
            if fr.Signature is None:
                return None
            b = dn._Blob(bytes(fr.Signature.value))
            if b.byte() & 0x0F != 6:
                return None
            got = self._elem(b)
            if got is None:
                return None
            size, nat = got
            if pack is None and nat == 8 and self.ptr != 8:
                return None                      # 8-byte alignment on a 32-bit or unknown target: not certain
            al = min(nat, eff)
            cur = _up(cur, al)
            offs[f.row_index] = cur
            cur += size
            widest = max(widest, al)
        if not offs:
            cur = 1 if not class_size else 0
        total = _up(cur, widest)
        if class_size:
            if class_size < total:
                return None
            total = class_size
        return total, widest, offs


def compute(md: Any, parsed: Any, ptr: int | None,
            class_layout: dict[int, tuple[int | None, int | None]]) -> dict[int, tuple[int, dict[int, int]]]:
    """type row id -> (size, {field row id: offset}) for every sequential type whose layout is certain."""
    if md.TypeDef is None or md.Field is None:
        return {}
    lay = _Layouts(md, parsed, ptr, class_layout)
    out: dict[int, tuple[int, dict[int, int]]] = {}
    for i, r in enumerate(lay.tdefs, 1):
        if getattr(r.Flags, "tdExplicitLayout", False) or not getattr(r.Flags, "tdSequentialLayout", False):
            continue
        got = lay.of_type(i)
        if got is not None:
            out[i] = (got[0], got[2])
    return out


def pointer_size(pe: Any) -> int | None:
    """4 or 8 when the image fixes the pointer size (PE32+, or PE32 that needs a 32-bit process); else None."""
    try:
        magic = pe.OPTIONAL_HEADER.Magic
        if magic == 0x20B:
            return 8
        if magic == 0x10B and pe.net.struct.Flags & 0x2:
            return 4
    except AttributeError:
        pass
    return None

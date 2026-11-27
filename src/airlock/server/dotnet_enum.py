"""Enum member names for the constants of an IL listing (DESIGN.md section 11 ".NET").

``annotate`` follows the evaluation stack through one method body, in straight-line code only (the
model is dropped at every branch target and after every jump, return and throw), and notes an integer
constant when it meets a value of an enum type:

* an argument of a call whose parameter type is an enum (``ldc.i4.2`` before ``File.Open(path, FileMode)``);
* the other side of a compare, ``and``, ``or`` or ``xor`` with a value of an enum type (a field, argument,
  local or call result);
* a store into an enum-typed field, argument or local, or the return value of a method returning an enum.

A note is the short enum type and the member: ``// FileMode.Create``. The members come from the assembly
itself (Constant rows of the enum's fields) or, for an enum of another assembly, from the framework
reference assemblies of this machine (``dotnet_meta._enums_of``). A value that is no member, or is the
value of two members, gets no note.
"""
from __future__ import annotations

from typing import Any

from airlock.server import dotnet as dn

UNK = (None, None, None)          # stack entry: (constant, IL offset of the constant, enum type ref)
MASK64 = (1 << 64) - 1
_INT_TYPES = {0x02: (1, False), 0x03: (2, False), 0x04: (1, True), 0x05: (1, False), 0x06: (2, True),
              0x07: (2, False), 0x08: (4, True), 0x09: (4, False), 0x0A: (8, True), 0x0B: (8, False)}

# opcode -> (pops, pushes) for the instructions that need no special handling
_FX: dict[int, tuple[int, int]] = {}
for _o in (0x00, 0x01, 0x27, 0x2B, 0x38, 0xDC, 0xDD, 0xDE):
    _FX[_o] = (0, 0)
for _o in (0x0F, 0x12, 0x14, 0x72, 0x7F, 0xD0):
    _FX[_o] = (0, 1)
for _o in (0x26, 0x2C, 0x2D, 0x39, 0x3A, 0x45, 0x7A):
    _FX[_o] = (1, 0)
for _o in (*range(0x2E, 0x38), *range(0x3B, 0x45), *range(0x51, 0x58), 0x70, 0x81, 0xDF):
    _FX[_o] = (2, 0)
for _o in (*range(0x46, 0x51), 0x65, 0x66, *range(0x67, 0x6F), 0x71, 0x74, 0x75, 0x76, 0x79, 0x7C,
           *range(0x82, 0x8F), 0xA5, *range(0xB3, 0xBB), 0xC2, 0xC3, 0xC6, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xE0):
    _FX[_o] = (1, 1)
for _o in (*range(0x58, 0x65), 0x8F, *range(0x90, 0x9B), 0xA3, *range(0xD6, 0xDC)):
    _FX[_o] = (2, 1)
for _o in (*range(0x9B, 0xA3), 0xA4):
    _FX[_o] = (3, 0)
_FX2: dict[int, tuple[int, int]] = {0x00: (0, 1), 0x01: (2, 1), 0x02: (2, 1), 0x03: (2, 1), 0x04: (2, 1),
                                   0x05: (2, 1), 0x06: (0, 1), 0x07: (1, 1), 0x09: (0, 1), 0x0A: (0, 1),
                                   0x0B: (1, 0), 0x0C: (0, 1), 0x0D: (0, 1), 0x0E: (1, 0), 0x0F: (1, 1),
                                   0x11: (1, 0), 0x15: (1, 0), 0x17: (3, 0), 0x18: (3, 0), 0x1A: (0, 0),
                                   0x1C: (0, 1), 0x1D: (1, 1)}
_PREFIX2 = frozenset([0x12, 0x13, 0x14, 0x16, 0x19, 0x1E])
_COMPARE = frozenset([0x2E, 0x2F, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F,
                      0x40, 0x41, 0x42, 0x43, 0x44, 0x5F, 0x60, 0x61])
_COMPARE2 = frozenset([0x01, 0x02, 0x03, 0x04, 0x05])
_KEEP_TYPE = frozenset([0x5F, 0x60, 0x61])            # and / or / xor of an enum stays that enum
_JUMPS = frozenset([0x27, 0x2A, 0x2B, 0x38, 0x7A, 0xDC, 0xDD, 0xDE])


class _Enum:
    """One enum type: ``name_of(value)`` -> ``Type.Member`` or None."""

    def __init__(self, display: str, members: dict[int, str | None]) -> None:
        self.display, self.members = display, members

    def name_of(self, value: int, wide: bool) -> str | None:
        for key in ((value & MASK64,) if wide else (value & MASK64, value & 0xFFFFFFFF)):
            m = self.members.get(key)
            if m:
                return f"{self.display}.{m}"
        return None


class Names:
    """Enum lookups of one assembly (members read on first use)."""

    def __init__(self, res: Any) -> None:
        self.res, self.md = res, res.md
        self._enums: dict[tuple[int, int], _Enum | None] = {}
        self._consts: dict[int, int] | None = None
        self._sigs: dict[int, Any] = {}

    # -- enum members --------------------------------------------------------------------------

    def _field_consts(self) -> dict[int, int]:
        if self._consts is None:
            out: dict[int, int] = {}
            md = self.md
            for c in (md.Constant.rows if md.Constant is not None else []):
                if getattr(c.Parent.table, "name", "") != "Field":
                    continue
                try:
                    t = int(c.Type)
                    if t in _INT_TYPES and c.Value is not None:
                        size, signed = _INT_TYPES[t]
                        out[c.Parent.row_index] = int.from_bytes(bytes(c.Value.value)[:size], "little", signed=signed)
                except (ValueError, TypeError, AttributeError):
                    continue
            self._consts = out
        return self._consts

    @staticmethod
    def _table(pairs: list[tuple[str, int]]) -> dict[int, str | None]:
        out: dict[int, str | None] = {}
        for name, v in pairs:
            k = v & MASK64
            out[k] = None if k in out else name        # two members with one value: ambiguous, no note
        return out

    def enum_of(self, ref: tuple[int, int] | None) -> _Enum | None:
        """The enum behind a ``(tag, row)`` TypeDefOrRef, None when it is not an enum or not known."""
        if ref is None or ref[0] > 1:
            return None
        if ref in self._enums:
            return self._enums[ref]
        out = None
        try:
            out = self._def_enum(ref[1]) if ref[0] == 0 else self._ref_enum(ref[1])
        except (ValueError, IndexError, AttributeError, OSError):
            out = None
        self._enums[ref] = out
        return out

    def _def_enum(self, rid: int) -> _Enum | None:
        p = self.res.p
        if not 0 < rid <= len(p.types) or p.types[rid - 1].kind != "enum":
            return None
        consts = self._field_consts()
        pairs = []
        for f in (self.md.TypeDef.rows[rid - 1].FieldList or []):
            if f.row_index in consts:
                pairs.append((dn._s(self.md.Field.rows[f.row_index - 1].Name), consts[f.row_index]))
        return _Enum(dn._short(p.types[rid - 1].name), self._table(pairs))

    def _ref_enum(self, rid: int) -> _Enum | None:
        full, asm = self.res.tref(rid)
        if asm is None:                                    # a type of this very module
            tdef = self.res.by_name.get(full)
            return self._def_enum(tdef & 0xFFFFFF) if tdef else None
        from airlock.server import dotnet_meta
        files = dotnet_meta._ref_files()
        files.sort(key=lambda f: f.stem.lower() != asm.lower())
        for f in files:
            members = dotnet_meta._enums_of(f).get(full)
            if members is not None:
                pairs = []
                for n, v in members:
                    try:
                        pairs.append((n, int(v)))
                    except ValueError:
                        pass
                return _Enum(dn._short(full), self._table(pairs))
        return None

    # -- signatures ----------------------------------------------------------------------------

    def _one(self, r: dn._Blob) -> tuple[int, int] | None:
        """Consume one type of a signature; ``(0|1, row)`` when it is a value type, else None."""
        mark = r.p
        while r.d[r.p:r.p + 1] in (b"\x1f", b"\x20"):
            r.p += 1
            r.uint()
        if r.d[r.p:r.p + 1] == b"\x11":
            r.p += 1
            enc = r.uint()
            return (enc & 3, enc >> 2) if enc & 3 < 2 else None
        r.p = mark
        dn._type(r, self.res.names)
        return None

    def method_sig(self, blob: bytes) -> tuple[bool, bool, tuple | None, list[tuple | None]] | None:
        """(has this, returns void, enum-able return type, parameter types) of a method signature."""
        try:
            r = dn._Blob(blob)
            conv = r.byte()
            if conv & 0x10:
                r.uint()
            n = r.uint()
            void = r.d[r.p:r.p + 1] == b"\x01"
            ret = self._one(r)
            ps = []
            for _ in range(n):
                if r.d[r.p:r.p + 1] == b"\x41":
                    r.p += 1
                ps.append(self._one(r))
            return bool(conv & 0x20), void, ret, ps
        except (ValueError, IndexError):
            return None

    def field_type(self, tok: int) -> tuple[int, int] | None:
        table, rid = tok >> 24, tok & 0xFFFFFF
        try:
            if table == 0x04:
                blob = bytes(self.md.Field.rows[rid - 1].Signature.value)
            elif table == 0x0A:
                blob = bytes(self.md.MemberRef.rows[rid - 1].Signature.value)
            else:
                return None
            r = dn._Blob(blob)
            if r.byte() & 0x0F != 6:
                return None
            return self._one(r)
        except (ValueError, IndexError, AttributeError):
            return None

    def call_sig(self, tok: int) -> tuple[bool, bool, tuple | None, list[tuple | None]] | None:
        if tok in self._sigs:
            return self._sigs[tok]
        out = None
        table, rid = tok >> 24, tok & 0xFFFFFF
        try:
            if table == 0x2B:
                m = self.md.MethodSpec.rows[rid - 1].Method
                out = self.call_sig((0x06 if m.table.name == "MethodDef" else 0x0A) << 24 | m.row_index)
            elif table == 0x06:
                out = self.method_sig(bytes(self.md.MethodDef.rows[rid - 1].Signature.value))
            elif table == 0x0A:
                out = self.method_sig(bytes(self.md.MemberRef.rows[rid - 1].Signature.value))
            elif table == 0x11:
                out = self.method_sig(bytes(self.md.StandAloneSig.rows[rid - 1].Signature.value))
        except (ValueError, IndexError, AttributeError):
            out = None
        self._sigs[tok] = out
        return out

    def local_types(self, sig_tok: int) -> list[tuple | None]:
        try:
            blob = bytes(self.md.StandAloneSig.rows[(sig_tok & 0xFFFFFF) - 1].Signature.value)
            r = dn._Blob(blob)
            if r.byte() != 0x07:
                return []
            out = []
            for _ in range(r.uint()):
                if r.d[r.p:r.p + 1] == b"\x45":            # pinned
                    r.p += 1
                out.append(self._one(r))
            return out
        except (ValueError, IndexError, AttributeError):
            return []


def _note(names: Names, notes: dict[int, str], entry: tuple, ref: tuple[int, int] | None) -> None:
    cv, at, _ty = entry
    if cv is None or ref is None or at in notes:
        return
    en = names.enum_of(ref)
    if en is None:
        return
    text = en.name_of(cv, False)
    if text:
        notes[at] = text


def annotate(names: Names, ins: list[tuple[int, int, bool, int | None]], targets: set[int],
             own: tuple | None, locals_: list[tuple | None]) -> dict[int, str]:
    """IL offset of a constant -> ``Enum.Member``. ``ins`` holds (offset, opcode, two-byte, value) where value is
    the constant of a ``ldc.*`` or the token of a token operand. ``own`` is the signature of the method itself."""
    notes: dict[int, str] = {}
    st: list[tuple] = []
    own_args: list[tuple | None] = []
    if own is not None:
        own_args = ([None] if own[0] else []) + list(own[3])

    def pop() -> tuple:
        return st.pop() if st else UNK

    for at, op, second, val in ins:
        if at in targets:
            st.clear()
        if second:
            if op in _COMPARE2:
                b, a = pop(), pop()
                if a[0] is not None and b[2] is not None:
                    _note(names, notes, a, b[2])
                elif b[0] is not None and a[2] is not None:
                    _note(names, notes, b, a[2])
                st.append(UNK)
            elif op in (0x09, 0x0C):                        # ldarg / ldloc (two-byte)
                st.append((None, None, _slot(op == 0x09, val, own_args, locals_)))
            elif op in (0x0B, 0x0E):                        # starg / stloc
                _note(names, notes, pop(), _slot(op == 0x0B, val, own_args, locals_))
            elif op in _PREFIX2:
                pass
            elif op in _FX2:
                a, b = _FX2[op]
                for _ in range(a):
                    pop()
                st.extend([UNK] * b)
            else:
                st.clear()
            continue
        if op in (0x28, 0x6F, 0x73):                        # call / callvirt / newobj
            sig = names.call_sig(val or 0)
            if sig is None:
                st.clear()
                continue
            this, void, ret, ps = sig
            for p in reversed(ps):
                _note(names, notes, pop(), p)
            if this and op != 0x73:
                pop()
            if op == 0x73:
                st.append(UNK)
            elif not void:
                st.append((None, None, ret))
        elif op == 0x29:                                    # calli
            sig = names.call_sig(val or 0)
            if sig is None:
                st.clear()
                continue
            pop()
            for p in reversed(sig[3]):
                _note(names, notes, pop(), p)
            if sig[0]:
                pop()
            if not sig[1]:
                st.append((None, None, sig[2]))
        elif op == 0x2A:                                    # ret
            if own is not None and not own[1] and st:
                _note(names, notes, st[-1], own[2])
            st.clear()
        elif 0x15 <= op <= 0x23 and op != 0x24:             # ldc.*
            if op in (0x22, 0x23):
                st.append(UNK)
            else:
                st.append((val, at, None))
        elif op in (0x02, 0x03, 0x04, 0x05, 0x0E):          # ldarg.n / ldarg.s
            st.append((None, None, _slot(True, op - 0x02 if op < 0x0E else val, own_args, locals_)))
        elif op in (0x06, 0x07, 0x08, 0x09, 0x11):          # ldloc.n / ldloc.s
            st.append((None, None, _slot(False, op - 0x06 if op < 0x11 else val, own_args, locals_)))
        elif op in (0x0A, 0x0B, 0x0C, 0x0D, 0x13):          # stloc.n / stloc.s
            _note(names, notes, pop(), _slot(False, op - 0x0A if op < 0x13 else val, own_args, locals_))
        elif op == 0x10:                                    # starg.s
            _note(names, notes, pop(), _slot(True, val, own_args, locals_))
        elif op == 0x7B:                                    # ldfld
            pop()
            st.append((None, None, names.field_type(val or 0)))
        elif op == 0x7E:                                    # ldsfld
            st.append((None, None, names.field_type(val or 0)))
        elif op == 0x7D:                                    # stfld
            v = pop()
            pop()
            _note(names, notes, v, names.field_type(val or 0))
        elif op == 0x80:                                    # stsfld
            _note(names, notes, pop(), names.field_type(val or 0))
        elif op in _COMPARE:
            b, a = pop(), pop()
            if a[0] is not None and b[2] is not None:
                _note(names, notes, a, b[2])
            elif b[0] is not None and a[2] is not None:
                _note(names, notes, b, a[2])
            if op in _KEEP_TYPE:
                st.append((None, None, a[2] or b[2]))
            elif op >= 0x5F:
                st.append(UNK)
        elif op == 0x25:                                    # dup
            v = pop()
            st.extend([v, v])
        elif op in _FX:
            a, b = _FX[op]
            for _ in range(a):
                pop()
            st.extend([UNK] * b)
        else:
            st.clear()
        if op in _JUMPS:
            st.clear()
    return notes


def _slot(is_arg: bool, idx: int | None, args: list[tuple | None], locs: list[tuple | None]) -> tuple | None:
    if idx is None:
        return None
    seq = args if is_arg else locs
    return seq[idx] if 0 <= idx < len(seq) else None

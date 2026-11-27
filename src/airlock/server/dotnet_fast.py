"""Fast reader for the .NET metadata tables (DESIGN.md section 11 ".NET").

dnfile builds one row object per table row with every flag, string, blob and coded index resolved
(about 100 us per row, 2.5 s for a 3 MB assembly). This reader keeps dnfile's table schema and
types (row classes, flag enums, coded index classes) but unpacks every table with one
``struct.iter_unpack`` and resolves a row attribute on first access only. It offers the part of the
dnfile API the airlock code uses: ``net.mdtables.<Table>.rows[i].<Column>``, ``net.user_strings``,
``net.struct``, ``sections``, ``__data__``, ``close()``. A string column is a ``str`` (empty when the
bytes are not UTF-8), a blob column an ``Item`` with ``.value`` (bytes), flags and enums are dnfile's
own objects. Any file this reader cannot follow raises; ``dotnet._open`` then falls back to dnfile.
"""
from __future__ import annotations

import struct
from typing import Any

import pefile

MAX_STRING = 1048576        # dnfile (pefile) limit for one #Strings entry
_TABLE_COUNT = 64
_MISS = object()


class Item:
    """A heap item with ``.value`` (bytes for blobs, text for user strings)."""

    __slots__ = ("value",)

    def __init__(self, value: Any) -> None:
        self.value = value

    def __str__(self) -> str:
        return self.value if isinstance(self.value, str) else ""


def _compressed(data: bytes, at: int) -> tuple[int, int] | None:
    """(value, size of the integer) of the compressed integer at ``at``; None when invalid."""
    n = len(data) - at
    if n <= 0:
        return None
    b0 = data[at]
    if not b0 & 0x80:
        return b0, 1
    if n >= 2 and not b0 & 0x40:
        return ((b0 & 0x7F) << 8) | data[at + 1], 2
    if n >= 4 and not b0 & 0x20:
        return (((b0 & 0x3F) << 24) | (data[at + 1] << 16) | (data[at + 2] << 8) | data[at + 3]), 4
    return None


class UserStrings:
    """The #US heap: ``get(offset, errors=)`` like dnfile's UserStringHeap (an Item whose value is the text)."""

    def __init__(self, data: bytes) -> None:
        self.data = data

    def get(self, index: int, encoding: str = "utf-16", errors: str = "strict") -> Item | None:
        d = self.data
        if index >= len(d):
            return None
        got = _compressed(d, index)
        if got is None:
            return None
        size, hdr = got
        raw = d[index + hdr:index + hdr + size]
        if size % 2 == 1:                                  # trailing flag byte, not part of the text
            raw = raw[:-1]
        try:
            return Item(raw.decode(encoding, errors=errors))
        except UnicodeDecodeError:
            return Item(None)


class Table:
    """One metadata table: ``rows`` (built on first use), ``num_rows``, ``name``, ``number``."""

    def __init__(self, name: str, number: int, row_cls: type, schema: _Schema, num_rows: int, data: bytes) -> None:
        self.name, self.number, self.num_rows = name, number, num_rows
        self.schema = schema
        self._data = data
        self._rows: list[Any] | None = None
        self.row_cls = row_cls

    @property
    def rows(self) -> list[Any]:
        if self._rows is None:
            tup = list(struct.iter_unpack(self.schema.fmt, self._data)) if self.num_rows else []
            cls = self.row_cls
            self._rows = [cls(self, i, v) for i, v in enumerate(tup)]
            self._data = b""
        return self._rows

    def get_with_row_index(self, row_index: int) -> Any:
        return self.rows[row_index - 1]

    def __getitem__(self, i: int) -> Any:
        return self.rows[i]

    def __len__(self) -> int:
        return self.num_rows

    def __iter__(self):
        return iter(self.rows)


class Index:
    """dnfile's ``MDTableIndex`` / coded index: ``table`` (None when the target is missing), ``row_index``, ``row``."""

    __slots__ = ("table", "row_index")

    def __init__(self, table: Table | None, row_index: int) -> None:
        self.table, self.row_index = table, row_index

    @property
    def row(self) -> Any:
        return None if self.table is None else self.table.get_with_row_index(self.row_index)


class _Schema:
    """Layout and column meaning of one table (from dnfile's row class for the sizes of this file)."""

    def __init__(self, row_cls: type, rowcounts: list[int], ssz: int, gsz: int, bsz: int) -> None:
        probe = row_cls(rowcounts, ssz, gsz, bsz, None, None, None)
        letters, names = [], []
        for part in probe._format[1]:
            letter, name = part.split(",")
            if letter not in ("B", "H", "I"):
                raise ValueError(f"column format {letter}")
            letters.append(letter)
            names.append(name)
        self.fmt = "<" + "".join(letters)
        self.row_size = struct.calcsize(self.fmt)
        if self.row_size != probe.row_size:
            raise ValueError("row size differs from dnfile")
        idx = {n: i for i, n in enumerate(names)}
        self.columns: dict[str, tuple[str, int, Any]] = {}
        cls = row_cls
        for kind in ("_struct_asis", "_struct_strings", "_struct_guids", "_struct_blobs", "_struct_flags",
                     "_struct_enums", "_struct_codedindexes", "_struct_indexes", "_struct_lists"):
            for sname, target in getattr(cls, kind, {}).items():
                attr, aux = (target, None) if isinstance(target, str) else (target[0], target[1])
                self.columns[attr] = (kind, idx[sname], aux)


class _Row:
    """Base of the generated row classes. The columns are class-level descriptors: the first access of
    a column resolves it and stores the value in the row's ``__dict__`` (later reads never get here)."""

    __slots__ = ("_t", "_i", "_v", "__dict__")

    def __init__(self, table: Table, i: int, v: tuple) -> None:
        self._t, self._i, self._v = table, i, v


class _Col:
    """Non-data descriptor of one column (kind: dnfile's ``_struct_*`` attribute name)."""

    __slots__ = ("attr", "kind", "ci", "aux")

    def __init__(self, attr: str, kind: str, ci: int, aux: Any) -> None:
        self.attr, self.kind, self.ci, self.aux = attr, kind, ci, aux

    def __get__(self, row: Any, owner: Any = None) -> Any:
        if row is None:
            return self
        kind = self.kind
        if kind == "_struct_asis":
            val = row._v[self.ci]
        else:
            val = row._t.mdt.resolve(row, kind, self.ci, self.aux)
        row.__dict__[self.attr] = val
        return val


class MetaTables:
    """The #~ stream: tables by name as attributes (None when absent), ``tables_list``."""

    def __init__(self, pe: FastPE, stream: bytes, heaps: dict[str, bytes]) -> None:
        from dnfile import mdtable
        if len(stream) < 24:
            raise ValueError("short table stream")
        heap_sizes, = struct.unpack_from("<B", stream, 6)
        valid, sorted_mask = struct.unpack_from("<QQ", stream, 8)
        if heap_sizes & 0x20 or heap_sizes & 0x80:
            raise ValueError("delta or deleted tables")
        ssz = 4 if heap_sizes & 1 else 2
        gsz = 4 if heap_sizes & 2 else 2
        bsz = 4 if heap_sizes & 4 else 2
        pos = 24
        counts = [0] * _TABLE_COUNT
        for i in range(_TABLE_COUNT):
            if valid >> i & 1:
                counts[i] = struct.unpack_from("<I", stream, pos)[0]
                pos += 4
        if heap_sizes & 0x40:
            pos += 4
        self.strings, self.blobs, self.guids = heaps.get("#Strings", b""), heaps.get("#Blob", b""), heaps.get("#GUID", b"")
        self.has_strings, self.has_blobs, self.has_guids = "#Strings" in heaps, "#Blob" in heaps, "#GUID" in heaps
        self._str_memo: dict[int, str | None] = {}
        self.tables_list: list[Table] = []
        self.by_name: dict[str, Table] = {}
        for name in mdtable.ClrMetaDataTableFactory._table_number_map.values():
            if getattr(name, "name", None):
                setattr(self, name.name, None)
        for i in range(_TABLE_COUNT):
            if not valid >> i & 1:
                continue
            tcls = mdtable.ClrMetaDataTableFactory._table_number_map.get(i)
            if tcls is None:
                raise ValueError(f"table {i}")
            if i in (3, 5, 7, 19, 22, 30, 31):
                raise ValueError("uncompressed metadata (Ptr / Enc tables)")
            schema = _Schema(tcls._row_class, counts, ssz, gsz, bsz)
            size = schema.row_size * counts[i]
            if pos + size > len(stream):
                raise ValueError(f"table {tcls.name} larger than the stream")
            ns: dict[str, Any] = {"__slots__": ()}
            for attr, (kind, ci, aux) in schema.columns.items():
                ns[attr] = _Col(attr, kind, ci, aux)
            row_cls = type(f"{tcls.name}Row", (_Row,), ns)
            t = Table(tcls.name, i, row_cls, schema, counts[i], stream[pos:pos + size])
            t.mdt = self
            pos += size
            self.tables_list.append(t)
            self.by_name[t.name] = t
            setattr(self, t.name, t)
        self._flag_memo: dict[tuple[Any, int], Any] = {}
        self._pe = pe

    # -- attribute resolution --------------------------------------------------------------

    def string(self, index: int) -> str | None:
        got = self._str_memo.get(index, _MISS)
        if got is not _MISS:
            return got      # type: ignore[return-value]
        d = self.strings
        out: str | None
        if not self.has_strings:
            out = None
        elif index >= len(d):
            out = None
        else:
            end = d.find(b"\x00", index)
            if end - index > MAX_STRING:
                out = None
            else:
                try:
                    out = d[index:end].decode("utf-8")
                except UnicodeDecodeError:
                    out = ""
        self._str_memo[index] = out
        return out

    def blob(self, index: int) -> Item | None:
        d = self.blobs
        if not self.has_blobs or index >= len(d):
            return None
        got = _compressed(d, index)
        if got is None:
            return None
        size, hdr = got
        return Item(d[index + hdr:index + hdr + size])

    def resolve(self, row: _Row, kind: str, ci: int, aux: Any) -> Any:
        v = row._v[ci]
        if kind == "_struct_asis":
            return v
        if kind == "_struct_strings":
            return self.string(v)
        if kind == "_struct_blobs":
            return self.blob(v)
        if kind in ("_struct_flags", "_struct_enums"):
            key = (aux, v)
            got = self._flag_memo.get(key, _MISS)
            if got is _MISS:
                try:
                    got = aux(v)
                except ValueError:
                    got = None
                self._flag_memo[key] = got
            return got
        if kind == "_struct_codedindexes":
            try:
                name = aux.table_names[v & ((1 << aux.tag_bits) - 1)]
            except IndexError:
                return None
            return Index(self.by_name.get(name), v >> aux.tag_bits)
        if kind == "_struct_indexes":
            t = self.by_name.get(aux)
            return Index(t, v) if t is not None and 0 < v <= t.num_rows else None
        if kind == "_struct_lists":
            t = self.by_name.get(aux)
            if t is None:
                return []
            rows = row._t.rows
            nxt = row._i + 1
            end = t.num_rows
            if nxt < len(rows):
                end = min(rows[nxt]._v[ci] - 1, end)
            return [Index(t, k) for k in range(v, end + 1)] if v <= end else []
        if kind == "_struct_guids":
            g = self.guids
            if not self.has_guids or not v:
                return None
            raw = g[(v - 1) * 16:v * 16]
            return Item(raw) if len(raw) == 16 else None
        raise ValueError(kind)


class _Net:
    pass


class FastPE:
    """What ``dnfile.dnPE`` gives the airlock code, built from the file bytes."""

    def __init__(self, data: bytes) -> None:
        self.__data__ = data
        pe = pefile.PE(data=data, fast_load=True)
        self._pe = pe
        self.sections = pe.sections
        self.OPTIONAL_HEADER = pe.OPTIONAL_HEADER
        d = pe.OPTIONAL_HEADER.DATA_DIRECTORY
        if len(d) <= 14 or not d[14].VirtualAddress:
            raise ValueError("no CLR header")
        off = pe.get_offset_from_rva(d[14].VirtualAddress)
        names = ("cb", "MajorRuntimeVersion", "MinorRuntimeVersion", "MetaDataRva", "MetaDataSize", "Flags",
                 "EntryPointTokenOrRva", "ResourcesRva", "ResourcesSize", "StrongNameSignatureRva",
                 "StrongNameSignatureSize")
        vals = struct.unpack_from("<IHHIIIIIIII", data, off)
        st = _Net()
        for n, v in zip(names, vals):
            setattr(st, n, v)
        net = _Net()
        net.struct = st                                          # type: ignore[attr-defined]
        root = pe.get_offset_from_rva(st.MetaDataRva)
        if struct.unpack_from("<I", data, root)[0] != 0x424A5342:
            raise ValueError("bad metadata signature")
        vlen = struct.unpack_from("<I", data, root + 12)[0]
        p = root + 16 + vlen
        nstreams = struct.unpack_from("<H", data, p + 2)[0]
        p += 4
        heaps: dict[str, bytes] = {}
        tstream: bytes | None = None
        for _ in range(nstreams):
            so, ss = struct.unpack_from("<II", data, p)
            q = p + 8
            end = data.index(b"\x00", q)
            name = data[q:end].decode("ascii")
            p = q + ((end - q + 1 + 3) & ~3)
            blob = data[root + so:root + so + ss]
            if name == "#~":
                tstream = blob
            elif name == "#-":
                raise ValueError("uncompressed metadata stream")
            elif name in ("#Strings", "#Blob", "#GUID", "#US"):
                heaps[name] = blob                               # the last one wins, like the runtime
        if tstream is None:
            raise ValueError("no #~ stream")
        net.mdtables = MetaTables(self, tstream, heaps)          # type: ignore[attr-defined]
        if "#US" in heaps:
            net.user_strings = UserStrings(heaps["#US"])         # type: ignore[attr-defined]
        self.net = net

    def close(self) -> None:
        self._pe = None             # the data is plain bytes: pefile's close() would only run a full gc

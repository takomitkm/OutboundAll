#!/usr/bin/env python3
"""pe_strip_debug.py — remove Go DWARF sections from a PE32+ image (Windows).

Go's linker places DWARF in PE sections named `.debug_*` (or zlib-compressed
`.zdebug_*`); the detached debug copy is extracted beforehand with
`llvm-objcopy --only-keep-debug`. This tool then makes the shipping image
debug-free.

Why not `objcopy --strip-debug`: GNU and LLVM objcopy rebuild the whole PE
(they shrink SizeOfHeaders, rewrite section flags and grow the file). The
Windows loader rejects every such rewrite of a Go executable with
ERROR_BAD_EXE_FORMAT (193) — verified on a windows-latest runner for
`llvm-objcopy --strip-debug`, `--strip-all`, `--remove-section` and binutils
`objcopy --strip-debug`. The edit made here is the smallest one that yields a
loadable debug-free image (verified the same way: `version`, `doctor` and
bare startup all exit 0 and the Go build ID is unchanged):

  * the debug section headers are dropped and their raw data deleted;
  * every later section moves down by the freed RVA and file range;
  * the import table, the base-relocation blocks and the exception table
    (.pdata) are patched for the moved range;
  * SizeOfImage and the COFF symbol-table pointer are updated.

Headers, section flags, alignment and all code stay byte-for-byte identical;
the only in-place edits are the relocated table entries listed above, and a
self-check proves nothing else changed. Anything unexpected is a hard error
and no output file is written:

  * not a PE32+ image (PE32, non-PE) or truncated headers;
  * no debug sections, debug sections that do not form one contiguous run of
    section-table entries, or a debug section as the very first section;
  * overlapping sections, unaligned raw data, raw data that overlaps itself,
    reaches into the headers, or data outside every section;
  * an Authenticode certificate (stripping would invalidate it);
  * a data directory other than Import / Exception / BaseReloc inside or
    after the freed range, or a table entry that points into it;
  * a self-check mismatch.

Usage: pe_strip_debug.py <in.exe> <out.exe>
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

DOS_MAGIC = b"MZ"
PE_SIGNATURE = b"PE\0\0"
PE32PLUS_MAGIC = 0x20B
SECTION_HEADER_SIZE = 40
COFF_HEADER_SIZE = 20
COFF_SYMBOL_SIZE = 18
MAX_DATA_DIRECTORIES = 16
DEBUG_PREFIXES = (".debug_", ".zdebug_")

# IMAGE_OPTIONAL_HEADER64 field offsets.
OPT_SECTION_ALIGNMENT = 32
OPT_FILE_ALIGNMENT = 36
OPT_SIZE_OF_IMAGE = 56
OPT_SIZE_OF_HEADERS = 60
OPT_NUMBER_OF_RVA_AND_SIZES = 108
OPT_DATA_DIRECTORIES = 112

# IMAGE_FILE_HEADER field offsets (relative to the PE signature).
COFF_NUMBER_OF_SECTIONS = 2
COFF_POINTER_TO_SYMBOL_TABLE = 8

# IMAGE_SECTION_HEADER field offsets.
SEC_VIRTUAL_SIZE = 8
SEC_VIRTUAL_ADDRESS = 12
SEC_SIZE_OF_RAW_DATA = 16
SEC_POINTER_TO_RAW_DATA = 20
SEC_CHARACTERISTICS = 36

# Data directory indexes.
DIR_IMPORT = 1
DIR_EXCEPTION = 3
DIR_SECURITY = 4
DIR_BASERELOC = 5
# Directories whose contents this tool knows how to relocate.
PATCHABLE_DIRECTORIES = (DIR_IMPORT, DIR_EXCEPTION, DIR_BASERELOC)

IMAGE_IMPORT_DESCRIPTOR_SIZE = 20
IMAGE_THUNK_DATA64_SIZE = 8
IMAGE_BASE_RELOCATION_SIZE = 8
IMAGE_RUNTIME_FUNCTION_ENTRY_SIZE = 12
ORDINAL_MASK64 = 1 << 63
NEW_BIND_TIMESTAMP = 0xFFFFFFFF
MAX_IMPORT_THUNKS = 1 << 20


class StripError(Exception):
    """The image is not in the exact shape this tool can strip safely."""


def align_up(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment


def is_debug(name: str) -> bool:
    return name.startswith(DEBUG_PREFIXES)


class Section:
    __slots__ = ("index", "entry", "name", "vsize", "rva", "rawsize", "rawptr", "flags")

    def __init__(self, index: int, entry: int, name: str, vsize: int, rva: int,
                 rawsize: int, rawptr: int, flags: int) -> None:
        self.index, self.entry, self.name = index, entry, name
        self.vsize, self.rva = vsize, rva
        self.rawsize, self.rawptr, self.flags = rawsize, rawptr, flags


class Image:
    __slots__ = ("pe", "opt", "nsects", "symptr", "nsyms", "sect_align", "file_align",
                 "size_image", "size_headers", "nrva", "table", "sections")

    def __init__(self, pe: int, opt: int, nsects: int, symptr: int, nsyms: int,
                 sect_align: int, file_align: int, size_image: int, size_headers: int,
                 nrva: int, table: int, sections: list[Section]) -> None:
        self.pe, self.opt, self.nsects = pe, opt, nsects
        self.symptr, self.nsyms = symptr, nsyms
        self.sect_align, self.file_align = sect_align, file_align
        self.size_image, self.size_headers = size_image, size_headers
        self.nrva, self.table, self.sections = nrva, table, sections


def _cstring(data: bytes, off: int, what: str) -> str:
    """Read a NUL-terminated string that must exist inside ``data``."""
    if off >= len(data):
        raise StripError(f"{what} points outside the image")
    try:
        end = data.index(0, off)
    except ValueError as exc:
        raise StripError(f"{what} is not NUL-terminated") from exc
    return bytes(data[off:end]).decode("latin1")


def parse(data: bytes) -> Image:
    """Parse and structurally validate a PE32+ image (fail-closed)."""
    if len(data) < 0x40 or data[:2] != DOS_MAGIC:
        raise StripError("not an MZ image")
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if pe < 0x40 or pe + 4 + COFF_HEADER_SIZE > len(data) or data[pe:pe + 4] != PE_SIGNATURE:
        raise StripError("bad PE signature")
    _machine, nsects, _ts, symptr, nsyms, optsize, _chars = struct.unpack_from(
        "<HHIIIHH", data, pe + 4)
    opt = pe + 4 + COFF_HEADER_SIZE
    if optsize < OPT_DATA_DIRECTORIES or opt + optsize > len(data):
        raise StripError("optional header is truncated")
    if struct.unpack_from("<H", data, opt)[0] != PE32PLUS_MAGIC:
        raise StripError("not a PE32+ image (only 64-bit PE is supported)")
    sect_align, file_align = struct.unpack_from("<II", data, opt + OPT_SECTION_ALIGNMENT)
    size_image, size_headers = struct.unpack_from("<II", data, opt + OPT_SIZE_OF_IMAGE)
    nrva = struct.unpack_from("<I", data, opt + OPT_NUMBER_OF_RVA_AND_SIZES)[0]
    if sect_align == 0 or file_align == 0 or sect_align % file_align:
        raise StripError("invalid section/file alignment")
    if size_headers % file_align or size_headers > len(data):
        raise StripError("SizeOfHeaders is inconsistent with the file")
    table = opt + optsize
    if table + SECTION_HEADER_SIZE * nsects > size_headers:
        raise StripError("section table does not fit in the headers")
    if not 2 <= nrva <= MAX_DATA_DIRECTORIES:
        raise StripError(f"unexpected NumberOfRvaAndSizes {nrva}")
    # A COFF string table (long section names) starts right after the symbols.
    strtab = symptr + nsyms * COFF_SYMBOL_SIZE if symptr else 0

    sections: list[Section] = []
    for i in range(nsects):
        entry = table + SECTION_HEADER_SIZE * i
        name = bytes(data[entry:entry + 8]).rstrip(b"\0").decode("latin1")
        if name.startswith("/"):
            if not strtab:
                raise StripError(f"section {name}: long name without a COFF string table")
            name = _cstring(data, strtab + int(name[1:]), "COFF long section name")
        vsize, rva, rawsize, rawptr = struct.unpack_from("<IIII", data, entry + SEC_VIRTUAL_SIZE)
        flags = struct.unpack_from("<I", data, entry + SEC_CHARACTERISTICS)[0]
        if rva % sect_align or rawptr % file_align or rawsize % file_align:
            raise StripError(f"section {name}: unaligned address")
        if rawptr + rawsize > len(data):
            raise StripError(f"section {name}: raw data lies outside the file")
        if rawsize and rawptr < size_headers:
            raise StripError(f"section {name}: raw data overlaps the headers")
        if rva + vsize > size_image:
            raise StripError(f"section {name}: lies outside SizeOfImage")
        sections.append(Section(i, entry, name, vsize, rva, rawsize, rawptr, flags))
    for a, b in zip(sections, sections[1:]):
        if align_up(a.rva + a.vsize, sect_align) > b.rva:
            raise StripError(f"section {b.name} overlaps section {a.name}")
    if sections and max(s.rawptr + s.rawsize for s in sections) != len(data):
        raise StripError("file holds data outside the sections (overlay); not supported")
    return Image(pe, opt, nsects, symptr, nsyms, sect_align, file_align, size_image,
                 size_headers, nrva, table, sections)


def directories(img: Image, data: bytes) -> list[list[int]]:
    """Data directories as ``[rva, size]`` pairs."""
    return [list(struct.unpack_from("<II", data, img.opt + OPT_DATA_DIRECTORIES + 8 * n))
            for n in range(img.nrva)]


def _mapper(layout: list[tuple[Section, int, int]]):
    """RVA -> file offset lookup for a section layout."""
    def rva2off(rva: int) -> int:
        for s, rva0, ptr0 in layout:
            if rva0 <= rva < rva0 + max(s.vsize, s.rawsize):
                if rva - rva0 >= s.rawsize:
                    raise StripError(f"RVA {rva:#x} in {s.name} has no backing data")
                return ptr0 + (rva - rva0)
        raise StripError(f"RVA {rva:#x} is not mapped by any section")
    return rva2off


def _shifter(rva_lo: int, rva_hi: int, shift: int):
    """RVA relocation: values after the freed range move down by ``shift``."""
    def shifted(value: int) -> int:
        if rva_lo <= value < rva_hi:
            raise StripError(f"RVA {value:#x} points into the removed debug range")
        return value - shift if value >= rva_hi else value
    return shifted


def _put_u32(out: bytearray, patches: list[tuple[int, int]], off: int, value: int) -> None:
    struct.pack_into("<I", out, off, value)
    patches.append((off, 4))


def _patch_imports(out: bytearray, patches: list[tuple[int, int]], dirs: list[list[int]],
                   rva2off, shifted) -> None:
    rva, size = dirs[DIR_IMPORT]
    if not rva:
        return
    base = rva2off(shifted(rva))
    limit = base + size
    for n in range(size // IMAGE_IMPORT_DESCRIPTOR_SIZE + 1):
        off = base + n * IMAGE_IMPORT_DESCRIPTOR_SIZE
        if off + IMAGE_IMPORT_DESCRIPTOR_SIZE > limit:
            raise StripError("import table is not NUL-terminated")
        oft, timestamp, chain, name, iat = struct.unpack_from("<IIIII", out, off)
        if not (oft or timestamp or chain or name or iat):
            return
        if timestamp == NEW_BIND_TIMESTAMP:
            raise StripError("bound import tables are not supported")
        for field in (off, off + 12, off + 16):
            _put_u32(out, patches, field, shifted(struct.unpack_from("<I", out, field)[0]))
        # ILT and IAT are NUL-terminated arrays of 64-bit thunks; an entry is
        # either an ordinal (high bit set) or the RVA of a hint/name pair.
        for table in (oft, iat):
            if not table:
                continue
            pos = rva2off(shifted(table))
            for _ in range(MAX_IMPORT_THUNKS):
                if pos + IMAGE_THUNK_DATA64_SIZE > len(out):
                    raise StripError("import thunk array runs past the end of the file")
                value = struct.unpack_from("<Q", out, pos)[0]
                if not value:
                    break
                if value < ORDINAL_MASK64:
                    struct.pack_into("<Q", out, pos, shifted(value))
                    patches.append((pos, IMAGE_THUNK_DATA64_SIZE))
                pos += IMAGE_THUNK_DATA64_SIZE
            else:
                raise StripError("import thunk array is not NUL-terminated")
    raise StripError("import table is not NUL-terminated")


def _patch_relocations(out: bytearray, patches: list[tuple[int, int]], dirs: list[list[int]],
                       rva2off, shifted, rva_lo: int, rva_hi: int, shift: int) -> None:
    rva, size = dirs[DIR_BASERELOC]
    if not rva:
        return
    if size % 4:
        raise StripError("relocation table size is not a multiple of 4")
    pos = rva2off(shifted(rva))
    end = pos + size
    while pos < end:
        if pos + IMAGE_BASE_RELOCATION_SIZE > end:
            raise StripError("truncated relocation block")
        page, block = struct.unpack_from("<II", out, pos)
        if block < IMAGE_BASE_RELOCATION_SIZE or block % 4 or pos + block > end:
            raise StripError("bad relocation block size")
        if rva_lo <= page < rva_hi:
            raise StripError("relocation block inside the removed debug range")
        if page >= rva_hi:
            _put_u32(out, patches, pos, page - shift)
        pos += block


def _patch_exception_table(out: bytearray, patches: list[tuple[int, int]],
                           dirs: list[list[int]], rva2off, shifted) -> None:
    rva, size = dirs[DIR_EXCEPTION]
    if not rva:
        return
    if size % IMAGE_RUNTIME_FUNCTION_ENTRY_SIZE:
        raise StripError("exception table size is not a multiple of 12")
    pos = rva2off(shifted(rva))
    for off in range(pos, pos + size, IMAGE_RUNTIME_FUNCTION_ENTRY_SIZE):
        values = struct.unpack_from("<III", out, off)
        fixed = tuple(shifted(v) for v in values)
        if fixed != values:
            struct.pack_into("<III", out, off, *fixed)
            patches.append((off, IMAGE_RUNTIME_FUNCTION_ENTRY_SIZE))


def _verify(img: Image, original: bytes, out: bytes, kept: list[Section], rva_hi: int,
            shift: int, patches: list[tuple[int, int]]) -> None:
    """Re-parse the result; only the recorded table entries may have changed."""
    check = parse(out)
    if [s.name for s in check.sections] != [s.name for s in kept]:
        raise StripError("self-check: section list differs")
    if any(is_debug(s.name) for s in check.sections):
        raise StripError("self-check: debug sections are still present")
    if len(out) != img.size_headers + sum(s.rawsize for s in kept):
        raise StripError("self-check: image size differs")
    for a, b in zip(kept, check.sections):
        want = a.rva - shift if a.rva >= rva_hi else a.rva
        if (b.rva, b.vsize, b.rawsize, b.flags) != (want, a.vsize, a.rawsize, a.flags):
            raise StripError(f"self-check: section {a.name} header differs")
        before = bytearray(original[a.rawptr:a.rawptr + a.rawsize])
        after = out[b.rawptr:b.rawptr + b.rawsize]
        for off, size in patches:
            if b.rawptr <= off and off + size <= b.rawptr + b.rawsize:
                before[off - b.rawptr:off - b.rawptr + size] = after[off - b.rawptr:off - b.rawptr + size]
        if bytes(before) != after:
            raise StripError(f"self-check: section {a.name} changed outside the relocated tables")
    dirs = directories(check, out)
    if dirs[DIR_IMPORT][0]:
        rva2off = _mapper([(s, s.rva, s.rawptr) for s in check.sections if s.rawsize])
        desc = rva2off(dirs[DIR_IMPORT][0])
        name = _cstring(out, rva2off(struct.unpack_from("<I", out, desc + 12)[0]), "import DLL name")
        if not name.isascii() or not name.isprintable() or "." not in name:
            raise StripError("self-check: import table no longer resolves")


def strip(data: bytes) -> tuple[bytes, int]:
    """Return ``(debug-free image, removed section count)``; never mutates ``data``."""
    img = parse(data)
    debug = [s for s in img.sections if is_debug(s.name)]
    if not debug:
        raise StripError("no .debug_*/.zdebug_* sections")
    indexes = [s.index for s in debug]
    if indexes != list(range(indexes[0], indexes[-1] + 1)):
        raise StripError("debug sections are not contiguous in the section table")
    if indexes[0] == 0:
        raise StripError("the first section is a debug section")
    rva_lo = debug[0].rva
    rva_hi = align_up(debug[-1].rva + debug[-1].vsize, img.sect_align)
    shift = rva_hi - rva_lo
    kept = [s for s in img.sections if not is_debug(s.name)]

    def moved(rva: int) -> int:
        return rva - shift if rva >= rva_hi else rva

    dirs = directories(img, data)
    if img.nrva > DIR_SECURITY and dirs[DIR_SECURITY][0]:
        raise StripError("image carries an Authenticode certificate")
    for n, (rva, _size) in enumerate(dirs):
        if not rva:
            continue
        if rva_lo <= rva < rva_hi:
            raise StripError(f"data directory {n} lies inside the debug range")
        if rva >= rva_hi and n not in PATCHABLE_DIRECTORIES:
            raise StripError(f"data directory {n} follows the debug range; not supported")

    raw = sorted((s for s in kept if s.rawsize), key=lambda s: s.rawptr)
    for a, b in zip(raw, raw[1:]):
        if a.rawptr + a.rawsize > b.rawptr:
            raise StripError(f"raw data of section {b.name} overlaps section {a.name}")
    layout: list[tuple[Section, int, int]] = []
    ptr = img.size_headers
    for s in raw:
        layout.append((s, moved(s.rva), ptr))
        ptr += s.rawsize
    new_ptr = {s.index: p for s, _r, p in layout}

    out = bytearray(data[:img.size_headers])
    struct.pack_into("<H", out, img.pe + 4 + COFF_NUMBER_OF_SECTIONS, len(kept))
    for i, s in enumerate(kept):
        entry = img.table + SECTION_HEADER_SIZE * i
        out[entry:entry + SECTION_HEADER_SIZE] = data[s.entry:s.entry + SECTION_HEADER_SIZE]
        struct.pack_into("<I", out, entry + SEC_VIRTUAL_ADDRESS, moved(s.rva))
        struct.pack_into("<I", out, entry + SEC_POINTER_TO_RAW_DATA, new_ptr.get(s.index, 0))
    for i in range(len(kept), img.nsects):
        entry = img.table + SECTION_HEADER_SIZE * i
        out[entry:entry + SECTION_HEADER_SIZE] = b"\0" * SECTION_HEADER_SIZE
    for n, (rva, _size) in enumerate(dirs):
        if rva >= rva_hi:
            struct.pack_into("<I", out, img.opt + OPT_DATA_DIRECTORIES + 8 * n, moved(rva))
    for s, _rva, p in layout:
        if len(out) != p:
            raise StripError("internal error: raw layout is not contiguous")
        out += data[s.rawptr:s.rawptr + s.rawsize]

    highest = max(kept, key=lambda s: s.rva)
    new_image = align_up(moved(highest.rva) + highest.vsize, img.sect_align)
    if new_image != img.size_image - shift:
        raise StripError("SizeOfImage is not consistent with the section table")
    struct.pack_into("<I", out, img.opt + OPT_SIZE_OF_IMAGE, new_image)
    if img.symptr:
        owner = next((t for t in layout if t[0].rawptr <= img.symptr < t[0].rawptr + t[0].rawsize), None)
        if owner is None:
            raise StripError("COFF symbol table pointer is not inside a kept section")
        struct.pack_into("<I", out, img.pe + 4 + COFF_POINTER_TO_SYMBOL_TABLE,
                         owner[2] + img.symptr - owner[0].rawptr)

    patches: list[tuple[int, int]] = []
    rva2off = _mapper(layout)
    shifted = _shifter(rva_lo, rva_hi, shift)
    _patch_imports(out, patches, dirs, rva2off, shifted)
    _patch_relocations(out, patches, dirs, rva2off, shifted, rva_lo, rva_hi, shift)
    _patch_exception_table(out, patches, dirs, rva2off, shifted)
    _verify(img, data, bytes(out), kept, rva_hi, shift, patches)
    return bytes(out), len(debug)


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    src, dst = Path(argv[1]), Path(argv[2])
    if src.resolve() == dst.resolve():
        print("pe_strip_debug: input and output must be different files", file=sys.stderr)
        return 2
    try:
        data = src.read_bytes()
    except OSError as exc:
        print(f"pe_strip_debug: cannot read {src}: {exc}", file=sys.stderr)
        return 1
    try:
        out, removed = strip(data)
    except StripError as exc:
        print(f"pe_strip_debug: {src}: {exc}; image left unchanged", file=sys.stderr)
        return 1
    try:
        dst.write_bytes(out)
    except OSError as exc:
        print(f"pe_strip_debug: cannot write {dst}: {exc}", file=sys.stderr)
        return 1
    print(f"pe_strip_debug: {dst}: removed {removed} debug section(s), "
          f"{len(data)} -> {len(out)} bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

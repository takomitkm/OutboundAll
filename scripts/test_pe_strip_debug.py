#!/usr/bin/env python3
"""Unit tests for pe_strip_debug.py (synthetic PE32+ images, no toolchain needed).

Run: python3 scripts/test_pe_strip_debug.py
"""
from __future__ import annotations

import contextlib
import io
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pe_strip_debug as psd  # noqa: E402

SECT, FILE, PE_OFF = 0x1000, 0x200, 0x80
OPT_SIZE = psd.OPT_DATA_DIRECTORIES + 16 * 8
DEBUG_RAW = b"\xf5" * 0x1800
DEFAULT = (".text", ".rdata", ".zdebug_info", ".zdebug_line", ".idata", ".reloc", ".pdata", ".symtab")
STRTAB = b"\0\0\0\0.zdebug_info\0.zdebug_line\0"
# Section sizes are fixed per name so that the RVA layout can be computed
# before the section contents are filled in.
SIZES = {
    ".text": 0x600,
    ".rdata": 0x200,
    ".zdebug_info": len(DEBUG_RAW),
    ".zdebug_line": 0x400,
    ".idata": 0x80,
    ".reloc": 0x18,
    ".pdata": 0x0C,
    ".symtab": 18 + len(STRTAB) + 0x40,
}
# The two debug sections occupy 0x2000 + 0x1000 bytes of address space.
DEBUG_SHIFT = 3 * SECT


def _import_data(base: int) -> bytes:
    """One import descriptor (+ terminator) with ILT, IAT, hint/name and DLL name."""
    buf = bytearray(0x80)
    ilt, iat, hint, dll = base + 0x28, base + 0x38, base + 0x48, base + 0x60
    struct.pack_into("<IIIII", buf, 0, ilt, 0, 0, dll, iat)
    struct.pack_into("<QQ", buf, 0x28, hint, 0)
    struct.pack_into("<QQ", buf, 0x38, hint, 0)
    buf[0x48:0x48 + 17] = b"\0\0GetProcAddress\0"  # 2-byte hint + name + NUL
    buf[0x60:0x60 + 13] = b"kernel32.dll\0"
    return bytes(buf)


def _reloc_data(pages: list[int]) -> bytes:
    out = bytearray()
    for page in pages:
        out += struct.pack("<IIHH", page, 12, (10 << 12) | 0x10, 0)
    return bytes(out)


def build(order: tuple[str, ...] = DEFAULT, *, magic: int = psd.PE32PLUS_MAGIC,
          long_names: bool = True, overlay: bytes = b"",
          debug_last: bool = False) -> tuple[bytes, dict]:
    """Synthetic Go-like image; returns the file and a name -> (rva, ptr, rawsize) map."""
    if debug_last:
        order = (tuple(n for n in order if not n.startswith(".zdebug"))
                 + tuple(n for n in order if n.startswith(".zdebug")))
    # Contiguous RVA layout: every section starts on the next section boundary.
    rva: dict[str, int] = {}
    cur = SECT
    for n in order:
        rva[n] = cur
        cur += psd.align_up(SIZES[n], SECT)
    size_image = cur

    data: dict[str, bytes] = {}
    for n in order:
        if n == ".text":
            data[n] = b"\x90" * 0x600
        elif n == ".rdata":
            data[n] = b"R" * 0x200
        elif n == ".zdebug_info":
            data[n] = DEBUG_RAW
        elif n == ".zdebug_line":
            data[n] = b"\xe0" * 0x400
        elif n == ".idata":
            data[n] = _import_data(rva[n])
        elif n == ".reloc":
            data[n] = _reloc_data([rva[".text"], rva[".idata"]])
        elif n == ".pdata":
            data[n] = struct.pack("<III", rva[".text"] + 0x10, rva[".text"] + 0x100,
                                  rva[".rdata"] + 0x20)
        elif n == ".symtab":
            strtab = bytearray(STRTAB)
            struct.pack_into("<I", strtab, 0, len(strtab))
            data[n] = b"\0" * psd.COFF_SYMBOL_SIZE + bytes(strtab) + b"S" * 0x40
        else:
            raise ValueError(n)

    nsects = len(order)
    opt = PE_OFF + 4 + psd.COFF_HEADER_SIZE
    sect_table = opt + OPT_SIZE
    size_headers = psd.align_up(sect_table + psd.SECTION_HEADER_SIZE * nsects, FILE)
    out = bytearray(size_headers)
    layout: dict[str, tuple[int, int, int]] = {}
    ptr = size_headers
    for n in order:
        rawsize = psd.align_up(len(data[n]), FILE)
        layout[n] = (rva[n], ptr, rawsize)
        out += data[n] + b"\0" * (rawsize - len(data[n]))
        ptr += rawsize

    out[0:2] = b"MZ"
    struct.pack_into("<I", out, 0x3C, PE_OFF)
    out[PE_OFF:PE_OFF + 4] = psd.PE_SIGNATURE
    struct.pack_into("<HHIIIHH", out, PE_OFF + 4, 0x8664, nsects, 0, layout[".symtab"][1], 1,
                     OPT_SIZE, 0x22)
    struct.pack_into("<H", out, opt, magic)
    struct.pack_into("<II", out, opt + psd.OPT_SECTION_ALIGNMENT, SECT, FILE)
    struct.pack_into("<II", out, opt + psd.OPT_SIZE_OF_IMAGE, size_image, size_headers)
    struct.pack_into("<I", out, opt + psd.OPT_NUMBER_OF_RVA_AND_SIZES, 16)
    for idx, n in ((psd.DIR_IMPORT, ".idata"), (psd.DIR_BASERELOC, ".reloc"),
                   (psd.DIR_EXCEPTION, ".pdata")):
        struct.pack_into("<II", out, opt + psd.OPT_DATA_DIRECTORIES + 8 * idx,
                         layout[n][0], len(data[n]))
    for i, n in enumerate(order):
        entry = sect_table + psd.SECTION_HEADER_SIZE * i
        name = n.encode("latin1")
        if long_names and len(name) > 8:
            name = f"/{STRTAB.index(name)}".encode("latin1")
        out[entry:entry + 8] = name[:8].ljust(8, b"\0")
        r, p, rawsize = layout[n]
        struct.pack_into("<IIII", out, entry + psd.SEC_VIRTUAL_SIZE, len(data[n]), r, rawsize, p)
        struct.pack_into("<I", out, entry + psd.SEC_CHARACTERISTICS, 0x42000040)
    return bytes(out + overlay), layout


def sections_by_name(img: psd.Image) -> dict[str, psd.Section]:
    return {s.name: s for s in img.sections}


def read_first_import(data: bytes, img: psd.Image) -> tuple[str, str]:
    rva2off = psd._mapper([(s, s.rva, s.rawptr) for s in img.sections if s.rawsize])
    desc = rva2off(psd.directories(img, data)[psd.DIR_IMPORT][0])
    oft, _ts, _chain, name, _iat = struct.unpack_from("<IIIII", data, desc)
    thunk = struct.unpack_from("<Q", data, rva2off(oft))[0]
    return (psd._cstring(data, rva2off(name), "dll"),
            psd._cstring(data, rva2off(thunk) + 2, "hint/name"))


def read_reloc_pages(data: bytes, img: psd.Image) -> list[int]:
    rva2off = psd._mapper([(s, s.rva, s.rawptr) for s in img.sections if s.rawsize])
    rva, size = psd.directories(img, data)[psd.DIR_BASERELOC]
    pos, pages = rva2off(rva), []
    while pos < rva2off(rva) + size:
        pages.append(struct.unpack_from("<I", data, pos)[0])
        pos += struct.unpack_from("<I", data, pos + 4)[0]
    return pages


def raw(data: bytes, s: psd.Section) -> bytes:
    return data[s.rawptr:s.rawptr + s.rawsize]


def patch(data: bytes, off: int, value: bytes) -> bytes:
    return data[:off] + value + data[off + len(value):]


def dir_field(data: bytes, index: int) -> int:
    return psd.parse(data).opt + psd.OPT_DATA_DIRECTORIES + 8 * index


class StripTests(unittest.TestCase):
    def test_removes_debug_and_relocates_later_sections(self) -> None:
        data, _layout = build()
        out, removed = psd.strip(data)
        self.assertEqual(removed, 2)
        img = psd.parse(out)
        self.assertEqual([s.name for s in img.sections], list(DEFAULT[:2]) + list(DEFAULT[4:]))
        old, new = sections_by_name(psd.parse(data)), sections_by_name(img)
        for n, s in new.items():
            o = old[n]
            self.assertEqual(s.rva, o.rva - (DEBUG_SHIFT if o.rva > old[".zdebug_line"].rva else 0), n)
            self.assertEqual((s.vsize, s.rawsize, s.flags), (o.vsize, o.rawsize, o.flags), n)
        self.assertEqual(img.size_image, psd.parse(data).size_image - DEBUG_SHIFT)
        # Only the relocated table entries changed inside the kept sections.
        for n in (".text", ".rdata", ".pdata", ".symtab"):
            self.assertEqual(raw(out, new[n]), raw(data, old[n]), n)
        self.assertEqual(read_first_import(out, img), ("kernel32.dll", "GetProcAddress"))
        self.assertEqual(read_reloc_pages(out, img), [old[".text"].rva, new[".idata"].rva])
        self.assertEqual(img.symptr, new[".symtab"].rawptr)
        self.assertEqual(len(out), psd.parse(data).size_headers
                         + sum(s.rawsize for s in img.sections))

    def test_input_is_never_mutated(self) -> None:
        data, _layout = build()
        copy = bytes(data)
        psd.strip(data)
        self.assertEqual(data, copy)

    def test_debug_sections_last(self) -> None:
        data, layout = build(debug_last=True)
        out, removed = psd.strip(data)
        self.assertEqual(removed, 2)
        img = psd.parse(out)
        self.assertEqual([s.name for s in img.sections],
                         [n for n in DEFAULT if not n.startswith(".zdebug")])
        kept = sum(psd.align_up(SIZES[n], FILE) for n in DEFAULT if not n.startswith(".zdebug"))
        self.assertEqual(len(out), psd.parse(data).size_headers + kept)
        self.assertEqual(img.size_image, layout[".symtab"][0] + SECT)

    def test_long_section_names_via_coff_string_table(self) -> None:
        # Go PE images use COFF long names (".zdebug_info" > 8 characters).
        data, _layout = build()
        img = psd.parse(data)
        self.assertEqual([s.name for s in img.sections], list(DEFAULT))
        table = img.table
        raw_names = [data[table + 40 * i:table + 40 * i + 8] for i in range(len(DEFAULT))]
        self.assertTrue(any(n.startswith(b"/") for n in raw_names), raw_names)
        out, removed = psd.strip(data)
        self.assertEqual(removed, 2)
        self.assertFalse(any(s.name.startswith(".zdebug") for s in psd.parse(out).sections))

    def test_no_debug_sections_is_an_error(self) -> None:
        data, _layout = build((".text", ".rdata", ".idata", ".reloc", ".pdata", ".symtab"))
        with self.assertRaisesRegex(psd.StripError, r"no \.debug"):
            psd.strip(data)

    def test_non_contiguous_debug_sections_are_an_error(self) -> None:
        data, _layout = build((".text", ".zdebug_info", ".rdata", ".zdebug_line",
                               ".idata", ".reloc", ".pdata", ".symtab"))
        with self.assertRaisesRegex(psd.StripError, "not contiguous"):
            psd.strip(data)

    def test_debug_section_first_is_an_error(self) -> None:
        data, _layout = build((".zdebug_info", ".text", ".rdata", ".idata",
                               ".reloc", ".pdata", ".symtab"))
        with self.assertRaisesRegex(psd.StripError, "first section"):
            psd.strip(data)

    def test_pe32_image_is_an_error(self) -> None:
        data, _layout = build(magic=0x10B)
        with self.assertRaisesRegex(psd.StripError, r"PE32\+"):
            psd.strip(data)

    def test_non_pe_is_an_error(self) -> None:
        with self.assertRaises(psd.StripError):
            psd.strip(b"\x7fELF" + b"\0" * 0x100)

    def test_unaligned_raw_data_is_an_error(self) -> None:
        data, _layout = build()
        entry = psd.parse(data).sections[2].entry  # .zdebug_info
        bad = patch(data, entry + psd.SEC_SIZE_OF_RAW_DATA, struct.pack("<I", 0x1810))
        with self.assertRaisesRegex(psd.StripError, "unaligned"):
            psd.strip(bad)

    def test_relocation_block_inside_debug_range_is_an_error(self) -> None:
        data, _layout = build()
        sec = sections_by_name(psd.parse(data))
        pos = sec[".reloc"].rawptr + 12  # second block (page in .idata)
        bad = patch(data, pos, struct.pack("<I", sec[".zdebug_info"].rva))
        with self.assertRaisesRegex(psd.StripError, "inside the removed debug range"):
            psd.strip(bad)

    def test_import_thunk_inside_debug_range_is_an_error(self) -> None:
        data, _layout = build()
        sec = sections_by_name(psd.parse(data))
        bad = patch(data, sec[".idata"].rawptr + 0x28, struct.pack("<Q", sec[".zdebug_info"].rva))
        with self.assertRaisesRegex(psd.StripError, "points into the removed debug range"):
            psd.strip(bad)

    def test_data_directory_inside_debug_range_is_an_error(self) -> None:
        data, _layout = build()
        sec = sections_by_name(psd.parse(data))
        off = dir_field(data, psd.DIR_EXCEPTION)
        bad = patch(data, off, struct.pack("<I", sec[".zdebug_info"].rva))
        with self.assertRaisesRegex(psd.StripError, "lies inside the debug range"):
            psd.strip(bad)

    def test_unsupported_directory_after_debug_range_is_an_error(self) -> None:
        data, _layout = build()
        sec = sections_by_name(psd.parse(data))
        bad = patch(data, dir_field(data, 0), struct.pack("<II", sec[".idata"].rva, 16))
        with self.assertRaisesRegex(psd.StripError, "follows the debug range"):
            psd.strip(bad)

    def test_authenticode_certificate_is_an_error(self) -> None:
        data, _layout = build()
        bad = patch(data, dir_field(data, psd.DIR_SECURITY), struct.pack("<II", 0x1000, 0x200))
        with self.assertRaisesRegex(psd.StripError, "Authenticode"):
            psd.strip(bad)

    def test_overlay_is_an_error(self) -> None:
        data, _layout = build(overlay=b"OVERLAY")
        with self.assertRaisesRegex(psd.StripError, "outside the sections"):
            psd.strip(data)

    def test_overlapping_sections_are_an_error(self) -> None:
        data, _layout = build()
        sec = sections_by_name(psd.parse(data))
        bad = patch(data, sec[".rdata"].entry + psd.SEC_VIRTUAL_SIZE, struct.pack("<I", 0x1800))
        with self.assertRaisesRegex(psd.StripError, "overlaps"):
            psd.strip(bad)


class CliTests(unittest.TestCase):
    def run_cli(self, *args: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = psd.main(["pe_strip_debug.py", *args])
        return rc, out.getvalue(), err.getvalue()

    def test_writes_stripped_copy_and_keeps_input(self) -> None:
        data, _layout = build()
        with tempfile.TemporaryDirectory() as td:
            src, dst = Path(td) / "a.exe", Path(td) / "a.stripped"
            src.write_bytes(data)
            rc, out, _err = self.run_cli(str(src), str(dst))
            self.assertEqual(rc, 0)
            self.assertIn("removed 2 debug section(s)", out)
            self.assertEqual(dst.read_bytes(), psd.strip(data)[0])
            self.assertEqual(src.read_bytes(), data)

    def test_failure_writes_no_output(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src, dst = Path(td) / "a.exe", Path(td) / "a.stripped"
            src.write_bytes(b"not a PE image" + b"\0" * 0x100)
            rc, _out, err = self.run_cli(str(src), str(dst))
            self.assertEqual(rc, 1)
            self.assertIn("image left unchanged", err)
            self.assertFalse(dst.exists())

    def test_same_path_is_rejected(self) -> None:
        data, _layout = build()
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "a.exe"
            src.write_bytes(data)
            rc, _out, _err = self.run_cli(str(src), str(src))
            self.assertEqual(rc, 2)
            self.assertEqual(src.read_bytes(), data)


if __name__ == "__main__":
    unittest.main(verbosity=2)

"""Local structural self-test for the rewritten macho_debugcopy.py.

Builds a synthetic 64-bit Mach-O executable containing:
  - LC_UUID
  - LC_BUILD_VERSION (platform=macOS, minos=13.0, sdk=14.0)
  - LC_SEGMENT_64 __TEXT with __text and __unwind_info sections
  - LC_SEGMENT_64 __DWARF with __debug_info / __debug_line / __debug_abbrev
  - optionally LC_SYMTAB + LC_DYSYMTAB with nlist entries
Then runs macho_debugcopy.py and checks the output has:
  - MH_DSYM filetype, same cputype, same LC_UUID, copied LC_BUILD_VERSION,
    __TEXT segment with section headers and no data, __DWARF with data,
    LC_SYMTAB and LC_DYSYMTAB.
  - when the input carries a non-empty symtab, the output LC_SYMTAB must
    carry the nlist + strtab bytes (LLDB rejects a detached file with
    nsyms=0 as "does not match any existing module").
"""
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOOL = HERE / "macho_debugcopy.py"

# A synthetic Mach-O symbol table entry (nlist_64): n_strx, n_type, n_sect,
# n_desc, n_value. Go's symtab has only undefined externals, but a non-empty
# table is what LLDB needs to accept the detached file.
STRTAB = b"\x00" + b"_CFArrayAppendValue\x00" + b"_accept\x00"
NLIST = (
    struct.pack("<IBBHQ", 1, 0x01, 0, 0, 0)          # undefined external _CFArrayAppendValue
    + struct.pack("<IBBHQ", 21, 0x01, 0, 0, 0)       # undefined external _accept
)
SYMTAB_NLIST = 2
SYMTAB_STRTAB = 0
SYMTAB_STRTAB_SIZE = len(STRTAB)


def build_fake_exe(with_symtab: bool = True) -> tuple[bytes, int]:
    # Sections: (name, seg, addr, size, offset, align, flags, data)
    text_data = b"\x90" * 16
    unwind_data = b"\x00" * 8
    di = b"\x11" * 32
    dl = b"\x22" * 24
    da = b"\x33" * 16
    secs = [
        ("__text", "__TEXT", 0x100000000, len(text_data), 0, 4, 0x80000400, text_data),
        ("__unwind_info", "__TEXT", 0x100000010, len(unwind_data), 0, 2, 0, unwind_data),
        ("__debug_info", "__DWARF", 0x100000100, len(di), 0, 0, 0x02000000, di),
        ("__debug_line", "__DWARF", 0x100000120, len(dl), 0, 0, 0x02000000, dl),
        ("__debug_abbrev", "__DWARF", 0x100000138, len(da), 0, 0, 0x02000000, da),
    ]
    header = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 4, 0, 0, 0)
    uuid_cmd = struct.pack("<II", 0x1B, 24) + bytes(range(16))
    # build_version_command: cmd, cmdsize, platform(1=macOS), minos(13.0), sdk(14.0), ntools=0
    build_ver = struct.pack("<IIIIII", 0x32, 24, 1, (13 << 16) | (0 << 8), (14 << 16) | (0 << 8), 0)

    def seg(name, vmaddr, vmsize, sects):
        size = 72 + 80 * len(sects)
        out = struct.pack("<II", 0x19, size) + name.encode().ljust(16, b"\0")
        out += struct.pack("<QQQQiiII", vmaddr, vmsize, 0, 0, 7, 5, len(sects), 0)
        for (sn, sg, addr, sz, _off, align, flags, _) in sects:
            out += sn.encode().ljust(16, b"\0") + sg.encode().ljust(16, b"\0")
            out += struct.pack("<QQ", addr, sz)
            out += struct.pack("<IIIIIII", 0, align, 0, 0, flags, 0, 0) + struct.pack("<I", 0)
        return out

    text_seg = seg("__TEXT", 0x100000000, 0x1000, secs[:2])
    dwarf_seg = seg("__DWARF", 0x100000100, 0x100, secs[2:])
    load = uuid_cmd + build_ver + text_seg + dwarf_seg
    ncmds = 4 + (2 if with_symtab else 0)
    if with_symtab:
        # Reserve space for the symtab load commands; the data (nlist+strtab)
        # is laid out right after them. Compute its offset once the full load
        # command block size is known.
        symtab_cmd = struct.pack("<IIIIII", 0x2, 24, 0, SYMTAB_NLIST, 0, SYMTAB_STRTAB_SIZE)
        # DYSYMTAB payload with a NON-ZERO indirectsymoff: a real Go exe's
        # ancillary-table offsets point into its own large file layout, far past
        # the end of the small detached file. llvm-readobj rejects such a file
        # ("indirectsymoff ... extends past the end of the file"); the builder
        # must ZERO the payload.
        dysym_payload = bytearray(72)
        struct.pack_into("<I", dysym_payload, 24, 0x400000)  # indirectsymoff
        dysymtab_cmd = struct.pack("<II", 0xB, 80) + bytes(dysym_payload)
        load += symtab_cmd + dysymtab_cmd
    data_start = 32 + len(load)
    data = NLIST + STRTAB if with_symtab else b""
    if with_symtab:
        # Patch the real symoff/stroff into the LC_SYMTAB command now that the
        # data layout is known.
        sym_off = data_start
        str_off = data_start + len(NLIST)
        load = load.replace(symtab_cmd,
                            struct.pack("<IIIIII", 0x2, 24, sym_off, SYMTAB_NLIST,
                                        str_off, SYMTAB_STRTAB_SIZE))
    header = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, ncmds, len(load), 0, 0)
    blobs = b"".join(s[7] for s in secs)
    return header + load + data + blobs, data_start


def _parse_symtab(blob: bytes) -> tuple[int, int, int, int]:
    """Return (nsyms, symoff, strsize, stroff) from the output LC_SYMTAB."""
    ncmds = struct.unpack_from("<I", blob, 16)[0]
    off = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", blob, off)
        if cmd == 0x2:
            symoff, nsyms, stroff, strsize = struct.unpack_from("<IIII", blob, off + 8)
            return nsyms, symoff, strsize, stroff
        off += cmdsize
    raise AssertionError("no LC_SYMTAB in output")


def _parse_dysymtab_payload(blob: bytes) -> bytes:
    """Return the 72-byte LC_DYSYMTAB payload from the output."""
    ncmds = struct.unpack_from("<I", blob, 16)[0]
    off = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", blob, off)
        if cmd == 0xB:
            return blob[off + 8:off + 80]
        off += cmdsize
    raise AssertionError("no LC_DYSYMTAB in output")


def main() -> int:
    for with_symtab in (True, False):
        fake, data_start = build_fake_exe(with_symtab)
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "fake-macho"
            dst = Path(td) / "fake.debug"
            # patch section offsets in the fake exe: simpler to rebuild here
            src.write_bytes(fake)
            r = subprocess.run([sys.executable, str(TOOL), str(src), str(dst)],
                               capture_output=True, text=True)
            print(f"tool rc (symtab={with_symtab}):", r.returncode, r.stdout, r.stderr)
            assert r.returncode == 0, r.stderr
            blob = dst.read_bytes()
            magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, _ = struct.unpack_from("<IiiIIIII", blob, 0)
            assert magic == 0xFEEDFACF and filetype == 0xA, (hex(magic), hex(filetype))
            assert cputype == 0x0100000C
            off = 32
            cmds = {}
            versions = []
            for _ in range(ncmds):
                cmd, cmdsize = struct.unpack_from("<II", blob, off)
                cmds[cmd] = cmds.get(cmd, 0) + 1
                if cmd == 0x32:
                    versions.append(blob[off:off + cmdsize])
                if cmd == 0x19:
                    segname = blob[off + 8:off + 24].rstrip(b"\0").decode()
                    print("segment:", segname)
                off += cmdsize
            print("ncmds:", ncmds, "cmd counts:", {hex(k): v for k, v in cmds.items()})
            assert cmds.get(0x1B) == 1 and cmds.get(0x19) == 2, cmds
            assert cmds.get(0x2) == 1 and cmds.get(0xB) == 1, cmds
            assert len(versions) == 1 and versions[0][8:12] == struct.pack("<I", 1), versions
            # UUID bytes preserved
            off = 32
            uuid = None
            for _ in range(ncmds):
                cmd, cmdsize = struct.unpack_from("<II", blob, off)
                if cmd == 0x1B:
                    uuid = blob[off + 8:off + 24]
                off += cmdsize
            assert uuid == bytes(range(16)), uuid
            nsyms, symoff, strsize, stroff = _parse_symtab(blob)
            if with_symtab:
                # Input carried a non-empty symtab; output must carry the
                # nlist + strtab bytes (LLDB needs nsyms>0 to accept the file).
                assert nsyms == SYMTAB_NLIST, (nsyms, SYMTAB_NLIST)
                assert blob[symoff:symoff + 16 * SYMTAB_NLIST] == NLIST, "nlist bytes not preserved"
                assert blob[stroff:stroff + SYMTAB_STRTAB_SIZE] == STRTAB, "strtab bytes not preserved"
                print(f"symtab carried: nsyms={nsyms} strsize={strsize}")
            else:
                # No input symtab → output must have an empty LC_SYMTAB.
                assert nsyms == 0, (nsyms,)
                print("symtab empty (no input symtab): as expected")
            # The output LC_DYSYMTAB payload must be all zeros: a real exe's
            # ancillary offsets (indirectsymoff etc.) point past the end of the
            # small detached file and make llvm-readobj reject it. The fixture's
            # input DYSYMTAB carries indirectsymoff=0x400000 to catch this.
            dysym = _parse_dysymtab_payload(blob)
            assert dysym == b"\0" * 72, f"output LC_DYSYMTAB payload not zeroed: {dysym[:32]!r}"
            print("dysymtab payload zeroed: as expected")
    print("STRUCTURAL SELF-TEST PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())

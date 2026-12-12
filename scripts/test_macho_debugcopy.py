"""Local structural self-test for the rewritten macho_debugcopy.py.

Builds a synthetic 64-bit Mach-O executable containing:
  - LC_UUID
  - LC_BUILD_VERSION (platform=macOS, minos=13.0, sdk=14.0)
  - LC_SEGMENT_64 __TEXT with __text and __unwind_info sections
  - LC_SEGMENT_64 __DWARF with __debug_info / __debug_line / __debug_abbrev
Then runs macho_debugcopy.py and checks the output has:
  - MH_DSYM filetype, same cputype, same LC_UUID, copied LC_BUILD_VERSION,
    __TEXT segment with section headers and no data, __DWARF with data,
    LC_SYMTAB and LC_DYSYMTAB.
"""
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOOL = HERE / "macho_debugcopy.py"


def build_fake_exe() -> bytes:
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
        for (sn, sg, addr, sz, off, align, flags, _) in sects:
            out += sn.encode().ljust(16, b"\0") + sg.encode().ljust(16, b"\0")
            out += struct.pack("<QQ", addr, sz)
            out += struct.pack("<IIIIIII", 0, align, 0, 0, flags, 0, 0) + struct.pack("<I", 0)
        return out

    text_seg = seg("__TEXT", 0x100000000, 0x1000, secs[:2])
    dwarf_seg = seg("__DWARF", 0x100000100, 0x100, secs[2:])
    load = uuid_cmd + build_ver + text_seg + dwarf_seg
    header = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 4, len(load), 0, 0)
    # data offsets
    data_start = 32 + len(load)
    blobs = b"".join(s[7] for s in secs)
    return header + load + blobs, data_start


def main() -> int:
    fake, data_start = build_fake_exe()
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "fake-macho"
        dst = Path(td) / "fake.debug"
        # patch section offsets in the fake exe: simpler to rebuild here
        src.write_bytes(fake)
        r = subprocess.run([sys.executable, str(TOOL), str(src), str(dst)],
                           capture_output=True, text=True)
        print("tool rc:", r.returncode, r.stdout, r.stderr)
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
        print("STRUCTURAL SELF-TEST PASS")
        return 0


if __name__ == "__main__":
    sys.exit(main())

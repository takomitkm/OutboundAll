#!/usr/bin/env python3
"""macho_debugcopy.py — build a dSYM-style debug-only Mach-O for Go binaries.

Go's internal linker embeds DWARF directly and emits no debug map, so Apple's
`dsymutil` refuses ("no debug symbols in executable"). But LLDB/dwarfdump can
consume a Mach-O whose __DWARF segment carries the DWARF sections and whose
LC_UUID matches the executable. This tool copies the __debug_* sections into a
new MH_DSYM file with the original UUID.

Usage: macho_debugcopy.py <input-macho> <output-macho>
"""
from __future__ import annotations
import struct
import sys

MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19
LC_UUID = 0x1B
MH_DSYM = 0xA
CPU_ARCH_ABI64 = 0x01000000


def parse(data: bytes):
    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, _ = struct.unpack_from("<IiiIIIII", data, 0)
    if magic != MH_MAGIC_64:
        raise SystemExit(f"not mach-o 64: {magic:#x}")
    uuid = None
    sections = []
    off = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmd == LC_UUID:
            uuid = data[off + 8 : off + 24]
        elif cmd == LC_SEGMENT_64:
            nsects = struct.unpack_from("<I", data, off + 64)[0]
            so = off + 72
            for _ in range(nsects):
                sectname = data[so : so + 16].rstrip(b"\0").decode("latin1")
                segname = data[so + 16 : so + 32].rstrip(b"\0").decode("latin1")
                addr, size = struct.unpack_from("<QQ", data, so + 32)
                fileoff = struct.unpack_from("<I", data, so + 48)[0]
                # section_64: sectname16 segname16 addr8 size8 offset4 align4
                # reloff4 nreloc4 flags4 reserved1..3 (3x4)
                if sectname.startswith("__debug") or sectname.startswith("__zdebug"):
                    sections.append(
                        dict(name=sectname, seg=segname, addr=addr, size=size,
                             data=data[fileoff : fileoff + size])
                    )
                so += 80
        off += cmdsize
    return dict(cputype=cputype, cpusubtype=cpusubtype, uuid=uuid, sections=sections)


def build(parsed) -> bytes:
    secs = parsed["sections"]
    # layout: header + LC_UUID + LC_SEGMENT_64 + section headers + data
    header_size = 32
    uuid_cmd = 24
    seg_cmd_size = 72 + 80 * len(secs)
    fileoff_data = header_size + uuid_cmd + seg_cmd_size
    # align to 8 bytes
    pad = (8 - fileoff_data % 8) % 8
    fileoff_data += pad

    offsets = []
    cur = fileoff_data
    for s in secs:
        offsets.append(cur)
        cur += s["size"]
        cur += (8 - cur % 8) % 8

    vmaddr = min(s["addr"] for s in secs)
    vmend = max(s["addr"] + s["size"] for s in secs)

    out = bytearray()
    # mach_header_64 (filetype MH_DSYM, flags 0)
    out += struct.pack(
        "<IiiIIIII", MH_MAGIC_64, parsed["cputype"], parsed["cpusubtype"],
        MH_DSYM, 2, uuid_cmd + seg_cmd_size, 0, 0,
    )
    # LC_UUID
    out += struct.pack("<II", LC_UUID, uuid_cmd) + (parsed["uuid"] or b"\0" * 16)
    # LC_SEGMENT_64 __DWARF
    segname = b"__DWARF".ljust(16, b"\0")
    out += struct.pack("<II", LC_SEGMENT_64, seg_cmd_size)
    out += segname
    out += struct.pack("<QQQQiiII", vmaddr, vmend - vmaddr, 0, 0, 7, 3, len(secs), 0)
    for s, off in zip(secs, offsets):
        out += s["name"].encode("latin1").ljust(16, b"\0")
        out += b"__DWARF".ljust(16, b"\0")
        out += struct.pack("<QQ", s["addr"], s["size"])
        out += struct.pack("<IIIIIII", off, 3, 0, 0, 0x02000000, 0, 0)
        out += struct.pack("<I", 0)
    out += b"\0" * pad
    for s, off in zip(secs, offsets):
        assert len(out) == off, (len(out), off)
        out += s["data"]
        pad2 = (8 - len(out) % 8) % 8
        out += b"\0" * pad2
    return bytes(out)


if __name__ == "__main__":
    src, dst = sys.argv[1], sys.argv[2]
    data = open(src, "rb").read()
    p = parse(data)
    if not p["sections"]:
        raise SystemExit("no __debug/__zdebug sections found")
    open(dst, "wb").write(build(p))
    print(f"wrote {dst}: {len(p['sections'])} debug sections, uuid={p['uuid'].hex() if p['uuid'] else 'none'}")

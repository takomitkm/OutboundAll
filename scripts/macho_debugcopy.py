#!/usr/bin/env python3
"""macho_debugcopy.py — build a dSYM-style debug-only Mach-O for Go binaries.

Go's internal linker embeds DWARF directly and emits no debug map, so Apple's
`dsymutil` cannot regenerate symbols: it exits 0 but prints
"warning: no debug symbols in executable" and writes an empty ~8 KB dSYM.
LLDB can, however, consume a debug-only Mach-O (`MH_DSYM`) whose `__DWARF`
segment carries the DWARF sections and whose `LC_UUID` matches the executable.

The generated file mirrors the structure of an Apple dSYM produced by
dsymutil closely enough for LLDB:

  * `LC_UUID` copied from the executable;
  * the executable's `LC_BUILD_VERSION` / `LC_VERSION_MIN_*` (so the OS triple
    matches the target);
  * an `__TEXT` segment with the executable's section headers (no data);
  * an `__DWARF` segment with the real `__debug_*` section data;
  * `LC_SYMTAB` / `LC_DYSYMTAB` commands. The symbol table is carried over
    from the executable (nlist + string table) because LLDB rejects a detached
    Mach-O with an empty symtab (`nsyms=0`) as "does not match any existing
    module" even when the UUID matches.

Usage: macho_debugcopy.py <input-macho> <output-macho>
"""
from __future__ import annotations

import struct
import sys

MH_MAGIC_64 = 0xFEEDFACF
MH_MAGIC = 0xFEEDFACE
LC_SEGMENT_64 = 0x19
LC_UUID = 0x1B
LC_SYMTAB = 0x2
LC_DYSYMTAB = 0xB
LC_BUILD_VERSION = 0x32
LC_VERSION_MIN_MACOSX = 0x24
LC_VERSION_MIN_IPHONEOS = 0x25
LC_VERSION_MIN_TVOS = 0x2F
LC_VERSION_MIN_WATCHOS = 0x30
MH_DSYM = 0xA
NLIST_64_SIZE = 16
VERSION_COMMANDS = {
    LC_BUILD_VERSION,
    LC_VERSION_MIN_MACOSX,
    LC_VERSION_MIN_IPHONEOS,
    LC_VERSION_MIN_TVOS,
    LC_VERSION_MIN_WATCHOS,
}


class Section:
    __slots__ = ("name", "seg", "addr", "size", "align", "flags", "data", "offset")

    def __init__(self, name, seg, addr, size, align, flags, data=b"", offset=0):
        self.name, self.seg, self.addr, self.size = name, seg, addr, size
        self.align, self.flags, self.data, self.offset = align, flags, data, offset


def parse(data: bytes) -> dict:
    if len(data) < 32:
        raise SystemExit("file too short")
    magic = struct.unpack_from("<I", data, 0)[0]
    if magic == MH_MAGIC_64:
        hdr = struct.unpack_from("<IiiIIIII", data, 0)
        ncmds = hdr[4]
        header_size = 32
    elif magic == MH_MAGIC:
        hdr = struct.unpack_from("<IiiIIII", data, 0)
        ncmds = hdr[4]
        header_size = 28
    else:
        raise SystemExit(f"not mach-o: {magic:#x}")

    info = {
        "magic": magic,
        "cputype": hdr[1],
        "cpusubtype": hdr[2],
        "filetype": hdr[3],
        "flags": hdr[6],
        "uuid": None,
        "version_cmds": [],
        "text_seg": None,
        "debug_sections": [],
        "symtab": None,
    }
    off = header_size
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmdsize == 0:
            break
        if cmd == LC_UUID:
            info["uuid"] = data[off + 8:off + 24]
        elif cmd == LC_SYMTAB:
            symoff, nsyms, stroff, strsize = struct.unpack_from("<IIII", data, off + 8)
            info["symtab"] = {"symoff": symoff, "nsyms": nsyms,
                              "stroff": stroff, "strsize": strsize}
        elif cmd in VERSION_COMMANDS:
            info["version_cmds"].append(data[off:off + cmdsize])
        elif cmd == LC_SEGMENT_64:
            nsects = struct.unpack_from("<I", data, off + 64)[0]
            segname = data[off + 8:off + 24].rstrip(b"\0").decode("latin1")
            vmaddr, vmsize = struct.unpack_from("<QQ", data, off + 24)
            maxprot, initprot = struct.unpack_from("<ii", data, off + 40)
            segflags = struct.unpack_from("<I", data, off + 56)[0]
            if segname == "__TEXT":
                info["text_seg"] = dict(
                    name=segname, vmaddr=vmaddr, vmsize=vmsize,
                    maxprot=maxprot, initprot=initprot, flags=segflags, sections=[],
                )
            so = off + 72
            for _ in range(nsects):
                sectname = data[so:so + 16].rstrip(b"\0").decode("latin1")
                ssegname = data[so + 16:so + 32].rstrip(b"\0").decode("latin1")
                addr, size = struct.unpack_from("<QQ", data, so + 32)
                fileoff = struct.unpack_from("<I", data, so + 48)[0]
                align = struct.unpack_from("<I", data, so + 52)[0]
                sflags = struct.unpack_from("<I", data, so + 64)[0]
                if sectname.startswith("__debug") or sectname.startswith("__zdebug"):
                    info["debug_sections"].append(Section(
                        sectname, ssegname, addr, size, align, sflags,
                        data[fileoff:fileoff + size],
                    ))
                elif segname == "__TEXT" and info["text_seg"] is not None:
                    info["text_seg"]["sections"].append(Section(
                        sectname, ssegname, addr, size, align, sflags,
                    ))
                so += 80
        off += cmdsize
    return info


def _seg_cmd(seg: dict, sections: list[Section], fileoff: int, filesize: int) -> bytes:
    size = 72 + 80 * len(sections)
    out = bytearray()
    out += struct.pack("<II", LC_SEGMENT_64, size)
    out += seg["name"].encode("latin1").ljust(16, b"\0")
    out += struct.pack("<QQQQiiII", seg["vmaddr"], seg["vmsize"], fileoff, filesize,
                       seg["maxprot"], seg["initprot"], len(sections), seg["flags"])
    for s in sections:
        out += s.name.encode("latin1").ljust(16, b"\0")
        out += b"__DWARF".ljust(16, b"\0") if seg["name"] == "__DWARF" else s.seg.encode("latin1").ljust(16, b"\0")
        out += struct.pack("<QQ", s.addr, s.size)
        out += struct.pack("<IIIIIII", s.offset, s.align, 0, 0, s.flags, 0, 0)
        out += struct.pack("<I", 0)
    return bytes(out)


def build(parsed) -> bytes:
    dbg_secs = parsed["debug_sections"]
    if not dbg_secs:
        raise SystemExit("no __debug/__zdebug sections found")

    # Carry the executable's symbol table so LLDB's `target symbols add` can
    # associate the detached file with the module. A Mach-O with an empty
    # LC_SYMTAB (nsyms=0) is rejected by LLDB with "does not match any existing
    # module" even when LC_UUID matches, because ObjectFileMachO needs the
    # nlist records to build a valid section/symbol association. Go's symtab
    # has no defined function symbols (only undefined dylib imports), so this
    # does not enable Go function-name lookup; it only makes the file loadable.
    sym = parsed.get("symtab")
    nlist = b""
    symtab = None
    if sym and sym["nsyms"] > 0 and sym["strsize"] > 0:
        nlist = (parsed["_raw"][sym["symoff"]:sym["symoff"] + NLIST_64_SIZE * sym["nsyms"]]
                 + parsed["_raw"][sym["stroff"]:sym["stroff"] + sym["strsize"]])
        symtab = (sym["nsyms"], sym["strsize"])
    nlist_size = len(nlist)
    nlist_size += (8 - nlist_size % 8) % 8

    # Layout: header + load commands + nlist/strtab + debug section data.
    header_size = 32
    uuid_cmd = 24
    text_seg = parsed["text_seg"]
    text_cmd_size = 72 + 80 * len(text_seg["sections"]) if text_seg else 0
    dwarf_cmd_size = 72 + 80 * len(dbg_secs)
    symtab_cmd = 24
    dysymtab_cmd = 80
    version_size = sum(len(v) for v in parsed["version_cmds"])
    load_size = uuid_cmd + text_cmd_size + dwarf_cmd_size + symtab_cmd + dysymtab_cmd + version_size
    data_start = header_size + load_size
    data_start += (8 - data_start % 8) % 8

    # nlist + strtab sit right after the load commands (matching a real dSYM's
    # __LINKEDIT layout), aligned to 8.
    sym_start = data_start
    cur = sym_start + nlist_size
    for s in dbg_secs:
        align_bytes = 1 << s.align if s.align < 31 else 8
        cur += (align_bytes - cur % align_bytes) % align_bytes
        s.offset = cur
        cur += s.size
    data_end = cur

    vmaddr = min(s.addr for s in dbg_secs)
    vmend = max(s.addr + s.size for s in dbg_secs)

    out = bytearray()
    # LC_UUID + LC_SEGMENT_64(__TEXT) + LC_SEGMENT_64(__DWARF) + LC_SYMTAB
    # + LC_DYSYMTAB + any copied LC_BUILD_VERSION/LC_VERSION_MIN_* commands.
    ncmds = 4 + (1 if text_seg else 0) + len(parsed["version_cmds"])
    out += struct.pack("<IiiIIIII", MH_MAGIC_64, parsed["cputype"], parsed["cpusubtype"],
                       MH_DSYM, ncmds, load_size, 0, 0)
    out += struct.pack("<II", LC_UUID, uuid_cmd) + (parsed["uuid"] or b"\0" * 16)
    for v in parsed["version_cmds"]:
        out += v
    if text_seg:
        out += _seg_cmd(text_seg, text_seg["sections"], 0, 0)
    out += _seg_cmd(dict(name="__DWARF", vmaddr=vmaddr, vmsize=vmend - vmaddr,
                         maxprot=7, initprot=3, flags=0),
                    dbg_secs, sym_start + nlist_size, data_end - (sym_start + nlist_size))
    if symtab:
        nsyms, strsize = symtab
        out += struct.pack("<IIIIII", LC_SYMTAB, symtab_cmd, sym_start, nsyms,
                           sym_start + NLIST_64_SIZE * nsyms, strsize)
    else:
        out += struct.pack("<IIIIII", LC_SYMTAB, symtab_cmd, 0, 0, 0, 0)
    # LC_DYSYMTAB with a ZERO payload. The executable's ancillary-table offsets
    # (indirectsymoff, extrefsymoff, modtaboff, ...) are relative to the
    # executable's file layout and point past the end of the much smaller
    # detached file, which makes llvm-readobj and llvm-dwarfdump reject it as
    # "truncated or malformed object". LLDB ignores these fields, but the static
    # validator does not. A detached debug file has no indirect/external/
    # relocation tables, so zeros are the correct payload.
    out += struct.pack("<IIIIIIIIIIIIIIIIIIII", LC_DYSYMTAB, dysymtab_cmd,
                       0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    out += b"\0" * (data_start - len(out))
    out += nlist
    out += b"\0" * (sym_start + nlist_size - len(out))
    for s in dbg_secs:
        assert len(out) == s.offset, (len(out), s.offset)
        out += s.data
    return bytes(out)


if __name__ == "__main__":
    src, dst = sys.argv[1], sys.argv[2]
    with open(src, "rb") as f:
        raw = f.read()
    p = parse(raw)
    p["_raw"] = raw
    blob = build(p)
    with open(dst, "wb") as f:
        f.write(blob)
    print(f"wrote {dst}: {len(p['debug_sections'])} debug sections, "
          f"uuid={p['uuid'].hex() if p['uuid'] else 'none'}, "
          f"symtab={'yes' if p.get('symtab') and p['symtab']['nsyms'] > 0 else 'empty'}")

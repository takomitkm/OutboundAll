"""macos_variant_probe.py — TEMPORARY: derive detached-file format variants.

Takes a detached Mach-O debug file written by macho_debugcopy.py (MH_DSYM,
segment __DWARF) and writes a variant for the LLDB attach experiment:

  --filetype N    replace MH_DSYM with Mach-O filetype N (2 = MH_EXECUTE ...)
  --segname NAME  rename the DWARF segment (and its sections' segname)
  --drop-text     remove the headers-only __TEXT segment
  --symtab        carry the executable's nlist symbol table (needs <exe>)

Usage: macos_variant_probe.py <in.debug> <out.debug> [options] [--exe <exe>]
"""
import os
import struct
import sys

LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x2
LC_DYSYMTAB = 0xB
MH_MAGIC_64 = 0xFEEDFACF
NLIST_64_SIZE = 16


def load_commands(data: bytes) -> list[tuple[int, int, int]]:
    """(file offset, cmd, cmdsize) for every load command."""
    ncmds, = struct.unpack_from("<I", data, 16)
    out, off = [], 32
    for _ in range(ncmds):
        cmd, size = struct.unpack_from("<II", data, off)
        out.append((off, cmd, size))
        off += size
    return out


def symbol_table(exe: bytes) -> tuple[tuple[int, int, int, int], bytes]:
    """LC_SYMTAB fields and the raw LC_DYSYMTAB payload of the executable."""
    sym: tuple[int, int, int, int] | None = None
    dysym = b"\0" * 72
    for off, cmd, _size in load_commands(exe):
        if cmd == LC_SYMTAB:
            sym = struct.unpack_from("<IIII", exe, off + 8)
        elif cmd == LC_DYSYMTAB:
            dysym = exe[off + 8:off + 80]
    if sym is None:
        raise SystemExit("executable has no LC_SYMTAB")
    return sym, dysym


def variant(data: bytes, exe: bytes | None = None, *, filetype: int | None = None,
            segname: str | None = None, drop_text: bool = False,
            with_symtab: bool = False) -> bytes:
    magic, = struct.unpack_from("<I", data, 0)
    ncmds, sizeofcmds = struct.unpack_from("<II", data, 16)
    if magic != MH_MAGIC_64:
        raise SystemExit("not a 64-bit little-endian Mach-O")
    data_start = 32 + sizeofcmds
    data_start += -data_start % 8

    cmds = [bytearray(data[off:off + size]) for off, _cmd, size in load_commands(data)]
    dropped = 0
    for c in cmds:
        if (drop_text and struct.unpack_from("<I", c, 0)[0] == LC_SEGMENT_64
                and bytes(c[8:24]).rstrip(b"\0") == b"__TEXT"):
            dropped += len(c)
            c.clear()
    sizeofcmds -= dropped
    new_start = 32 + sizeofcmds
    new_start += -new_start % 8

    nsyms = strsize = 0
    nlist = b""
    dysym = b"\0" * 72
    if with_symtab:
        if exe is None:
            raise SystemExit("--symtab needs --exe")
        (symoff, nsyms, stroff, strsize), dysym = symbol_table(exe)
        nlist = exe[symoff:symoff + NLIST_64_SIZE * nsyms] + exe[stroff:stroff + strsize]
    linkedit = len(nlist)
    linkedit += -linkedit % 8
    # Debug data moves down for a dropped command and up past the symbol table.
    shift = new_start + linkedit - data_start

    for c in cmds:
        if not c:
            continue
        cmd = struct.unpack_from("<I", c, 0)[0]
        if cmd == LC_SYMTAB:
            if nlist:
                struct.pack_into("<IIII", c, 8, new_start, nsyms,
                                 new_start + NLIST_64_SIZE * nsyms, strsize)
            continue
        if cmd == LC_DYSYMTAB:
            if nlist:
                c[8:80] = dysym
            continue
        if cmd != LC_SEGMENT_64 or bytes(c[8:24]).rstrip(b"\0") != b"__DWARF":
            continue
        nsects = struct.unpack_from("<I", c, 64)[0]
        if segname:
            new = segname.encode("latin1").ljust(16, b"\0")
            c[8:24] = new
            for i in range(nsects):
                c[72 + 80 * i + 16:72 + 80 * i + 32] = new
        if shift:
            struct.pack_into("<Q", c, 40, struct.unpack_from("<Q", c, 40)[0] + shift)
            for i in range(nsects):
                o = 72 + 80 * i + 48
                struct.pack_into("<I", c, o, struct.unpack_from("<I", c, o)[0] + shift)
    kept = [c for c in cmds if c]
    hdr = bytearray(data[:32])
    struct.pack_into("<II", hdr, 16, len(kept), sizeofcmds)
    if filetype is not None:
        struct.pack_into("<I", hdr, 12, filetype)
    pad = b"\0" * (new_start + linkedit - 32 - sizeofcmds - len(nlist))
    return bytes(hdr) + b"".join(kept) + nlist + pad + data[data_start:]


def main(argv: list) -> int:
    if len(argv) < 3:
        print(__doc__)
        return 2
    src, dst = argv[1], argv[2]
    opts: dict = {}
    flags: set = set()
    i = 3
    while i < len(argv):
        if argv[i] in ("--drop-text", "--symtab"):
            flags.add(argv[i].lstrip("-").replace("-", "_"))
            i += 1
            continue
        if i + 1 >= len(argv):
            raise SystemExit(f"option {argv[i]} needs a value")
        opts[argv[i].lstrip("-").replace("-", "_")] = argv[i + 1]
        i += 2
    exe = None
    if "exe" in opts:
        with open(opts["exe"], "rb") as f:
            exe = f.read()
    with open(src, "rb") as f:
        data = f.read()
    out = variant(
        data, exe,
        filetype=int(opts["filetype"], 0) if "filetype" in opts else None,
        segname=opts.get("segname"),
        drop_text="drop_text" in flags,
        with_symtab="symtab" in flags,
    )
    os.makedirs(os.path.dirname(dst) or ".", exist_ok=True)
    with open(dst, "wb") as f:
        f.write(out)
    print(f"wrote {dst}: filetype={opts.get('filetype', 'dsym')} "
          f"segname={opts.get('segname', '__DWARF')} drop_text={'drop_text' in flags} "
          f"symtab={'symtab' in flags} size={len(out)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

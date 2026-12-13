"""macos_variant_probe.py — TEMPORARY: derive detached-file format variants.

Takes a detached Mach-O debug file written by macho_debugcopy.py (MH_DSYM,
segment __DWARF) and writes a variant for the LLDB attach experiment:

  --filetype N    replace MH_DSYM with Mach-O filetype N (6 = MH_DYLIB ...)
  --segname NAME  rename the DWARF segment (and its sections' segname)
  --drop-text     remove the headers-only __TEXT segment

Usage: macos_variant_probe.py <in.debug> <out.debug> [options]
"""
import os
import struct
import sys

LC_SEGMENT_64 = 0x19
MH_MAGIC_64 = 0xFEEDFACF


def variant(data: bytes, *, filetype: int | None = None, segname: str | None = None,
            drop_text: bool = False) -> bytes:
    magic, = struct.unpack_from("<I", data, 0)
    ncmds, sizeofcmds = struct.unpack_from("<II", data, 16)
    if magic != MH_MAGIC_64:
        raise SystemExit("not a 64-bit little-endian Mach-O")
    data_start = 32 + sizeofcmds
    data_start += -data_start % 8
    off, cmds = 32, []
    for _ in range(ncmds):
        cmd, size = struct.unpack_from("<II", data, off)
        cmds.append(bytearray(data[off:off + size]))
        off += size
    dropped = 0
    for c in cmds:
        if (drop_text and struct.unpack_from("<I", c, 0)[0] == LC_SEGMENT_64
                and bytes(c[8:24]).rstrip(b"\0") == b"__TEXT"):
            dropped += len(c)
            c.clear()
    sizeofcmds -= dropped
    new_start = 32 + sizeofcmds
    new_start += -new_start % 8
    delta = data_start - new_start
    for c in cmds:
        if not c or struct.unpack_from("<I", c, 0)[0] != LC_SEGMENT_64:
            continue
        if bytes(c[8:24]).rstrip(b"\0") != b"__DWARF":
            continue
        nsects = struct.unpack_from("<I", c, 64)[0]
        if segname:
            new = segname.encode("latin1").ljust(16, b"\0")
            c[8:24] = new
            for i in range(nsects):
                c[72 + 80 * i + 16:72 + 80 * i + 32] = new
        if delta:
            struct.pack_into("<Q", c, 40, struct.unpack_from("<Q", c, 40)[0] - delta)
            for i in range(nsects):
                o = 72 + 80 * i + 48
                struct.pack_into("<I", c, o, struct.unpack_from("<I", c, o)[0] - delta)
    kept = [c for c in cmds if c]
    hdr = bytearray(data[:32])
    struct.pack_into("<II", hdr, 16, len(kept), sizeofcmds)
    if filetype is not None:
        struct.pack_into("<I", hdr, 12, filetype)
    pad = b"\0" * (new_start - 32 - sizeofcmds)
    return bytes(hdr) + b"".join(kept) + pad + data[data_start:]


def main(argv: list) -> int:
    if len(argv) < 3:
        print(__doc__)
        return 2
    src, dst = argv[1], argv[2]
    opts: dict = {}
    flags: set = set()
    i = 3
    while i < len(argv):
        if argv[i] == "--drop-text":
            flags.add("drop_text")
            i += 1
            continue
        if i + 1 >= len(argv):
            raise SystemExit(f"option {argv[i]} needs a value")
        opts[argv[i].lstrip("-").replace("-", "_")] = argv[i + 1]
        i += 2
    with open(src, "rb") as f:
        data = f.read()
    out = variant(
        data,
        filetype=int(opts["filetype"], 0) if "filetype" in opts else None,
        segname=opts.get("segname"),
        drop_text="drop_text" in flags,
    )
    os.makedirs(os.path.dirname(dst) or ".", exist_ok=True)
    with open(dst, "wb") as f:
        f.write(out)
    print(f"wrote {dst}: filetype={opts.get('filetype', 'dsym')} "
          f"segname={opts.get('segname', '__DWARF')} "
          f"drop_text={'drop_text' in flags} size={len(out)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

"""pe_probe.py — TEMPORARY PE strip experiment helper (evidence only).

Pure stdlib. Subcommands:
  dump  <exe>                print optional header, data directories, sections
  strip <exe> <out> <mode>   remove debug sections on a COPY (mode: hole | compact)
  diff  <a> <b>              print header/section fields that differ

Modes:
  hole     drop the debug section headers and their raw data; later sections
           keep their RVAs (unmapped gap, identical memory layout)
  compact  additionally shift later sections down and patch the import,
           relocation and exception tables that contain RVAs
"""
import re
import struct
import subprocess
import sys

DEBUG_PREFIXES = (".debug_", ".zdebug_")
IMAGE_SCN_CNT_INITIALIZED_DATA = 0x40
DIRS = [
    "Export", "Import", "Resource", "Exception", "Security", "BaseReloc", "Debug",
    "Architecture", "GlobalPtr", "TLS", "LoadConfig", "BoundImport", "IAT",
    "DelayImport", "CLR", "Reserved",
]


def align_up(v: int, a: int) -> int:
    return (v + a - 1) // a * a


def cstr(data: bytes, off: int) -> str:
    end = data.index(b"\0", off)
    return data[off:end].decode("latin1")


def parse(data: bytes) -> dict:
    if data[:2] != b"MZ":
        raise ValueError("not an MZ image")
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\0\0":
        raise ValueError("bad PE signature")
    machine, nsects, _, symptr, nsyms, optsize, chars = struct.unpack_from("<HHIIIHH", data, pe + 4)
    opt = pe + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic != 0x20B:
        raise ValueError(f"unsupported optional header magic {magic:#x}")
    sect_align, file_align = struct.unpack_from("<II", data, opt + 32)
    size_image, size_headers = struct.unpack_from("<II", data, opt + 56)
    nrva = struct.unpack_from("<I", data, opt + 108)[0]
    table = opt + optsize
    strtab = symptr + nsyms * 18 if symptr and nsyms else 0
    secs = []
    for i in range(nsects):
        off = table + 40 * i
        name = bytes(data[off:off + 8]).rstrip(b"\0").decode("latin1")
        if name.startswith("/") and strtab:
            name = cstr(data, strtab + int(name[1:]))
        vsize, rva, rawsize, rawptr = struct.unpack_from("<IIII", data, off + 8)
        flags = struct.unpack_from("<I", data, off + 36)[0]
        secs.append(dict(idx=i, off=off, name=name, vsize=vsize, rva=rva, rawsize=rawsize,
                         rawptr=rawptr, flags=flags))
    return dict(pe=pe, coff=pe + 4, opt=opt, nsects=nsects, symptr=symptr, nsyms=nsyms,
                sect_align=sect_align, file_align=file_align, size_image=size_image,
                size_headers=size_headers, nrva=nrva, table=table, secs=secs, chars=chars,
                optsize=optsize)


def is_debug(name: str) -> bool:
    return name.startswith(DEBUG_PREFIXES)


def opt_fields() -> list:
    # (offset, fmt, name) inside IMAGE_OPTIONAL_HEADER64
    return [
        (0, "H", "Magic"), (2, "BB", "LinkerVersion"), (4, "I", "SizeOfCode"),
        (8, "I", "SizeOfInitializedData"), (12, "I", "SizeOfUninitializedData"),
        (16, "I", "AddressOfEntryPoint"), (20, "I", "BaseOfCode"), (24, "Q", "ImageBase"),
        (32, "I", "SectionAlignment"), (36, "I", "FileAlignment"),
        (40, "HHHH", "OSImageVersion"), (48, "HHI", "SubsystemVersion"),
        (56, "I", "SizeOfImage"), (60, "I", "SizeOfHeaders"), (64, "I", "CheckSum"),
        (68, "H", "Subsystem"), (70, "H", "DllCharacteristics"),
        (72, "QQQQ", "StackHeapSizes"),
        (104, "I", "LoaderFlags"), (108, "I", "NumberOfRvaAndSizes"),
    ]


def cmd_dump(path: str) -> int:
    with open(path, "rb") as f:
        d = f.read()
    i = parse(d)
    print(f"{path}: {len(d)} bytes, {i['nsects']} sections, machine="
          f"{struct.unpack_from('<H', d, i['coff'])[0]:#x}")
    for off, fmt, name in opt_fields():
        vals = struct.unpack_from("<" + fmt, d, i["opt"] + off)
        print(f"  {name:<24} {' '.join(f'{v:#x}' for v in vals)}")
    for n in range(min(i["nrva"], 16)):
        rva, size = struct.unpack_from("<II", d, i["opt"] + 112 + 8 * n)
        if rva or size:
            print(f"  dir {DIRS[n]:<13} rva={rva:#x} size={size:#x}")
    for s in i["secs"]:
        print(f"  [{s['idx']:2}] {s['name']:<16} rva={s['rva']:#09x} vsize={s['vsize']:#09x} "
              f"raw={s['rawptr']:#09x}+{s['rawsize']:#09x} flags={s['flags']:#010x}")
    return 0


def cmd_diff(a: str, b: str) -> int:
    with open(a, "rb") as f:
        da = f.read()
    with open(b, "rb") as f:
        db = f.read()
    ia, ib = parse(da), parse(db)
    print(f"diff {a} ({len(da)} B) vs {b} ({len(db)} B)")
    for off, fmt, name in opt_fields():
        va = struct.unpack_from("<" + fmt, da, ia["opt"] + off)
        vb = struct.unpack_from("<" + fmt, db, ib["opt"] + off)
        if va != vb:
            print(f"  {name}: {' '.join(f'{v:#x}' for v in va)} -> {' '.join(f'{v:#x}' for v in vb)}")
    for n in range(16):
        va = struct.unpack_from("<II", da, ia["opt"] + 112 + 8 * n)
        vb = struct.unpack_from("<II", db, ib["opt"] + 112 + 8 * n)
        if va != vb:
            print(f"  dir {DIRS[n]}: {va[0]:#x}+{va[1]:#x} -> {vb[0]:#x}+{vb[1]:#x}")
    for s in ia["secs"]:
        m = [x for x in ib["secs"] if x["name"] == s["name"]]
        if not m:
            print(f"  section {s['name']}: removed")
            continue
        t = m[0]
        for k in ("rva", "vsize", "rawptr", "rawsize", "flags"):
            if s[k] != t[k]:
                print(f"  section {s['name']}.{k}: {s[k]:#x} -> {t[k]:#x}")
    for t in ib["secs"]:
        if not [x for x in ia["secs"] if x["name"] == t["name"]]:
            print(f"  section {t['name']}: added")
    return 0


def strip(data: bytes, compact: bool) -> bytes:
    info = parse(data)
    sa, fa = info["sect_align"], info["file_align"]
    secs = info["secs"]
    rem = [s for s in secs if is_debug(s["name"])]
    if not rem:
        raise ValueError("no debug sections")
    idx = [s["idx"] for s in rem]
    if idx != list(range(idx[0], idx[-1] + 1)):
        raise ValueError("debug sections are not contiguous")
    rva_lo = rem[0]["rva"]
    rva_hi = rem[-1]["rva"] + align_up(rem[-1]["vsize"], sa)
    for s in secs[idx[-1] + 1:]:
        if s["rva"] < rva_hi:
            raise ValueError("later section overlaps the debug RVA range")
    kept = [s for s in secs if not is_debug(s["name"])]
    for s in kept:
        if s["rawsize"] and (s["rawptr"] % fa or s["rawsize"] % fa):
            raise ValueError(f"unaligned raw data in {s['name']}")
    with_raw = sorted((s for s in kept if s["rawsize"]), key=lambda s: s["rawptr"])
    for a, b in zip(with_raw, with_raw[1:]):
        if a["rawptr"] + a["rawsize"] > b["rawptr"]:
            raise ValueError("raw data overlap")
    size_headers = with_raw[0]["rawptr"]
    shift = (rva_hi - rva_lo) if compact else 0

    out = bytearray(data[:size_headers])
    struct.pack_into("<H", out, info["coff"] + 2, len(kept))
    for n, s in enumerate(kept):
        o = info["table"] + 40 * n
        out[o:o + 40] = data[s["off"]:s["off"] + 40]
        s["new_off"] = o
    for n in range(len(kept), len(secs)):
        o = info["table"] + 40 * n
        out[o:o + 40] = b"\0" * 40

    dirs_off = info["opt"] + 112
    dirs = {}
    for n in range(min(info["nrva"], 16)):
        o = dirs_off + 8 * n
        rva, size = struct.unpack_from("<II", out, o)
        dirs[DIRS[n]] = [o, rva, size]
        if compact and rva and rva >= rva_hi:
            rva -= shift
            struct.pack_into("<I", out, o, rva)
            dirs[DIRS[n]][1] = rva
    if dirs.get("Debug", [0, 0, 0])[1] or dirs.get("BoundImport", [0, 0, 0])[1] \
            or dirs.get("DelayImport", [0, 0, 0])[1] or dirs.get("TLS", [0, 0, 0])[1]:
        raise ValueError("unsupported data directory present")
    # SizeOfInitializedData is left untouched: Go's linker does not keep it as
    # a strict sum of section sizes and the loader does not use it.
    if compact:
        o_img = info["opt"] + 56
        struct.pack_into("<I", out, o_img, struct.unpack_from("<I", out, o_img)[0] - shift)

    cur = size_headers
    new_raw = {}
    for s in with_raw:
        new_raw[s["name"]] = cur
        struct.pack_into("<I", out, s["new_off"] + 20, cur)
        if shift and s["rva"] >= rva_hi:
            struct.pack_into("<I", out, s["new_off"] + 12, s["rva"] - shift)
        out += data[s["rawptr"]:s["rawptr"] + s["rawsize"]]
        cur += s["rawsize"]

    symptr = info["symptr"]
    if symptr:
        for s in with_raw:
            if s["rawptr"] <= symptr < s["rawptr"] + s["rawsize"]:
                struct.pack_into("<I", out, info["coff"] + 8, new_raw[s["name"]] + symptr - s["rawptr"])
                break
    if compact:
        patch_rvas(out, info, dirs, with_raw, rva_lo, rva_hi, shift)
    return bytes(out)


def rva2off(rva: int, secs: list) -> int:
    for s in secs:
        if s["rva"] <= rva < s["rva"] + max(s["vsize"], s["rawsize"]):
            if rva - s["rva"] >= s["rawsize"]:
                raise ValueError(f"rva {rva:#x} outside raw data of {s['name']}")
            return s["cur_ptr"] + rva - s["rva"]
    raise ValueError(f"rva {rva:#x} not mapped")


def patch_rvas(out: bytearray, info: dict, dirs: dict, with_raw: list, rva_lo: int,
               rva_hi: int, shift: int) -> None:
    for s in with_raw:
        s["cur_ptr"] = struct.unpack_from("<I", out, s["new_off"] + 20)[0]
        s["rva"] = struct.unpack_from("<I", out, s["new_off"] + 12)[0]

    def fix32(o: int) -> None:
        v = struct.unpack_from("<I", out, o)[0]
        if rva_hi > v >= rva_lo:
            raise ValueError(f"rva {v:#x} points into the removed range")
        if v >= rva_hi:
            struct.pack_into("<I", out, o, v - shift)

    # Import directory: descriptors, ILT and IAT thunks.
    imp_rva = dirs["Import"][1]
    if imp_rva:
        off = rva2off(imp_rva, with_raw)
        for _ in range(4096):
            vals = struct.unpack_from("<IIIII", out, off)
            if not any(vals):
                break
            fix32(off)
            fix32(off + 12)
            fix32(off + 16)
            for t in (struct.unpack_from("<I", out, off)[0], struct.unpack_from("<I", out, off + 16)[0]):
                if not t:
                    continue
                to = rva2off(t, with_raw)
                for _ in range(65536):
                    v = struct.unpack_from("<Q", out, to)[0]
                    if not v:
                        break
                    if v < (1 << 63) and v >= rva_hi:
                        struct.pack_into("<Q", out, to, v - shift)
                    to += 8
            off += 20
    # Base relocation blocks.
    rel_rva, rel_size = dirs["BaseReloc"][1], dirs["BaseReloc"][2]
    if rel_rva:
        off = rva2off(rel_rva, with_raw)
        end = off + rel_size
        while off + 8 <= end:
            page, size = struct.unpack_from("<II", out, off)
            if size < 8:
                raise ValueError("bad relocation block")
            if page >= rva_hi:
                struct.pack_into("<I", out, off, page - shift)
            elif page + 4096 > rva_lo:
                raise ValueError("relocations inside the removed range")
            off += size
    # Exception directory (.pdata RUNTIME_FUNCTION triplets).
    pd_rva, pd_size = dirs["Exception"][1], dirs["Exception"][2]
    if pd_rva:
        off = rva2off(pd_rva, with_raw)
        for o in range(off, off + pd_size - pd_size % 12, 12):
            for k in range(3):
                fix32(o + 4 * k)


def cmd_imports(path: str) -> int:
    with open(path, "rb") as f:
        d = f.read()
    info = parse(d)
    secs = info["secs"]
    for s in secs:
        s["cur_ptr"] = s["rawptr"]
    imp_rva, imp_size = struct.unpack_from("<II", d, info["opt"] + 112 + 8)
    print(f"{path}: import dir rva={imp_rva:#x} size={imp_size:#x}")
    if not imp_rva:
        return 0
    off = rva2off(imp_rva, secs)
    for _ in range(4096):
        vals = struct.unpack_from("<IIIII", d, off)
        if not any(vals):
            break
        dll = cstr(d, rva2off(vals[3], secs)) if vals[3] else "?"
        names = []
        to = rva2off(vals[0] or vals[4], secs)
        for _ in range(3):
            v = struct.unpack_from("<Q", d, to)[0]
            if not v:
                break
            names.append(f"#{v & 0xffff}" if v >= (1 << 63) else cstr(d, rva2off(v, secs) + 2))
            to += 8
        print(f"  {dll}: {', '.join(names)}")
        off += 20
    rel_rva, rel_size = struct.unpack_from("<II", d, info["opt"] + 112 + 8 * 5)
    print(f"  reloc dir rva={rel_rva:#x} size={rel_size:#x}")
    return 0


def cmd_run(path: str, args: list) -> int:
    """Execute an image and report the raw outcome (loader errors included)."""
    try:
        p = subprocess.run([path, *args], capture_output=True, text=True, timeout=120)
    except OSError as e:
        print(f"  RUN {args}: OSError winerror={getattr(e, 'winerror', None)} "
              f"errno={e.errno} {e.strerror}")
        return 1
    except subprocess.TimeoutExpired:
        print(f"  RUN {args}: timeout")
        return 1
    out = " ".join((p.stdout or "").split())[:100]
    err = " ".join((p.stderr or "").split())[:200]
    print(f"  RUN {args}: rc={p.returncode} ({p.returncode & 0xFFFFFFFF:#010x}) out={out!r} err={err!r}")
    return 0


TRACE_GDB = """set confirm off
set pagination off
set language c
set debuginfod enabled off
handle SIGSEGV nostop noprint pass
{symbol_file}break main.main
run
python
import gdb
pc = None
try:
    pc = int(gdb.parse_and_eval("(unsigned long long)&'runtime.sigpanic'"))
except Exception as exc:
    print("TRACE_LOOKUP_ERR", exc)
print("TRACE_INJECT pc=%s" % (hex(pc) if pc else None))
if pc:
    gdb.execute("set $pc = %d" % pc)
end
continue
"""
TRACE_RE = re.compile(
    r"Breakpoint 1,|TRACE_|panic:|\\[signal|goroutine |main\\.main|main\\.go|Exception 0x|^PC=|"
    r"exited with code|exited normally|No symbol|not defined|[Ee]rror")


def cmd_trace(gdb: str, exe: str, args: list, dbg: str | None = None) -> int:
    """Force a Go runtime traceback: redirect PC to runtime.sigpanic at main.main.

    With ``dbg`` the symbols come from a detached debug file (``symbol-file``)
    instead of the executable itself.
    """
    sym = f"symbol-file {dbg}\n" if dbg else ""
    with open("work/trace.gdb", "w", encoding="utf-8") as f:
        f.write(TRACE_GDB.format(symbol_file=sym))
    try:
        p = subprocess.run([gdb, "-nx", "-batch", "-x", "work/trace.gdb", "--args", exe, *args],
                           capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired:
        print(f"  TRACE {exe}: gdb timeout")
        return 1
    print(f"  TRACE {exe}: gdb rc={p.returncode}")
    for ln in (p.stdout + "\n" + p.stderr).splitlines():
        if TRACE_RE.search(ln):
            print("   | " + ln[:200])
    return 0


def main(argv: list) -> int:
    if len(argv) >= 3 and argv[1] == "dump":
        return cmd_dump(argv[2])
    if len(argv) == 3 and argv[1] == "imports":
        return cmd_imports(argv[2])
    if len(argv) >= 3 and argv[1] == "run":
        return cmd_run(argv[2], argv[3:])
    if len(argv) >= 4 and argv[1] == "trace":
        rest = argv[4:]
        dbg = None
        if len(rest) >= 2 and rest[0] == "--dbg":
            dbg = rest[1]
            rest = rest[2:]
        return cmd_trace(argv[2], argv[3], rest, dbg)
    if len(argv) == 5 and argv[1] == "strip":
        with open(argv[2], "rb") as f:
            data = f.read()
        mode = argv[4]
        if mode not in ("hole", "compact"):
            raise SystemExit("mode must be hole or compact")
        with open(argv[3], "wb") as f:
            f.write(strip(data, mode == "compact"))
        print(f"wrote {argv[3]} ({mode})")
        return 0
    if len(argv) == 4 and argv[1] == "diff":
        return cmd_diff(argv[2], argv[3])
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))

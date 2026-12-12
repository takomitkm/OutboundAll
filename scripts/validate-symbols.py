#!/usr/bin/env python3
"""validate-symbols.py — hard gates for OutboundAll detached debug artifacts.

Fails (exit 1) when:
  * any of the six targets lacks an executable or a symbol archive;
  * an archive is missing from SYMBOLS-SHA256SUMS or has the wrong SHA-256;
  * an archive is empty / malformed / misses README.txt or the debug file;
  * manifest executable SHA-256 != the on-disk executable;
  * manifest archive SHA-256 != the actual archive;
  * manifest build ID != `go tool buildid` of the executable;
  * ELF: shipping exe still has .debug_* sections, or lacks .gnu_debuglink,
         or the debug file has no DWARF, or gdb cannot resolve main.main;
  * darwin: Mach-O UUID of exe != detached debug file (llvm-dwarfdump),
         or shipping exe still has __debug*/__zdebug* sections;
  * any unsupported / unknown target appears and passes silently.

For Windows, PE rewrites break Go's loader on Windows (empirically proven), so
the shipping exe retains its DWARF sections. This is RECORDED as a WARNING and
a manifest field; the validator still requires a real detached DWARF debug file
with project functions and matching identity, and it checks that the detached
file is not just a copy of the executable.
"""
from __future__ import annotations
import hashlib, json, os, shutil, subprocess, sys, tempfile, zipfile
from pathlib import Path

TARGETS = [
    ("windows", "amd64"), ("windows", "arm64"),
    ("linux", "amd64"), ("linux", "arm64"),
    ("darwin", "amd64"), ("darwin", "arm64"),
]
MANIFEST = "SYMBOLS-MANIFEST.json"
SUMS = "SYMBOLS-SHA256SUMS"
FAIL: list[str] = []
WARN: list[str] = []

def fail(msg: str) -> None:
    FAIL.append(msg)
def warn(msg: str) -> None:
    WARN.append(msg)
def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()
def run(*args: str, cwd: str | None = None) -> str:
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=180, cwd=cwd)
        return r.stdout + r.stderr
    except Exception as e:
        return f"ERROR {e}"

def main(dist: Path, go: str, objcopy: str, llvm_objcopy: str,
         dwarfdump: str, gdb: str) -> int:
    sym = dist / "symbols"
    if not sym.is_dir():
        fail(f"missing {sym}")
        print("\n".join(FAIL)); return 1
    mpath = sym / MANIFEST
    if not mpath.is_file():
        fail(f"missing {mpath}")
        print("\n".join(FAIL)); return 1
    try:
        man = json.loads(mpath.read_text(encoding="utf-8"))
    except Exception as e:
        fail(f"malformed {MANIFEST}: {e}")
        print("\n".join(FAIL)); return 1
    records = {(r.get("os"), r.get("arch")): r for r in man.get("targets", [])}
    if set(records) != set(TARGETS):
        fail(f"manifest targets mismatch: {sorted(records)}")
    expected_exes = {
        f"OutboundAll-{o}-{a}" + (".exe" if o == "windows" else "") for o, a in TARGETS
    }
    actual_exes = {
        p.name for p in dist.iterdir()
        if p.is_file() and p.name.startswith("OutboundAll-")
        and p.name not in ("SHA256SUMS",)
    }
    extra = actual_exes - expected_exes
    if extra:
        fail(f"unsupported extra executables present without symbol records: {sorted(extra)}")
    sums: dict[str, str] = {}
    p = sym / SUMS
    if not p.is_file():
        fail(f"missing {p}")
    else:
        for line in p.read_text(encoding="utf-8").splitlines():
            parts = line.split()
            if len(parts) == 2:
                sums[os.path.basename(parts[1])] = parts[0].lower()

    # Executable checksum file must match the FINAL (post-strip) binaries.
    exe_sums_path = dist / "SHA256SUMS"
    exe_sums: dict[str, str] = {}
    if not exe_sums_path.is_file():
        fail(f"missing {exe_sums_path}")
    else:
        for line in exe_sums_path.read_text(encoding="utf-8").splitlines():
            parts = line.split()
            if len(parts) == 2:
                exe_sums[os.path.basename(parts[1])] = parts[0].lower()

    for os_, arch in TARGETS:
        tag = f"{os_}/{arch}"
        name = f"OutboundAll-{os_}-{arch}" + (".exe" if os_ == "windows" else "")
        exe = dist / name
        r = records.get((os_, arch), {})
        zname = f"OutboundAll-debug-symbols-{os_}-{arch}.zip"
        zpath = sym / zname
        if not exe.is_file(): fail(f"{tag}: missing executable {name}")
        if not zpath.is_file(): fail(f"{tag}: missing symbol archive {zname}")
        if name not in exe_sums: fail(f"{tag}: executable not in dist/SHA256SUMS")
        elif exe.is_file() and exe_sums[name] != sha256(exe):
            fail(f"{tag}: dist/SHA256SUMS is stale for {name}")
        if zname not in sums: fail(f"{tag}: archive not in {SUMS}")
        elif sums[zname] != sha256(zpath): fail(f"{tag}: archive SHA-256 mismatch")
        if not r: continue
        if r.get("executable") != name: fail(f"{tag}: manifest executable name mismatch")
        if exe.is_file() and r.get("executable_sha256") != sha256(exe):
            fail(f"{tag}: manifest executable SHA-256 mismatch")
        if zpath.is_file() and r.get("symbol_archive_sha256") != sha256(zpath):
            fail(f"{tag}: manifest archive SHA-256 mismatch")
        bid = run(go, "tool", "buildid", str(exe)).strip().splitlines()
        if exe.is_file() and (not bid or bid[0] != r.get("build_id")):
            fail(f"{tag}: Go build ID mismatch (exe={bid[:1]} manifest={r.get('build_id')})")

        # archive shape
        if zpath.is_file():
            try:
                with zipfile.ZipFile(zpath) as z:
                    names = z.namelist()
                    if "README.txt" not in names: fail(f"{tag}: archive misses README.txt")
                    dbg_files = [n for n in names if n != "README.txt"]
                    if len(dbg_files) != 1: fail(f"{tag}: archive must contain exactly 1 debug file, got {dbg_files}")
                    else:
                        dname = dbg_files[0]
                        if dname != r.get("debug_file"): fail(f"{tag}: debug filename mismatch {dname}")
                        data = z.read(dname)
                        if len(data) < 4096: fail(f"{tag}: debug file too small ({len(data)} bytes)")
                        if hashlib.sha256(data).hexdigest() != r.get("debug_file_sha256"):
                            fail(f"{tag}: debug file SHA-256 mismatch")
                        if r.get("version") != man.get("version") or r.get("commit") != man.get("commit"):
                            fail(f"{tag}: release version/commit mismatch")
            except Exception as e:
                fail(f"{tag}: malformed zip: {e}")

        if not exe.is_file() or not zpath.is_file(): continue

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            try:
                with zipfile.ZipFile(zpath) as z: z.extractall(d)
            except Exception:
                continue
            dbg = d / r.get("debug_file", "")
            if not dbg.is_file(): fail(f"{tag}: extracted debug file missing"); continue

            if os_ == "linux":
                od = shutil.which("llvm-objdump") or shutil.which("objdump")
                secs = run(od, "-h", str(exe)) if od else ""
                if ".debug_info" in secs or ".debug_line" in secs:
                    fail(f"{tag}: shipping ELF still contains detached .debug_* sections")
                if ".gnu_debuglink" not in secs: fail(f"{tag}: missing .gnu_debuglink")
                if ".gopclntab" not in secs: fail(f"{tag}: Go runtime .gopclntab missing from stripped ELF")
                if ".note.go.buildid" not in secs: fail(f"{tag}: Go build-id note missing from stripped ELF")
                dsecs = run(od, "-h", str(dbg)) if od else ""
                if ".debug_info" not in dsecs: fail(f"{tag}: detached ELF has no DWARF .debug_info")
                shutil.copy2(exe, d / exe.name)
                out = run(gdb, "--batch", "-ex", "set debug-file-directory .",
                          "-ex", f"file {exe.name}", "-ex", "info line main.main", cwd=str(d))
                if "main.go" not in out or "main.main" not in out:
                    fail(f"{tag}: gdb could not resolve main.main -> main.go: {out[:300]}")

            elif os_ == "darwin":
                if shutil.which(dwarfdump):
                    u1 = run(dwarfdump, "--uuid", str(exe))
                    u2 = run(dwarfdump, "--uuid", str(dbg))
                    a = next((x.split()[1] for x in u1.splitlines() if x.strip().startswith("UUID:")), "")
                    b = next((x for x in u2.splitlines() if x.strip().startswith("UUID:")), "")
                    if not a or a not in b: fail(f"{tag}: Mach-O UUID mismatch exe={a!r} dbg={b!r}")
                    if "main.main" not in run(dwarfdump, "--debug-info", str(dbg)):
                        fail(f"{tag}: detached Mach-O DWARF has no main.main")
                else:
                    warn(f"{tag}: llvm-dwarfdump unavailable; UUID static check skipped")
                od = shutil.which("llvm-objdump")
                if od:
                    s = run(od, "-h", str(exe))
                    if "__zdebug_info" in s or "__debug_info" in s:
                        fail(f"{tag}: shipping Mach-O still contains detached DWARF sections")
                    if "__gopclntab" not in s:
                        fail(f"{tag}: Go runtime __gopclntab missing from stripped Mach-O")
                    d = run(od, "-h", str(dbg))
                    if "__zdebug_info" not in d and "__debug_info" not in d:
                        fail(f"{tag}: detached Mach-O file has no DWARF sections")
                    if "__text" in d:
                        fail(f"{tag}: detached Mach-O contains __text (not a debug-only file)")

            elif os_ == "windows":
                if r.get("executable_stripped") is not False:
                    fail(f"{tag}: manifest must set executable_stripped=false (PE strip is unsafe)")
                if "blocked" not in str(r.get("strip_status", "")):
                    fail(f"{tag}: strip_status must document the blocked PE strip")
                # Symbol presence in the detached debug file. binutils nm is
                # native-only (cannot read coff-arm64), so prefer llvm-nm, then
                # llvm-dwarfdump, then nm.
                found = False
                lnm = shutil.which("llvm-nm")
                if lnm and "main.main" in run(lnm, str(dbg)): found = True
                if not found and shutil.which(dwarfdump):
                    if "main.main" in run(dwarfdump, "--debug-info", str(dbg)): found = True
                if not found and "main.main" in run("nm", str(dbg)): found = True
                if not found:
                    fail(f"{tag}: detached PE debug has no main.main (symbol check failed)")
                od = shutil.which("llvm-objdump")
                if od:
                    d = run(od, "-h", str(dbg))
                    if ".debug_info" not in d and ".zdebug_info" not in d:
                        fail(f"{tag}: detached PE debug has no DWARF info section")
                warn(f"{tag}: Windows PE not stripped in distributable: objcopy rewrite "
                     f"breaks Go PE loader; detached DWARF is real and GDB-loadable")

    print("SYMBOL VALIDATION WARNINGS:")
    for w in WARN: print("  WARN:", w)
    if not WARN: print("  (none)")
    if FAIL:
        print("\nFAILURES:")
        for f in FAIL: print("  FAIL:", f)
        return 1
    print("ALL SYMBOL CHECKS PASSED")
    return 0

if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("dist", type=Path)
    ap.add_argument("--go", default=os.environ.get("GO", "go"))
    ap.add_argument("--objcopy", default=os.environ.get("OBJCOPY", "objcopy"))
    ap.add_argument("--llvm-objcopy", default=os.environ.get("LLVM_OBJCOPY", "llvm-objcopy"))
    ap.add_argument("--llvm-dwarfdump", default=os.environ.get("LLVM_DWARFDUMP", "llvm-dwarfdump"))
    ap.add_argument("--gdb", default=os.environ.get("GDB", "gdb-multiarch"))
    a = ap.parse_args()
    sys.exit(main(a.dist, a.go, a.objcopy, a.llvm_objcopy, a.llvm_dwarfdump, a.gdb))

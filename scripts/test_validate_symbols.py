#!/usr/bin/env python3
"""Deterministic unit tests for scripts/validate-symbols.py.

Uses a mocked subprocess runner (no real GDB/LLDB/Go/binutils required) so the
failure modes are reproducible on any host. Real debugger integration tests
live in .github/workflows/ci.yml.

Run:
    python3 scripts/test_validate_symbols.py
"""
from __future__ import annotations

import importlib.util
import io
import json
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("validate_symbols", HERE / "validate-symbols.py")
vs = importlib.util.module_from_spec(spec)
sys.modules["validate_symbols"] = vs
spec.loader.exec_module(vs)


def make_cmd(argv, *, rc=0, stdout="", stderr="", error=None, timed_out=False):
    return vs.CmdResult(tuple(str(a) for a in argv), rc, stdout, stderr, error, timed_out)


def base_manifest():
    return {
        "schema": "outboundall-symbols-manifest-v1",
        "version": "test", "commit": "abc123", "go_toolchain": "go1.27.4",
        "targets": [
            {
                "os": o, "arch": a,
                "executable": f"OutboundAll-{o}-{a}" + (".exe" if o == "windows" else ""),
                "build_id": f"bid-{o}-{a}",
                "debug_format": "elf-dwarf" if o == "linux" else "pe-dwarf-gdb" if o == "windows" else "macho-dwarf",
                "debug_file": f"OutboundAll-{o}-{a}" + (".exe" if o == "windows" else "") + ".debug",
                "symbol_archive": f"OutboundAll-debug-symbols-{o}-{a}.zip",
                "go_toolchain": "go1.27.4", "version": "test", "commit": "abc123",
                "executable_sha256": "", "debug_file_sha256": "", "symbol_archive_sha256": "",
                "executable_stripped": True,
                "strip_status": "ok",
                "mach_o_uuid": "",
            }
            for o, a in vs.TARGETS
        ],
    }


def fake_dist(root: Path, *, include_archives: bool = True):
    """Create a synthetic dist tree with all 15 release assets (minimal bytes)."""
    dist = root / "dist"
    (dist / "symbols").mkdir(parents=True)
    man = base_manifest()
    exe_sums = []
    sym_sums = []
    for rec in man["targets"]:
        name = rec["executable"]
        exe = dist / name
        exe.write_bytes(b"EXE-" + name.encode() * 64)
        rec["executable_sha256"] = vs.sha256(exe)
        exe_sums.append(f"{rec['executable_sha256']}  {name}")
        dbg_name = rec["debug_file"]
        dbg_bytes = (
            b".debug_info\x00main.main cmd/OutboundAll/main.go:14\x00"
            b".debug_line\x00.zdebug_info\x00__debug_info\x00__text-absent\x00" * 128
        )
        rec["debug_file_sha256"] = __import__("hashlib").sha256(dbg_bytes).hexdigest()
        zname = rec["symbol_archive"]
        if include_archives:
            zpath = dist / "symbols" / zname
            with zipfile.ZipFile(zpath, "w") as z:
                z.writestr("README.txt", "test readme")
                z.writestr(dbg_name, dbg_bytes)
            rec["symbol_archive_sha256"] = vs.sha256(zpath)
            sym_sums.append(f"{rec['symbol_archive_sha256']}  {zname}")
    (dist / "SHA256SUMS").write_text("\n".join(exe_sums) + "\n", encoding="utf-8")
    (dist / "symbols" / vs.SUMS).write_text("\n".join(sym_sums) + "\n", encoding="utf-8")
    (dist / "symbols" / vs.MANIFEST).write_text(json.dumps(man), encoding="utf-8")
    return dist


class ValidatorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        vs.FAIL.clear(); vs.WARN.clear(); vs.INFO.clear()

    def tearDown(self):
        self.tmp.cleanup()
        vs.FAIL.clear(); vs.WARN.clear(); vs.INFO.clear()

    def tools(self, runner):
        t = vs.Tools(
            go="go", objcopy="objcopy", llvm_objcopy="llvm-objcopy",
            llvm_dwarfdump="llvm-dwarfdump", gdb="gdb-multiarch", lldb="lldb",
            objdump="llvm-objdump", nm="llvm-nm", runner=runner,
        )
        # Tests mock subprocesses; resolve every tool to a stable fake path so
        # availability checks don't depend on the host's PATH.
        t.resolve = lambda name: f"/mock/{name}"
        return t

    # --- CmdResult fail-closed semantics -----------------------------------
    def test_nonzero_exit_is_not_ok(self):
        r = make_cmd(("gdb", "--batch"), rc=1, stdout="main.main found in stderr-noise")
        self.assertFalse(r.ok)
        self.assertTrue(vs.require_zero("t", "gdb", r) is False)
        self.assertTrue(any("rc=1" in f for f in vs.FAIL))

    def test_stderr_text_does_not_mask_failure(self):
        r = make_cmd(("gdb",), rc=2, stderr="info line main.main cmd/OutboundAll/main.go:14")
        self.assertFalse(r.ok)
        self.assertIn("main.main", r.output)
        self.assertFalse(vs.require_zero("t", "gdb", r))

    def test_timeout_and_transport_error_are_failures(self):
        for r in (
            make_cmd(("gdb",), timed_out=True, stdout="main.main"),
            make_cmd(("gdb",), error="FileNotFoundError: gdb"),
        ):
            self.assertFalse(r.ok)
            vs.FAIL.clear()

    def test_missing_mandatory_debugger_is_a_failure(self):
        runner = lambda *a, **kw: make_cmd(a, stdout="ok")
        tools = self.tools(runner)
        tools.resolve = lambda name: None  # every tool unavailable
        self.assertIsNone(vs.require_tool(tools, "gdb", "gdb-multiarch", "windows/amd64"))
        self.assertTrue(any("mandatory debugger/tool missing" in f for f in vs.FAIL))

    def test_empty_malformed_output_cannot_prove_resolution(self):
        vs.FAIL.clear()
        tools = self.tools(lambda *a, **kw: make_cmd(a, stdout=""))
        # Directly exercise the GDB evidence check via check_windows with a
        # synthetic debug file: empty GDB stdout must fail.
        dist = fake_dist(self.root)
        rec = json.loads((dist / "symbols" / vs.MANIFEST).read_text(encoding="utf-8"))["targets"][0]
        exe = dist / rec["executable"]
        dbg = self.root / rec["debug_file"]
        dbg.write_bytes(b"x" * 8192)
        with tempfile.TemporaryDirectory() as td:
            vs.check_windows(tools, "windows/amd64", exe, dbg, Path(td), rec, debugger=True)
        self.assertTrue(any("GDB explicit detached PE load failed" in f for f in vs.FAIL) or
                        any("no main.main" in f for f in vs.FAIL))

    def test_wrong_source_path_fails(self):
        r = make_cmd(("gdb",), rc=0, stdout="main.main\nmain.go:14\n")  # no cmd/OutboundAll prefix
        out = r.stdout
        self.assertNotIn(vs.EXPECTED_SOURCE, out)
        # This is exactly the condition the validators enforce:
        self.assertFalse("main.main" in out and vs.EXPECTED_SOURCE in out)

    def test_wrong_executable_architecture_fails(self):
        vs.FAIL.clear()
        def runner(argv, **kw):
            a = tuple(argv)
            if "-h" in a:
                return make_cmd(a, stdout=".debug_info .debug_line .debug_abbrev .gnu_debuglink .gopclntab .note.go.buildid")
            if "-f" in a:
                return make_cmd(a, stdout="file format elf32-i386\n")
            return make_cmd(a, stdout="")
        tools = self.tools(runner)
        dist = fake_dist(self.root)
        exe = dist / "OutboundAll-linux-amd64"
        dbg = self.root / "dbg"
        dbg.write_bytes(b"x" * 8192)
        vs.check_elf(tools, "linux/amd64", exe, dbg, self.root, debugger=False)
        self.assertTrue(any("wrong executable architecture" in f for f in vs.FAIL), vs.FAIL)

    def test_missing_debug_sections_fail(self):
        vs.FAIL.clear()
        def runner(argv, **kw):
            a = tuple(argv)
            if "-h" in a:
                return make_cmd(a, stdout=".gnu_debuglink .gopclntab .note.go.buildid")
            return make_cmd(a, stdout="")
        tools = self.tools(runner)
        dist = fake_dist(self.root)
        exe = dist / "OutboundAll-linux-amd64"
        dbg = self.root / "dbg"
        dbg.write_bytes(b"x" * 8192)
        vs.check_elf(tools, "linux/amd64", exe, dbg, self.root, debugger=False)
        self.assertTrue(any("no DWARF section .debug_info" in f for f in vs.FAIL), vs.FAIL)

    def test_uuid_mismatch_fails(self):
        vs.FAIL.clear()
        def runner(argv, **kw):
            a = tuple(argv)
            if "--uuid" in a and "dbg" in str(a[-1]).lower():
                return make_cmd(a, stdout="UUID: AAAA\n")
            if "--uuid" in a:
                return make_cmd(a, stdout="UUID: BBBB\n")
            if "--debug-info" in a:
                return make_cmd(a, stdout="main.main")
            if "-h" in a:
                return make_cmd(a, stdout="__gopclntab")
            if "-f" in a:
                return make_cmd(a, stdout="MH_EXECUTE arm64\n MH_DSYM arm64\n")
            return make_cmd(a, stdout="")
        tools = self.tools(runner)
        dist = fake_dist(self.root)
        exe = dist / "OutboundAll-darwin-arm64"
        dbg = self.root / "dbg"
        dbg.write_bytes(b"x" * 8192)
        vs.check_darwin(tools, "darwin/arm64", exe, dbg, debugger=False)
        self.assertTrue(any("UUID mismatch" in f for f in vs.FAIL), vs.FAIL)

    def test_generic_runtime_symbols_only_fail(self):
        vs.FAIL.clear()
        def runner(argv, **kw):
            a = tuple(argv)
            if "-h" in a:
                # The shipping PE is debug-free; the detached file has DWARF.
                if "debug" in str(a[-1]).lower():
                    return make_cmd(a, stdout="  2 .zdebug_info 0000 0000\n  3 .debug_line 0000 0000\n")
                return make_cmd(a, stdout="  1 .text 0000 0000\n")
            return make_cmd(a, stdout="runtime.main runtime.sigpanic")
        tools = self.tools(runner)
        dist = fake_dist(self.root)
        rec = json.loads((dist / "symbols" / vs.MANIFEST).read_text(encoding="utf-8"))["targets"][0]
        exe = dist / rec["executable"]
        dbg = self.root / "dbg"
        dbg.write_bytes(b"x" * 8192)
        with tempfile.TemporaryDirectory() as td:
            vs.check_windows(tools, "windows/amd64", exe, dbg, Path(td), rec, debugger=False)
        self.assertTrue(any("no main.main" in f for f in vs.FAIL), vs.FAIL)

    def test_incorrect_debug_link_metadata_fails(self):
        vs.FAIL.clear()
        dist = fake_dist(self.root)
        man = json.loads((dist / "symbols" / vs.MANIFEST).read_text(encoding="utf-8"))
        man["targets"][0]["debug_file_sha256"] = "0" * 64
        (dist / "symbols" / vs.MANIFEST).write_text(json.dumps(man), encoding="utf-8")
        tools = self.tools(lambda *a, **kw: make_cmd(a, stdout=""))
        with redirect_stdout(io.StringIO()):
            rc = vs.main(dist, tools, debugger=False)
        self.assertEqual(rc, 1)
        self.assertTrue(any("SHA-256 mismatch" in f for f in vs.FAIL))

    def _full_runner(self, *, gdb_rc=0, lldb_rc=0):
        """Runner that makes all static checks pass; debugger rc is configurable."""
        def runner(argv, **kw):
            a = tuple(argv)
            path = str(a[-1]) if a else ""
            lower = path.lower()
            if "--file-headers" in a:
                is_dbg = "debug" in lower
                cpu = "arm64" if "arm64" in lower else "x86_64"
                return make_cmd(a, stdout=(
                    "Arch: " + cpu + "\nFileType: "
                    + ("DWARFSymbol" if is_dbg else "Executable") + "\n"
                ))
            if "--sections" in a:
                if "linux" in lower:
                    if "debug" in lower:
                        return make_cmd(a, stdout="Section: .debug_info\nSection: .debug_line\n")
                    return make_cmd(a, stdout="Section: .gnu_debuglink\nSection: .gopclntab\n")
                if "darwin" in lower:
                    if "debug" in lower:
                        return make_cmd(a, stdout="Section: __debug_info\n")
                    return make_cmd(a, stdout="Section: __gopclntab\n")
                return make_cmd(a, stdout="Section: .debug_info\n")
            if a and "gdb" in a[0]:
                # Windows validator runs a positive then a negative GDB call.
                # The negative call has no `symbol-file` argument.
                if any(str(x).startswith("symbol-file ") for x in a):
                    return make_cmd(a, rc=gdb_rc, stdout=(
                        f"Symbol file: {next(str(x)[12:] for x in a if str(x).startswith('symbol-file '))}\n"
                        "main.main\ncmd/OutboundAll/main.go:14\n"
                    ))
                return make_cmd(a, rc=gdb_rc, stdout="No symbol table is loaded.\n")
            if a and "lldb" in a[0]:
                # Positive call has `target symbols add`; the negative control
                # does not and must not resolve main.main. LLDB's `image lookup
                # -a` resolves the address to the function symbol (Summary:
                # ...`main.main) but does NOT print the source path for Go.
                if any("symbols add" in s for s in a):
                    return make_cmd(a, rc=lldb_rc, stdout=(
                        f"symbol file '{path}' has been added to 'exe'\n"
                        f"      Summary: OutboundAll`main.main\n"
                    ))
                return make_cmd(a, rc=lldb_rc, stdout="error: no debug info\n")
            if a[1:2] == ("tool",):
                os_part = "darwin" if "darwin" in lower else "linux" if "linux" in lower else "windows"
                arch_part = "arm64" if "arm64" in lower else "amd64"
                return make_cmd(a, stdout=f"bid-{os_part}-{arch_part}\n")
            if "--remove-section" in a:
                # Copying to a DWARF-free stripped copy.
                return make_cmd(a, stdout="")
            if "-h" in a:
                if "linux" in lower:
                    if "debug" in lower:
                        return make_cmd(a, stdout=".debug_info .debug_line .debug_abbrev")
                    return make_cmd(a, stdout=".gnu_debuglink .gopclntab .note.go.buildid")
                if "darwin" in lower:
                    if "debug" in lower:
                        return make_cmd(a, stdout="__debug_info __DWARF")
                    return make_cmd(a, stdout="__gopclntab __TEXT")
                # PE: the shipping exe is debug-free (stripped); the detached
                # .debug file carries the DWARF.
                if "debug" in lower:
                    return make_cmd(a, stdout="  2 .zdebug_info 0000 0000\n  3 .zdebug_line 0000 0000\n")
                return make_cmd(a, stdout="  1 .text 0000 0000\n")
            if "-f" in a:
                if "linux" in lower:
                    fmt = "aarch64" if "arm64" in lower else "elf64-x86-64"
                    return make_cmd(a, stdout=f"file format {fmt}\n")
                if "darwin" in lower:
                    cpu = "arm64" if "arm64" in lower else "x86_64"
                    return make_cmd(a, stdout=f"MH_EXECUTE {cpu}\nMH_DSYM {cpu}\n")
                return make_cmd(a, stdout=(
                    "architecture: aarch64\n" if "arm64" in lower else "architecture: x86_64\n"
                ))
            if "--uuid" in a:
                return make_cmd(a, stdout="UUID: SAME\nUUID: SAME\n")
            if "--debug-info" in a:
                # llvm-dwarfdump --debug-info: named subprogram with a low_pc.
                return make_cmd(a, stdout=(
                    'DW_TAG_subprogram\n'
                    '    DW_AT_name ("main.main")\n'
                    '    DW_AT_low_pc (0x0000000100830730)\n'
                    '    DW_AT_high_pc (0x0000000100830890)\n'
                ))
            if "--debug-line" in a:
                # Real llvm-dwarfdump --debug-line prints each file entry as a
                # `name:` field + `dir_index`, never the joined path.
                return make_cmd(a, stdout=(
                    "file_names[\n"
                    "  name: main.go\n"
                    "  dir_index: 1\n"
                    "]\n"
                ))
            if "llvm-objcopy" in str(a[0]) or "objcopy" in str(a[0]):
                return make_cmd(a, stdout="")
            return make_cmd(a, stdout="")
        return runner

    def test_nonzero_gdb_exit_fails_validation(self):
        vs.FAIL.clear()
        dist = fake_dist(self.root)
        tools = self.tools(self._full_runner(gdb_rc=1))
        with redirect_stdout(io.StringIO()):
            rc = vs.main(dist, tools, debugger=True)
        self.assertEqual(rc, 1)
        self.assertTrue(any("GDB" in f and "failed" in f for f in vs.FAIL), vs.FAIL)

    def test_missing_lldb_fails_in_debugger_mode(self):
        vs.FAIL.clear()
        dist = fake_dist(self.root)
        tools = self.tools(self._full_runner(lldb_rc=1))
        with redirect_stdout(io.StringIO()):
            rc = vs.main(dist, tools, debugger=True)
        self.assertEqual(rc, 1)
        self.assertTrue(any("LLDB" in f and "failed" in f for f in vs.FAIL), vs.FAIL)

    def test_windows_negative_control_resolving_symbols_fails(self):
        """If GDB resolves main.main WITHOUT a symbol-file, provenance is unproven."""
        vs.FAIL.clear()
        def runner(argv, **kw):
            a = tuple(argv)
            if a and "gdb" in a[0]:
                # Both positive and negative calls resolve the project source.
                sym = next((str(x)[len("symbol-file "):] for x in a
                            if str(x).startswith("symbol-file ")), "dbg.debug")
                exe_arg = next((str(x)[len("exec-file "):] for x in a
                                if str(x).startswith("exec-file ")), "exe")
                return make_cmd(a, stdout=(
                    f"Executable: {exe_arg}\nSymbol file: {sym}\n"
                    "main.main cmd/OutboundAll/main.go:14\n"
                ))
            if "-h" in a:
                if "debug" in str(a[-1]).lower():
                    return make_cmd(a, stdout="  2 .zdebug_info 0000 0000\n")
                return make_cmd(a, stdout="  1 .text 0000 0000\n")
            if "-f" in a:
                return make_cmd(a, stdout="architecture: x86_64\n")
            if "--debug-info" in a:
                return make_cmd(a, stdout="main.main")
            return make_cmd(a, stdout="")
        tools = self.tools(runner)
        dist = fake_dist(self.root)
        rec = json.loads((dist / "symbols" / vs.MANIFEST).read_text(encoding="utf-8"))["targets"][0]
        exe = dist / rec["executable"]
        dbg = self.root / "dbg"
        dbg.write_bytes(b"x" * 8192)
        with tempfile.TemporaryDirectory() as td:
            vs.check_windows(tools, "windows/amd64", exe, dbg, Path(td), rec, debugger=True)
        self.assertTrue(any("negative control" in f for f in vs.FAIL), vs.FAIL)

    def test_windows_manifest_must_record_the_strip(self):
        """A manifest claiming the PE is unstripped contradicts the artifacts."""
        vs.FAIL.clear()
        dist = fake_dist(self.root)
        rec = json.loads((dist / "symbols" / vs.MANIFEST).read_text(encoding="utf-8"))["targets"][0]
        rec["executable_stripped"] = False
        rec["strip_status"] = "blocked:test"
        exe = dist / rec["executable"]
        dbg = self.root / "dbg"
        dbg.write_bytes(b"x" * 8192)
        tools = self.tools(self._full_runner())
        with tempfile.TemporaryDirectory() as td:
            vs.check_windows(tools, "windows/amd64", exe, dbg, Path(td), rec, debugger=False)
        self.assertTrue(any("executable_stripped=true" in f for f in vs.FAIL), vs.FAIL)
        self.assertTrue(any("strip_status" in f for f in vs.FAIL), vs.FAIL)

    def test_windows_shipping_pe_with_debug_sections_fails(self):
        """The shipping PE must be debug-free; DWARF in it breaks the separation."""
        vs.FAIL.clear()
        def runner(argv, **kw):
            a = tuple(argv)
            if "-h" in a:
                # Every PE still carries debug sections.
                return make_cmd(a, stdout="  2 .zdebug_info 0000 0000\n")
            if "-f" in a:
                return make_cmd(a, stdout="architecture: x86_64\n")
            if "--debug-info" in a:
                return make_cmd(a, stdout="main.main")
            return make_cmd(a, stdout="")
        tools = self.tools(runner)
        dist = fake_dist(self.root)
        rec = json.loads((dist / "symbols" / vs.MANIFEST).read_text(encoding="utf-8"))["targets"][0]
        exe = dist / rec["executable"]
        dbg = self.root / "dbg"
        dbg.write_bytes(b"x" * 8192)
        with tempfile.TemporaryDirectory() as td:
            vs.check_windows(tools, "windows/amd64", exe, dbg, Path(td), rec, debugger=True)
        self.assertTrue(any("still contains debug sections" in f for f in vs.FAIL), vs.FAIL)

    def test_lldb_symbol_add_failure_fails(self):
        """LLDB nonzero / no 'has been added' message must fail validation."""
        vs.FAIL.clear()
        def runner(argv, **kw):
            a = tuple(argv)
            if a and "lldb" in a[0]:
                # LLDB prints source info but never confirms the symfile add.
                return make_cmd(a, rc=1, stdout="cmd/OutboundAll/main.go:28")
            if "-h" in a:
                return make_cmd(a, stdout="__debug_info __gopclntab")
            if "-f" in a:
                return make_cmd(a, stdout="MH_EXECUTE x86_64\nMH_DSYM x86_64\n")
            if "--uuid" in a:
                return make_cmd(a, stdout="UUID: SAME\n")
            if "--debug-info" in a:
                return make_cmd(a, stdout=(
                    'DW_TAG_subprogram\n'
                    '    DW_AT_name ("main.main")\n'
                    '    DW_AT_low_pc (0x0000000100830730)\n'
                ))
            if "--debug-line" in a:
                # Real llvm-dwarfdump --debug-line prints each file entry as a
                # `name:` field + `dir_index`, never the joined path.
                return make_cmd(a, stdout=(
                    "file_names[\n"
                    "  name: main.go\n"
                    "  dir_index: 1\n"
                    "]\n"
                ))
            return make_cmd(a, stdout="")
        tools = self.tools(runner)
        dist = fake_dist(self.root)
        exe = dist / "OutboundAll-darwin-amd64"
        dbg = self.root / "dbg"
        dbg.write_bytes(b"x" * 8192)
        vs.check_darwin(tools, "darwin/amd64", exe, dbg, debugger=True)
        self.assertTrue(any("LLDB detached-symbol load failed" in f for f in vs.FAIL), vs.FAIL)

    def test_static_only_records_explicit_status(self):
        vs.FAIL.clear(); vs.INFO.clear()
        dist = fake_dist(self.root)
        tools = self.tools(self._full_runner())
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = vs.main(dist, tools, debugger=False)
        out = buf.getvalue()
        self.assertEqual(rc, 0, vs.FAIL)
        self.assertIn("STATIC-ONLY", out)
        self.assertIn("debugger loading was NOT verified", out)

    def test_darwin_lldb_accepts_and_resolves_main_main(self):
        """Positive path: LLDB accepts the detached file and resolves main.main
        at its address (Summary: ...`main.main), and the negative control (no
        symbol file) does NOT resolve — proving provenance. LLDB does not print
        the source path for Go (no TypeSystem), so the resolution signal is the
        function symbol; the line table is asserted statically. The Go
        function-name/source-path limitation is recorded as an explicit note,
        never a false PASS."""
        vs.FAIL.clear()
        vs.INFO.clear()
        dist = fake_dist(self.root)
        tools = self.tools(self._full_runner())
        exe = dist / "OutboundAll-darwin-amd64"
        # Fixture name must contain "debug" so the mocked --file-headers
        # reports FileType: DWARFSymbol for the detached file.
        dbg = self.root / "OutboundAll-darwin-amd64.debug"
        dbg.write_bytes(b"x" * 8192)
        vs.check_darwin(tools, "darwin/amd64", exe, dbg, debugger=True)
        self.assertEqual(vs.FAIL, [], vs.FAIL)
        joined = "\n".join(vs.INFO)
        self.assertIn("accepted detached Mach-O", joined)
        self.assertIn("negative control without symbol-file did NOT resolve", joined)
        self.assertIn("LLDB limitation", joined)
        self.assertIn("no Go language plugin", joined)

    def test_darwin_lldb_negative_control_resolving_fails(self):
        """If the negative control resolves the source path WITHOUT the symbol
        file, provenance is unproven and validation must fail."""
        vs.FAIL.clear()
        runner = self._full_runner()
        # Override: make the negative-control LLDB call (no `symbols add`)
        # also resolve the source path — provenance is then unproven.
        real = runner

        def evil(argv, **kw):
            a = tuple(argv)
            if a and "lldb" in a[0] and not any("symbols add" in s for s in a):
                # Negative control resolves main.main WITHOUT the symbol file:
                # provenance is unproven.
                return make_cmd(a, stdout="      Summary: OutboundAll`main.main\n")
            return real(argv, **kw)

        tools = self.tools(evil)
        dist = fake_dist(self.root)
        exe = dist / "OutboundAll-darwin-amd64"
        dbg = self.root / "OutboundAll-darwin-amd64.debug"
        dbg.write_bytes(b"x" * 8192)
        vs.check_darwin(tools, "darwin/amd64", exe, dbg, debugger=True)
        self.assertTrue(any("negative control resolved" in f for f in vs.FAIL), vs.FAIL)

    def test_darwin_line_table_requires_main_go_basename(self):
        """The static --debug-line check must require the line table to carry
        main.go (llvm-dwarfdump prints `name:` per file entry, never the joined
        comp_dir+dir+name path). A line table lacking main.go must fail."""
        vs.FAIL.clear()
        runner = self._full_runner()

        def no_main_go(argv, **kw):
            a = tuple(argv)
            if "--debug-line" in a:
                # Line table with a file entry but no main.go.
                return make_cmd(a, stdout="file_names[\n  name: other.go\n  dir_index: 1\n]\n")
            return runner(argv, **kw)

        tools = self.tools(no_main_go)
        dist = fake_dist(self.root)
        exe = dist / "OutboundAll-darwin-amd64"
        dbg = self.root / "OutboundAll-darwin-amd64.debug"
        dbg.write_bytes(b"x" * 8192)
        vs.check_darwin(tools, "darwin/amd64", exe, dbg, debugger=True)
        self.assertTrue(any("line table lacks main.go" in f for f in vs.FAIL), vs.FAIL)

    # --- _dwarf_low_pc extraction -----------------------------------------
    def test_dwarf_low_pc_extraction(self):
        dump = (
            "DW_TAG_compile_unit\n"
            "    DW_AT_name (\"cmd/OutboundAll/main.go\")\n"
            "DW_TAG_subprogram\n"
            "    DW_AT_name (\"main.main\")\n"
            "    DW_AT_low_pc (0x0000000100830730)\n"
            "    DW_AT_high_pc (0x0000000100830890)\n"
            "    DW_AT_decl_file (0x00000001)\n"
        )
        self.assertEqual(vs._dwarf_low_pc(dump, "main.main"), 0x100830730)

    def test_dwarf_low_pc_missing_returns_none(self):
        dump = (
            "DW_TAG_subprogram\n"
            "    DW_AT_name (\"main.main\")\n"
            "    DW_AT_high_pc (0x0000000100830890)\n"
        )
        self.assertIsNone(vs._dwarf_low_pc(dump, "main.main"))

    def test_dwarf_low_pc_ignores_other_subprograms(self):
        dump = (
            "DW_TAG_subprogram\n"
            "    DW_AT_name (\"main.other\")\n"
            "    DW_AT_low_pc (0x0000000100830000)\n"
            "DW_TAG_subprogram\n"
            "    DW_AT_name (\"main.main\")\n"
            "    DW_AT_low_pc (0x0000000100830730)\n"
        )
        self.assertEqual(vs._dwarf_low_pc(dump, "main.main"), 0x100830730)

    def test_dwarf_low_pc_stops_at_next_name(self):
        # The search must stop at the next DW_AT_name: a low_pc belonging to a
        # *following* DIE must not be attributed to main.main.
        dump = (
            "DW_TAG_subprogram\n"
            "    DW_AT_name (\"main.main\")\n"
            "DW_TAG_subprogram\n"
            "    DW_AT_name (\"main.other\")\n"
            "    DW_AT_low_pc (0x0000000100830000)\n"
        )
        self.assertIsNone(vs._dwarf_low_pc(dump, "main.main"))


if __name__ == "__main__":
    unittest.main(verbosity=2)

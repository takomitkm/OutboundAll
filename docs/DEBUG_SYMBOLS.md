# OutboundAll detached debug symbols

Every release executable is built with Go optimisation **and DWARF enabled**
(`scripts/build-matrix.sh` no longer passes `-s -w`). Debugging information is
extracted into a separate artifact by `scripts/extract-symbols.sh`; each
executable/symbol pair is validated by `scripts/validate-symbols.py` before
publication.

## Release layout

```
dist/
  OutboundAll-<os>-<arch>[.exe]            # shipping executables
  SHA256SUMS                               # checksums of shipping executables
  symbols/
    OutboundAll-debug-symbols-<os>-<arch>.zip
    SYMBOLS-SHA256SUMS                     # checksums of the symbol archives
    SYMBOLS-MANIFEST.json                  # executable/symbol identity records
```

A symbol ZIP contains:

- `<executable-name>.debug` — the detached debug file (real DWARF, never a
  renamed executable);
- `README.txt` — per-target extraction and debugger instructions, plus the
  exact executable SHA-256, Go build ID, version, commit and toolchain.

## Matching rule

A symbol archive is valid only for the executable whose SHA-256 **and Go build
ID** match the manifest. Never rebuild to reproduce symbols: a rebuild changes
the build ID. Verify first:

```sh
sha256sum -c SHA256SUMS
cd symbols && sha256sum -c SYMBOLS-SHA256SUMS
go tool buildid ../OutboundAll-linux-amd64   # compare with SYMBOLS-MANIFEST.json
```

## Platform notes / debugger instructions

### Linux ELF (recommended, fully validated)

`objcopy --only-keep-debug` extracts real DWARF; the shipped ELF is stripped
with `objcopy --strip-debug` and receives a `.gnu_debuglink` with the correct
CRC. Go runtime sections (`.gopclntab`, `.note.go.buildid`) are preserved, so
stack traces and runtime introspection are unaffected.

```sh
unzip OutboundAll-debug-symbols-linux-amd64.zip
# place OutboundAll-linux-amd64.debug beside the exe, then:
gdb -ex 'set debug-file-directory .' -ex 'file OutboundAll-linux-amd64' \
    -ex 'info line main.main'
```

Validation CI asserts: ELF architecture, `.debug_*` present in the detached
file, `.gnu_debuglink` in the shipping file, matching build ID, and GDB
resolving `main.main` to `cmd/OutboundAll/main.go`.

### macOS Mach-O (detached DWARF; native dSYM needs macOS)

Off-host builds cannot run Apple's `dsymutil`. `llvm-objcopy` produces a genuine
detached Mach-O DWARF file and strips the `__zdebug_*` sections from the shipped
binary; `llvm-dwarfdump --uuid` must report the same UUID for both.

On a macOS host, for native LLDB:

```sh
dsymutil OutboundAll-darwin-arm64 -o OutboundAll-darwin-arm64.dSYM
dwarfdump --uuid OutboundAll-darwin-arm64       # compare with archive README
lldb OutboundAll-darwin-arm64
(lldb) target symbols add OutboundAll-darwin-arm64.dSYM
(lldb) breakpoint set --name main.main
```

The archive's UUID is the matching identity; the executable SHA-256 must also
match the manifest.

### Windows PE (GDB only, NOT PDB)

Go emits DWARF in PE `.zdebug_*`/`.debug_*` sections. `objcopy
--only-keep-debug` extracts them into a separate debug file that GNU GDB can
load; this is **not** an MSVC PDB and will not work in WinDbg / Visual Studio
native debugging.

```sh
# MSYS2 MinGW GDB, debug file beside the exe:
gdb -ex 'set debug-file-directory .' -ex 'file OutboundAll-windows-amd64.exe' \
    -ex 'info line main.main'
```

**Important limitation:** every external objcopy/llvm-objcopy rewrite of the
Go PE (binutils `--strip-debug`, llvm `--strip-debug`, or `-R` section removal)
produces a file the Windows loader rejects ("Access denied"), because rewriting
the PE section table breaks Go's runtime metadata assumptions. Therefore the
distributed Windows executable is **not stripped**; it retains its debug
sections while still running normally. The archive nevertheless contains a
genuinely detached DWARF copy for GDB/symbol-server use. The manifest records
`"executable_stripped": false` and `"strip_status": "blocked:..."`, and the
validator emits an explicit warning rather than claiming full detach for PE.

Moving native Windows stripping to the build toolchain (a Go linker feature
that emits PE debug data separately without a post-link rewrite) is required to
remove this limitation.

## Known platform limitations

| Target | Detached symbols | Shipping exe stripped | Debugger validated |
|---|---|---|---|
| linux/amd64 | ELF DWARF + `.gnu_debuglink` | yes | GDB resolves `main.main` |
| linux/arm64 | ELF DWARF + `.gnu_debuglink` | yes | GDB resolves `main.main` |
| darwin/amd64 | Mach-O DWARF, UUID match | yes | `llvm-dwarfdump --uuid`; native LLDB needs macOS runner |
| darwin/arm64 | Mach-O DWARF, UUID match | yes | `llvm-dwarfdump --uuid`; native LLDB needs macOS runner |
| windows/amd64 | PE Go DWARF (GDB) | no — PE strip breaks loader | GDB resolves `main.main`; WinDbg/PDB unsupported |
| windows/arm64 | PE Go DWARF (GDB) | no — PE strip breaks loader | GDB resolves `main.main`; WinDbg/PDB unsupported |

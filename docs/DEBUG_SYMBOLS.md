# OutboundAll detached debug symbols

Every release executable is built with Go optimisation **and DWARF enabled**
(`scripts/build-matrix.sh` no longer passes `-s -w`). Debugging information is
extracted into a separate artifact by `scripts/extract-symbols.sh`; each
executable/symbol pair is validated by `scripts/validate-symbols.py` before
publication.

The validator has two modes and the distinction is explicit in its output:

- **PASS / debugger verified** — a fresh GDB or LLDB process actually loaded
  the detached debug file, exited 0, and resolved the debug info: GDB resolves
  `main.main` to `cmd/OutboundAll/main.go`; LLDB (darwin) resolves `main.main`
  at its address via `image lookup -a` (Go source-path display and
  function-name lookup are upstream LLDB limitations, see below).
- **STATIC-ONLY** — section/identity checks passed on a cross-platform build
  runner, but no native debugger ran. This is never reported as full support.
- **WARNING** — a documented platform limitation (currently: Windows EXE is
  not stripped). Warnings never hide a skipped mandatory check; missing tools
  and non-zero debugger exits are hard FAILs.

## Release layout

```
dist/
  OutboundAll-<os>-<arch>[.exe]            # shipping executables (6)
  SHA256SUMS                               # checksums of shipping executables
  symbols/
    OutboundAll-debug-symbols-<os>-<arch>.zip  # 6 symbol archives
    SYMBOLS-SHA256SUMS                     # checksums of the symbol archives
    SYMBOLS-MANIFEST.json                  # executable/symbol identity records
```

A symbol ZIP contains:

- `<executable-name>.debug` — the detached debug file (real DWARF, never a
  renamed executable);
- `README.txt` — per-target extraction and debugger instructions, plus the
  exact executable SHA-256, Go build ID, version, commit and toolchain.

The non-publishing staging verifier
(`python3 scripts/verify-release-staging.py dist`) checks the exact 15 files
supplied to `gh release create` / `gh release upload`. It never contacts GitHub.

## Matching rule

A symbol archive is valid only for the executable whose SHA-256 **and Go build
ID** match the manifest. Never rebuild to reproduce symbols: a rebuild changes
the build ID. Verify first:

```sh
sha256sum -c SHA256SUMS
cd symbols && sha256sum -c SYMBOLS-SHA256SUMS
go tool buildid ../OutboundAll-linux-amd64   # compare with SYMBOLS-MANIFEST.json
```

## Platform notes / tested debugger usage

### Linux ELF — GDB, fully detached

`llvm-objcopy --only-keep-debug` extracts real DWARF; the shipped ELF is
stripped with `llvm-objcopy --strip-all` and receives a `.gnu_debuglink`.
Go runtime sections (`.gopclntab`, `.note.go.buildid`) are preserved, so stack
traces and runtime introspection are unaffected.

```sh
unzip OutboundAll-debug-symbols-linux-amd64.zip
# place OutboundAll-linux-amd64.debug beside the exe, then:
gdb -nx -ex 'set debug-file-directory .' -ex 'file OutboundAll-linux-amd64' \
    -ex 'info files' -ex 'info line main.main'
```

CI (`debugger-linux` job, `ubuntu-latest`) runs the validator in debugger mode
for **both** `linux/amd64` and `linux/arm64`: detached DWARF sections,
architecture, `.gnu_debuglink`, Go runtime metadata, GDB exit status and
`main.main -> cmd/OutboundAll/main.go` are all hard gates.

### macOS Mach-O — LLDB, custom detached file (not a .dSYM bundle)

Go's internal linker emits DWARF directly into `__debug_*` sections with no
debug map. Apple's `dsymutil` therefore cannot regenerate symbols: on a macOS
host it exits 0 but prints `warning: no debug symbols in executable` and writes
an empty ~8 KB dSYM. The extractor instead uses `scripts/macho_debugcopy.py`
to build a **custom** detached Mach-O debug file that mirrors a real dSYM:
`MH_DSYM`, `LC_UUID` and `LC_BUILD_VERSION`/`LC_VERSION_MIN_*` copied from the
executable, an `__TEXT` segment carrying the executable's section addresses,
an `__DWARF` segment with the real debug section data, and `LC_SYMTAB` /
`LC_DYSYMTAB` commands (the `LC_DYSYMTAB` payload is all zeros: the
executable's ancillary-table offsets are relative to its own file layout and
point past the end of the smaller detached file, which would make
`llvm-readobj`/`llvm-dwarfdump` reject it as "truncated or malformed object").

The copied `LC_SYMTAB` is **not empty**: it carries the executable's nlist
records and string table. A detached Mach-O with `nsyms=0` is rejected by LLDB
(`target symbols add` → `symbol file '…' does not match any existing module`)
even when `LC_UUID` matches, because `ObjectFileMachO::ParseSymtab` needs the
nlist records to build a valid section/symbol association. Go's Mach-O symtab
has no *defined* function symbols (only undefined dylib imports), so the copied
table does not enable Go function-name lookup — it only makes the file loadable.

The copied `LC_BUILD_VERSION` also matters: without it LLDB derives the debug
file's architecture as `arm64-apple-*` (unknown OS) while the executable is
`arm64-apple-macosx…`, and `target symbols add` rejects the file with
"does not match any existing module". Darwin targets are also built with
`-ldflags=-compressdwarf=false` so the debug sections are plain `__debug_*`
(not compressed `__zdebug_*`); LLDB attaches the uncompressed form reliably.

Load it in a fresh LLDB session against the exact matching executable:

```sh
unzip OutboundAll-debug-symbols-darwin-arm64.zip
lldb --batch --no-lldbinit \
  -o 'target create OutboundAll-darwin-arm64' \
  -o 'target symbols add OutboundAll-darwin-arm64.debug' \
  -o 'image lookup -a 0x<main.main low_pc>'
```

`image lookup -a <address>` resolves the address to the **function symbol**
(`Summary: …`main.main`) via the detached DWARF. This address-based resolution
does not require a language TypeSystem, so it is the one LLDB capability that
works for Go. LLDB does **not** print the source path (LineEntry file) for Go —
formatting the source path needs a TypeSystem, which Go lacks — so the
line-table/source-path presence is asserted separately by the static
`llvm-dwarfdump --debug-line` check.

**Documented limitation — source-path display, function-name lookup and
breakpoint-by-name do NOT work for Go in LLDB.** `image lookup -n main.main`
returns 0 matches and `breakpoint set --name main.main` reports `no locations
(pending)`. This is an upstream LLDB limitation, not a defect in the detached
file, with two proven causes:

1. **LLDB has no Go language plugin.** `eLanguageTypeGo` exists in
   `lldb-enumerations.h` but `Plugins/Language/` ships no Go `TypeSystem`.
   `SymbolFileDWARF::ParseFunction` → `GetTypeSystemForLanguage(Go)` → no entry
   → `Unable to parse function: TypeSystem for language go doesn't exist`.
   So the DWARF function-resolution path (`FindFunctions` →
   `ResolveFunction` → `ParseFunction`) fails for every Go DIE, and the
   source-path display in `image lookup -a` output needs a TypeSystem.
2. **Go's Mach-O symtab has 0 defined function symbols.** The executable's
   `LC_SYMTAB` (e.g. 131 entries on darwin/amd64, 134 on arm64) is all
   undefined externals (`_CFArrayAppendValue`, `_accept`, …); there is no
   `n_sect!=0` / `N_EXT` defined symbol. So the symtab fallback
   (`symtab->FindFunctionSymbols`) cannot find `main.main` either.

The validator therefore asserts, for each darwin target:

- static: `MH_DSYM`/`DWARFSymbol` file type, CPU architecture, matching
  `LC_UUID`, real `__DWARF` sections with no text bytes, DWARF line table
  carrying `main.go` (via `llvm-dwarfdump --debug-line`; llvm-dwarfdump prints
  each file entry as a `name:` field + `dir_index`, never the joined path),
  and `main.main`'s `DW_AT_low_pc` present;
- LLDB: `target symbols add` confirms `symbol file '…' has been added to '…'`;
  `image lookup -a <main.main low_pc>` resolves `main.main`; and a **negative
  control** (same `image lookup -a` without the symbol file) does **not**
  resolve `main.main` — proving the positive result came from the detached
  file, not the executable.

Source-path display, function-name lookup and breakpoint-by-name are recorded
as an explicit limitation, never as a PASS. CI (`debugger-macos` job,
`macos-latest`) runs the validator in debugger mode for **both** `darwin/amd64`
and `darwin/arm64`. Go's `-trimpath` stores `DW_AT_comp_dir="."`, so
`source list` cannot display
`cmd/OutboundAll/main.go` unless `target.source-map` is configured; the DWARF
line table itself is separately asserted via `llvm-dwarfdump`. Runtime execution
of macOS binaries is **not** claimed.

### Windows PE — GDB, Go DWARF (NOT PDB), EXE is not stripped

Go emits DWARF in PE `.zdebug_*`/`.debug_*` sections. `objcopy
--only-keep-debug` (amd64) or `llvm-objcopy --only-keep-debug` (arm64) extracts
a genuinely detached DWARF copy. This is **not** an MSVC PDB and does not work
in WinDbg / Visual Studio native debugging.

To prove the symbols are loaded from the detached file rather than the EXE's
own DWARF, start a **fresh** GDB process, point `exec-file` at a copy of the
EXE whose `.debug_*`/`.zdebug_*` sections have been removed (GDB reads this
copy through BFD only and never executes it, so the shipping EXE is untouched),
then explicitly load the detached debug file with `symbol-file`:

```sh
# throwaway DWARF-free copy, for the proof only — never shipped
llvm-objcopy --remove-section=.zdebug_info --remove-section=.zdebug_line ... \
  OutboundAll-windows-amd64.exe stripped-amd64.exe

gdb -nx \
  -ex 'set auto-load no' -ex 'set debuginfod enabled off' \
  -ex 'exec-file stripped-amd64.exe' \
  -ex 'symbol-file OutboundAll-windows-amd64.exe.debug' \
  -ex 'info files' -ex 'info address main.main' -ex 'info line main.main'
```

**Never use `file OutboundAll-windows-amd64.exe` in this test** — that would
load the EXE's embedded DWARF and invalidate the proof. Because the exec-file
copy has no debug sections, `exec-file` alone cannot resolve `main.main`; any
resolution must come from `symbol-file`. CI asserts GDB exits 0, resolves
`main.main` to `cmd/OutboundAll/main.go`, names the `.debug` file as the symbol
source, and that a **negative control** (same commands without `symbol-file`)
does *not* resolve `main.main`.

**Go toolchain note:** as of the pinned Go 1.27.4, `cmd/link` has no flag to
emit separate PE debug info. `-ldflags=-compressdwarf=false` only disables
compression; the proposed `-external-debuginfo` (golang/go#51692) is
unimplemented. So detached PE DWARF is produced post-link by objcopy/llvm-objcopy.

**Important limitation:** every external objcopy/llvm-objcopy rewrite of the
Go PE tested so far (`--strip-debug`, `-R .debug_*`, full `--strip-all`)
produces a file the Windows loader rejects ("Access denied") or that fails Go
runtime checks, because rewriting the PE section table breaks Go's runtime
metadata assumptions. Therefore the distributed Windows executable is **not
stripped**; it retains its debug sections while running normally. The archive
still provides a genuinely detached DWARF copy for GDB. The manifest records
`"executable_stripped": false` and `"strip_status": "blocked:..."`, and the
validator emits an explicit warning rather than claiming full detach for PE.

CI (`debugger-windows` job, `windows-latest`) runs the explicit-load GDB test
for **both** `windows/amd64` and `windows/arm64`, plus native smoke tests
(`version`, `doctor`, CLI startup) for `windows/amd64`. The `windows/arm64`
PE is statically and debugger validated but is not executed natively on the
amd64 hosted runner.

## Known platform limitations

| Target | Detached symbols | Shipping exe stripped | Debugger validated | Native runtime tested |
|---|---|---|---|---|
| linux/amd64 | ELF DWARF + `.gnu_debuglink` | yes | GDB resolves `main.main` | yes (CI smoke) |
| linux/arm64 | ELF DWARF + `.gnu_debuglink` | yes | GDB resolves `main.main` | no (cross build) |
| darwin/amd64 | Custom Mach-O DWARF, UUID match | yes | LLDB loads file + resolves `main.main` via `image lookup -a`; **source-path display and function-name lookup not supported (no Go TypeSystem)** | no (build only) |
| darwin/arm64 | Custom Mach-O DWARF, UUID match | yes | LLDB loads file + resolves `main.main` via `image lookup -a`; **source-path display and function-name lookup not supported (no Go TypeSystem)** | no (build only) |
| windows/amd64 | PE Go DWARF (GDB) | **no** — PE strip breaks loader | GDB explicit-load from `.debug` | yes (CI smoke) |
| windows/arm64 | PE Go DWARF (GDB) | **no** — PE strip breaks loader | GDB explicit-load from `.debug` | no (amd64 runner) |

Conventional PDB / WinDbg symbols are **not** produced for any Windows target.
Windows debug info is Go DWARF in PE sections only.

Moving native Windows stripping to the build toolchain (a Go linker feature
that emits PE debug data separately without a post-link rewrite) would be
required to remove the Windows limitation. As of the pinned Go 1.27.4
toolchain, no such supported mode is used by this repository.

## Before/after evidence (measured from a real matrix build)

Sizes are from a CI matrix build of commit `85dfcc2f`, published as the
`OutboundAll-symbol-evidence` artifact. "Detached debug size" is the uncompressed
size of the `.debug` file inside the symbol ZIP.

| Target | Executable size | Detached debug size | EXE retains debug info | Debugger verification | Runtime verification |
|---|---:|---:|---|---|---|
| windows/amd64 | 35,121,152 B | 13,105,254 B | yes (not stripped) | GDB explicit `symbol-file` load | yes (native CI smoke) |
| windows/arm64 | 45,128,192 B | 24,952,320 B | yes (not stripped) | GDB explicit `symbol-file` load | no (amd64 runner) |
| linux/amd64 | 24,033,048 B | 10,902,824 B | no (stripped) | GDB loads detached DWARF | yes (CI smoke) |
| linux/arm64 | 22,205,784 B | 10,368,104 B | no (stripped) | GDB loads detached DWARF | no (cross build) |
| darwin/amd64 | 23,876,356 B | 28,120,648 B | no (stripped) | LLDB loads detached Mach-O + resolves `main.main` (no Go TypeSystem) | no (build only) |
| darwin/arm64 | 22,226,048 B | 28,260,072 B | no (stripped) | LLDB loads detached Mach-O + resolves `main.main` (no Go TypeSystem) | no (build only) |

Regenerate this table with `python3 scripts/emit-symbol-evidence.py dist`.

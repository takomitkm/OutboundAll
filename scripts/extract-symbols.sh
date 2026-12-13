#!/usr/bin/env bash
# extract-symbols.sh — detached debug-symbol pipeline for OutboundAll.
#
# Runs after scripts/build-matrix.sh has produced the six debug-enabled
# executables in dist/ (build-matrix.sh no longer passes -s/-w).
#
# For every target it produces dist/symbols/OutboundAll-debug-symbols-<os>-<arch>.zip
# containing: the detached debug file, README.txt (extraction + debugger
# instructions), and identity fields. It also emits SYMBOLS-MANIFEST.json
# (one record per target, with executable + debug + archive SHA-256) and
# SYMBOLS-SHA256SUMS (checksums of just the symbol archives).
#
# Platform reality (verified with Go 1.27.4 / binutils 2.44+ / LLVM 19):
#   linux/*    : real detached DWARF via GNU objcopy --only-keep-debug,
#                --strip-debug, --add-gnu-debuglink; fully GDB-loadable.
#   darwin/*   : real detached Mach-O DWARF built by macho_debugcopy.py as a
#                complete dSYM-style MH_DSYM (LC_UUID + LC_BUILD_VERSION +
#                __TEXT section headers + __DWARF data + empty symtab), then
#                LLDB `target symbols add` attaches it (verified on macOS).
#                Go's internal linker has no debug map, so Apple dsymutil
#                exits 0 but reports "no debug symbols" and writes an empty
#                dSYM; it is not usable for these binaries. Darwin builds use
#                -compressdwarf=false so sections are plain __debug_*.
#   windows/*  : Go DWARF is present (as .zdebug_* PE sections) and can be
#                extracted into an independent debug file with binutils objcopy
#                (or llvm --only-section for arm64). GDB (native MinGW GDB on
#                Windows / gdb-multiarch elsewhere) can load it. HOWEVER,
#                rewriting the PE with objcopy/llvm-objcopy --strip-debug
#                produces a binary the Windows loader rejects (Access denied),
#                because it perturbs the Go PE section layout and Go's runtime
#                metadata. We therefore DO NOT ship such a binary. Instead the
#                Windows executable keeps its debug sections (no -s/-w), and
#                the symbol archive carries a separate, genuinely detached
#                DWARF copy. This is recorded honestly in the manifest:
#                  executable_stripped=false
#                  strip.status=blocked
#                The release validator treats a missing detached symbol/identity
#                as a hard failure but reports the Windows strip limitation as
#                a documented WARNING, not a false "success".
#
# Usage: scripts/extract-symbols.sh [DIST_DIR]
set -euo pipefail

DIST="${1:-dist}"
SYM="$DIST/symbols"
OBJCOPY="${OBJCOPY:-objcopy}"
LLVM_OBJCOPY="${LLVM_OBJCOPY:-llvm-objcopy}"
GO="${GO:-go}"
GTV="$("$GO" version 2>/dev/null | awk '{print $3}' | sed 's/^go//')"
[ -n "$GTV" ] || GTV="unknown"
VERSION="${OA_VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}"
COMMIT="${OA_COMMIT:-$(git rev-parse HEAD 2>/dev/null || echo none)}"

mkdir -p "$SYM"
rm -f "$SYM"/*.zip "$SYM"/SYMBOLS-SHA256SUMS "$SYM"/SYMBOLS-MANIFEST.json "$SYM"/.records.jsonl

sha() { sha256sum "$1" | awk '{print $1}'; }
REC="$SYM/.records.jsonl"; : > "$REC"

for bin in "$DIST"/OutboundAll-*; do
  [ -f "$bin" ] || continue
  case "$(basename "$bin")" in *.debug|*.stripped*) continue;; esac
  base="$(basename "$bin")"
  stem="${base%.exe}"; stem="${stem#OutboundAll-}"
  os="${stem%-*}"; arch="${stem##*-}"
  echo "==> $base (os=$os arch=$arch)"

  work="$(mktemp -d "${TMPDIR:-/tmp}/oasymp.XXXXXX")"; debug="$work/$base.debug"; dbg_name="${base}.debug"
  cp "$bin" "$work/$base"                 # shipping copy (may be stripped)
  buildid="$("$GO" tool buildid "$bin" 2>/dev/null || echo unknown)"

  dbg_fmt="unknown"; stripped=false; strip_status="ok"; dbg_created=false; uuid=""

  if [ "$os" = linux ]; then
    # llvm-objcopy is multi-arch (binutils on many distros is native-only and
    # cannot read e.g. aarch64 ELF). Verified: real DWARF, .gnu_debuglink CRC,
    # and GDB resolves main.main for both amd64 and arm64.
    #
    # --strip-all is safe for Go ELF (verified): .gopclntab, .note.go.buildid,
    # .text and the Go build ID survive; the binary runs; `go version -m`
    # still reports modules; GDB resolves main.main via .gnu_debuglink.
    "$LLVM_OBJCOPY" --only-keep-debug "$bin" "$debug"
    "$LLVM_OBJCOPY" --strip-all "$work/$base"
    ( cd "$work" && "$LLVM_OBJCOPY" --add-gnu-debuglink="$dbg_name" "$base" )
    mv "$work/$base" "$bin"; chmod 0755 "$bin" 2>/dev/null || true
    dbg_fmt="elf-dwarf"; stripped=true; dbg_created=true

  elif [ "$os" = darwin ]; then
    # dsymutil cannot process Go Mach-O (Go embeds DWARF without a linker
    # debug map; dsymutil reports "no debug symbols"). Build a dSYM-style
    # debug-only Mach-O with the __DWARF segment and the original LC_UUID.
    # This is a custom detached Mach-O debug file, NOT an Apple-generated
    # .dSYM bundle. LLDB loads it with `target symbols add` (see README).
    python3 "$(dirname "$0")/macho_debugcopy.py" "$bin" "$debug"
    # --strip-all verified safe for Go Mach-O: __gopclntab and LC_UUID survive.
    "$LLVM_OBJCOPY" --strip-all "$work/$base"
    mv "$work/$base" "$bin"; chmod 0755 "$bin" 2>/dev/null || true
    dbg_fmt="macho-dwarf"; stripped=true; dbg_created=true
    uuid="$(llvm-dwarfdump --uuid "$bin" 2>/dev/null | awk '{print $2}' | head -1 || echo "")"

  elif [ "$os" = windows ]; then
    # Real detached DWARF extraction; see note in header about PE strip.
    if [ "$arch" = amd64 ]; then
      "$OBJCOPY" --only-keep-debug "$bin" "$debug" 2>/dev/null \
        || { echo "ERROR: cannot extract PE DWARF for $base" >&2; exit 3; }
    else
      # binutils lacks pe-aarch64; windows/arm64 is built with
      # -compressdwarf=false so llvm-objcopy can extract real debug sections.
      "$LLVM_OBJCOPY" --only-keep-debug "$bin" "$debug" 2>/dev/null \
        || { echo "ERROR: cannot extract arm64 PE DWARF for $base" >&2; exit 3; }
    fi
    dbg_fmt="pe-dwarf-gdb"; stripped=false; strip_status="blocked:objcopy-rewrite-breaks-go-pe-loader"; dbg_created=true
  else
    echo "unsupported target: $os/$arch" >&2; exit 2
  fi

  [ "$dbg_created" = true ] || { echo "no debug artifact for $base" >&2; exit 4; }
  [ -s "$debug" ] || { echo "empty debug artifact for $base" >&2; exit 5; }

  bin_sha="$(sha "$bin")"; dbg_sha="$(sha "$debug")"
  zip_name="OutboundAll-debug-symbols-${os}-${arch}.zip"

  # README with extraction + real debugger instructions + explicit limits.
  cat > "$work/README.txt" <<EOF
OutboundAll detached debug symbols
==================================
Executable filename : $base
Release version     : $VERSION
Source commit (full): $COMMIT
Go toolchain        : $GTV
GOOS / GOARCH       : $os / $arch
Build ID            : $buildid
Detached debug file : $dbg_name
Debug format        : $dbg_fmt
Executable stripped : $stripped ($strip_status)
Debugger family     : $([ "$os" = darwin ] && echo lldb || echo gdb)
Executable SHA-256  : $bin_sha
Debug file SHA-256  : $dbg_sha
Mach-O UUID         : ${uuid:-n/a}

MATCHING
--------
This debug file was produced from the exact executable whose SHA-256 and Go
build ID are recorded above. Never rebuild to regenerate symbols: a rebuild
changes the build ID and breaks matching.

HOW TO DEBUG
------------
EOF
  case "$os" in
    windows) cat >> "$work/README.txt" <<'TXT'
Windows PE (GDB, NOT WinDbg/PDB):
  This artifact contains Go's DWARF in PE .debug_*/ .zdebug_* sections. It is
  NOT an MSVC PDB and does not work with WinDbg/Visual Studio native symbols.
  Use MinGW GDB (e.g. MSYS2 gdb) or gdb-multiarch.

  To PROVE the symbols come from the detached file (not the EXE's own DWARF),
  start a FRESH GDB process against a DWARF-free copy of the EXE, then load the
  detached debug file with `symbol-file`. GDB reads the copy via BFD only and
  never executes it, so the shipped EXE is untouched:

      # throwaway copy with debug sections removed (proof only, never shipped)
      llvm-objcopy --remove-section=.zdebug_info --remove-section=.zdebug_line \
        ... OutboundAll-windows-<arch>.exe stripped.exe
      gdb -nx \
        -ex 'set auto-load no' -ex 'set debuginfod enabled off' \
        -ex 'exec-file stripped.exe' \
        -ex 'symbol-file OutboundAll-windows-<arch>.exe.debug' \
        -ex 'info files' -ex 'info line main.main'

  NEVER use `file <exe>` here: that loads the EXE's embedded DWARF. CI asserts
  GDB exits 0, resolves `main.main` to cmd/OutboundAll/main.go, names the
  .debug file as the symbol source, and that a negative control without
  `symbol-file` does NOT resolve main.main.

Known limitation: GNU/llvm objcopy cannot produce a *runnable* stripped Go
PE on Windows (rewriting section layout breaks Go runtime metadata). The
distributed Windows exe therefore still contains its debug sections; the
archive provides a genuinely detached DWARF copy for GDB/symbol servers.
TXT
;;
    linux) cat >> "$work/README.txt" <<'TXT'
Linux ELF (GDB):
  The shipped ELF contains a .gnu_debuglink with the CRC of the debug file.
  Put the detached .debug next to the executable, or set GDB's debug-file-
  directory, then:
      gdb -ex "set debug-file-directory ." ./OutboundAll-linux-<arch>
      (gdb) info line main.main
TXT
;;
    darwin) cat >> "$work/README.txt" <<'TXT'
macOS Mach-O (LLDB):
  This is a detached Mach-O DWARF file (MH_DSYM with an __DWARF segment) built
  by scripts/macho_debugcopy.py. It mirrors a dSYM's structure (LC_UUID and
  LC_BUILD_VERSION copied from the executable, __TEXT section addresses,
  LC_SYMTAB/LC_DYSYMTAB; the LC_DYSYMTAB payload is all zeros so llvm-readobj
  and llvm-dwarfdump accept the file), but it is NOT an Apple .dSYM bundle directory.
  Go's internal linker emits DWARF directly with no debug map, so `dsymutil`
  exits 0 but reports "no debug symbols" and writes an empty dSYM; do not run
  dsymutil on these binaries.

  The file preserves the executable's LC_UUID, build version (recorded above),
  and symbol table (nlist + string table). The symbol table must not be empty:
  LLDB rejects a detached Mach-O with nsyms=0 as "does not match any existing
  module" even when the UUID matches. Load it in a fresh LLDB session against
  the exact executable:

      lldb --batch --no-lldbinit \
        -o "target create OutboundAll-darwin-<arch>" \
        -o "target symbols add OutboundAll-darwin-<arch>.debug" \
        -o "image lookup -a 0x<main.main low_pc>"

  CI asserts LLDB prints `symbol file ... has been added to ...` and that
  `image lookup -a` resolves the DWARF line table to cmd/OutboundAll/main.go.
  Function-name lookup (`image lookup -n main.main`) and breakpoint-by-name do
  NOT work for Go in LLDB: LLDB ships no Go language plugin (TypeSystem for
  language go), and Go's Mach-O symtab carries no defined function symbols.
  Because Go builds use `-trimpath` (`DW_AT_comp_dir="."`), interactive
  `source list` needs `settings set target.source-map <build-dir>
  <checkout-dir>`; the DWARF line table still contains cmd/OutboundAll/main.go.
  The shipped executable has its
  DWARF sections stripped; Go runtime metadata (__gopclntab) is preserved.
TXT
;;
  esac

  # Deterministic-ish ZIP (fixed file order); use python3 zipfile if zip absent.
  ZIP_ABS="$(cd "$(dirname "$SYM")" && pwd)/$(basename "$SYM")/$zip_name"
  ( cd "$work" && python3 - "$ZIP_ABS" "$dbg_name" README.txt <<'PY'
import sys, zipfile
out, dbg, readme = sys.argv[1:]
with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as z:
    for f in (dbg, readme):
        z.write(f, arcname=f)
PY
  )
  zip_sha="$(sha "$SYM/$zip_name")"
  printf '%s\n' "{\"os\":\"$os\",\"arch\":\"$arch\",\"executable\":\"$base\",\"build_id\":\"$buildid\",\"debug_format\":\"$dbg_fmt\",\"debug_file\":\"$dbg_name\",\"symbol_archive\":\"$zip_name\",\"go_toolchain\":\"$GTV\",\"version\":\"$VERSION\",\"commit\":\"$COMMIT\",\"executable_sha256\":\"$bin_sha\",\"debug_file_sha256\":\"$dbg_sha\",\"symbol_archive_sha256\":\"$zip_sha\",\"executable_stripped\":$stripped,\"strip_status\":\"$strip_status\",\"mach_o_uuid\":\"${uuid:-}\"}" >> "$REC"
  rm -rf "$work"
done

{
  echo '{'
  echo '  "schema": "outboundall-symbols-manifest-v1",'
  echo "  \"version\": \"$VERSION\", \"commit\": \"$COMMIT\", \"go_toolchain\": \"$GTV\","
  echo '  "targets": ['
  n=$(wc -l < "$REC"); i=0
  while IFS= read -r l; do i=$((i+1)); [ "$i" -lt "$n" ] && echo "    $l," || echo "    $l"; done < "$REC"
  echo '  ]'
  echo '}'
} > "$SYM/SYMBOLS-MANIFEST.json"

( cd "$SYM"; sha256sum OutboundAll-debug-symbols-*.zip > SYMBOLS-SHA256SUMS )
echo "--- wrote $SYM ---"; ls -l "$SYM"; cat "$SYM/SYMBOLS-SHA256SUMS"

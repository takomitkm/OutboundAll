#!/usr/bin/env bash
# Build the OutboundAll single binary for every supported platform and emit SHA256SUMS.
# Usage: scripts/build-matrix.sh [VERSION]
#   VERSION defaults to `git describe --tags --always --dirty`.
# Output: dist/OutboundAll-<os>-<arch>[.exe] + dist/SHA256SUMS
#         dist/symbols/ detached debug archives + checksums + manifest
set -euo pipefail

VERSION="${1:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}"
COMMIT="$(git rev-parse --short HEAD 2>/dev/null || echo none)"
# Extra flags for validate-symbols.py (e.g. --static-only on cross-platform
# build jobs that cannot run native LLDB / Windows GDB).
VALIDATOR_FLAGS="${VALIDATOR_FLAGS:-}"
OUT="dist"
# Debug info is NO LONGER removed at link time. Detached symbols are produced
# by scripts/extract-symbols.sh from these exact binaries.
LDFLAGS="-X main.version=${VERSION} -X main.commit=${COMMIT}"

# platforms: windows + linux + darwin, both arches (see docs/SSH_BACKEND_MATRIX.md;
# macOS is UNVERIFIED at runtime, but the binary must still build for the platform)
MATRIX="
windows/amd64
windows/arm64
linux/amd64
linux/arm64
darwin/amd64
darwin/arm64
"

mkdir -p "$OUT"
rm -f "$OUT"/OutboundAll-* "$OUT/SHA256SUMS"
rm -rf "$OUT/symbols"

echo "building OutboundAll ${VERSION} (${COMMIT})"
while read -r target; do
  [ -z "$target" ] && continue
  os="${target%/*}"
  arch="${target#*/}"
  name="OutboundAll-${os}-${arch}"
  [ "$os" = "windows" ] && name="${name}.exe"
  echo "  -> ${name}"
  # darwin and windows/arm64 need uncompressed DWARF so a valid detached
  # debug artifact can be built off-host (compressed __zdebug sections cannot
  # be extracted into a standalone file by binutils/llvm on Linux).
  EXTRA=""
  case "$os/$arch" in
    darwin/*|windows/arm64) EXTRA=" -compressdwarf=false" ;;
  esac
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" \
    go build -trimpath -ldflags "$LDFLAGS$EXTRA" -o "$OUT/$name" ./cmd/OutboundAll
done <<< "$MATRIX"

# Detached symbols: extract → strip → validate each binary/symbol pair.
# The executable SHA256SUMS is generated AFTER stripping (see below), so it
# always matches the final distributed executables.
echo "--- extracting detached debug symbols ---"
OA_VERSION="$VERSION" OA_COMMIT="$(git rev-parse HEAD 2>/dev/null || echo none)" \
  bash scripts/extract-symbols.sh "$OUT"

# checksums of the FINAL, stripped executables (portable: sha256sum / shasum)
(
  cd "$OUT"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum OutboundAll-* > SHA256SUMS
  else
    shasum -a 256 OutboundAll-* > SHA256SUMS
  fi
  echo "--- wrote $OUT/SHA256SUMS ---"
)

echo "--- validating binaries + symbols ---"
# Cross-platform build jobs cannot run native LLDB/Windows GDB. They use
# --static-only; dedicated debugger jobs on matching host OS run the real
# debugger checks. Release builds use full validation (no --static-only).
python3 scripts/validate-symbols.py "$OUT" $VALIDATOR_FLAGS

(
  cd "$OUT"
  echo "--- final $OUT/SHA256SUMS ---"; cat SHA256SUMS
  echo "--- $OUT/symbols/SYMBOLS-SHA256SUMS ---"; cat symbols/SYMBOLS-SHA256SUMS
)

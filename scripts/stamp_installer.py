"""Stamp real release SHA-256 checksums into the one-command Windows installer.

Called by .github/workflows/release.yml after build-matrix.sh produces dist/SHA256SUMS.
Usage: python3 scripts/stamp_installer.py <install.ps1> <dist-dir> <tag>
"""
import sys
from pathlib import Path

SENTINEL = "0000000000000000000000000000000000000000000000000000000000000000"


def main() -> int:
    if len(sys.argv) != 4:
        print("usage: stamp_installer.py <install.ps1> <dist-dir> <tag>", file=sys.stderr)
        return 2
    src = Path(sys.argv[1])
    dist = Path(sys.argv[2])
    tag = sys.argv[3]
    text = src.read_text(encoding="utf-8")
    checksums = {}
    for line in (dist / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) >= 2:
            checksums[parts[-1]] = parts[0]
    for arch in ("amd64", "arm64"):
        name = f"OutboundAll-windows-{arch}.exe"
        checksum = checksums.get(name)
        if not checksum or len(checksum) != 64:
            print(f"missing/invalid checksum for {name}", file=sys.stderr)
            return 1
        out = text.replace(SENTINEL, checksum)
        out = out.replace("$Version = 'v1.0.0'", f"$Version = '{tag}'")
        if SENTINEL in out:
            print(f"stamp failed for {name}", file=sys.stderr)
            return 1
        (dist / f"install-{arch}.ps1").write_text(out, encoding="utf-8")
        print(f"stamped install-{arch}.ps1 -> {checksum}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

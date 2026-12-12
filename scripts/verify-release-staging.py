#!/usr/bin/env python3
"""verify-release-staging.py — non-publishing integration test for release assets.

Verifies the EXACT file list that `.github/workflows/release.yml` passes to
`gh release create` / `gh release upload`:

    dist/OutboundAll-*                              (6 executables)
    dist/SHA256SUMS
    dist/symbols/OutboundAll-debug-symbols-*.zip    (6 archives)
    dist/symbols/SYMBOLS-SHA256SUMS
    dist/symbols/SYMBOLS-MANIFEST.json

The script never contacts GitHub, creates a release, pushes a tag, or writes
outside the given dist directory. It fails closed on:

  * any missing / extra asset (installer scripts must not consume symbol zips);
  * SHA256SUMS / SYMBOLS-SHA256SUMS covering the final published bytes;
  * manifest hashes matching the final artifacts;
  * executable filenames remaining compatible with existing installs;
  * no symbol target silently skipped.

Usage:
    python3 scripts/verify-release-staging.py DIST_DIR
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

TARGETS = (
    ("windows", "amd64"), ("windows", "arm64"),
    ("linux", "amd64"), ("linux", "arm64"),
    ("darwin", "amd64"), ("darwin", "arm64"),
)
FAIL: list[str] = []


def fail(msg: str) -> None:
    FAIL.append(msg)


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def parse_sums(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if not path.is_file():
        fail(f"missing checksum file: {path}")
        return out
    for line in path.read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) != 2:
            fail(f"malformed checksum line in {path}: {line!r}")
            continue
        out[Path(parts[1]).name] = parts[0].lower()
    return out


def verify(dist: Path) -> int:
    symbols = dist / "symbols"
    if not dist.is_dir() or not symbols.is_dir():
        fail(f"missing dist/symbols layout under {dist}")
        print("\n".join(FAIL)); return 1

    # Exact glob expansions used by release.yml.
    exe_paths = sorted(dist.glob("OutboundAll-*"))
    zip_paths = sorted(symbols.glob("OutboundAll-debug-symbols-*.zip"))
    published = exe_paths + [
        dist / "SHA256SUMS",
        *zip_paths,
        symbols / "SYMBOLS-SHA256SUMS",
        symbols / "SYMBOLS-MANIFEST.json",
    ]

    expected_exes = {
        f"OutboundAll-{o}-{a}" + (".exe" if o == "windows" else "")
        for o, a in TARGETS
    }
    expected_zips = {f"OutboundAll-debug-symbols-{o}-{a}.zip" for o, a in TARGETS}
    actual_exes = {p.name for p in exe_paths}
    actual_zips = {p.name for p in zip_paths}
    if actual_exes != expected_exes:
        fail(f"executable set mismatch: missing={sorted(expected_exes - actual_exes)} "
             f"extra={sorted(actual_exes - expected_exes)}")
    if actual_zips != expected_zips:
        fail(f"symbol archive set mismatch: missing={sorted(expected_zips - actual_zips)} "
             f"extra={sorted(actual_zips - expected_zips)}")
    # Installer scripts consume OutboundAll-* only. A misplaced symbol archive
    # in dist/ would be uploaded as an executable and break installers.
    for p in exe_paths:
        if p.name.startswith("OutboundAll-debug-symbols-") or p.name.endswith(".debug"):
            fail(f"symbol artifact leaked into executable glob: {p.name}")

    # Every published path must exist and be non-empty.
    for p in published:
        if not p.is_file():
            fail(f"publish target missing: {p}")
        elif p.stat().st_size == 0:
            fail(f"publish target empty: {p}")

    exe_sums = parse_sums(dist / "SHA256SUMS")
    sym_sums = parse_sums(symbols / "SYMBOLS-SHA256SUMS")
    for name in expected_exes:
        p = dist / name
        if p.is_file() and exe_sums.get(name) != sha256(p):
            fail(f"SHA256SUMS stale/wrong for {name}")
    for name in expected_zips:
        p = symbols / name
        if p.is_file() and sym_sums.get(name) != sha256(p):
            fail(f"SYMBOLS-SHA256SUMS stale/wrong for {name}")
    if set(exe_sums) != expected_exes:
        fail(f"SHA256SUMS entries mismatch: {sorted(set(exe_sums) ^ expected_exes)}")
    if set(sym_sums) != expected_zips:
        fail(f"SYMBOLS-SHA256SUMS entries mismatch: {sorted(set(sym_sums) ^ expected_zips)}")

    # Manifest must describe each final artifact with matching hashes.
    mpath = symbols / "SYMBOLS-MANIFEST.json"
    if mpath.is_file():
        try:
            man = json.loads(mpath.read_text(encoding="utf-8"))
        except Exception as e:
            fail(f"malformed SYMBOLS-MANIFEST.json: {e}")
            man = {}
        records = {(r.get("os"), r.get("arch")): r for r in man.get("targets", [])}
        if set(records) != set(TARGETS):
            fail(f"manifest targets mismatch: {sorted(records)}")
        for o, a in TARGETS:
            rec = records.get((o, a), {})
            exe_name = f"OutboundAll-{o}-{a}" + (".exe" if o == "windows" else "")
            zip_name = f"OutboundAll-debug-symbols-{o}-{a}.zip"
            exe, zpath = dist / exe_name, symbols / zip_name
            if rec.get("executable") != exe_name:
                fail(f"{o}/{a}: manifest executable name mismatch")
            if exe.is_file() and rec.get("executable_sha256") != sha256(exe):
                fail(f"{o}/{a}: manifest executable hash mismatch")
            if zpath.is_file() and rec.get("symbol_archive_sha256") != sha256(zpath):
                fail(f"{o}/{a}: manifest archive hash mismatch")

    print("RELEASE STAGING VERIFICATION:")
    for p in published:
        if p.is_file():
            print(f"  OK  {p.relative_to(dist)}  {p.stat().st_size} bytes")
    if FAIL:
        print("\nFAILURES:")
        for f in FAIL:
            print(f"  FAIL: {f}")
        return 1
    print(f"PASS: {len(exe_paths)} executables + {len(zip_paths)} archives "
          "+ 3 checksum/manifest files = 15 release assets, no extras")
    return 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("dist", type=Path)
    a = ap.parse_args()
    FAIL.clear()
    sys.exit(verify(a.dist))

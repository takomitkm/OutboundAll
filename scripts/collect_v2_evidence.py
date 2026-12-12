#!/usr/bin/env python3
"""Collect a machine-readable evidence manifest for the v2 acceptance audit.

This script is deliberately read-only apart from writing the requested manifest
path. It records the current Git SHA, toolchain versions, OS, test commands and
their results, and classifies the environment so that unit / integration /
simulated / real-target evidence is never conflated.

Usage:
    python3 scripts/collect_v2_evidence.py \
        --out docs/v2-evidence/audit/manifest.json \
        --run-tests

Without --run-tests the manifest only records environment + repo state and
marks the test suites as "not_run" (never as passed).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import shlex
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent

# Tests that are safe, deterministic and do not need external services.
CORE_SUITES: list[dict[str, Any]] = [
    {
        "name": "go-test-all",
        "kind": "unit",
        "environment": "local-go-toolchain",
        "command": ["go", "test", "./...", "-count=1"],
    },
    {
        "name": "go-vet-all",
        "kind": "static-analysis",
        "environment": "local-go-toolchain",
        "command": ["go", "vet", "./..."],
    },
    {
        "name": "phase11-docs-gate",
        "kind": "static-analysis",
        "environment": "python3",
        "command": [sys.executable, "scripts/check_phase11_docs.py"],
    },
]


def run_git(args: list[str]) -> str | None:
    try:
        cp = subprocess.run(
            ["git", *args],
            cwd=ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except OSError:
        return None
    if cp.returncode != 0:
        return None
    return cp.stdout.strip()


def command_version(cmd: list[str]) -> str | None:
    exe = shutil.which(cmd[0])
    if exe is None:
        return None
    try:
        cp = subprocess.run(
            cmd,
            cwd=ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except OSError:
        return None
    text = (cp.stdout or cp.stderr).strip()
    return text.splitlines()[0] if text else None


def file_sha256(path: Path) -> str | None:
    if not path.is_file():
        return None
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run_suite(suite: dict[str, Any], log_dir: Path) -> dict[str, Any]:
    started = time.monotonic()
    started_at = datetime.now(timezone.utc).isoformat()
    command = suite["command"]
    # The manifest records the logical command; on this host Go lives in WSL,
    # so the caller may override with --go-prefix "wsl -d Ubuntu --".
    prefix = suite.get("_prefix", [])
    full_cmd = [*prefix, *command]
    log_path = log_dir / f"{suite['name']}.log"
    try:
        cp = subprocess.run(
            full_cmd,
            cwd=ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        stdout, stderr, rc = cp.stdout, cp.stderr, cp.returncode
        error = None
    except OSError as exc:
        stdout, stderr, rc, error = "", "", None, str(exc)
    duration_ms = int((time.monotonic() - started) * 1000)
    log_path.write_text(
        f"$ {shlex.join(full_cmd)}\n"
        f"exit={rc}\n"
        "--- stdout ---\n"
        f"{stdout}"
        "--- stderr ---\n"
        f"{stderr}",
        encoding="utf-8",
    )
    result = {
        "name": suite["name"],
        "kind": suite["kind"],
        "environment_class": suite["environment"],
        "test_command": shlex.join(command),
        "invoked_as": shlex.join(full_cmd),
        "exit_status": rc,
        "duration_ms": duration_ms,
        "started_at": started_at,
        "artifact": str(log_path.relative_to(ROOT)).replace("\\", "/"),
        "artifact_sha256": file_sha256(log_path),
        "status": "passed" if rc == 0 else "failed",
        "failure_kind": None if rc == 0 else ("invocation_error" if error else "test_failure"),
    }
    if error:
        result["invocation_error"] = error
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="docs/v2-evidence/audit/manifest.json")
    parser.add_argument("--run-tests", action="store_true")
    parser.add_argument(
        "--go-prefix",
        default="",
        help='Optional command prefix for Go, e.g. "wsl -d Ubuntu --"',
    )
    parser.add_argument("--label", default="", help="Optional run label")
    args = parser.parse_args()

    out_path = Path(args.out)
    if not out_path.is_absolute():
        out_path = ROOT / out_path
    log_dir = out_path.parent / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)

    branch = run_git(["branch", "--show-current"])
    head = run_git(["rev-parse", "HEAD"])
    status_porcelain = run_git(["status", "--porcelain=v1"]) or ""
    tracked_changes = [
        line for line in status_porcelain.splitlines() if line and not line.startswith("??")
    ]
    untracked_count = sum(1 for line in status_porcelain.splitlines() if line.startswith("??"))

    prefix = shlex.split(args.go_prefix) if args.go_prefix else []
    suites: list[dict[str, Any]] = []
    for suite in CORE_SUITES:
        entry = {
            "name": suite["name"],
            "kind": suite["kind"],
            "environment_class": suite["environment"],
            "test_command": shlex.join(suite["command"]),
            "invoked_as": shlex.join([*prefix, *suite["command"]]) if prefix else None,
            "status": "not_run",
        }
        if suite["name"].startswith("go-") and prefix:
            entry["_prefix"] = prefix
        suites.append(entry)

    if args.run_tests:
        for entry in suites:
            spec = next(s for s in CORE_SUITES if s["name"] == entry["name"])
            spec = dict(spec)
            spec["_prefix"] = prefix if spec["name"].startswith("go-") else []
            suites[suites.index(entry)] = run_suite(spec, log_dir)

    for entry in suites:
        entry.pop("_prefix", None)

    manifest = {
        "schema_version": 1,
        "label": args.label or None,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "repository": {
            "local_path": str(ROOT),
            "github": "https://github.com/takomitkm/OutboundAll",
            "branch": branch,
            "head_sha": head,
            "tracked_working_tree_clean": not tracked_changes,
            "tracked_changes": tracked_changes,
            "untracked_entry_count": untracked_count,
        },
        "environment": {
            "os": platform.system(),
            "os_version": platform.version(),
            "os_release": platform.release(),
            "architecture": platform.machine(),
            "python": sys.version.split()[0],
            "go": command_version(["go", "version"]),
            "java": command_version(["java", "-version"]),
        },
        "environment_classification": {
            "unit": "host Python / Go toolchain; no external services",
            "integration": "local in-process fakes; not a real target environment",
            "vm_or_container": "not_run_by_this_script",
            "production": "not_run_by_this_script",
        },
        "suites": suites,
        "evidence_policy": {
            "ci_green_is_not_sufficient": True,
            "simulated_or_vm_never_counts_as_production": True,
            "blocked_items": "see docs/V2_ACCEPTANCE_EXCEPTIONS.md",
        },
    }
    out_path.write_text(json.dumps(manifest, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    print(f"EVIDENCE MANIFEST: {out_path.relative_to(ROOT)}")
    print(f"  HEAD: {head}")
    print("  suites: " + ", ".join(f"{s['name']}={s['status']}" for s in suites))
    return 0


if __name__ == "__main__":
    sys.exit(main())

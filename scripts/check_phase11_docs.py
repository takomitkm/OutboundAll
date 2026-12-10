#!/usr/bin/env python3
"""Phase 11 documentation consistency gate.

The task book (Phase 11) requires the manuals to reflect the current v2
implementation: every listed document must carry a dated current-status
banner pointing at the acceptance report, the three new documents must
exist with their real operation paths, and known-stale claims (e.g.
"v2 node status is NOT IMPLEMENTED") must be absent or explicitly marked
as historical corrections.

This script is the executable oracle for those requirements. It is a
static check: no network, no build. Exit 0 = all requirements present.
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

PHASE11_DOCS = [
    "docs/01-V2-ARCHITECTURE.md",
    "docs/02-V2-AGENT-EXECUTION-PLAN.md",
    "docs/V2_ENROLLMENT_CLOSURE.md",
    "docs/V2_HARDENING_REPORT.md",
    "docs/CONFIG_SCHEMA.md",
    "docs/SECURITY_MODEL.md",
    "docs/SECURITY_ASSURANCE.md",
    "docs/NODE_MANUAL.md",
    "docs/CONTROLLER_MANUAL.md",
    "README.md",
]

NEW_DOCS = [
    "docs/V2_USER_AUTHORIZATION.md",
    "docs/V2_SSH_CA.md",
    "docs/V2_CONTROL_API.md",
]

STATUS_BANNER = re.compile(r"Current status \(2026-12-10\)", re.IGNORECASE)

# Each entry: (document, [substrings that must appear]).
REQUIRED_CONTENT = {
    "docs/NODE_MANUAL.md": [
        "v2 node install",
        "v2 node status",
        "v2 node stop",
        "v2 access revoke-user",
        "v2 node uninstall",
    ],
    "docs/CONTROLLER_MANUAL.md": [
        "v2 controller status",
        "v2 controller shell",
        "v2 controller exec",
        "v2 controller list",
    ],
    "docs/V2_USER_AUTHORIZATION.md": [
        "authorize-v3.json",
        "AuthorizeFor",
        "v2 access revoke-user",
        "revoke-device",
        "user_id",
    ],
    "docs/V2_SSH_CA.md": [
        "TrustedUserCAKeys",
        "AuthorizedPrincipalsFile",
        "trusted_user_ca.pub",
        "principals",
        "ssh-keygen",
    ],
    "docs/V2_CONTROL_API.md": [
        "/enroll",
        "v2 admin invite create",
        "v2 control serve",
        "HeadscaleIssuer",
        "token_hash",
        "admin/invite",
        "Authorization: Bearer",
    ],
    "README.md": [
        "V2_FINAL_ACCEPTANCE.md",
        "V2_USER_AUTHORIZATION.md",
        "V2_CONTROL_API.md",
    ],
}

# Stale phrases that must not appear in an unqualified present tense. A line
# is acceptable if it is inside a historical/correction context (contains
# "Correction", "errata", "历史", "2026-12-05", "was", "此前").
STALE_PATTERNS = [
    re.compile(r"v2 node status.*(NOT IMPLEMENTED|未实现)"),
    re.compile(r"v2 node revoke.*(NOT IMPLEMENTED|未实现)"),
    re.compile(r"v2 access revoke.*(NOT IMPLEMENTED|未实现)"),
]
HISTORICAL_MARKERS = ("Correction", "correction", "errata", "historical", "历史", "2026-12-05", "was ", "此前", "历史记录")


def fail(errors, msg):
    errors.append(msg)


def main():
    errors = []
    for rel in PHASE11_DOCS + NEW_DOCS:
        p = ROOT / rel
        if not p.is_file():
            fail(errors, f"missing document: {rel}")
            continue
        text = p.read_text(encoding="utf-8")
        if rel in PHASE11_DOCS and not STATUS_BANNER.search(text):
            fail(errors, f"{rel}: lacks 'Current status (2026-12-10)' banner")
        for needle in REQUIRED_CONTENT.get(rel, []):
            if needle not in text:
                fail(errors, f"{rel}: missing required content {needle!r}")
        for i, line in enumerate(text.splitlines(), 1):
            for pat in STALE_PATTERNS:
                if pat.search(line):
                    if any(m in line for m in HISTORICAL_MARKERS):
                        continue
                    fail(errors, f"{rel}:{i}: stale claim without historical marker: {line.strip()[:120]}")

    # Markdown links to repo-relative docs must resolve.
    link_re = re.compile(r"\]\((docs/[A-Za-z0-9._\-/]+)\)")
    for rel in PHASE11_DOCS + NEW_DOCS:
        p = ROOT / rel
        if not p.is_file():
            continue
        for m in link_re.finditer(p.read_text(encoding="utf-8")):
            target = ROOT / m.group(1)
            if not target.is_file():
                fail(errors, f"{rel}: broken doc link {m.group(1)}")

    if errors:
        print("DOCS CHECK: FAIL")
        for e in errors:
            print(" - " + e)
        return 1
    print(f"DOCS CHECK: PASS ({len(PHASE11_DOCS)} existing + {len(NEW_DOCS)} new documents)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

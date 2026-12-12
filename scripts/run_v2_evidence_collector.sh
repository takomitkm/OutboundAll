#!/usr/bin/env bash
# Run the v2 evidence collector on this host, where Go lives inside WSL.
set -euo pipefail
cd "$(dirname "$0")/.."
PY="/c/Users/takomi/AppData/Local/Programs/Python/Python313/python"
"$PY" scripts/collect_v2_evidence.py \
  --out docs/v2-evidence/audit/manifest.json \
  --go-prefix 'wsl -d Ubuntu -e' \
  --run-tests \
  --label audit-at-25d4634

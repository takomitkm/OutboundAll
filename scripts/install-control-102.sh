#!/bin/bash
# Automated no-root install of the OutboundAll Control API on the 102 host.
#
# Usage (on 102, as the target user):
#   ./install-control-102.sh \
#     --base-dir "$HOME/.OutboundAll/control" \
#     --unit-dir "$HOME/.config/systemd/user" \
#     --listen 127.0.0.1:18444 \
#     --headscale-url https://127.0.0.1:18082 \
#     --tls-cert "$HOME/.OutboundAll/control/tls-cert.pem" \
#     --tls-key "$HOME/.OutboundAll/control/tls-key.pem" \
#     --api-key-file "$HOME/.OutboundAll/control/headscale-api.key" \
#     [--admin-token-file FILE] [--policy-key-file FILE] [--ssl-ca-file FILE]
#
# The binary reads secret values from those protected files and writes them
# only into the 0600 env file. No secret is passed on argv or written to the
# unit. The Go command also supports --no-start for a dry install/verification.
set -euo pipefail
BIN="${OUTBOUNDALL_BIN:-$HOME/.OutboundAll/bin/outboundall}"
if [ ! -x "$BIN" ]; then
  echo "OutboundAll binary not found or not executable: $BIN" >&2
  echo "set OUTBOUNDALL_BIN or pass --binary to the install command" >&2
  exit 1
fi
exec "$BIN" v2 control install-user "$@"
#!/bin/bash
# Root-owned systemd install of the OutboundAll Control API on the 102 host.
#
# Usage (on 102, as root):
#   sudo ./install-control-102-system.sh \
#     --base-dir /etc/outboundall \
#     --bin-path /usr/local/bin/outboundall \
#     --state-dir /var/lib/outboundall \
#     --unit-dir /etc/systemd/system \
#     --listen 127.0.0.1:18444 \
#     --headscale-url https://127.0.0.1:18082 \
#     --tls-cert /etc/outboundall/tls-cert.pem \
#     --tls-key /etc/outboundall/tls-key.pem \
#     --api-key-file /etc/outboundall/headscale-api.key \
#     [--admin-token-file FILE] [--policy-key-file FILE] [--ssl-ca-file FILE] \
#     [--service-user outboundall] [--service-group outboundall] [--no-start]
#
# The binary reads secret values from those protected files and writes them
# only into the 0600 root-owned env file. No secret is passed on argv or
# written to the unit. The install refuses to run as a non-root user; use
# install-control-102.sh (systemd --user) when no root is available.
set -euo pipefail
BIN="${OUTBOUNDALL_BIN:-/usr/local/bin/outboundall}"
if [ ! -x "$BIN" ]; then
  echo "OutboundAll binary not found or not executable: $BIN" >&2
  echo "set OUTBOUNDALL_BIN or pass --binary to the install command" >&2
  exit 1
fi
exec "$BIN" v2 control install-system "$@"

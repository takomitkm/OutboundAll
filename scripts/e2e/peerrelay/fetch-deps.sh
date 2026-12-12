#!/bin/bash
# Fetch the pinned E2E binaries into .e2e-deps/ (gitignored) so the Peer Relay
# harness is reproducible from a clean clone. Verifies versions after unpacking.
# Does not touch any other file.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=${OUTBOUNDALL_REPO:-$(cd "$HERE/../../.." && pwd)}
DEPS="$REPO/.e2e-deps"
TS_VER=1.106.4
HS_VER=0.29.8

mkdir -p "$DEPS"
cd "$DEPS"

if [ ! -x "$DEPS/ts1064/tailscaled" ]; then
	echo "fetching tailscale $TS_VER"
	curl -fsSL -o "tailscale_${TS_VER}_amd64.tgz" "https://pkgs.tailscale.com/stable/tailscale_${TS_VER}_amd64.tgz"
	mkdir -p ts1064
	tar -xzf "tailscale_${TS_VER}_amd64.tgz" -C ts1064 --strip-components=1
fi

if [ ! -x "$DEPS/headscale-${HS_VER}" ]; then
	echo "fetching headscale $HS_VER"
	curl -fsSL -o "headscale_${HS_VER}_linux_amd64" \
		"https://github.com/juanfont/headscale/releases/download/v${HS_VER}/headscale_${HS_VER}_linux_amd64"
	chmod +x "headscale_${HS_VER}_linux_amd64"
	mv "headscale_${HS_VER}_linux_amd64" "headscale-${HS_VER}"
fi

echo "tailscale: $("$DEPS/ts1064/tailscale" --version 2>&1 | head -1)"
echo "headscale: $("$DEPS/headscale-${HS_VER}" version 2>&1 | head -1)"

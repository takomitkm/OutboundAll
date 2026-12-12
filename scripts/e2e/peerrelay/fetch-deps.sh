#!/bin/bash
# Fetch the pinned E2E binaries into .e2e-deps/ (gitignored) so the Peer Relay
# harness is reproducible from a clean clone. Verifies SHA-256 against pinned
# values from official release artifacts BEFORE extracting or executing.
# Fail closed on any checksum mismatch. Dependency versions are not updated here.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=${OUTBOUNDALL_REPO:-$(cd "$HERE/../../.." && pwd)}
DEPS="$REPO/.e2e-deps"
TS_VER=1.106.4
HS_VER=0.29.8

# Pinned SHA-256 values (verified against official sources 2026-12-12):
#   tailscale: https://pkgs.tailscale.com/stable/tailscale_1.106.4_amd64.tgz.sha256
#   headscale: https://github.com/juanfont/headscale/releases/download/v0.29.8/checksums.txt
TS_SHA256=b2ed0c7b6109669d690ceef57e9112a0fc24f45c5cafacdc2ae999a91d1050f1
HS_SHA256=4f55dc066924bdc234a4b300c7330df4fbd89d42ba180176b6335d4a3c19759b

verify_sha256() { # <file> <expected> <label>
	local got
	got=$(sha256sum "$1" | awk '{print $1}')
	if [ "$got" != "$2" ]; then
		echo "fetch-deps: $3 SHA-256 mismatch: got $got want $2" >&2
		return 1
	fi
	echo "fetch-deps: $3 SHA-256 verified"
}

mkdir -p "$DEPS"
cd "$DEPS"
TS_ARCHIVE="tailscale_${TS_VER}_amd64.tgz"
HS_BIN="headscale_${HS_VER}_linux_amd64"

if [ ! -x "$DEPS/ts1064/tailscaled" ]; then
	echo "fetching tailscale $TS_VER"
	curl -fsSL -o "$TS_ARCHIVE" "https://pkgs.tailscale.com/stable/$TS_ARCHIVE"
	verify_sha256 "$TS_ARCHIVE" "$TS_SHA256" "tailscale archive"
	mkdir -p ts1064
	tar -xzf "$TS_ARCHIVE" -C ts1064 --strip-components=1
fi

if [ ! -x "$DEPS/headscale-${HS_VER}" ]; then
	echo "fetching headscale $HS_VER"
	curl -fsSL -o "$HS_BIN" \
		"https://github.com/juanfont/headscale/releases/download/v${HS_VER}/${HS_BIN}"
	verify_sha256 "$HS_BIN" "$HS_SHA256" "headscale binary"
	chmod +x "$HS_BIN"
	mv "$HS_BIN" "headscale-${HS_VER}"
fi

echo "tailscale: $("$DEPS/ts1064/tailscale" --version 2>&1 | head -1)"
echo "headscale: $("$DEPS/headscale-${HS_VER}" version 2>&1 | head -1)"

#!/bin/bash
# OutboundAll v2 — native Tailscale Peer Relay E2E (relay-to-self).
#
# Topology (all on one Linux host, no third relay node):
#   br-pr 10.200.0.254/24   host bridge + Headscale control + embedded DERP
#   prA   10.200.0.10/24    target Node AND its own Peer Relay server (UDP/40000)
#   prB   10.200.0.11/24    client (Hard-NAT analogue: direct UDP blocked)
#   prC   10.200.0.12/24    unauthorized client (negative authorization test)
#
# Path selection is exercised by dropping ONLY the direct A<->B UDP tuple with
# `tc flower`, leaving A's relay port 40000 and DERP reachable. This models
# "direct path unavailable, relay endpoint reachable" without a third relay.
#
# This is automated network-environment verification, NOT a real two-router
# Easy-NAT + Hard-NAT Internet test. See docs/V2_PEER_RELAY_SELF.md.
#
# Prereqs: root, iproute2 (ip, tc), openssl, curl, python3. Pinned binaries:
#   .e2e-deps/ts1064/{tailscale,tailscaled}  (Tailscale 1.106.4)
#   .e2e-deps/headscale-0.29.8               (Headscale v0.29.8)
#
# Usage:
#   scripts/e2e/peerrelay/setup.sh     # bring up Headscale + namespaces
#   scripts/e2e/peerrelay/accept.sh    # run all assertions (nonzero on failure)
#   scripts/e2e/peerrelay/cleanup.sh   # tear everything down
set -u
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY all_proxy

HERE=$(cd "$(dirname "$0")" && pwd)
REPO=${OUTBOUNDALL_REPO:-$(cd "$HERE/../../.." && pwd)}
TS="$REPO/.e2e-deps/ts1064/tailscale"
TSD="$REPO/.e2e-deps/ts1064/tailscaled"
HS="$REPO/.e2e-deps/headscale-0.29.8"

WORK=${PEERRELAY_WORK:-/root/pr-e2e}
BRIDGE=br-pr
HS_IP=10.200.0.254
A_IP=10.200.0.10
B_IP=10.200.0.11
C_IP=10.200.0.12
A_PORT=41641
B_PORT=41642
C_PORT=41643
RELAY_PORT=40000
NS_ALL="prA prB prC"
export NO_PROXY="$HS_IP,127.0.0.1,localhost" no_proxy="$HS_IP,127.0.0.1,localhost"

die() { echo "peerrelay: $*" >&2; exit 1; }

prereqs() {
	[ "$(id -u)" = 0 ] || die "must run as root (network namespaces)"
	for b in ip tc openssl curl python3; do
		command -v "$b" >/dev/null 2>&1 || die "missing prerequisite: $b"
	done
	[ -x "$TS" ] || die "missing pinned tailscale: $TS (run scripts/e2e/peerrelay/fetch-deps.sh)"
	[ -x "$TSD" ] || die "missing pinned tailscaled: $TSD"
	[ -x "$HS" ] || die "missing pinned headscale: $HS"
}

# cleanup_namespaces removes ONLY the namespaces/veths this harness created.
# It never touches unrelated namespaces or the host default route.
cleanup_namespaces() {
	for ns in $NS_ALL; do
		ip netns exec "$ns" tc qdisc del dev eth0 root 2>/dev/null || true
		ip link del "veth-$ns" 2>/dev/null || true
		ip netns del "$ns" 2>/dev/null || true
	done
	for ns in $NS_ALL; do
		[ -f "/root/$ns/tailscaled.pid" ] && kill "$(cat "/root/$ns/tailscaled.pid")" 2>/dev/null || true
	done
	if [ -f "$WORK/hs.pid" ]; then
		kill "$(cat "$WORK/hs.pid")" 2>/dev/null || true
	fi
	ip link del "$BRIDGE" 2>/dev/null || true
}

trap cleanup_namespaces EXIT INT TERM

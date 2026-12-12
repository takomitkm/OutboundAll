#!/bin/bash
# OutboundAll v2 — native Tailscale Peer Relay E2E (relay-to-self).
#
# Topology (all on one Linux host, no third relay node):
#   <run-id>-br  10.<subnet>.254/24   host bridge + Headscale + embedded DERP
#   <run-id>-a   10.<subnet>.10/24    target Node AND its own Peer Relay (UDP/40000)
#   <run-id>-b   10.<subnet>.11/24    client (Hard-NAT analogue)
#   <run-id>-c   10.<subnet>.12/24    untagged client (negative authorization)
#
# Every setup gets a unique RUN_ID; all namespaces, veths, bridge, state dirs,
# and PIDs are derived from it and recorded in an ownership manifest. Cleanup
# removes ONLY resources listed in that manifest, inside the run directory.
#
# This is automated network-environment verification, NOT a real two-router
# Easy-NAT + Hard-NAT Internet test. See docs/V2_PEER_RELAY_SELF.md.
#
# Prereqs: root, iproute2 (ip, tc), openssl, curl, python3, sha256sum.
set -u
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY all_proxy

HERE=$(cd "$(dirname "$0")" && pwd)
REPO=${OUTBOUNDALL_REPO:-$(cd "$HERE/../../.." && pwd)}
TS="$REPO/.e2e-deps/ts1064/tailscale"
TSD="$REPO/.e2e-deps/ts1064/tailscaled"
HS="$REPO/.e2e-deps/headscale-0.29.8"

# Private per-run root. Only manifests under this directory are trusted.
RUN_ROOT=${PEERRELAY_RUN_ROOT:-/root/outboundall-peerrelay-runs}
# An explicit RUN_ID lets accept/cleanup attach to a specific setup. Otherwise
# setup generates one and records it in $RUN_ROOT/latest.
RUN_ID=${PEERRELAY_RUN_ID:-}
WORK=""

die() { echo "peerrelay: $*" >&2; exit 1; }

prereqs_base() {
	[ "$(id -u)" = 0 ] || die "must run as root (network namespaces)"
	for b in ip tc openssl curl python3 sha256sum; do
		command -v "$b" >/dev/null 2>&1 || die "missing prerequisite: $b"
	done
	[ -x "$TS" ] || die "missing pinned tailscale: $TS (run fetch-deps.sh)"
	[ -x "$TSD" ] || die "missing pinned tailscaled: $TSD"
	[ -x "$HS" ] || die "missing pinned headscale: $HS"
}

# load_run resolves and validates the current run before any cleanup action.
# It sets WORK, RUN_ID, NS_A/NS_B/NS_C, BRIDGE, VETH_*, STATE_*, LAN_*, PORT_*.
load_run() {
	[ -d "$RUN_ROOT" ] || die "no runs under $RUN_ROOT (run setup.sh first)"
	if [ -z "$RUN_ID" ]; then
		[ -f "$RUN_ROOT/latest" ] || die "no latest run recorded; set PEERRELAY_RUN_ID"
		RUN_ID=$(cat "$RUN_ROOT/latest")
	fi
	# Strict run-id format: optional 'run-' prefix + lowercase hex only.
	# Prevents path traversal and unsafe manifest paths.
	[ -n "$RUN_ID" ] || die "empty RUN_ID"
	HEX_PART=${RUN_ID#run-}
	case "$HEX_PART" in
		""|*[!a-f0-9]*) die "invalid RUN_ID: $RUN_ID" ;;
	esac
	WORK="$RUN_ROOT/$RUN_ID"
	MANIFEST="$WORK/manifest.sh"
	[ -f "$MANIFEST" ] || die "run $RUN_ID has no ownership manifest"
	# shellcheck disable=SC1090
	. "$MANIFEST"
	# Every consumed value must come from the manifest, not from defaults.
	for v in BRIDGE NS_A NS_B NS_C VETH_A VETH_B VETH_C STATE_A STATE_B STATE_C HS_IP A_LAN B_LAN C_LAN A_PORT B_PORT C_PORT RELAY_PORT; do
		[ -n "${!v:-}" ] || die "manifest missing $v"
	done
	# Validate all paths are strictly inside this run directory.
	for p in "$STATE_A" "$STATE_B" "$STATE_C"; do
		case "$p" in
			"$WORK"/*) ;;
			*) die "manifest path outside run dir: $p" ;;
		esac
	done
	NS_ALL="$NS_A $NS_B $NS_C"
	export NO_PROXY="$HS_IP,127.0.0.1,localhost" no_proxy="$HS_IP,127.0.0.1,localhost"
}

# cleanup_run removes ONLY manifest-listed resources. No wildcards, no shared
# hard-coded paths. It validates that each PID belongs to this harness before
# signalling it.
cleanup_run() {
	load_run || return 1
	local rc=0
	# Stop processes recorded by the manifest, after verifying their cmdline
	# mentions this run's state/config path (never kill an unrelated process).
	# Kill processes recorded by the manifest. If a PID was not captured (aborted
	# setup), discover it from /proc but require the exact run-owned path in its
	# cmdline. Never signal an unrelated process.
	for ns_name in A B C; do
		pid_var="PID_${ns_name}"; pid=${!pid_var:-}
		state_var="STATE_${ns_name}"; state=${!state_var}
		if [ -z "$pid" ] || [ ! -r "/proc/$pid/cmdline" ]; then
			pid=$(for p in /proc/[0-9]*; do
				[ -r "$p/cmdline" ] || continue
				tr '\0' ' ' < "$p/cmdline" 2>/dev/null | grep -qF "$state" && echo "${p##*/}" && break
			done)
		fi
		if [ -n "$pid" ] && [ -r "/proc/$pid/cmdline" ]; then
			if tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | grep -qF "$state"; then
				kill "$pid" 2>/dev/null || true
			else
				echo "peerrelay: refusing to kill PID $pid (not this run)" >&2
				rc=1
			fi
		fi
	done
	if [ -z "${HS_PID:-}" ] || [ ! -r "/proc/$HS_PID/cmdline" ]; then
		HS_PID=$(for p in /proc/[0-9]*; do
			[ -r "$p/cmdline" ] || continue
			tr '\0' ' ' < "$p/cmdline" 2>/dev/null | grep -qF "$WORK/config.yaml" && echo "${p##*/}" && break
		done)
	fi
	if [ -n "$HS_PID" ] && [ -r "/proc/$HS_PID/cmdline" ]; then
		if tr '\0' ' ' < "/proc/$HS_PID/cmdline" 2>/dev/null | grep -qF "$WORK/config.yaml"; then
			kill "$HS_PID" 2>/dev/null || true
		else
			echo "peerrelay: refusing to kill Headscale PID $HS_PID (not this run)" >&2
			rc=1
		fi
	fi
	# Remove only the exact named network resources from the manifest.
	for ns in $NS_ALL; do
		ip netns exec "$ns" tc qdisc del dev eth0 root 2>/dev/null || true
	done
	for veth in "$VETH_A" "$VETH_B" "$VETH_C"; do
		ip link del "$veth" 2>/dev/null || true
	done
	for ns in $NS_ALL; do
		ip netns del "$ns" 2>/dev/null || true
	done
	ip link del "$BRIDGE" 2>/dev/null || true
	# Remove only the run directory. All state dirs were created under it.
	[ -d "$WORK" ] && rm -rf -- "$WORK"
	[ -f "$RUN_ROOT/latest" ] && [ "$(cat "$RUN_ROOT/latest")" = "$RUN_ID" ] && rm -f "$RUN_ROOT/latest"
	echo "peerrelay: cleaned run $RUN_ID (rc=$rc)"
	return "$rc"
}

# manifest_set updates a KEY='value' line in the ownership manifest. Values are
# single-quoted; the harness only writes generated names/PIDs/IPs.
manifest_set() {
	local key=$1 value=$2
	[ -f "$MANIFEST" ] || { echo "peerrelay: no manifest to update" >&2; return 1; }
	local tmp="$MANIFEST.tmp"
	grep -v "^${key}=" "$MANIFEST" > "$tmp" || true
	printf "%s='%s'\n" "$key" "$value" >> "$tmp"
	mv "$tmp" "$MANIFEST"
}

# install_trap is called by setup only. On abort, clean the just-created run.
setup_trap() { [ -n "$WORK" ] && [ -f "$WORK/manifest.sh" ] && cleanup_run || true; }

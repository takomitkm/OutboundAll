#!/bin/bash
# Fail-closed acceptance for direct -> self Peer Relay -> DERP, recovery,
# negative authorization (forced relay candidate), and restart. Run setup.sh
# first. Returns nonzero if any assertion fails; cleans ONLY this run.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/common.sh"
load_run || die "cannot load run"
EV="$WORK/evidence"
mkdir -p "$EV"
A_IP=$(cat "$WORK/A-ip"); B_IP=$(cat "$WORK/B-ip"); C_IP=$(cat "$WORK/C-ip")
FAIL=0

# accept.sh owns cleanup of the run it attached to, on success or failure.
# Write the exit status before cleanup removes the run directory.
accept_cleanup() {
	rc=$?
	mkdir -p "$EV" 2>/dev/null || true
	echo "ACCEPT_EXIT=$rc" > "$EV/exit-status.txt" 2>/dev/null || true
	# Archive non-secret evidence into the repo before the run dir is removed.
	local archive="$REPO/docs/v2-evidence/peerrelay/$RUN_ID"
	mkdir -p "$archive" 2>/dev/null || true
	for f in environment.txt transitions.log checks.log positive-relay-sessions.log negative-relay-sessions.log exit-status.txt; do
		[ -f "$EV/$f" ] && cp "$EV/$f" "$archive/" 2>/dev/null || true
	done
	[ -f "$WORK/policy.applied.json" ] && cp "$WORK/policy.applied.json" "$archive/" 2>/dev/null || true
	local run="$RUN_ID"
	trap - EXIT INT TERM
	cleanup_run || rc=1
	echo "EVIDENCE_ARCHIVE=$archive" >&2
	exit "$rc"
}
trap accept_cleanup EXIT INT TERM

tsA() { ip netns exec "$NS_A" env SSL_CERT_FILE="$WORK/tls-cert.pem" "$TS" --socket="$STATE_A/tailscaled.sock" "$@"; }
tsB() { ip netns exec "$NS_B" env SSL_CERT_FILE="$WORK/tls-cert.pem" "$TS" --socket="$STATE_B/tailscaled.sock" "$@"; }
tsC() { ip netns exec "$NS_C" env SSL_CERT_FILE="$WORK/tls-cert.pem" "$TS" --socket="$STATE_C/tailscaled.sock" "$@"; }
check() { if [ "$1" = 0 ]; then echo "PASS: $2" | tee -a "$EV/checks.log"; else echo "FAIL: $2" | tee -a "$EV/checks.log"; FAIL=1; fi; }

path_to_A() { # path_to_A <pinger-fn>
	local out; out=$("$1" ping --until-direct=false -c 1 "$A_IP" 2>&1)
	case "$out" in
		*"via peer-relay("*) echo peer-relay ;;
		*"via DERP("*)       echo derp ;;
		*"via 10.210."*)     echo direct ;;
		*)                   echo none ;;
	esac
}
poll() { # poll <fn> <want> <n> <label>
	local fn=$1 want=$2 n=$3 label=$4 got=""
	for i in $(seq 1 "$n"); do
		got=$(path_to_A "$fn")
		printf '%s %s poll=%s path=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$label" "$i" "$got" >> "$EV/transitions.log"
		[ "$got" = "$want" ] && { echo "$got"; return 0; }
		sleep 4
	done
	echo "$got"; return 1
}

# Drop only direct UDP tuples; relay port and DERP stay reachable.
block_direct_pair() { # <ns> <src-lan> <dst-lan> <src-port> <dst-port>
	local ns=$1 slan=$2 dlan=$3 sport=$4 dport=$5
	ip netns exec "$ns" tc qdisc del dev eth0 root 2>/dev/null || true
	ip netns exec "$ns" tc qdisc add dev eth0 root handle 1: prio
	ip netns exec "$ns" tc filter add dev eth0 parent 1: protocol ip prio 1 flower \
		ip_proto udp src_port "$sport" dst_ip "$dlan" action drop
	ip netns exec "$ns" tc filter add dev eth0 parent 1: protocol ip prio 1 flower \
		ip_proto udp dst_port "$dport" dst_ip "$slan" action drop
}
block_direct() {
	ip netns exec "$NS_A" tc qdisc del dev eth0 root 2>/dev/null || true
	ip netns exec "$NS_A" tc qdisc add dev eth0 root handle 1: prio
	ip netns exec "$NS_A" tc filter add dev eth0 parent 1: protocol ip prio 1 flower \
		ip_proto udp src_port "$A_PORT" dst_ip "$B_LAN" action drop
	ip netns exec "$NS_A" tc filter add dev eth0 parent 1: protocol ip prio 1 flower \
		ip_proto udp src_port "$A_PORT" dst_ip "$C_LAN" action drop
	ip netns exec "$NS_B" tc qdisc del dev eth0 root 2>/dev/null || true
	ip netns exec "$NS_B" tc qdisc add dev eth0 root handle 1: prio
	ip netns exec "$NS_B" tc filter add dev eth0 parent 1: protocol ip prio 1 flower \
		ip_proto udp dst_port "$A_PORT" dst_ip "$A_LAN" action drop
	ip netns exec "$NS_C" tc qdisc del dev eth0 root 2>/dev/null || true
	ip netns exec "$NS_C" tc qdisc add dev eth0 root handle 1: prio
	ip netns exec "$NS_C" tc filter add dev eth0 parent 1: protocol ip prio 1 flower \
		ip_proto udp dst_port "$A_PORT" dst_ip "$A_LAN" action drop
}
unblock_direct() {
	for ns in "$NS_A" "$NS_B" "$NS_C"; do ip netns exec "$ns" tc qdisc del dev eth0 root 2>/dev/null || true; done
}

: > "$EV/transitions.log"; : > "$EV/checks.log"
printf 'run_id=%s head=%s tailscale=%s headscale=%s\n' \
	"$RUN_ID" "$(cd "$REPO" && git rev-parse HEAD)" \
	"$(cd "$REPO" && .e2e-deps/ts1064/tailscale --version 2>&1 | head -1)" \
	"$(cd "$REPO" && .e2e-deps/headscale-0.29.8 version 2>&1 | head -1)" > "$EV/environment.txt"
unblock_direct

# --- A: direct P2P -----------------------------------------------------------
got=$(poll tsB direct 10 "A-direct"); check "$([ "$got" = direct ] && echo 0 || echo 1)" "A direct P2P preferred (got $got)"

# --- B: relay-to-self --------------------------------------------------------
tsA set --relay-server-port="$RELAY_PORT" --relay-server-static-endpoints="$A_LAN:$RELAY_PORT" >/dev/null 2>&1
block_direct
got=$(poll tsB peer-relay 12 "B-relay-to-self"); check "$([ "$got" = peer-relay ] && echo 0 || echo 1)" "B peer-relay selected to A (got $got)"
tsA debug peer-relay-sessions > "$EV/positive-relay-sessions.log" 2>&1
grep -q 'Sessions count: [1-9]' "$EV/positive-relay-sessions.log"; check $? "B A's relay server has an active session"
grep -q "$B_LAN:" "$EV/positive-relay-sessions.log"; check $? "B session is with B (no third relay)"

# --- C: DERP fallback --------------------------------------------------------
tsA set --relay-server-port="" >/dev/null 2>&1
got=$(poll tsB derp 10 "C-derp"); check "$([ "$got" = derp ] && echo 0 || echo 1)" "C DERP final fallback (got $got)"

# --- D: recovery -------------------------------------------------------------
tsA set --relay-server-port="$RELAY_PORT" --relay-server-static-endpoints="$A_LAN:$RELAY_PORT" >/dev/null 2>&1
got=$(poll tsB peer-relay 10 "D-relay-restored"); check "$([ "$got" = peer-relay ] && echo 0 || echo 1)" "D relay restores from DERP (got $got)"
unblock_direct
got=$(poll tsB direct 10 "D-direct-restored"); check "$([ "$got" = direct ] && echo 0 || echo 1)" "D direct upgrades from relay (got $got)"
block_direct
got=$(poll tsB peer-relay 10 "D-relay-again"); check "$([ "$got" = peer-relay ] && echo 0 || echo 1)" "D relay returns after direct loss (got $got)"

# --- E: negative authorization (both A-B and A-C direct blocked) -----------
# C now has no direct path. Untagged C must not receive a relay allocation
# through A; with no relay it either falls back to DERP or has no permitted
# path at all (both are acceptable negatives). The decisive evidence is A's
# relay session table: B present, C absent.
gotC=$(poll tsC derp 6 "E-unauthorized-C-derp")
if [ "$gotC" = derp ] || [ "$gotC" = none ]; then check 0 "E unauthorized C has no relay path (got $gotC)"; else check 1 "E unauthorized C unexpectedly reached A via $gotC"; fi
tsA debug peer-relay-sessions > "$EV/negative-relay-sessions.log" 2>&1
grep -q "$B_LAN:" "$EV/negative-relay-sessions.log"; check $? "E authorized B session still present in A's relay"
if grep -q "$C_LAN:" "$EV/negative-relay-sessions.log"; then check 1 "E unauthorized C must have NO relay session on A"; else check 0 "E unauthorized C has no relay session on A"; fi
if grep -q 'autogroup:member' "$WORK/policy.applied.json"; then check 1 "E no broad autogroup:member grant"; else check 0 "E no broad autogroup:member grant"; fi

# --- F: restart of standalone tailscaled (documented as CLI-only) -----------
unblock_direct
kill "$(cat "$STATE_A/tailscaled.pid" 2>/dev/null || echo 0)" 2>/dev/null || true
sleep 2
nohup env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u all_proxy \
	NO_PROXY="$HS_IP" no_proxy="$HS_IP" SSL_CERT_FILE="$WORK/tls-cert.pem" \
	ip netns exec "$NS_A" "$TSD" --tun=tailscale0 --statedir="$STATE_A" \
	--socket="$STATE_A/tailscaled.sock" --port="$A_PORT" --verbose=4 >> "$STATE_A/tailscaled.log" 2>&1 &
manifest_set PID_A "$!"
for _ in $(seq 1 30); do tsA ip -4 >/dev/null 2>&1 && break; sleep 1; done
got=$(poll tsB direct 10 "F-after-A-restart"); check "$([ "$got" = direct ] && echo 0 || echo 1)" "F direct works after CLI A restart (got $got)"

echo "RESULT: FAIL=$FAIL" | tee -a "$EV/checks.log"
exit "$FAIL"

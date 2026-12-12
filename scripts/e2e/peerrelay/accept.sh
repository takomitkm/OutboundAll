#!/bin/bash
# Fail-closed acceptance for direct -> self Peer Relay -> DERP, plus recovery,
# negative authorization, and restart/failure. Run setup.sh first.
# Returns nonzero if any assertion fails.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/common.sh"

[ -f "$WORK/a-ip" ] || die "run setup.sh first (missing $WORK/a-ip)"
EV=${PEERRELAY_EVIDENCE:-$WORK/evidence}
mkdir -p "$EV"
A_IP=$(cat "$WORK/a-ip"); B_IP=$(cat "$WORK/b-ip"); C_IP=$(cat "$WORK/c-ip")
A_LAN=10.200.0.10; B_LAN=10.200.0.11
FAIL=0

tsA() { ip netns exec prA env SSL_CERT_FILE="$WORK/tls-cert.pem" "$TS" --socket=/root/prA/tailscaled.sock "$@"; }
tsB() { ip netns exec prB env SSL_CERT_FILE="$WORK/tls-cert.pem" "$TS" --socket=/root/prB/tailscaled.sock "$@"; }
tsC() { ip netns exec prC env SSL_CERT_FILE="$WORK/tls-cert.pem" "$TS" --socket=/root/prC/tailscaled.sock "$@"; }
check() { if [ "$1" = 0 ]; then echo "PASS: $2" | tee -a "$EV/checks.log"; else echo "FAIL: $2" | tee -a "$EV/checks.log"; FAIL=1; fi; }

# path_to_A <pinger-fn> : classify the observed path to A from a fresh ping.
path_to_A() {
	local out; out=$("$1" ping --until-direct=false -c 1 "$A_IP" 2>&1)
	case "$out" in
		*"via peer-relay("*) echo peer-relay ;;
		*"via DERP("*)       echo derp ;;
		*"via 10.200.0."*)   echo direct ;;
		*)                   echo none ;;
	esac
}

poll() { # poll <pinger-fn> <want> <n> <label>
	local fn=$1 want=$2 n=$3 label=$4 got=""
	for i in $(seq 1 "$n"); do
		got=$(path_to_A "$fn")
		printf '%s %s poll=%s path=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$label" "$i" "$got" >> "$EV/transitions.log"
		[ "$got" = "$want" ] && { echo "$got"; return 0; }
		sleep 4
	done
	echo "$got"; return 1
}

block_direct() { # drop only the A<->B direct UDP tuple
	ip netns exec prA tc qdisc del dev eth0 root 2>/dev/null || true
	ip netns exec prA tc qdisc add dev eth0 root handle 1: prio
	ip netns exec prA tc filter add dev eth0 parent 1: protocol ip prio 1 flower ip_proto udp src_port "$A_PORT" dst_ip "$B_LAN" action drop
	ip netns exec prB tc qdisc del dev eth0 root 2>/dev/null || true
	ip netns exec prB tc qdisc add dev eth0 root handle 1: prio
	ip netns exec prB tc filter add dev eth0 parent 1: protocol ip prio 1 flower ip_proto udp dst_port "$A_PORT" dst_ip "$A_LAN" action drop
}
unblock_direct() {
	ip netns exec prA tc qdisc del dev eth0 root 2>/dev/null || true
	ip netns exec prB tc qdisc del dev eth0 root 2>/dev/null || true
}

: > "$EV/transitions.log"; : > "$EV/checks.log"
unblock_direct

# --- Test A: direct P2P ------------------------------------------------------
got=$(poll tsB direct 10 "A-direct"); check "$([ "$got" = direct ] && echo 0 || echo 1)" "A direct P2P preferred (got $got)"

# --- Test B: relay-to-self ---------------------------------------------------
tsA set --relay-server-port="$RELAY_PORT" --relay-server-static-endpoints="$A_IP:$RELAY_PORT" >/dev/null 2>&1
block_direct
got=$(poll tsB peer-relay 12 "B-relay-to-self"); check "$([ "$got" = peer-relay ] && echo 0 || echo 1)" "B peer-relay selected to A (got $got)"
tsA debug peer-relay-sessions > "$EV/b-sessions.log" 2>&1
grep -q 'Sessions count: [1-9]' "$EV/b-sessions.log"; check $? "B A's relay server has an active session"
grep -q "$B_LAN:" "$EV/b-sessions.log"; check $? "B session is with B (no third relay)"

# --- Test C: DERP fallback ---------------------------------------------------
tsA set --relay-server-port="" >/dev/null 2>&1
got=$(poll tsB derp 10 "C-derp"); check "$([ "$got" = derp ] && echo 0 || echo 1)" "C DERP final fallback (got $got)"

# --- Test D: recovery --------------------------------------------------------
tsA set --relay-server-port="$RELAY_PORT" --relay-server-static-endpoints="$A_IP:$RELAY_PORT" >/dev/null 2>&1
got=$(poll tsB peer-relay 10 "D-relay-restored"); check "$([ "$got" = peer-relay ] && echo 0 || echo 1)" "D relay restores from DERP (got $got)"
unblock_direct
got=$(poll tsB direct 10 "D-direct-restored"); check "$([ "$got" = direct ] && echo 0 || echo 1)" "D direct upgrades from relay (got $got)"
block_direct
got=$(poll tsB peer-relay 10 "D-relay-again"); check "$([ "$got" = peer-relay ] && echo 0 || echo 1)" "D relay returns after direct loss (got $got)"

# --- Test E: negative authorization -----------------------------------------
# C is untagged (not tag:peer-relay-client) and must not get a relay path to A.
gotC=$(poll tsC peer-relay 4 "E-unauthorized-C")
if [ "$gotC" = peer-relay ]; then check 1 "E unauthorized C must NOT use A as relay (got $gotC)"; else check 0 "E unauthorized C denied relay path (got $gotC)"; fi

# --- Test F: restart / failure ----------------------------------------------
unblock_direct
# A restart: relay server should come back after re-arming.
kill "$(cat /root/prA/tailscaled.pid)" 2>/dev/null || true
sleep 2
start_A() {
	nohup env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u all_proxy \
		NO_PROXY="$HS_IP" no_proxy="$HS_IP" SSL_CERT_FILE="$WORK/tls-cert.pem" \
		ip netns exec prA "$TSD" --tun=tailscale0 --statedir=/root/prA \
		--socket=/root/prA/tailscaled.sock --port="$A_PORT" --verbose=4 >> /root/prA/tailscaled.log 2>&1 &
	echo $! > /root/prA/tailscaled.pid
}
start_A
for _ in $(seq 1 30); do tsA ip -4 >/dev/null 2>&1 && break; sleep 1; done
tsA set --relay-server-port="$RELAY_PORT" --relay-server-static-endpoints="$A_IP:$RELAY_PORT" >/dev/null 2>&1
got=$(poll tsB direct 10 "F-after-A-restart"); check "$([ "$got" = direct ] && echo 0 || echo 1)" "F direct works after A restart (got $got)"

unblock_direct
echo "RESULT: FAIL=$FAIL" | tee -a "$EV/checks.log"
exit "$FAIL"

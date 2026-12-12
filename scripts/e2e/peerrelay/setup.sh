#!/bin/bash
# Bring up Headscale v0.29.8 (embedded DERP) and three tailscaled namespaces
# for the Peer Relay relay-to-self E2E. Root required. Idempotent: cleans up a
# previous run of THIS harness first.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=common.sh
. "$HERE/common.sh"

prereqs
cleanup_namespaces
sleep 1
mkdir -p "$WORK"
rm -rf /root/prA /root/prB /root/prC
mkdir -p /root/prA /root/prB /root/prC

# ---- bridge + namespaces (never the host default route) --------------------
ip link add "$BRIDGE" type bridge
ip addr add "$HS_IP/24" dev "$BRIDGE"
ip link set "$BRIDGE" up
for pair in "prA $A_IP" "prB $B_IP" "prC $C_IP"; do
	set -- $pair; ns=$1; ip=$2
	ip netns add "$ns"
	ip link add "veth-$ns" type veth peer name eth0 netns "$ns"
	ip link set "veth-$ns" master "$BRIDGE"
	ip link set "veth-$ns" up
	ip netns exec "$ns" ip addr add "$ip/24" dev eth0
	ip netns exec "$ns" ip link set eth0 up
	ip netns exec "$ns" ip link set lo up
	ip netns exec "$ns" ip route add default via "$HS_IP"
done

# ---- TLS cert for the control URL IP ---------------------------------------
cd "$WORK"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
	-keyout tls-key.pem -out tls-cert.pem -days 3 -subj '/CN=pr-hs' \
	-addext "subjectAltName=IP:$HS_IP,IP:127.0.0.1,DNS:localhost" 2>/dev/null

# ---- Headscale with a LIVE embedded DERP -----------------------------------
cat > "$WORK/config.yaml" <<YAML
server_url: https://$HS_IP:18083
listen_addr: 0.0.0.0:18083
metrics_listen_addr: 127.0.0.1:19097
grpc_listen_addr: 127.0.0.1:50450
grpc_allow_insecure: true
noise:
  private_key_path: $WORK/noise_private.key
prefixes:
  v4: 100.64.0.0/10
  v6: fd7a:115c:a1e0::/48
  allocation: sequential
derp:
  server:
    enabled: true
    region_id: 999
    region_code: headscale
    region_name: Headscale Embedded DERP
    verify_clients: true
    stun_listen_addr: "0.0.0.0:3478"
    private_key_path: $WORK/derp.key
    automatically_add_embedded_derp_region: true
  urls: []
  paths: []
  auto_update_enabled: false
  update_frequency: 24h
database:
  type: sqlite
  sqlite:
    path: $WORK/db.sqlite
dns:
  magic_dns: false
  override_local_dns: false
unix_socket: $WORK/headscale.sock
policy:
  mode: database
tls_cert_path: $WORK/tls-cert.pem
tls_key_path: $WORK/tls-key.pem
disable_check_updates: true
log:
  level: info
YAML

nohup "$HS" serve -c "$WORK/config.yaml" > "$WORK/hs.log" 2>&1 &
echo $! > "$WORK/hs.pid"
code=""
for _ in $(seq 1 40); do
	code=$(curl -s --cacert "$WORK/tls-cert.pem" -o /dev/null -w '%{http_code}' "https://$HS_IP:18083/health" || true)
	[ "$code" = 200 ] && break
	sleep 1
done
[ "$code" = 200 ] || { tail -30 "$WORK/hs.log"; die "headscale did not come up"; }
echo "hs_health=$code"

"$HS" -c "$WORK/config.yaml" users create pr >/dev/null 2>&1 || true
USER_ID=$("$HS" -c "$WORK/config.yaml" users list -o json | python3 -c 'import sys,json;print(json.load(sys.stdin)[0]["id"])')

# ---- least-privilege tag policy --------------------------------------------
# Role tags: A carries tag:peer-relay; B carries tag:peer-relay-client; C is
# untagged (plain member) and must NOT be able to use A as a relay. Two grants:
#   1. client -> relay : the client may allocate on the relay server.
#   2. relay  -> relay : the relay may use itself (relay-to-self), which
#      Headscale's reversed companion rule turns into A->A cap/relay-target.
# autogroup:member is deliberately NOT used here.
cat > "$WORK/policy.hujson" <<'JSON'
{
  "tagOwners": {
    "tag:peer-relay":        ["pr@"],
    "tag:peer-relay-client": ["pr@"]
  },
  "grants": [
    { "src": ["tag:peer-relay-client"], "dst": ["tag:peer-relay"], "ip": ["*"], "app": { "tailscale.com/cap/relay": [] } },
    { "src": ["tag:peer-relay"],        "dst": ["tag:peer-relay"], "ip": ["*"], "app": { "tailscale.com/cap/relay": [] } }
  ]
}
JSON
"$HS" -c "$WORK/config.yaml" policy set --file "$WORK/policy.hujson" >/dev/null 2>&1 \
	|| { "$HS" -c "$WORK/config.yaml" policy check --file "$WORK/policy.hujson"; die "policy set failed"; }
"$HS" -c "$WORK/config.yaml" policy get -o json > "$WORK/policy.applied.json" 2>/dev/null || true

# ---- three TUN tailscaled instances ----------------------------------------
start_ts() {
	ns=$1; port=$2
	nohup env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u all_proxy \
		NO_PROXY="$HS_IP" no_proxy="$HS_IP" SSL_CERT_FILE="$WORK/tls-cert.pem" \
		ip netns exec "$ns" "$TSD" --tun=tailscale0 --statedir="/root/$ns" \
		--socket="/root/$ns/tailscaled.sock" --port="$port" --verbose=4 > "/root/$ns/tailscaled.log" 2>&1 &
	echo $! > "/root/$ns/tailscaled.pid"
}

up_ts() {
	ns=$1; host=$2; tags=$3
	KEY=$("$HS" -c "$WORK/config.yaml" preauthkeys create --user "$USER_ID" --reusable=false --ephemeral=true --expiration 24h ${tags:+--tags "$tags"} | tail -1)
	case "$KEY" in hskey-*) ;; *) die "preauth $ns failed: $KEY" ;; esac
	ip netns exec "$ns" env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u all_proxy \
		NO_PROXY="$HS_IP" no_proxy="$HS_IP" SSL_CERT_FILE="$WORK/tls-cert.pem" \
		"$TS" --socket="/root/$ns/tailscaled.sock" up \
		--login-server "https://$HS_IP:18083" --authkey "$KEY" --hostname "$host" \
		--accept-dns=false --accept-routes=false > "/root/$ns/up.log" 2>&1 \
		|| { tail -20 "/root/$ns/up.log"; die "up $ns failed"; }
}

start_ts prA "$A_PORT"
start_ts prB "$B_PORT"
start_ts prC "$C_PORT"
for ns in $NS_ALL; do
	for _ in $(seq 1 40); do [ -S "/root/$ns/tailscaled.sock" ] && break; sleep 1; done
done

up_ts prA pr-a "tag:peer-relay"
up_ts prB pr-b "tag:peer-relay-client"
up_ts prC pr-c ""

for ns in A B C; do
	lower=$(echo "$ns" | tr 'A-Z' 'a-z')
	for _ in $(seq 1 60); do
		ip=$(ip netns exec "pr$ns" env SSL_CERT_FILE="$WORK/tls-cert.pem" "$TS" --socket="/root/pr$ns/tailscaled.sock" ip -4 2>/dev/null | head -1)
		[ -n "$ip" ] && break
		sleep 1
	done
	[ -n "$ip" ] || die "node pr$ns got no tailnet IP"
	echo "$ip" > "$WORK/$lower-ip"
	echo "$lower-ip=$ip"
done

# ---- enable A as a Peer Relay server ---------------------------------------
ip netns exec prA env SSL_CERT_FILE="$WORK/tls-cert.pem" "$TS" --socket=/root/prA/tailscaled.sock \
	set --relay-server-port="$RELAY_PORT" --relay-server-static-endpoints="$A_IP:$RELAY_PORT" \
	|| die "failed to enable relay server on A"

# Warm the direct path.
ip netns exec prB env SSL_CERT_FILE="$WORK/tls-cert.pem" "$TS" --socket=/root/prB/tailscaled.sock \
	ping -c 3 "$(cat "$WORK/a-ip")" > "$WORK/ping-warm.log" 2>&1 || true
echo "warm_ping: $(tail -1 "$WORK/ping-warm.log")"
# Success: disarm the abort trap so the topology stays up for accept.sh.
trap - EXIT INT TERM
echo "SETUP_OK"

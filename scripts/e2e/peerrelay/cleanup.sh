#!/bin/bash
# Tear down ONLY the resources created by setup.sh for this harness:
# the prA/prB/prC namespaces, their veths, the br-pr bridge, and the Headscale
# process. It never touches unrelated namespaces, the host default route, or
# production firewall rules.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/common.sh"

for ns in $NS_ALL; do
	ip netns exec "$ns" tc qdisc del dev eth0 root 2>/dev/null || true
	ip link del "veth-$ns" 2>/dev/null || true
	ip netns del "$ns" 2>/dev/null || true
done
for ns in $NS_ALL; do
	[ -f "/root/$ns/tailscaled.pid" ] && kill "$(cat "/root/$ns/tailscaled.pid")" 2>/dev/null || true
done
[ -f "$WORK/hs.pid" ] && kill "$(cat "$WORK/hs.pid")" 2>/dev/null || true
ip link del "$BRIDGE" 2>/dev/null || true
rm -rf /root/prA /root/prB /root/prC
echo "peerrelay: cleaned up namespaces, bridge, and Headscale"

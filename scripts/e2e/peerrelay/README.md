# Peer Relay relay-to-self E2E (native Tailscale)

Reproducible network-environment verification for **direct → native Peer Relay
(destination node relays to itself) → DERP**. One Linux host, three network
namespaces, no third relay machine.

## What it proves

- A is both the target Node and its own Tailscale Peer Relay server.
- B reaches A through A's own relay when the direct A↔B UDP tuple is blocked.
- The path is reported from Tailscale runtime diagnostics
  (`peer-relay(ip:port:vni:N)`), not inferred from ping success.
- DERP remains the final fallback; direct recovers when the block lifts.
- An **unauthorized** node (untagged C) does not get a relay path (negative
  authorization), while the least-privilege tag policy still allows B and A.

## What it does NOT prove

- It is **not** a real two-router Easy-NAT + Hard-NAT Internet test. Direct
  connectivity is removed with `tc flower` on a single host.
- It does not exercise the OutboundAll SSH application layer (CA, host-key
  pinning, PQ KEX, revocation). Those are covered by the Go integration tests
  and are independent of the relay data path.

## Prerequisites

- Root on Linux (network namespaces + `tc`).
- `ip`, `tc`, `openssl`, `curl`, `python3`.
- Pinned binaries via `fetch-deps.sh` (Tailscale 1.106.4, Headscale v0.29.8).

## Run

```bash
scripts/e2e/peerrelay/fetch-deps.sh
sudo scripts/e2e/peerrelay/setup.sh
sudo scripts/e2e/peerrelay/accept.sh    # nonzero exit on any failed assertion
sudo scripts/e2e/peerrelay/cleanup.sh   # or rely on setup.sh's EXIT trap
```

Evidence (transition log, per-test logs) lands in `$PEERRELAY_WORK/evidence`
(default `/root/pr-e2e/evidence`).

## Topology

| endpoint | address | role |
|---|---|---|
| br-pr | 10.200.0.254 | host bridge, Headscale control + embedded DERP |
| prA | 10.200.0.10 | target Node + Peer Relay server (UDP/40000), `tag:peer-relay` |
| prB | 10.200.0.11 | client, `tag:peer-relay-client` |
| prC | 10.200.0.12 | untagged, unauthorized (negative test) |

## Least-privilege policy

See `docs/V2_PEER_RELAY_SELF.md`. `setup.sh` applies the tag-based policy and
never uses the broad `autogroup:member` grant.

## Safety

- Uses dedicated state under `/root/pr-e2e` and `/root/pr{A,B,C}`.
- Never overwrites the user's Headscale config.
- Never modifies the host default route or production firewall rules.
- `setup.sh` installs an EXIT/INT/TERM trap that removes only the namespaces,
  veths, and bridge it created.

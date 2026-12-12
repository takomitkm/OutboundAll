# V2 — direct P2P first, self-hosted Peer Relay second, DERP last (2026-12-12)

## Result

Verified on the exact pinned versions:

- `tailscale.com v1.106.3` (embedded via `tsnet`), client capability version 152.
- `tailscaled`/`tailscale` **1.106.4** (E2E harness).
- **Headscale v0.29.8** with grants/app-capability support.

The destination node **can be its own Tailscale Peer Relay**. The Easy-NAT /
Hard-NAT-style topology was reproduced (one UDP-reachable endpoint acting as
target + relay, one endpoint whose direct path is blocked) and verified as
`peer-relay` from Tailscale's own runtime state. No third relay machine, SSH
reverse tunnel, custom TCP proxy, WireGuard reimplementation, or custom packet
forwarding was used.

## Product integration (installation, configuration, diagnostics)

Peer Relay is opt-in and configured through the real Node workflow:

```bash
# Fresh install, relay enabled on A
v2 node install --token ... --tailnet-control-url ... --peer-relay-port 40000 \
  --peer-relay-static-endpoint 203.0.113.5:40000   # repeatable, optional

# Existing installation: update without re-enrollment or identity loss
v2 node configure --peer-relay-port 40000 \
  --peer-relay-static-endpoint 203.0.113.5:40000 --restart
v2 node configure --peer-relay-port 0 --restart    # disable
v2 node configure --clear-peer-relay-static-endpoints --restart
v2 node configure --restart-only              # restart without changing config
```

- `configure` changes **only** the named fields; tsnet state, SSH host key,
  enrollment state, allowlist, PQ policy, and autostart are preserved.
- Config is validated before the atomic write. With `--restart`, stop must be
  acknowledged and the old Node must actually exit before a new one starts;
  on any start/readiness failure the previous config is restored atomically
  with permissions/ACLs reapplied, the old Node is restarted and verified, and
  both primary and rollback errors are reported. Without `--restart`, a running
  Node is explicitly told a restart is required (no implicit restart).
- Fresh installs default to `peer_relay_port = 0` (disabled).

Canonical config fields (owned by `internal/configv2`, forwarded by
`internal/config/v2`):

```json
{
  "node": {
    "tailnet": {
      "peer_relay_port": 40000,
      "peer_relay_static_endpoints": []
    }
  }
}
```

User-visible diagnostics (`v2 node status`, also in IPC `NodeStatus`):

```text
PEER-RELAY       = running port=40000 sessions=1
PEER-PATHS:
  nodekey:...          path=peer-relay via=10.210.N.10:40000:vni:1
```

Path values come from `ipnstate.PeerStatus` (`direct`, `peer-relay`, `derp`,
`none`) — never from ping success, and never merely from the relay server being
enabled. Relay-server session count is kept distinct from the Node's own
outgoing relay client paths.

## Implementation invariants (verified against pinned Tailscale v1.106.3)

| Concern | Mechanism |
|---|---|
| Register the feature | `internal/tailnet/v2/provider.go` blank-imports `tailscale.com/feature/relayserver`. `tsnet` deliberately does not import it (`feature.Register` docs). |
| Enable server | `ipn.Prefs.RelayServerPort` via `LocalClient.EditPrefs`. `ipnlocal` sets `Hostinfo.PeerRelay` from it (`ipn/ipnlocal/local.go:7102`). Config is authoritative: port 0 clears a persisted pref on restart (fixed defect found by the live test). |
| Advertise endpoint | `net/udprelay/server.go:455` `addrDiscoveryLoop`: local addresses + cloud metadata + STUN via DERP, plus optional static `AddrPort`s, advertised over disco. |
| Grant permission | Server checks `nodeHasCap(filt, requester, self, peercap.Relay)` (`magicsock.go:2603`); client needs `peercap.RelayTarget` (`:3074`, `:3538`). Capability version must be ≥ 121; v1.106.3 is capver 152. |
| Relay to self | `updateRelayServersSet` appends `self` (`magicsock.go:3065`); upstream test `self-candidate-relay-server` (`magicsock_test.go:4348`) covers A→A. |
| Relay-to-self forwarding | `sendDiscoAllocateUDPRelayEndpointRequest` short-circuits when `dstKey == selfNodeKey` (`magicsock.go:2053-2065`); `onUDPRelayAllocResp` has an explicit "we can peer relay through ourselves" branch (`:619-630`). |
| WireGuard encryption | The relay forwards Geneve-encapsulated, already-encrypted WireGuard packets by `netip.AddrPort` binding; it holds no WireGuard keys and cannot decrypt traffic. |
| Disable | Port 0 clears the pref; native server stops and releases the UDP port (verified by the live test reading `/proc/net/udp`). |

### Host networking

- The relay server binds a **host UDP socket** on all suitable interfaces at
  `peer_relay_port` (Tailscale's `udprelay.NewServer`). This is the only host
  socket the Node opens; the SSH service remains `127.0.0.1` only.
- Static endpoints change only **advertisement**, not binding.
- Firewall: allow inbound UDP on the relay port from tailnet peers. An occupied
  port fails to bind; Tailscale logs the error and `peer_relay` will not be
  selected — DERP still works. The relay port must not conflict with another
  local UDP listener.
- After an interface/network change or restart, Tailscale's own discovery
  re-advertises endpoints (20–26 s cycle) and prefs persist; config remains
  authoritative at startup.
- The relay never exposes the SSH listener: end-to-end WireGuard stays
  encrypted and the bridge still performs WhoIs + allowlist authorization.

## Why direct P2P stays first

Nothing disables or wraps Tailscale's selection: STUN/disco hole punching,
endpoint roaming, and direct-path upgrades are native. `betterAddr`
(`wgengine/magicsock/endpoint.go`) ranks non-Geneve direct endpoints above
Geneve-encapsulated relay endpoints; DERP remains a lower-priority fallback.
Observed recovery order: `direct → peer-relay → DERP → peer-relay → direct →
peer-relay → DERP`.

## Headscale v0.29.8 — least-privilege production policy

Headscale supports peer relays and grants (`docs/about/features.md`). A
`tailscale.com/cap/relay` grant compiles into a forward `CapGrant` plus a
**reversed companion** `CapGrant` carrying `tailscale.com/cap/relay-target`
(`hscontrol/policy/v2/filter.go:56`, `compiled.go:795`). A relay→relay grant is
therefore what gives A the A→A `relay-target` needed for relay-to-self.

Recommended minimum (role tags, no `autogroup:member`):

```hujson
{
  "tagOwners": {
    "tag:peer-relay":        ["owner@"],
    "tag:peer-relay-client": ["owner@"]
  },
  "grants": [
    { "src": ["tag:peer-relay-client"], "dst": ["tag:peer-relay"],
      "ip": ["*"], "app": { "tailscale.com/cap/relay": [] } },
    { "src": ["tag:peer-relay"],        "dst": ["tag:peer-relay"],
      "ip": ["*"], "app": { "tailscale.com/cap/relay": [] } }
  ]
}
```

- A (target + relay) carries `tag:peer-relay`; B carries
  `tag:peer-relay-client`; B does **not** need to run a relay server.
- Untagged C cannot allocate through A (negative test E in the harness).
- The broad `autogroup:member` grant is used only as a controlled fixture in
  the older `.tmp/` harness and is **not** the production recommendation.
- Capability version ≥ 121 is required for relay candidacy; both v1.106.3
  peers report 152.
- Node attribute `DisableRelayServer` is not consumed by OutboundAll; disabling
  is done by `peer_relay_port = 0`.

This does not weaken application authorization: relay capability only permits
allocating relay bindings. WhoIs, user/device registry, SSH CA, host-key
pinning, PQ-only KEX, and revocation are unchanged.

## Reproduce (tracked harness)

```bash
scripts/e2e/peerrelay/fetch-deps.sh     # pins versions + SHA-256 verification
sudo scripts/e2e/peerrelay/setup.sh     # unique RUN_ID, manifest, conflict checks
sudo scripts/e2e/peerrelay/accept.sh    # nonzero exit on any failed assertion; self-cleans
# Manual cleanup of a specific run (accept already cleans its own run):
sudo PEERRELAY_RUN_ID=<run-id> scripts/e2e/peerrelay/cleanup.sh
```

Every `setup.sh` gets a unique run ID; all namespaces, bridge, veths, state
directories and PIDs are derived from it and recorded in a private ownership
manifest. Cleanup removes only manifest-listed resources inside that run's
directory; conflicting pre-existing resources or subnet routes fail setup before
any host change. `accept.sh` archives evidence before cleaning its own run.

The harness uses three netns (A/B/C) with the embedded DERP, enables A's native
relay on UDP/40000, drops only the A↔B direct UDP tuple with `tc flower`, and
asserts: direct → peer-relay → DERP → peer-relay → direct → peer-relay → DERP,
plus negative authorization for untagged C and recovery after A restarts. It
never touches unrelated namespaces, the host default route, or production
firewall rules, and has EXIT/INT/TERM cleanup traps.

## Evidence boundary

Four distinct verification classes must not be conflated:

1. **Native Tailscale CLI namespace E2E** (`scripts/e2e/peerrelay/`): standalone
   `tailscaled` 1.106.4 in unique, owned netns. Proves Tailscale's native
   relay-to-self path selection and Headscale grant behavior. It does **not**
   prove the OutboundAll application path.
2. **OutboundAll embedded tsnet Provider live test**
   (`TestProviderPeerRelayLive`): real Headscale, real UDP socket verification,
   and same-state-dir restart recovery of the configured relay. Skipped unless
   `OUTBOUNDALL_LIVE_HEADSCALE` / `OUTBOUNDALL_LIVE_AUTHKEY` are supplied; a skip
   is not a passing live result.
3. **Full OutboundAll SSH application integration** (SSH User CA, host-key
   pinning, PQ-only KEX, revocation): covered by Go integration tests and
   unchanged by relay; not exercised by the namespace harness.
4. **Real two-router Internet NAT test**: not run (no second public NAT host).

Unit tests are not E2E. Binding the UDP port alone is not proof of
relay-to-self; the harness requires both a runtime `PeerRelay` path and an
active native relay-server session. Each harness run archives non-secret
evidence (HEAD, versions, transitions, positive/negative relay sessions,
cleanup result, exit status) under `docs/v2-evidence/peerrelay/<run-id>/`.

## Remaining outstanding

A real internet Easy NAT + Hard NAT deployment test has not been run (no second
public NAT host was available). All other acceptance items were verified in the
namespace harness and Go tests.

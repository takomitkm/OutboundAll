# V2 — direct P2P first, self-hosted Peer Relay second, DERP last (2026-12-12)

## Result

Verified on the exact pinned versions:

- `tailscale.com v1.106.3` (embedded via `tsnet`) — client capability version 152.
- `tailscaled`/`tailscale` **1.106.4** (E2E harness).
- **Headscale v0.29.8** with grants/app-capability support.

The destination node **can be its own Tailscale Peer Relay**. The exact
Easy-NAT + Hard-NAT-style topology was reproduced (one UDP-reachable endpoint
acting as target + relay, one endpoint whose direct path is blackholed), and
the connection was verified as `peer-relay` from Tailscale's own runtime state.
No third relay machine, SSH reverse tunnel, custom TCP proxy, or custom packet
forwarding was used.

## What changed in this repository

1. `internal/tailnet/v2/provider.go`
   - Blank-imports `tailscale.com/feature/relayserver`. `tsnet` deliberately
     does not import this feature, so without the import, setting the relay
     prefs would advertise willingness to relay but never bind a UDP server.
   - `configurePeerRelay` sets only `ipn.Prefs.RelayServerPort` and,
     optionally, `RelayServerStaticEndpoints` via `local.Client.EditPrefs`.
     This is Tailscale's native configuration API; no custom forwarding.
   - `PeerPaths(ctx)` reports the actual path from `ipnstate.PeerStatus`:
     `direct` (`CurAddr`) > `peer-relay` (`PeerRelay`) > `derp` (`Relay`).
   - `RelayServerSessions(ctx)` exposes `debug peer-relay-sessions` status.
2. `internal/configv2/config.go` + `internal/config/v2/config.go`
   - New opt-in fields `tailnet.peer_relay_port` (default `0` = disabled) and
     `tailnet.peer_relay_static_endpoints`. Static endpoints are validated as
     `netip.AddrPort`.
3. Tests
   - `internal/config/v2/peerrelay_test.go` — defaults, config round-trip,
     endpoint validation.
   - `internal/tailnet/v2/peerrelay_test.go` — path classification and the
     relay-server feature-registration invariant.
   - `internal/tailnet/v2/provider_live_test.go` — gated live test that proves
     the product's tsnet provider binds the configured relay UDP port.
   - `.tmp/e2e-peerrelay/{setup.sh,accept.sh}` — fail-closed 13-check E2E.

## Why direct P2P stays first

Nothing in the change disables or wraps Tailscale's own path selection:

- STUN/disco, UDP hole punching, endpoint roaming, and direct-path upgrades are
  all still handled by magicsock.
- `betterAddr` in `wgengine/magicsock/endpoint.go` ranks non-Geneve direct
  endpoints above Geneve-encapsulated relay endpoints; DERP is a separate
  lower-priority fallback (`bestAddr` is the best non-DERP path).
- DERP remains enabled; the relay is not made the default transport.

Observed recovery order in the E2E: `direct` -> `peer-relay` -> `DERP` ->
`peer-relay` -> `direct` -> `peer-relay` -> `DERP`.

## Relay-to-self: exact supported mechanism (v1.106.3 source)

| Concern | Mechanism |
|---|---|
| Enable target node as relay server | Set `ipn.Prefs.RelayServerPort` (CLI equivalent: `tailscale set --relay-server-port=N`). `ipnlocal` sets `Hostinfo.PeerRelay = prefs.RelayServerPort().Valid()` (`ipn/ipnlocal/local.go:7102`). |
| Advertise UDP relay endpoint | `net/udprelay/server.go:455` `addrDiscoveryLoop`: local addresses + cloud metadata + STUN via DERP (netcheck `OnlySTUN`), plus optional static `AddrPort`s. Advertised over disco as `UDPRelayEndpoint`. |
| Grant other endpoint permission | Relay server checks `nodeHasCap(filt, requester, self, peercap.Relay)` (`wgengine/magicsock/magicsock.go:2603`). Client considers a node a usable relay only with `peercap.RelayTarget` (`:3074`, `:3538`). Capability version must be >= 121 (`capVerIsRelayCapable`, `:3005`). |
| Select relay for traffic to the same node | `updateRelayServersSet` appends `self` to the node list (`:3065`), so a node can be its own relay candidate when its filter grants A->A `relay-target`. Upstream test `self-candidate-relay-server` (`magicsock_test.go:4348`) covers exactly this. |
| Relay-to-self forwarding | `sendDiscoAllocateUDPRelayEndpointRequest` detects `dstKey == selfNodeKey` and publishes the allocation over the eventbus in-process (`magicsock.go:2053-2065`); `onUDPRelayAllocResp` has an explicit "we can peer relay through ourselves" branch (`:619-630`). |
| End-to-end WireGuard | The relay server forwards Geneve-encapsulated, already-encrypted WireGuard packets by `netip.AddrPort` binding; it has no WireGuard keys and cannot decrypt traffic. |

## Headscale compatibility

Headscale v0.29.8 supports peer relays and grants (`docs/about/features.md`:
`- [x] Peer relays` / `- [x] Grants`). It compiles a
`tailscale.com/cap/relay` grant into a forward `CapGrant` and a reversed
companion `CapGrant` carrying `tailscale.com/cap/relay-target`
(`hscontrol/policy/v2/filter.go:56`, `compiled.go:795`). This is why one
symmetric grant is enough for both directions and for the self->self case.

Minimum policy used in the E2E (two nodes, same tailnet user):

```hujson
{
  "grants": [
    {
      "src": ["autogroup:member"],
      "dst": ["autogroup:member"],
      "ip": ["*"],
      "app": { "tailscale.com/cap/relay": [] }
    }
  ]
}
```

This policy was applied to Headscale 0.29.8 and produced `peer-relay` for
B->A with A as the relay. It does **not** weaken the application's authorization:
relay capability only permits allocating relay bindings, not using the SSH
service. The bridge still requires WhoIs + the OutboundAll allowlist (unchanged).

## Reproduce

```bash
# WSL Ubuntu, root. Uses .e2e-deps binaries already pinned in the repo.
bash .tmp/e2e-peerrelay/setup.sh
bash .tmp/e2e-peerrelay/accept.sh
```

The harness creates `prA` (Easy NAT analogue, UDP reachable) and `prB`, runs
Headscale 0.29.8 with an embedded DERP, enables A's native relay on UDP/40000,
then uses `tc flower` to drop only A:41641 <-> B:41642 direct UDP while leaving
A:40000 and DERP reachable. Every path assertion is from runtime diagnostics.

## Verified acceptance evidence

- `direct`: initial ping `via 10.200.0.10:41641`.
- `peer-relay`: `pong ... via peer-relay(10.200.0.10:40000:vni:1)`, and
  `B status --json` reports `PeerRelay: 10.200.0.10:40000:vni:1` for A.
- A's `debug peer-relay-sessions` shows one session with B's and A's own
  WireGuard/listen endpoints in both directions.
- `derp`: with A's relay disabled and direct blocked, ping reports `via DERP(headscale)`.
- Recovery: direct returns immediately when the block is lifted; relay is
  reselected when the block returns; DERP remains final fallback.
- Application path (SSH CA, host-key pinning, PQ-only KEX, revocation) is
  unchanged — the relay operates below the bridge, which still performs all
  authorization.

## Limits

- The Easy/Hard NAT pair is emulated with two netns on one WSL host plus tc
  filtering of direct tuples; a real two-NAT internet deployment was not
  available in this session.
- Headscale node-attribute `DisableRelayServer` is not consumed here; disabling
  is done by leaving `peer_relay_port` at zero (the default).

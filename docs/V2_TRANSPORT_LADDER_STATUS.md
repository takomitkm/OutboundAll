# V2_TRANSPORT_LADDER_STATUS.md

Status of the v2 transport path-selection framework on branch `v2`.

## Current design (2026-12-12)

The v1-style SSH reverse loop (`ssh -N -R` publishing the Node's loopback
sshd onto a relay) is **retired** and is not implemented in v2. Tier 2 is a
permanent numeric gap; `ParseTier("ssh-reverse")` rejects it, and no
`-R` process is started by `v2 node run`.

Two selectable paths remain, both driven by the same framework:

- **Tier 1 (default):** Tailscale/tsnet native transport to the Node, bridged by
  WhoIs-gated L4 copy into the Node's loopback sshd. Tailscale itself owns path
  selection **inside Tier 1**:
  1. direct UDP P2P (STUN/disco hole punching, endpoint roaming);
  2. native Tailscale Peer Relay — when enabled with `tailnet.peer_relay_port`
     on the destination Node and authorized by the Headscale grant, the
     destination Node may relay traffic bound to itself; no third relay node;
  3. ordinary DERP as the final native fallback.

  OutboundAll does not run a parallel Direct/Relay/DERP state machine; it reads
  Tailscale's own `PeerStatus` for diagnostics only.
- **Tier 3 (fallback):** the delay machine terminates the Controller SSH leg
  and relays to the Node **over the tailnet** (Tailscale Tier 1 paths), never by
  a reverse SSH loop. The delay machine is a real application middlebox and is
  labelled as such in status/audit. Its PQ property comes from the hybrid
  WireGuard handshake on the tailnet legs and the PQ KEX on each terminated
  SSH leg; there is no end-to-end SSH through the delay machine.

Peer Relay is **not** a new OutboundAll tier. It is a native Tailscale Tier 1
path. The ladder is unchanged: Tier 1 (Tailscale native) → Tier 3 (application
relay only when Tailscale connectivity is unavailable).

The framework (unchanged and retained):

- typed tiers, reachability, structured PQ verdicts (`PQPass` requires
  concrete evidence);
- signed Node path reports (`PathReport`) and signed delay machine decisions
  (`PathDecision`), with node binding, expiry, report sequence, and monotonic
  decision sequence enforced;
- `Arbiter` free-switch state machine with hysteresis and stable-probe
  switching, mirroring Tailscale `magicsock`'s direct/DERP selection;
- `Runner` control loop: probe → sign → submit → apply, with
  `NO_TRANSPORT` when no valid decision exists;
- `PathAdmitter` gate in `internal/bridge/v2`: no local sshd dial before a
  valid, PQ-passing decision;
- persistence of per-node decision seq and arbiter state in the delay store
  so short-lived forced commands do not regress.

Code layout:

- `internal/transport/v2` — types, reports, decisions, arbiter, delay machine,
  runner, manager.
- `internal/transport/v2/control` — PQ-only SSH control channel and delay-side
  handler.
- `internal/transport/v2/probes` — Tier 1 hybrid WireGuard evidence and
  Tier 3 relay health/PQ probing; Tier 1 path classes (`direct`, `peer-relay`,
  `derp`, `none`) are reported by `internal/tailnet/v2.Provider.PeerPaths`, not
  by a custom selector.
- `internal/delay` — delay role store, CLI CLI, and application relay.
- `internal/nodebuild` — builds the Node control loop from config + protected
  environment inputs; rejects a `ssh.exe` without PQ KEX.
- `internal/node/v2` — Node lifecycle; installs the path gate and supervises
  the loop.

## Test status

`go test ./...` passes for all packages after retiring Tier 2. Unit tests
cover PQ evidence rules, signed report/decision verification, tamper/replay,
arbiter switching, `NO_TRANSPORT`, bridge admission gating, control-channel
handling, delay store persistence, and relay byte forwarding.

## Archived historical evidence (Tier 2, no longer in the code)

The following evidence was collected before the decision to retire the SSH
reverse loop. It is kept here as an audit trail only; it does **not** describe
the current v2 implementation and must not be used as acceptance evidence for
new work.

- Multi-machine signed control-channel round trips, Tier 1/Tier 2/Tier 3
  decisions, and negative cases (12-09 first pass): Tier 1 preferred,
  failover through Tier 2 to Tier 3, `application-middlebox` label, and
  rejection of classical-only reports.
- Real Tier 2 `-R` with outer KEX `mlkem768x25519-sha256`, inner Shell KEX
  `mlkem768x25519-sha256`, School loopback forwarding `TIER2_ECHO_OK`,
  and an active PTY surviving control-channel decisions (12-09 second pass).

The full historical command transcripts and results remain in this file's git
history; the corresponding code has been removed from the branch.

## Current gaps

- Tier 3 requires the delay machine to be a member of the tailnet so it can
  reach the Node over direct WireGuard/DERP; deployments without that
  membership cannot use Tier 3.
- A live end-to-end Shell switching from Tier 1 to Tier 3 in a production
  topology has not been run since Tier 2 was retired. Unit and decision-level
  switching tests are green, but real-network Tier 3 failover evidence for
  the current code is not yet recorded.

# Phase 10.2 — Headscale/DERP outage and recovery E2E (2026-12-11)

Task-book scenario: the control plane (Headscale) and its embedded DERP
relay become unreachable, then come back. The Node must survive, the data
plane must fail closed during the outage, and both the Node and the
Controller must recover afterwards.

## Environment

- Node: Windows standard user, tsnet `e2e-node-outage` at `100.64.0.1`,
  portable Win32-OpenSSH on `127.0.0.1:19022`, verbose tsnet logging.
- Control plane: Headscale (WSL, loopback `18083`) with embedded DERP
  (region `multi`), allow-all ACL. Direct UDP was not established on this
  host, so the data path is **DERP-only**.
- Controller: userspace `tailscaled` 1.106.4, SOCKS `1081`, SSH User CA
  certificate (Ed25519, principal `takomi`).

## Sequence and results

1. **Baseline:** SSH through the controller → `BASELINE_OK`; a long `ping`
   session is opened → `SESSIONS = active=1 users=1`, 11 output lines.
2. **Outage:** Headscale is killed with `SIGKILL` (control + embedded DERP
   in one process) → `/health` = `000`.
   - Data plane **freezes**: the session's output stays at 11 lines over a
     10 s window (`frozen=yes`). No bytes flow.
   - Node process survives: `RUNTIME=ready`, `TAILNET=ready` (cached
     netmap), `SESSIONS=active=1` (the bridge keeps the session; the path
     is gone).
   - New connection during the outage: no command runs
     (`outage_granted=0`), no new session is created (`active` stays 1).
     Fail-closed.
3. **Recovery:** Headscale restarted → `/health` `200` after 2 s.
   - A new SSH attempt succeeds after **2 s** (`RECOVERED_OK`).
   - Reconnect evidence: Node `control: mapRoutine: netmap received`;
     Controller `control: successful lite map update in 128ms` and
     `magicsock: new contact: peer=... via=derp`.
   - **The pre-outage session resumes**: its output grows 11 → 38 lines
     after recovery (`resumed=yes`). The bridge keeps the session across the
     outage and traffic continues once DERP is back.

## Notes / limits

- Same-host harness: the control plane is a WSL process on the same
  machine; a remote 102 outage and real network partitions were not
  exercised.
- The data path in this run was DERP-only (direct UDP not established on
  this host), so this proves the DERP outage case. The direct-path
  (peer-to-peer) outage is isolated separately in
  `docs/V2_E2E_DIRECT_OUTAGE.md`.
- During the outage `TAILNET=ready` still reports the cached netmap; status
  alone does not detect the stale control plane — the observable
  fail-closed signal is the frozen data plane and the refused new session.
- An existing session is not torn down by a control-plane outage; it
  resumes when the path returns. This matches the bridge's design (sessions
  are data-plane objects), and is recorded here explicitly rather than
  claimed as "sessions closed on outage".
- The separate **direct-path** outage is covered by
  `docs/V2_E2E_DIRECT_OUTAGE.md` (two-netns harness, dead DERP map,
  blackhole on the peer underlay): control stayed healthy, the session
  froze, new connections were denied, and recovery resumed the session.

## Verdict

Outage/recovery E2E: **PASS** for the local harness (fail-closed data plane
during the outage, process survival, automatic reconnection of Node and
Controller, new sessions after recovery, existing session resumption).
The local direct-path (non-DERP) outage is PASS in
`docs/V2_E2E_DIRECT_OUTAGE.md`; the remote 102 service outage and real
`tc` network partition are PASS in `docs/V2_E2E_REMOTE_102_OUTAGE.md`.
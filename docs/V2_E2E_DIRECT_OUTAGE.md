# V2 E2E — direct-path outage and recovery (2026-12-11)

Scope: the remaining NO-GO #5 sub-item **direct-path (non-DERP) outage**.
`docs/V2_E2E_OUTAGE.md` covers a control-plane + embedded-DERP outage with a
Windows Node. This run isolates the peer-to-peer direct path while the
control plane stays healthy and DERP is made unreachable, then restores it.

Acceptance script: `.tmp/e2e-direct/accept-direct-outage.sh` (fail-closed).
Failure modes: `docs/V2_DIRECT_OUTAGE_FAILURE_MODES.md` (DPO1–DPO13).

## Harness

- Two Linux network namespaces on the same WSL host:
  `directA 10.200.0.10/24`, `directB 10.200.0.11/24`, bridge
  `10.200.0.254/24`.
- Each namespace runs a TUN-mode `tailscaled 1.106.4`; Headscale v0.29.8
  serves control at `https://10.200.0.254:18083`.
- Headscale serves a **custom, deliberately dead DERP map** (region `999`,
  `dead-direct`, node hostname `127.0.0.1`, no listener on 443;
  `derp.server.enabled: false`). Both peers show that map, so a lost direct
  path cannot be masked by DERP fallback.
- `directB` runs the same PQ-only OpenSSH endpoint used by the direct-path
  PQ test (`KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512`,
  SSH User CA). The long session is
  `while true; do echo "TICK $(date +%s)"; sleep 1; done`.
- Outage injection: a `blackhole` route for `10.200.0.11/32` on `directA`.
  The control endpoint `10.200.0.254` is not affected.

## Sequence and results

1. **Baseline:** `tailscale ping` from `directA` returns
   `pong ... via 10.200.0.11:55992` with no DERP/relay; control
   `/health` is 200; the long SSH session is growing.
2. **Outage:** the blackhole route is installed.
   - `tailscale ping 100.64.0.4` returns `no reply`; no DERP/relay.
   - Control `/health` stays **200** during the outage, so this is a
     direct-path-only outage.
   - The long SSH process stays alive but its output is frozen:
     `frozen_lines=53->53` over 12 s.
   - A new SSH attempt does not run `OUTAGE_SHOULD_NOT_RUN`; it times out
     (`outage_new_rc=124`).
3. **Recovery:** the blackhole route is removed.
   - `tailscale ping` returns via `10.200.0.11:55992` (no DERP) within
     the 20 s poll.
   - A new SSH connection succeeds (`OUTAGE_RECOVERED_OK`, rc 0).
   - The pre-outage session resumes: `53 -> 106` lines after a measured
     **21 s** wait (TCP retransmission backoff after the 12 s blackhole).
   - Control `/health` remains 200.

## Red calibration

`INJECT=0` skips the blackhole and must fail the outage checks. It did:
DPO3 (blackhole missing), DPO4 (direct pong still returned), DPO7 (output
kept growing), DPO8 (new connection ran its command) all failed; the
recovery checks still passed. This proves the script detects a
live path rather than reporting a vacuous success.

## Evidence

- `.tmp/e2e-direct/evidence/outage/green-inject1.log` — all DPO checks PASS
- `.tmp/e2e-direct/evidence/outage/red-inject0.log` — red calibration
- `.tmp/e2e-direct/evidence/outage/baseline-ping.log` / `recovery-ping.log`
- `.tmp/e2e-direct/evidence/outage/outage-ping.log` — `no reply`, no DERP
- `.tmp/e2e-direct/evidence/outage/freeze.txt` — `frozen_lines=53->53`
- `.tmp/e2e-direct/evidence/outage/resume.txt` — `53->106`, `resume_wait_s=21`
- `.tmp/e2e-direct/evidence/outage/control-health.log` — 200 throughout
- `.tmp/e2e-direct/evidence/outage/outage-new-connection.log` — rc 124, no marker
- `.tmp/e2e-direct/evidence/outage/recovery-new-connection.log` — rc 0, marker
- `.tmp/e2e-direct/evidence/outage/derp-map-A.json` / `-B.json` — dead region

## Scope / limits

- The SSH endpoint in this harness is the direct-path PQ test's plain
  OpenSSH server, not a second Windows OutboundAll Node. The Node bridge's
  control/DERP outage behavior is covered by `docs/V2_E2E_OUTAGE.md`; this
  run isolates the transport path itself (direct peer underlay loss).
- Both peers are local netns on one WSL host; the "remote 102 outage /
  real network partition" part of NO-GO #5 remains UNVERIFIED.
- The dead DERP map is a harness-level way to remove the fallback, not a
  product configuration. It does not claim anything about DERP fallback
  when DERP is healthy.

## Verdict

Direct-path (non-DERP) outage and recovery: **PASS (real E2E)**. The data
plane fails closed during the outage (no pong, frozen session, new
connection denied), the control plane stays healthy, and both new and
pre-outage sessions recover after the path is restored.
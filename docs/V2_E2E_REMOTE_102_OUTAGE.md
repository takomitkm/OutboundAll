# V2 E2E — remote 102 outage and real network partition (2026-12-11)

Scope: the last NO-GO #5 sub-item — a **remote 102** control-plane outage
and a **real network partition** of the path to 102. This is not the
same-host WSL control plane used by `docs/V2_E2E_OUTAGE.md`.

Acceptance script: `.tmp/e2e-102/accept-remote-102-outage.sh`
(fail-closed). Failure modes: `docs/V2_REMOTE_102_OUTAGE_FAILURE_MODES.md`
(R1–R20).

## Harness

- **102** (`debian-h61`, remote LAN host, `192.168.1.102`): Headscale
  v0.29.8 runs as the unprivileged `user` account on
  `127.0.0.1:18082`, with embedded DERP region `995` (`hs102`) and a
  self-signed TLS cert whose subject is unique
  (`CN=outboundall-102e2e`).
- The 102 endpoint is exposed by an SSH local-forward **inside WSL**:
  `0.0.0.0:18082 -> 127.0.0.1:18082` on 102. Windows and WSL both reach it
  at `127.0.0.1:18082`. A test-only ephemeral WSL key was authorized on
  102 for this tunnel; no Headscale management token was used in the test.
- Windows Node `e2e-node-102`: `100.64.0.1`, sshd `127.0.0.1:19026`,
  `authorize-v3.json` grants user 1 / device 2.
- WSL TUN controller `c102-client`: `100.64.0.2`, `tailscaled 1.106.4`.
- Baseline `tailscale ping` is
  `pong from e2e-node-102 (100.64.0.1) via DERP(hs102)` with
  `direct connection not established`; the data path therefore depends on
  102's DERP and the tunnel.
- Long SSH session: `TICK <epoch>` every second over the TUN interface.

## Phase A — remote service outage

1. Stop the Headscale process on 102; keep the SSH tunnel and the 102 host
   up.
2. Client `/health` **000**; 102 loopback `/health` **000**, but
   `hostname` over SSH still returns `debian-h61` — the host is up, only the
   service is down.
3. The long session is alive and frozen: `frozen=19->19` over 12 s.
4. A new SSH attempt times out (`rc=124`) and does not run its marker.
5. Node remains `RUNTIME=ready`, `TAILNET=ready`, `SESSIONS active=1`.
6. Restart Headscale (reusing the existing cert/key): client `/health`
   **200**; a new SSH returns `R_SERVICE_RECOVERED_OK`; the pre-outage
   session resumes `19 -> 45` lines.

## Phase B — real network partition

1. Install an egress `tc` drop filter in WSL for all traffic to
   `192.168.1.102`:
   `match c0a80166/ffffffff ... action drop` (`c0a80166` = 192.168.1.102).
2. Client `/health` **000**; 102 loopback `/health` **200** checked over a
   **Windows** SSH session, which is outside the WSL filter — the service is
   healthy while the client path is partitioned.
3. The long session is alive and frozen: `frozen=45->45` over 12 s.
4. A new SSH attempt times out (`rc=124`) and does not run its marker.
5. Node remains `RUNTIME=ready`, `TAILNET=ready`, `SESSIONS active=1`.
6. Remove the `tc` filter. The SSH tunnel itself died during the
   partition, so the harness restarts it; client `/health` returns **200**,
   a new SSH returns `R_PARTITION_RECOVERED_OK`, and the pre-outage session
   resumes `45 -> 96` lines.
7. Final state: client and 102 `/health` both **200**, no `tc` filter left.

## Red calibration

`INJECT=0` skips the service stop and the `tc` filter. It fails exactly the
outage checks: R4 (client health stays 200), R7 (session keeps growing), R8
(new SSH runs its command), R13 (client health stays 200), R15 (session
keeps growing and new SSH runs). The recovery checks remain green. See
`.tmp/e2e-102/evidence/red-inject0.log`.

## Evidence

- `.tmp/e2e-102/evidence/green-inject1.log` — all R checks PASS
- `.tmp/e2e-102/evidence/red-inject0.log` — red calibration
- `.tmp/e2e-102/evidence/baseline-ping.log` — `via DERP(hs102)`, no direct
- `.tmp/e2e-102/evidence/service-freeze.txt` — `19->19`
- `.tmp/e2e-102/evidence/service-resume.txt` — `19->45`
- `.tmp/e2e-102/evidence/partition-freeze.txt` — `45->45`
- `.tmp/e2e-102/evidence/partition-resume.txt` — `45->96`
- `.tmp/e2e-102/evidence/service-health.log` — client 000, 102 000, host `debian-h61`
- `.tmp/e2e-102/evidence/partition-health.log` — client 000, 102 200
- `.tmp/e2e-102/evidence/partition-filter.txt` — `tc` drop to 192.168.1.102
- `.tmp/e2e-102/evidence/service-new.log` / `partition-new.log` — rc 124, no marker
- `.tmp/e2e-102/evidence/service-recovered-new.log` /
  `partition-recovered-new.log` — recovery markers
- `.tmp/e2e-102/evidence/final-health.log` — both 200 after cleanup

## Scope / limits

- Headscale on 102 is a **user-level process**, not a systemd service; the
  outage kills/restarts that process without rebooting 102. The host and the
  rest of 102's services stay up.
- The network partition is enforced by a client-side `tc` egress drop to
  102; it severs the real remote path while 102 remains healthy. It is not
  a router/link-layer failure or a 102-side NIC outage.
- The 102 host still has no Tailnet interface; the 102 role is control +
  DERP, reached through the SSH tunnel. This tests the remote control/DERP
  path, not 102 as a Tailnet peer.
- The temporary WSL SSH key used for the tunnel was removed from 102 and
  from WSL after the test.

## Verdict

Remote 102 service outage and real network partition: **PASS (real E2E)**.
Both outages fail closed (control unreachable, session frozen, new sessions
denied), both recover, and the pre-outage session resumes. NO-GO #5's
remote-102 sub-item is closed.
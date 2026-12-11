# V2 remote-102 outage / network-partition failure modes (2026-12-11)

Scope: the last NO-GO #5 sub-item — a **remote 102** control-plane outage
and a **real network partition** of the path to 102. The harness is not the
same-host WSL control plane:

- 102 (`debian-h61`, remote LAN host) runs Headscale v0.29.8 as the `user`
  account, loopback `127.0.0.1:18082`, with an embedded DERP region `hs102`.
- The 102 endpoint is exposed by an SSH local-forward **inside WSL**
  (`0.0.0.0:18082 -> 127.0.0.1:18082` on 102). Windows and WSL both reach
  it at `127.0.0.1:18082`.
- Windows Node `e2e-node-102` is `100.64.0.1`; WSL TUN controller
  `c102-client` is `100.64.0.2`. `tailscale ping` must be
  `via DERP(hs102)`, not direct; otherwise a 102 outage would not test the
  remote path.

Acceptance script: `.tmp/e2e-102/accept-remote-102-outage.sh` (fail-closed).
Two outage phases are exercised sequentially:

1. **Service outage**: stop the Headscale process on 102, leave the tunnel
   up. 102 host stays reachable over SSH; only the control/DERP service is
   down.
2. **Network partition**: restore Headscale, then install an egress `tc`
   drop filter in WSL for all traffic to `192.168.1.102`. 102 Headscale
   remains healthy on its loopback (checked over a Windows SSH session,
   which is outside the WSL netns/filter), but the client path is severed.

| ID | Failure mode | Result class | Injection / observation |
|---|---|---|---|
| R1 | Baseline path is direct, not DERP | invalid evidence | baseline `tailscale ping` must contain `via DERP(hs102)` and no direct endpoint |
| R2 | 102 or the tunnel is not healthy before the test | environment failure | client `/health` and 102-loopback `/health` must both be 200 |
| R3 | Long session is not active before the test | invalid evidence | SSH PID alive and output line count growing |
| R4 | Service stop did not take effect | no injection | client `/health` must become 000 while 102 SSH still answers |
| R5 | 102 host is down, so the service outage is really a host outage | invalid attribution | 102 SSH command must still execute; only `headscale` health is 000 |
| R6 | Session is killed by the harness | invalid evidence | SSH PID must stay alive during the outage |
| R7 | Session keeps making progress during the service outage | fail-open / path present | output line count frozen for 12 s |
| R8 | New session is admitted during the service outage | fail-open | new SSH must not run its marker; timeout/refusal is expected |
| R9 | Node process/status is not alive during the outage | node crash | Node `RUNTIME=ready`, `TAILNET=ready`, `SESSIONS active=1` |
| R10 | Service restart does not become healthy | recovery failure | client `/health` returns 200 within 20 s |
| R11 | New session still fails after service recovery | recovery failure | marker `R_SERVICE_RECOVERED_OK`, rc 0 |
| R12 | Pre-outage session does not resume after service recovery | recovery failure | line count grows past the frozen value within 60 s |
| R13 | Network partition did not sever the client path | no injection | `tc filter show dev eth1 egress` must contain the drop filter and client `/health` must become 000 |
| R14 | 102 service is down during the partition | invalid attribution | 102 loopback `/health` via **Windows SSH** must stay 200 (the WSL path is intentionally dropped) |
| R15 | Session or new connection still works during the partition | fail-open | output frozen; new SSH marker absent |
| R16 | Partition removal does not restore control | recovery failure | client `/health` 200 (restart the tunnel if the partition killed it) and new SSH marker `R_PARTITION_RECOVERED_OK` |
| R17 | Pre-outage session does not resume after partition | recovery failure | line count grows within 60 s |
| R18 | Cleanup leaves the tc filter, tunnel or 102 service stopped | harness leak | trap removes `clsact`, restarts the tunnel if needed and Headscale; final both health 200 |
| R19 | Service restart regenerates TLS/keys | false failure / invalid evidence | restart script reuses the existing cert/key; clients keep connecting |
| R20 | Red calibration skips injection | test not proven | `INJECT=0` must fail the outage checks (health stays 200, session keeps growing, new SSH succeeds) |

Pass criteria: all R checks PASS in one run, plus a red `INJECT=0` run that
fails the outage checks. Both recovery paths (service restart and tunnel
restart) must preserve the pre-outage SSH session and accept a new one.
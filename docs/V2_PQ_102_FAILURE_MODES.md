# V2 PQ evidence on the 102 control plane — failure modes (2026-12-11)

Scope: NO-GO #6's remaining sub-item — collect a complete PQ evidence set
with the **102** Headscale/DERP (`hs102`) in the path, not the same-host WSL
control plane. Harness: 102 runs Headscale v0.29.8 on loopback `18082`;
WSL exposes it through an SSH tunnel at `127.0.0.1:18082`; Windows Node
`e2e-node-102` is `100.64.0.1`; WSL TUN controller `c102-client` is
`100.64.0.2`.

Acceptance script: `.tmp/e2e-102/accept-pq-102.sh` (fail-closed).
Red calibration: `FORCE_CLASSICAL=1` replaces the positive SSH KEX with
`curve25519-sha256`; the PQ KEX check must go red.

| ID | Failure mode | Result class | Observation |
|---|---|---|---|
| P102.1 | The control/DERP endpoint is not 102 | invalid evidence | client `/health` 200 through the 102 tunnel; 102 `/tmp/headscale version` = v0.29.8; TLS subject `CN=outboundall-102e2e` |
| P102.2 | Data path is not the `hs102` DERP | invalid evidence | `tailscale ping` must contain `via DERP(hs102)` and not a direct endpoint; netmap DERP region 995 `hs102` node `127.0.0.1` |
| P102.3 | Controller capability below 152 | downgrade | netmap `SelfNode.Cap >= 152`; controller version 1.106.4 |
| P102.4 | Node capability below 152 | downgrade | netmap peer `e2e-node-102.Cap >= 152`; Node Hostinfo version 1.106.3-dev |
| P102.5 | Controller→Node hybrid handshake missing | PQ regression | controller log has `Sending handshake initiation (hybrid)` and `Received handshake response (hybrid)` |
| P102.6 | Node→Controller hybrid handshake missing | PQ regression | controller log has `Received handshake initiation (hybrid)` and `Sending handshake response (hybrid)`; with peer Cap 152 this proves the Node side of the hybrid handshake |
| P102.7 | SSH KEX is not ML-KEM | PQ regression | `ssh -vvv` log has `kex: algorithm: mlkem768x25519-sha256` |
| P102.8 | Node's effective sshd KEX is not PQ-only | policy drift | `sshd -T -f …` prints `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512` |
| P102.9 | Classical SSH KEX is accepted | PQ bypass | `KexAlgorithms=curve25519-sha256` must get `(no match)` / server offer with only the PQ pair; no exact marker line |
| P102.10 | SSH auth/exec fails over the 102 path | functional failure | SSH returns `PQ102_OK` with rc 0 and CA-certificate auth |
| P102.11 | Evidence is stale / from the old local Headscale | invalid evidence | current cert subject, current 102 process, current DERP id 995, and netmap peer `e2e-node-102`; logs checked for current handshake lines |
| P102.12 | Red calibration does not go red | test not proven | `FORCE_CLASSICAL=1` must fail P102.7 (no `mlkem768…` in the positive log) |

Pass criteria: P102.1–P102.11 all PASS in one green run; the red
`FORCE_CLASSICAL=1` run must fail P102.7 (and P102.10) as the P102.12
calibration. The Node-side hybrid proof is the controller receiving a
hybrid initiation from the Node and sending a hybrid response, plus the
Node's advertised Cap 152; the Node's own tsnet log did not emit
per-handshake lines for this run (documented as a logging gap, not
substituted with a fabricated line).
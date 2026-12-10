# Phase 7/9 Failure Modes — Security Baseline Recovery and Failure Matrix

| ID | Failure mode | Trigger | Result class | Observation / injection |
|---|---|---|---|---|
| S1 | Bridge authorization ignores user-level revocation | Bridge uses v1 StableID registry only; IPC revoke-user marks v3 revoked but bridge still authorizes | unauthorized access persists | Revoke user in v3, then Authorize with same StableID; must fail closed |
| S2 | Revoke-vs-reconnect race | Revoke applied between WhoIs and bindPeer; reconnect wins | revoked session admitted | Concurrent Authorize + RevokePeer interleavings; no admitted session after revoke completes |
| S3 | Control-plane loss admits sessions | Headscale/DERP unreachable; tsnet down; bridge still dials sshd | unauthorized local dial | Simulate provider Status error; admission gate must refuse |
| S4 | Restart loses revoked state | Revoke persisted, Node restarts, old in-memory registry allows peer again | revoked peer returns | Persist v3 revoke, reload registry, Authorize; must stay denied |
| S5 | Restart after failure cannot recover | StateFailed then Start again | Node unusable | Stop/Start cycle; second Start must succeed from StateStopped |
| S6 | Stale path decision after control-plane recovery | Delay machine decision expired during outage; stale decision admits session | policy bypass | Manager with expired decision; Admit must fail until fresh decision |
| S7 | Revoked user reconnects with legacy device-only record | v3 legacy device bypasses user check | authorization bypass | Legacy device + revoked user; Authorize must fail |
| S8 | Duplicate revoke double-closes sessions | RevokePeer called twice; second returns wrong count | audit ambiguity | Second call returns 0 and no panic |
| S9 | Revocation audit lost on crash between registry save and audit write | Kill after RevokeUserAndSave before audit | unaccounted credential | Revoke order: registry first, then audit; replay safe |
| S10 | Half-open bridge sessions after sshd child dies | sshd exits while bridge copy loops | hung sessions | Bridge must close when local dial fails or EOF; ActiveCount returns to 0 |

## Baseline security checks retained (task Phase 7)

PQ-only KEX, hybrid WireGuard requirement, strict host-key pin, WhoIs bridge
authorization, loopback-only sshd, tsnet listener not a host listener, standard
user runtime, no password/agent/X11/TCP forwarding — all covered by existing
tests (`sshpolicy/v2`, `bridge/v2`, `node/v2`, `tailnet/v2`). This phase adds
the recovery behaviors above rather than re-implementing them.

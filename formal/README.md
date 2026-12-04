# Formal methods: OutboundAll v2

## Scope

`OutboundAllV2.tla` models the v2 Node's **application lifecycle and bridge
admission/authorization state machine**. It is not a cryptographic protocol
model and is not a refinement proof of the Go implementation.

The model reflects the Stage A hardening implementation, not an earlier
abstraction:

- `Accept` creates a **pending** admission lease and counts it against the
  global `MaxConnections` cap before any WhoIs work;
- `WhoIsResolve` binds the pending lease to a peer StableID and enforces the
  **per-peer** cap; `WhoIsFail` drops it fail-closed;
- `Authorize` performs the application-allowlist check and atomic session
  registration;
- `LocalDial` is a real state transition that is only enabled for an active,
  authorized, non-revoked session (never for a pending one);
- `RevokePeer` is the linearization point: it marks the peer revoked, removes it
  from the allowlist, and drops its bound pending leases and active sessions in
  the same step.

## Invariants

Checked by TLC with `OutboundAllV2.cfg`:

- `TypeInvariant` — state variables have expected types and session/pending ids
  stay unique and disjoint.
- `NoUnauthenticatedLocalDial` — every session whose local SSHD dial happened
  has a live peer that is currently authorized and not revoked; pending
  connections are never in `dialed`.
- `NoNewSessionAfterRevocation` — no active session exists for a revoked peer.
- `RevocationClosesTrackedSessions` — revocation closes all tracked sessions
  at the linearization point.
- `NoPendingBindAfterRevocation` — no pending lease may stay bound to a peer
  after that peer is revoked.
- `NoCredentialConfusion` — the registry and revoked sets never overlap;
  identity domains remain disjoint in the model.
- `ShutdownIsTerminal` — once shutdown begins the listener is closed; no
  session can be admitted outside `ListenerReady`.
- `NoListenerBypass` — sessions do not appear without listener/lifecycle
  transitions.
- `GlobalCapRespected` — `pending + active <= MaxConnections` at all times.
- `PerPeerCapRespected` — per-StableID pending + active leases stay within
  `PerPeerLimit`.

## Bounds and assumptions

- `PeerIds = {p1, p2}`, `MaxConnections = 3`, `PerPeerLimit = 2` in
  `OutboundAllV2.cfg`.
- Revocation linearization point is the `RevokePeer` action. The implementation
  must separately prove (via tests) that active TCP connections are actually
  closed within its latency target.
- WhoIs is modeled non-deterministically: `WhoIsResolve` may bind any peer
  (subject to caps), `WhoIsFail` drops the pending lease. This models
  fail-closed behavior without modelling the wire protocol.
- TLC is an explicit-state model checker; these bounds are not a proof for
  unbounded peers or connections. Increase bounds in CI when resources permit.

## Running TLC

With the TLA+ tools installed (Java 8+):

```bash
java -XX:+UseParallelGC -cp tla2tools.jar tlc2.TLC -config OutboundAllV2.cfg OutboundAllV2.tla
```

`tla2tools.jar` is the official TLA+ release (TLC 2.19 / tla2tools v1.8.0).
The CI workflow downloads it into a pinned cache directory before running.

**TLC run (2026-12-05, real log — see `formal/TLC-OutboundAllV2.log`)**:

```text
$ java -XX:+UseParallelGC -cp tla2tools-1.7.1.jar tlc2.TLC -config OutboundAllV2.cfg OutboundAllV2.tla
TLC2 Version 2.16 of 31 December 2020 (rev: cdddf55)
Model checking completed. No error has been found.
28450 states generated, 3501 distinct states found, 0 states left on queue.
The depth of the complete state graph search is 19.
exit=0
```

The local run used tla2tools v1.7.1 (TLC 2.16) because this host only has
Java 8; the `.tla`/`.cfg` files are version-independent. CI may use a newer
tla2tools release (TLC 2.19) as long as the exit code is 0.

## Relationship to Go implementation

Each modeled invariant has an implementation-boundary test:

- `NoUnauthenticatedLocalDial` — `TestUnknownPeerRejected`,
  `TestUnauthorizedPeerRejected`, `TestFailBeforeDialCounter`: a dial counter
  stays at 0 for unknown/unauthorized peers and for the revoke-before-register
  race. `dial` is called only after atomic admission.
- `GlobalCapRespected` / `PerPeerCapRespected` —
  `TestGlobalAdmissionCapIncludingPending` and `TestPerPeerLimitByStableID`.
- `NoNewSessionAfterRevocation` / `RevocationClosesTrackedSessions` /
  `NoPendingBindAfterRevocation` — `TestRevokeClosesSession` and
  `TestRevokeBetweenWhoIsAndRegister`.
- `ShutdownIsTerminal` — `TestCloseUnblocksAccept` plus `Bridge.Close()`.
- `NoCredentialConfusion` — typed identities in `internal/identity/v2` and
  the enrollment registry's separate `peers`/`nodes` maps.
- `NoListenerBypass` — `TestUnknownPeerRejected` / `TestCloseUnblocksAccept`
  exercise the listener lifecycle.

TLA+ checking does not prove the Go code correct; tests and review complement it.

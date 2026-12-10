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
- `Authorize` performs the application-allowlist check, the **user-level**
  grant/revocation check (the device must have a verified owner that is not
  revoked and has an explicit grant for `LocalNode`), and atomic session
  registration, all in one step;
- `LocalDial` is a real state transition that is only enabled for an active,
  authorized, non-revoked session (never for a pending one);
- `RevokePeer` is the **device** revocation linearization point: it marks the
  peer revoked, removes it from the allowlist, and drops its bound pending
  leases and active sessions in the same step;
- `RevokeUser` is the **user** revocation linearization point: it marks the
  user revoked and atomically closes every pending lease and active session
  whose device belongs to that user in the same step.

## User-level authorization

Each peer (device) is bound to a Headscale user via a `deviceOwner` record
(`BindDevice`). A session is admitted only when the device's verified owner is
granted access (`GrantUser` grants explicit access to `LocalNode`; revocation
is checked in `UserGranted`). A peer with no verified owner record fails
closed — it cannot satisfy the user-level admission check.

`deviceOwner` records are **retained** across user revocation (matching the
v3 registry implementation, where revocation marks the user and admission
fails closed). Closure is enforced by the `Authorize` / `LocalDial`
preconditions and the `RevokeUser` linearization point, not by dropping the
ownership record.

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
- `NoUnauthorizedUserAccess` — every active session's device belongs to a
  verified owner that is granted (not revoked + has an explicit grant for
  `LocalNode`). The user-level analogue of `NoUnauthenticatedLocalDial`.
- `NoNewSessionAfterUserRevocation` — no active session exists for a
  revoked user's device.
- `UserRevocationClosesAllUserSessions` — user revocation closes all tracked
  sessions whose device belongs to the revoked user, at the linearization
  point.
- `NoDeviceIdentityConfusion` — a device is bound to at most one verified
  user (no impersonation / dual-owner confusion).

### Scope of the checked invariants

The task book lists ten invariant names for Phase 10. This model checks the
five user-level / device-level state properties above plus the existing
device-level invariants. Three names from the task book are **not** modeled
here, and are covered at the implementation/test level instead — stated here
so the coverage boundary is explicit rather than silently dropped:

- `OneUserMayHaveMultipleDevices` — a **transition-level** property (device
  revocation is scoped per-peer, not per-user). Not a state invariant.
  Covered by `TestOneUserMultipleDevices` and `TestDeviceRevokeDoesNotAffectSibling`
  in `internal/authorize/v3`.
- `OneDeviceCannotImpersonateAnotherUser` — subsumed by
  `NoDeviceIdentityConfusion` (a device has at most one owner) plus
  `TestNoCrossUserAccess`.
- `NoCertificateForUnauthorizedPrincipal` — SSH User CA scope (Phase 3),
  covered by the `internal/sshca` unit tests, not modeled in this application
  lifecycle model.

TLA+ checks the application state machine; it is not a crypto protocol proof
and not a refinement proof of the Go implementation. CA issuance, wire
protocol, and timing are outside this model's scope.

## Bounds and assumptions

- `PeerIds = {p1, p2}`, `UserIds = {ualice, ubob}`, `NodeIds = {Nlocal,
  Nremote}`, `LocalNode = Nlocal`, `MaxConnections = 3`, `PerPeerLimit = 2`
  in `OutboundAllV2.cfg`.
- Revocation linearization points are `RevokePeer` (device) and `RevokeUser`
  (user). The implementation must separately prove (via tests) that active TCP
  connections are actually closed within its latency target.
- WhoIs is modeled non-deterministically: `WhoIsResolve` may bind any peer
  (subject to caps), `WhoIsFail` drops the pending lease. This models
  fail-closed behavior without modelling the wire protocol.
- TLC is an explicit-state model checker; these bounds are not a proof for
  unbounded peers, users, or connections. Increase bounds in CI when resources
  permit.

## Running TLC

With the TLA+ tools installed (Java 8+):

```bash
java -XX:+UseParallelGC -cp tla2tools.jar tlc2.TLC -config OutboundAllV2.cfg OutboundAllV2.tla
```

`tla2tools.jar` is the official TLA+ release (TLC 2.19 / tla2tools v1.8.0).
The CI workflow downloads it into a pinned cache directory before running.

**TLC run (2026-12-10, real log — see `formal/TLC-OutboundAllV2.log`)**:

```text
$ java -XX:+UseParallelGC -cp tla2tools.jar tlc2.TLC -config OutboundAllV2.cfg OutboundAllV2.tla
TLC2 Version 2.19 of 08 August 2024 (rev: 5a47802)
...
Model checking completed. No error has been found.
  Estimates of the probability that TLC did not check all reachable states
  because two distinct states had the same fingerprint:
  calculated (optimistic):  val = 2.3E-8
  based on the actual fingerprints:  val = 3.1E-9
2201137 states generated, 212976 distinct states found, 0 states left on queue.
The depth of the complete state graph search is 23.
exit=0
```

This run extends the model with user-level authorization (`UserIds`,
`NodeIds`, `LocalNode`, `deviceOwner`, `userRegistry`, `userRevoked`) and the
three user-level actions (`BindDevice`, `GrantUser`, `RevokeUser`) plus four
user-level invariants. The state space grew from 28K to ~2.1M generated
states; fingerprint collision probability is 3.1E-9 (acceptable for this
size). The local run used tla2tools v1.8.0 (TLC 2.19); the `.tla`/`.cfg`
files are version-independent and CI pins the same release.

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
- `NoUnauthorizedUserAccess` / `NoNewSessionAfterUserRevocation` /
  `UserRevocationClosesAllUserSessions` — `TestBridgeAuthorizeUsesUserLevelRevocation`,
  `TestBridgeAuthorizeFailsClosedWithoutIdentity`,
  `TestBridgeAuthorizeRejectsLegacyDeviceEvenForKnownUser`,
  `TestUserRevokedAllDevices`, `TestNoCrossUserAccess`,
  `TestOneUserMultipleDevices` in `internal/authorize/v3` (bridge user-level
  admission via `internal/authorize/v3/bridge.go`).
- `NoDeviceIdentityConfusion` — `TestNoCrossUserAccess` and
  `TestLegacyDeviceDoesNotAuthorize` in `internal/authorize/v3`;
  `AuthorizeFor` rejects a peer whose `UserID` mismatches the registry's
  recorded device owner.

TLA+ checking does not prove the Go code correct; tests and review complement it.

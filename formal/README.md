# Formal methods: OutboundAll v2

## Scope

`OutboundAllV2.tla` models the v2 Node's **application lifecycle and bridge
authorization state machine**. It is not a cryptographic protocol model and
is not a refinement proof of the Go implementation.

## Invariants

Checked by TLC with `OutboundAllV2.cfg`:

- `TypeInvariant` — state variables have expected types.
- `NoUnauthenticatedLocalDial` — every tracked session's peer was authorized
  before the session (and therefore the implicit local SSHD dial) exists.
- `NoNewSessionAfterRevocation` — no session exists for a revoked peer.
- `RevocationClosesTrackedSessions` — revocation closes all tracked sessions
  at the linearization point.
- `NoCredentialConfusion` — the registry and revoked sets never overlap;
  identity domains remain disjoint in the model.
- `ShutdownIsTerminal` — no active session can exist outside the active
  lifecycle states; shutdown prevents new sessions.
- `NoListenerBypass` — sessions do not appear without listener/lifecycle
  transitions.

## Bounds and assumptions

- `PeerIds = {p1, p2}` and `MaxSessions = 3` in `OutboundAllV2.cfg`.
- Revocation linearization point is the `RevokePeer` action: the peer is
  marked revoked and its sessions are removed atomically. The implementation
  must separately prove (via tests) that active TCP connections are actually
  closed within its latency target.
- WhoIs is modeled as an oracle that may return `OK` or `FAIL`; a `FAIL`
  result removes sessions for that peer. This models fail-closed behavior.
- TLC is an explicit-state model checker; these bounds are not a proof for
  unbounded peers or sessions. Increase bounds in CI when resources permit.

## Running TLC

With the TLA+ tools installed (Java 8+):

```bash
tlc -config OutboundAllV2.cfg OutboundAllV2.tla
```

**TLC run (2026-12-04, real log)**:

```text
$ java -XX:+UseParallelGC -cp tla2tools.jar tlc2.TLC -config OutboundAllV2.cfg OutboundAllV2.tla
TLC2 Version 2.19 (rev: 5a47802)
Model checking completed. No error has been found.
12307 states generated, 1758 distinct states found, 0 states left on queue.
The depth of the complete state graph search is 19.
exit=0
```

Log: `formal/TLC-OutboundAllV2.log`. Bounds: 2 peers, max 3 sessions.

## Relationship to Go implementation

Each modeled invariant has an implementation-boundary test:

- `NoUnauthenticatedLocalDial` — `internal/bridge/v2` tests assert unknown /
  unauthorized peers never register a session and never reach the local dial.
- `NoNewSessionAfterRevocation` / `RevocationClosesTrackedSessions` —
  `TestRevokeClosesSession` in `internal/bridge/v2`.
- `ShutdownIsTerminal` — `Bridge.Close()` and tests around rejected
  post-close connections.
- `NoCredentialConfusion` — typed identities in `internal/identity/v2` and
  the enrollment registry's separate `peers`/`nodes` maps.

TLA+ checking does not prove the Go code correct; tests and review complement it.

# Phase 4–6 Failure Modes — Control API / Enrollment / Controller Discovery

Tests in this phase must bind to a row. PASS(unit) is not production PASS.

| ID | Failure mode | Trigger | Result class | Injection / observation |
|---|---|---|---|---|
| C1 | Enrollment token reusable | Same one-time token used twice | privilege escalation | Consume token twice; second must fail |
| C2 | Token usable for another user/node | Token claims different user or node | identity confusion | Redeem with mismatched identity; reject |
| C3 | Token usable after expiry | Redeem after expires_at | stale credential | Clock past expiry; reject |
| C4 | Revoked token works | Revoke then redeem | authorization bypass | Revoke then redeem; reject |
| C5 | Management token leaks to A/B | Invite/installer/CLI response includes Headscale admin token | secret leak | Marshal all outputs; assert no admin token field |
| C6 | Node Catalog mixed with Headscale DB | Catalog record stores management token or trusts self-reported grants | source confusion | Schema has no admin token; grants come from Control API only |
| C7 | Node reports forged identity | Self-reported StableID/NodeKey/UserID not from WhoIs | impersonation | Node report without verified control-plane identity; reject |
| C8 | Host key pin uses accept-new | Controller discovery auto-accepts arbitrary key | MITM | Discovery with catalog pin mismatch; reject; no accept-new in argv |
| C9 | Controller lists unauthorized Nodes | Catalog contains Nodes for other users | information disclosure / access | Filter by requesting verified UserID; unauthorized nodes absent |
| C10 | Controller shell/exec targets unauthorized Node | Manual node name bypasses list filter | access control bypass | Resolve target through authorized catalog only; reject unknown |
| C11 | Cache loses strict pin | machines-v2 cache drops fingerprint or contains key without pin | downgrade | Load cache; Validate rejects missing pin |
| C12 | Node report replay | Old sequence re-submitted to catalog | stale state | Submit lower/equal seq; reject |
| C13 | Discovery offline fallback silently changes endpoint | Catalog stale but still used beyond TTL | stale endpoint | Decision includes expires_at; expired catalog refused |
| C14 | DERP direct assumption | Production design assumes P2P; no DERP configured | connectivity loss | Config gate requires DERP endpoint; fail closed when absent |

## Minimal verifiable backend scope

Implement a local, testable Control service with:
- invite store (hashed one-time tokens, expiry, revoke, single-use, user/node binding);
- Node Catalog separate from Headscale DB (no management secret fields);
- Controller discovery adapter that filters by verified user and produces
  controller registry anchors with strict host-key pins from the catalog.

Headscale HTTP integration remains an injected interface; no management token
is sent to Node A or Controller B in this phase.

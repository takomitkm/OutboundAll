# Phase 5 NO-GO #1 — hosted/signature-verified installer + automatic enrollment

Failure-mode register for the minimal verifiable backend, following the
`writing-tests` Iron Law: every test below must bind to a row and be seen
red before the fix exists. Baseline: `go test ./internal/installer/v2
./internal/control/v2 -count=1` — 14 + 8 tests green (2026-12-10).

## State family and security claims

- Bootstrap document (hosted install.ps1): must be HTTPS-fetched, hash and
  signature verified **before execution**; manifest binds URL → SHA-256 →
  signer.
- Installer payload (OutboundAll binary + portable OpenSSH ZIP): must match
  the manifest hash; no unpack/exec before verification.
- Enrollment token: short-lived, one-time, bound to verified user; never in
  argv, logs, plan, or installed config; only a hash persists locally.
- Control enrollment response: binds one-time token to a verified user and
  returns a short-lived Headscale PreAuthKey **plus** the node identity the
  Node must use; bad user / replay / expiry must fail closed.
- Installed artifacts: config.json may contain only the token hash and
  non-secret settings; prepared enrollment must be safe to retry.

## Failure modes (ID | mechanism | result class | injection | observe)

| ID | Failure mode | Result class | Injection | Observation |
|---|---|---|---|---|
| H1 | Tampered bootstrap script executed | RCE / supply chain | flip one byte of payload with correct other fields | `VerifyBootstrap` / `VerifyRelease` reject before any exec hook |
| H2 | Hash correct but signed by unknown key | supply chain | sign manifest with a different ed25519 key | signature check rejects; error names the key mismatch, not a panic |
| H3 | Manifest lacks SHA-256 / signer / HTTPS URL | false success | remove each field in turn | validation rejects each incomplete manifest |
| H4 | Payload URL changed after signing | TOCTOU / RCE | mutate URL in signed manifest | signature check fails (signed bytes cover URL) |
| H5 | Expired enrollment token redeemed | stale credential | advance clock past expiry | `Redeem` rejects with `ErrInvalidToken` |
| H6 | Enrollment token reused | privilege escalation | call `Redeem` twice | second call fails; token hash consumed exactly once |
| H7 | Token redeemed by a different verified user | identity confusion | redeem with wrong userID | `ErrTokenUserMismatch`, no PreAuthKey returned |
| H8 | Headscale key appears in plan/config/stdout | secret leak | marshal plan and installed files | no field contains the returned key/secret; only hash persisted |
| H9 | Apply before verification | unverified execution | call Apply with nil/failed verifier hook | Ready=false, error; no exec/unpack hook called |
| H10 | Failed install leaves reservation/config behind | partial state | inject verifier failure | rollback removes only this install's reservation |
| H11 | Retry with existing identity reuses state | duplicate node | prepare twice with existing tsnet state | `ReuseState=true`, no key regeneration |
| H12 | Enrolled node reports forged host key fingerprint | MITM | catalog update with missing/duplicate pin | strict-pin check rejects; catalog unchanged |

## Non-goals / explicitly not tested here

- Real hosted HTTPS at a public URL: no external service; the manifest/data
  are injected in-memory, matching the existing verifier-injection pattern.
- Real Windows `irm | iex` E2E: requires a published endpoint and signed
  release; unit-level verifier contract is the gate here (documented as
  PASS(unit), not PASS).
- Real Headscale HTTP enrollment: still an injected interface on 102; this
  backend returns a test key through a stub, never a production credential.
- N10 (autostart HKCU write) is covered by existing autostart tests.

## Injection effectiveness precondition

For H1/H2/H4 the red must be an assertion red on `VerifyRelease` /
`ValidateManifest` with the valid baseline green. For H5–H7 the red must be
`--- FAIL` from `control` tests with behavior disabled (not a build error).
For H9/H10 the existing red-green evidence from commit `7d8b70d` is reused:
`TestApplyWithVerifierFailureNeverReportsReady` fails with
`installer did not reach READY` when the verifier gate is disabled.

## Red-green evidence (2026-12-10, all assertion-red)

Each new gate was first written against a behavior-wrong stub so the red was
`--- FAIL`, then implemented. Revert checks disabled the behavior while
keeping the symbols compiled:

| Gate | First red | Revert red (behavior disabled) |
|---|---|---|
| Manifest shape / URL+digest signature | `no-signature/no-expiry/expired accepted`, `tampered payload accepted` | `URL swap under same signature accepted` |
| Enrollment redeem (single-use, user-bound, expiry) | `bad enrollment result {stub}`, `wrong user accepted` | `wrong user accepted or wrong error: <nil>` |
| Installer key confinement | `plan contains the preauth key: {...AuthKeyEnv:"hskey-..."}` | same message again |
| Enrollment gate before apply | `enrollment failure was ignored` | `applied=true` with partial-success error |
| HTTPS-only enrollment policy | `enrollment rejected with status 502` (weak test fixed to require the policy error) | `plain HTTP not rejected by the HTTPS policy: ...status 502` |
| Bootstrap verify before apply | `invalid manifest accepted`, `tampered payload accepted` | `tampered payload was executed` |
| HTTPS fetch size cap | stub rejection | `oversized payload not rejected: <nil>` |

Test-quality notes: two tests were too weak on the first pass and were
strengthened before being accepted — the partial-success enrollment case
(error plus usable-looking key) and the plain-HTTP case (assert the error
names the HTTPS policy, not a later network failure).

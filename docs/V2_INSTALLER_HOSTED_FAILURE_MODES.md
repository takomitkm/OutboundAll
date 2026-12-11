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

## Follow-up gates: durable store and Headscale HTTP (2026-12-10)

Additional rows added after the first batch, same red-first discipline:

| ID | Failure mode | Result class | Injection | Observation |
|---|---|---|---|---|
| H13 | Raw invite token written to the control store | credential leak | persist the invite document | file contains only `token_hash`; the test greps for the raw token and fails if found (revert red: `raw invite token persisted to disk`) |
| H14 | Invite state lost across a store reload | replay / revoked reuse | reload then redeem a used/revoked invite | redeem rejected; needs BOTH the on-load filter and the Redeem checks disabled to go red (`revoked invite usable after reload`) |
| H15 | Headscale API key or issued key echoed in errors | secret leak | 401/malformed/500 responses | error text never contains `hskey`/API key |
| H16 | Headscale key too broad or immortal | privilege creep | inspect request body | `reusable=false`, `ephemeral=false`, explicit short `expiration`, `user` bound |
| H17 | Plain HTTP to Headscale | MITM | `http://` base URL | rejected by the HTTPS policy (assert the error names HTTPS, not a later network error) |

Live evidence: `TestHeadscaleIssuerLive` (env-gated) created a real
PreAuthKey through Headscale v0.29.7's `POST /api/v1/preauthkey` with an
API key — `--- PASS ... (0.33s)` — in addition to the httptest matrix.
The store tests cover hash-only persistence, single-use survival across
reload, revocation survival, and catalog host-pin survival.

## Enrollment HTTP endpoint (102 side), 2026-12-10

`control.NewEnrollHandler` + `v2 control serve` serve the one-line
installer's `GET /enroll?token=...`:

| ID | Failure mode | Result class | Injection | Observation |
|---|---|---|---|---|
| H18 | Spoofed user header grants another user's invite | identity confusion | `X-Verified-User: other-user` | 403, no key minted; the bound user is derived from the invite server-side, the header is only a consistency check |
| H19 | Replay after a process restart | privilege escalation | enroll, reload store, enroll again | 401; used state is saved **before** the key is minted (save failure aborts with 502 and no credential) |
| H20 | Endpoint echo of token/API key in errors | secret leak | issuer failure path | error bodies contain neither the invite token nor key material |
| H21 | Endpoint served over plain HTTP or with a plain-HTTP Headscale | MITM | missing TLS flags / `http://` Headscale | config validation rejects before binding; HeadscaleIssuer also enforces HTTPS |

Red-green evidence: handler stubs first (assertion red for status
mismatches), then reverts — expiry checks needed BOTH layers disabled to
go red (`expired invite status 200`), persistence disabled (`replay
accepted after reload`), header check disabled (`status 200 want 403`).
The installer client ↔ handler wire test went red with a renamed route
(`enrollment rejected with status 404`) and green after restore.

Live 102-side run (2026-12-10): `v2 control serve` over TLS against the
real Headscale v0.29.8 — a persisted invite produced
`{"node_id":"A-1-c6cbdd","pre_auth_key":"hskey-auth-...","expires_at":...}`
(HTTP 200), replay returned 401, and the store held `used_at` with zero
occurrences of `hskey` (the key never touches disk).

Not covered here: 102 systemd deployment, exposure restriction (tailnet
only), and authentication of the admin invite-creation surface.

## Control-plane deployment gates (2026-12-10)

| ID | Failure mode | Result class | Injection | Observation |
|---|---|---|---|---|
| H22 | Control plane binds all interfaces or a public IP | exposure / access | `0.0.0.0:PORT`, `[::]:PORT`, public IP | rejected by the tailnet-only policy; `0.0.0.0` must be rejected by the "all interfaces" rule, not merely by the CIDR fallback (strengthened after the first revert was masked) |
| H23 | Unit ships without hardening or leaks the key | privilege / secret leak | remove `NoNewPrivileges`, put a key in the unit | golden/grep tests fail; the unit contains only `EnvironmentFile` and the env var NAME |
| H24 | Unit drifts from the reviewed artifact | config drift | change generator output | golden comparison fails against `testdata/outboundall-control.service` |

Revert evidence: disabling the unspecified-address check produced the
assertion red `0.0.0.0:18443 rejected by the wrong rule`; switching
`NoNewPrivileges=true` to `false` produced `unit missing
"NoNewPrivileges=true"`. `systemd-analyze verify` on the golden unit
parses successfully (only the expected "binary not installed" warning in
the dev WSL box).

| H25 | Generated unit differs per build OS | config drift / broken artifact | build/test on Windows | `filepath.Dir` turned `/var/lib/outboundall` into backslashes, so the unit and golden mismatched on windows-latest (assertion red). Fixed by using POSIX `path.Dir`: systemd paths are Unix paths regardless of where the binary runs |

## Admin invite surface authentication (2026-12-10)

| ID | Failure mode | Result class | Injection | Observation |
|---|---|---|---|---|
| H26 | Unauthenticated admin invite creation | privilege escalation | POST without/with wrong bearer; prefix of the real token | 401 in all cases; constant-time compare; error body carries no token material |
| H27 | Admin surface silently exposed when no token is configured | exposure | start without --admin-token-env | every request 503 (fail closed); enrollment endpoint still works |
| H28 | Admin token in store/unit/logs | secret leak | create an invite | store holds token_hash only; raw invite token appears zero times; admin token never echoed |

Revert evidence: disabling the bearer check made missing/wrong/prefix
requests return 200 with full invite JSON (assertion red); disabling the
admin persistence made 'store not written' red. Strengthened once: the
first CLI test passed for the wrong reason (an unknown flag error
happened to contain "admin"), so the test now asserts an admin-specific
error and the check was added behind a real red.

## Live 102 deployment observations (2026-12-10)

| ID | Failure mode | Result class | Injection | Observation |
|---|---|---|---|---|
| H29 | Unit restart loop because the listen port is taken | service outage | run with an occupied port (18443 on 102) | journal shows `bind: address already in use` and `Restart=on-failure` loops; operators must pick a free port (test used 18444) |
| H30 | Self-signed Headscale cert untrusted by the issuer | issuance failure (fail closed) | omit `SSL_CERT_FILE` | `/enroll` → 502 `credential issuance failed`; the invite is already consumed (redeem precedes issuance), so a fresh invite is needed. Fix: put `SSL_CERT_FILE` in the EnvironmentFile |

## Hosted bootstrap chain (2026-12-11)

The PowerShell bootstrap (`scripts/install.ps1`) downloads a manifest and
payload over HTTPS and calls the Go verifier (`v2 release verify` →
`installer.VerifyReleaseWithTrustedSigner`) before executing anything.

| ID | Failure mode | Result class | Injection | Observation |
|---|---|---|---|---|
| H31 | Manifest chooses its own trust anchor (attacker signer + signature) | supply chain / RCE | sign a manifest with a fresh ed25519 key and put that key in `Signer` | the pinned `--trusted-signer` comparison rejects; ordinary `VerifyRelease` alone would accept, so the CLI uses `VerifyReleaseWithTrustedSigner` |
| H32 | Payload executes before signature/hash verification | RCE / supply chain | tamper payload byte with a valid manifest | verifier exits non-zero; bootstrap throws before `& payloadPath`; marker file absent |
| H33 | Missing/empty trusted signer | false acceptance | omit `--trusted-signer` | CLI refuses; no payload executed |
| H34 | Manifest or payload URL downgraded to HTTP | MITM | serve `http://` manifest or payload URL | PowerShell rejects before fetch; Go verifier also rejects non-HTTPS manifest URL |
| H35 | Expired or malformed manifest fields | stale/malformed release | expire `expires_at`, remove signature/sha/signer | bootstrap rejects before payload execution |
| H36 | Token leaks into temp files/logs/argv | credential leak | run bootstrap with a one-time token | token is passed only as the payload parameter; manifest/payload temp files contain no token; bootstrap never prints it |
| H37 | Bootstrap uses stale/wrong verifier binary | supply chain | point `-OutboundAll` at a non-existent path | bootstrap fails before any fetch/execution |

Red-first evidence: `TestVerifyReleaseWithTrustedSignerPinsKey` and
`TestTrustedSignerIsRequired` were assertion-red against a stub that
trusted the manifest's own signer; `TestReleaseVerifyCLI*` was red against
the `not implemented` CLI stub. After implementation both pass.

Live local E2E (2026-12-11): a local HTTPS manifest endpoint + real
OpenSSL ed25519 key + `scripts/install.ps1` executed the verified payload
(`RELEASE_PAYLOAD_OK`, marker present); wrong pinned signer, tampered
payload and HTTP downgrade all failed before execution. See
`docs/V2_HOSTED_BOOTSTRAP_E2E.md`.

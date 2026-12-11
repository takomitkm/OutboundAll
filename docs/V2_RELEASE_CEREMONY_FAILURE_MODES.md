# V2 release signing/distribution ceremony failure modes (2026-12-11)

Scope: NO-GO #1's "key distribution infrastructure / rotation ceremony"
slice. The product now has a self-verifying ceremony driver; it does **not**
claim an actual HSM or a real distribution ceremony happened.

Tests: `internal/installer/v2/ceremony_test.go`; CLI tests
`internal/cli/v2_release_ceremony_test.go`; red/green evidence in
`.tmp/e2e-ceremony/evidence/`.

| ID | Failure mode | Result class | Observation |
|---|---|---|---|
| R1 | Ceremony uses non-HTTPS release URL | downgrade | rejected before signing |
| R2 | Empty payload is signed | invalid release | rejected before signing |
| R3 | Expired or over-long expiry manifest | stale release | expiry must be future and ≤30 days |
| R4 | Signing key is not in the current trust set | untrusted signature | plan rejected before calling the signer |
| R5 | Malformed/duplicate trust set | ambiguous trust | normalized set rejects empty/malformed/duplicate keys |
| R6 | Rotation drops the signing key during the manifest's life | self-locked-out release | next trust set must still contain the signing key *and* the manifest must self-verify under it; red when both guards are removed (`red.log`) |
| R7 | Manifest digest does not bind the payload | substitution | ceremony compares manifest SHA-256 to the payload digest after signing |
| R8 | Published manifest bytes differ from the verified bytes | tampering between sign and publish | `WriteCeremonyArtifacts` writes exactly `rec.ManifestBytes`; test compares byte-for-byte |
| R9 | Audit omits digests/timestamp/trust set or contains secrets | unauditable/leaky | audit record carries URL, SHA-256s, RFC3339 time, public trust sets and manifest only |
| R10 | Real distribution ceremony/HSM claimed from this slice | false claim | this is unit + fake-external-command CLI only; no operator ceremony, no HSM, no distribution infrastructure |
| R11 | CLI omits the trusted signer set | implicit trust | `v2 release ceremony` requires `--trusted-signer`; red when the guard is removed (`red-cli.log`), green with it (`green-cli.log`) |

Pass criteria: R1–R11 demonstrated or explicitly scoped. A production ceremony
still needs a guarded room/offline signer and the public hosting infrastructure.

Evidence:
- `.tmp/e2e-ceremony/evidence/red.log` — rotation guard removed, the
  "rotation that drops the signing key" test is assertion-red.
- `.tmp/e2e-ceremony/evidence/green.log` — self-verify, rotation overlap and
  unsafe-plan tests green after restore.
- `.tmp/e2e-ceremony/evidence/red-cli.log` — CLI missing-trust-set guard
  removed, `TestReleaseCeremonyCLIRequiresFlags` is assertion-red.
- `.tmp/e2e-ceremony/evidence/green-cli.log` — CLI ceremony round trip,
  missing-flag and rotation-drop tests green after restore.

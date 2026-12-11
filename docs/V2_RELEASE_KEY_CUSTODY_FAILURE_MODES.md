# V2 release-key custody / external signer failure modes (2026-12-11)

Scope: NO-GO #1's "production key custody/HSM" slice. OutboundAll itself must
not read or store the release private key; the signing operation is delegated
to an external command (the boundary an HSM/remote signer would implement).
The command receives only the canonical bytes on stdin and returns a hex
ed25519 signature; the product verifies it against a pinned public key.

Tests: `SignReleaseWithSigner`, `ExecSigner` in
`internal/installer/v2/custody_test.go`; CLI path `v2 release sign
--signer-command ... --signer-pub ...`.

| ID | Failure mode | Result class | Observation |
|---|---|---|---|
| C1 | OutboundAll reads a private key file in the external-signer path | custody violation | external path receives only canonical bytes; `--key` and `--signer-command` are mutually exclusive |
| C2 | Signer command signs the wrong bytes | invalid manifest | captured stdin equals `URL + "\n" + lower(SHA-256)` |
| C3 | Signer returns a signature for a different key | identity confusion | `SignReleaseWithSigner` verifies the returned signature against the pinned public key and rejects |
| C4 | Signer returns fewer/more than 64 signature bytes or non-hex | malformed signature | rejected before a manifest is written |
| C5 | Signer command exits nonzero | signing failure | error includes exit/status but not private key material |
| C6 | Signer command hangs | availability | `ExecSigner.Timeout` (default 10 s) cancels it; test helper sleeps 30 s with a 300 ms timeout and must fail |
| C7 | Signer command floods stdout | resource exhaustion | output is capped (default 4 KiB) and overflow is rejected; test helper emits 8 KiB with a 64-byte cap and must fail |
| C8 | Private key material appears in command argv, manifest, unit or logs | credential leak | command receives the canonical message on stdin only; tests inspect argv/output |
| C9 | Public key pin is missing/malformed | fail-open | `PublicKeyHex` must be a 64-hex ed25519 public key |
| C10 | CLI accepts both `--key` and `--signer-command`, or stray `--signer-pub`/`--signer-arg` without a command | ambiguous custody | usage error before signing; `TestReleaseSignCLIRejectsSignerFlagAmbiguity` covers all five combinations |
| C11 | Red calibration is vacuous | test not proven | placeholder signs SHA only / ExecSigner returns zero signature; positive and pin-mismatch tests assert red. The timeout/oversize guards were additionally red-calibrated by temporarily removing them (`red-caps.log`: both accepted), and the CLI guards by removing the usage checks (`red-cli-flags.log`: all five cases fall through) |
| C12 | Real HSM/remote signer operation is claimed without hardware | false claim | this slice is PASS(unit, fake external command); actual HSM custody, key ceremony and production distribution remain NOT IMPLEMENTED |

Pass criteria: C1–C12 demonstrated or explicitly scoped. The external command
is a custody boundary; it is not itself an HSM implementation.

Evidence:
- `.tmp/e2e-custody/evidence/red.log` — placeholder red.
- `.tmp/e2e-custody/evidence/green.log` — canonical/external-signer tests green.
- `.tmp/e2e-custody/evidence/red-caps.log` — timeout/oversize guards removed, both accepted (red).
- `.tmp/e2e-custody/evidence/green-caps.log` — guards restored, both rejected (green).
- `.tmp/e2e-custody/evidence/red-cli-flags.log` — CLI usage guards removed, five ambiguous cases fall through (red).
- `.tmp/e2e-custody/evidence/green-cli-flags.log` — guards restored, all five usage errors (green).
- Tests use the Go test helper process as the fake HSM command; no real key
  is placed in argv.
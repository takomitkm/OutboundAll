# V2 release-signer distribution/rotation failure modes (2026-12-11)

Scope: NO-GO #1's release-key **distribution/rotation** slice. The manifest
still carries one signature; the verifier now accepts a **set** of pinned
trusted signer keys. During rotation the old and new keys overlap; once the
old key is retired, manifests signed by it are rejected. The trust set is
always out of band — a manifest cannot choose its own trust anchor.

Tests:
`TestVerifyReleaseWithTrustedSignersRotation` (installer),
`TestReleaseVerifyCLIAcceptsSignerRotationOverlap` (CLI), and the bootstrap
argument propagation in `scripts/install.ps1`.

| ID | Failure mode | Result class | Observation |
|---|---|---|---|
| RR1 | Empty trust set is treated as “trust all” | false acceptance | empty/nil list rejected; no `VerifyRelease` call |
| RR2 | One malformed key in the set is ignored | fail-open | any malformed key rejects the whole set |
| RR3 | Duplicate keys are silently collapsed | config ambiguity | duplicate normalized key rejects the whole set |
| RR4 | Manifest signer is not in the active set | untrusted signer | rejected before signature/digest |
| RR5 | Retired old key still verifies | rotation failure | new-only set rejects an old-signed manifest |
| RR6 | Overlap window rejects the old key | rotation outage | old+new set accepts old-signed and new-signed manifests |
| RR7 | New key cannot be introduced before old retirement | rotation failure | new-only accepts new; overlap accepts both |
| RR8 | Valid trusted key with a bad signature is accepted | integrity failure | signature is verified over canonical URL+digest |
| RR9 | Case/whitespace differences reject a valid key | operational failure | keys are normalized (lowercase, trimmed) |
| RR10 | CLI only honours one `--trusted-signer` | false rejection / broken rotation | repeated flags and comma-separated values are accumulated; a single flag remains backward compatible |
| RR11 | Bootstrap passes only the first key | distribution failure | `install.ps1` emits one `--trusted-signer` flag per supplied key; local HTTPS bootstrap with two keys recorded both flags and executed the payload |
| RR12 | Manifest's own `Signer` field becomes the trust anchor | supply-chain RCE | signer must be in the out-of-band set; attacker key is rejected |
| RR13 | “Multi-signer” is mistaken for M-of-N threshold | false security claim | documented as trust-set rotation, one signature by one active key; no threshold claim |
| RR14 | Red calibration is vacuous | test not proven | first-only placeholder makes overlap-new, malformed-set and duplicate-set assertions red; CLI overlap test red; after implementation all green |

Pass criteria: RR1–RR14 demonstrated. The manifest signature model remains
single-signature; multiple **trusted keys** are the rotation mechanism. This
does not implement production key custody, HSM/offline signing, public key
distribution infrastructure, or a threshold multisignature scheme.

Evidence:

- `.tmp/e2e-release-rotation/evidence/red.log` — first-only placeholder:
  overlap-new, malformed-set, duplicate-set and CLI overlap assertions red.
- `.tmp/e2e-release-rotation/evidence/green.log` — installer + CLI rotation
  tests PASS after the trust-set implementation.
- `.tmp/e2e-release-rotation/evidence/bootstrap-two-signers.log` — local
  HTTPS bootstrap (stub verifier) received both `--trusted-signer` flags in
  order and executed the payload; argument transcript is
  `.tmp/e2e-release-rotation/bootstrap/verify-args.txt`.
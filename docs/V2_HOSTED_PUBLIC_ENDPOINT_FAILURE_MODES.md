# V2 hosted public-interface HTTPS endpoint — failure modes (2026-12-11)

Scope: NO-GO #1's "public HTTPS endpoint" minimal closed loop. The endpoint
is a locally hosted static HTTPS server (public-interface shape) with a real
ed25519 release key and real `scripts/install.ps1`; it is not a deployed
public-internet host. The release trust anchor remains out of band.

Artifacts:
- `v2 release sign` — signs a payload manifest with a PKCS#8 PEM or hex
  ed25519 key (canonical URL + `\n` + lower SHA-256).
- `v2 release verify-manifest` — verifies shape, trust set and signature
  **before** fetching `manifest.url`.
- `scripts/release_static_server.py` — static HTTPS host (GET/HEAD only, no
  directory listing, no traversal, no key files in the served root).
- `scripts/install.ps1` — fetches manifest → `verify-manifest` → fetches
  payload → full `verify` → executes only after both gates.

| ID | Failure mode | Result class | Observation |
|---|---|---|---|
| HP1 | Signer signs the wrong canonical message | integrity failure | red test: signature over SHA-256 only instead of `URL + "\n" + SHA-256` fails verification |
| HP2 | Manifest URL is swapped before payload fetch | SSRF / untrusted fetch | `verify-manifest` runs before `manifest.url` fetch; URL-swapped manifest is rejected with no payload request (server access log shows manifest only) |
| HP3 | Manifest precheck trusts shape but skips signature/trust set | fail-open | red test: `VerifyReleaseManifest` reduced to `ValidateRelease` accepts a swapped URL |
| HP4 | Wrong trusted signer is accepted | untrusted key | wrong signer exits 1 at manifest precheck; payload marker absent |
| HP5 | Tampered payload executes | integrity failure | full verification reports `payload SHA-256 mismatch`; marker absent |
| HP6 | Expired manifest executes | stale release | manifest precheck rejects `manifest expired at ...`; marker absent |
| HP7 | HTTP manifest/payload is accepted | MITM | `install.ps1` rejects a non-HTTPS ManifestUrl before fetch |
| HP8 | Static root exposes the private key | credential leak | private key lives outside `--root`; traversal/encoded traversal return 404; root listing 404 |
| HP9 | Static server allows writes or directory indexes | tampering/leak | POST → 405; `/` and directory paths → 404 |
| HP10 | Private key leaks into output/argv | credential leak | `v2 release sign` reads the key path only; output contains public signer/sha256, never key material |
| HP11 | Payload executes before either verification | RCE | success run shows `MANIFEST VERIFIED` then `RELEASE VERIFIED` then payload; all failure runs leave the marker absent |
| HP12 | Local self-signed TLS is mistaken for a public production endpoint | false claim | public DNS, publicly trusted TLS, production key custody/HSM and rotation ceremony remain NOT IMPLEMENTED |
| HP13 | Red calibration is vacuous | test not proven | red log: signer, sign CLI, manifest precheck, manifest URL-swap CLI tests all assertion-red; green log after restore |
| HP14 | Multi-signer rotation breaks static host | rotation failure | bootstrap uses the same `--trusted-signer` list; the two-key argument test is in `V2_RELEASE_SIGNER_ROTATION_FAILURE_MODES.md` |

Pass criteria: HP1–HP14 demonstrated or explicitly scoped. The local
public-interface closed loop is PASS; a deployed public HTTPS endpoint and
production key custody are not claimed.

Evidence:
- `.tmp/e2e-hosted-public/evidence/success.log` — `MANIFEST VERIFIED`,
  `RELEASE VERIFIED`, `PUBLIC_HTTPS_PAYLOAD_OK`, marker present.
- `.tmp/e2e-hosted-public/evidence/red.log` / `green.log` — signer and
  manifest-precheck red/green tests.
- `.tmp/e2e-hosted-public/evidence/wrong-signer.log`,
  `tampered.log`, `url-swap-precheck.log`, `expired.log`,
  `http-downgrade.log` — failure runs; markers absent.
- `.tmp/e2e-hosted-public/evidence/server-negative.log` — traversal 404,
  encoded traversal 404, directory 404, POST 405.
- `.tmp/e2e-hosted-public/evidence/server-access.log` — at the URL-swap
  precheck timestamp only `GET /manifest.json` appears; no payload request.
# V2 hosted bootstrap E2E (local HTTPS + real ed25519 release key)

Date: 2026-12-11. This is the real local run of the NO-GO #1 hosted
bootstrap chain: HTTPS manifest endpoint → real ed25519 release signature →
PowerShell bootstrap → existing Go verifier `installer.VerifyRelease` →
payload execution only after verification.

## Components

| Component | Value |
|---|---|
| Manifest endpoint | Python stdlib HTTPS server on `https://127.0.0.1:18450`, serving `manifest.json` and `install-payload.ps1`; test certificate with SAN `IP:127.0.0.1` |
| Release key | A real **OpenSSL Ed25519** key generated for this run; public key hex `41d9fdaf489805e7d67604fa6aa2d40c9db6bde5e9b09c7ddda6859d3ac1f0fa`; private key is only in the local `.tmp` harness and is not committed |
| Manifest | `url`, `sha256` (payload digest), `signer`, ed25519 `signature` over `URL + "\n" + lower(SHA256)`, RFC3339 expiry |
| Verifier binary | CI build artifact from the `v2 release verify` implementation (Windows amd64) |
| Bootstrap | `scripts/install.ps1`; `-TrustedSigner` is the pinned out-of-band release key |
| Payload | Test PowerShell payload writes `RELEASE_PAYLOAD_EXECUTED token_length=N` and prints `RELEASE_PAYLOAD_OK` |

## Results

1. **Valid manifest/payload** (trusted signer supplied):
   ```
   RELEASE VERIFIED signer=41d9... sha256=b4383...
   BOOTSTRAP VERIFIED
   RELEASE_PAYLOAD_OK
   ```
   exit 0; marker file `RELEASE_PAYLOAD_EXECUTED token_length=9`.
2. **Wrong trusted signer** (64 zero hex):
   ```
   OutboundAll: failure: release verification failed: ... manifest signer does not match the pinned release key
   ```
   exit 1; marker absent.
3. **Tampered payload** (one extra line after signing):
   ```
   OutboundAll: failure: release verification failed: ... payload SHA-256 mismatch
   ```
   exit 1; marker absent.
4. **HTTP downgrade** (`http://.../manifest.json`):
   ```
   ManifestUrl must be an HTTPS URL
   ```
   exit 1; no fetch/execution.

Raw evidence: `.tmp/release-e2e/evidence/success.log`,
`wrong-signer.log`, `tampered.log`, `http-downgrade.log`.

## Reproducible local closed loop (2026-12-11)

A second run makes the endpoint reproducible and adds a pre-fetch manifest
gate:

- `v2 release sign` creates the manifest from a real OpenSSL Ed25519 PKCS#8
  key, signing `URL + "\n" + lower(SHA-256)`.
- `scripts/release_static_server.py` serves the manifest/payload over TLS
  from a static root; private key and TLS key are outside the served root.
- `install.ps1` now runs `v2 release verify-manifest` **before** fetching
  `manifest.url`, then fetches the payload and runs the full
  `v2 release verify`. A URL-swapped manifest is rejected without any
  payload request (server access log shows only `GET /manifest.json`).
- Success: `MANIFEST VERIFIED` → `RELEASE VERIFIED` → `BOOTSTRAP VERIFIED`
  → `PUBLIC_HTTPS_PAYLOAD_OK`, marker present.
- Negative: wrong signer, tampered payload, URL swap, expired manifest,
  HTTP downgrade, traversal/listing, and POST all fail closed; markers
  absent, traversal 404, POST 405.

Evidence: `.tmp/e2e-hosted-public/evidence/` (`success.log`, `red.log`,
`green.log`, `wrong-signer.log`, `tampered.log`, `url-swap-precheck.log`,
`expired.log`, `http-downgrade.log`, `server-negative.log`,
`server-access.log`). Failure modes:
`docs/V2_HOSTED_PUBLIC_ENDPOINT_FAILURE_MODES.md`.

## Verdict

**PASS (real local E2E)** for the hosted bootstrap chain. The PowerShell
bootstrap calls `OutboundAll v2 release verify-manifest` (shape + pinned
signer + signature, before the payload URL is fetched) and then
`OutboundAll v2 release verify` (`installer.VerifyReleaseWithTrustedSigners`
→ `installer.VerifyRelease`, including the exact payload SHA-256); no payload
executes before both positive verifications.

## Limits

- This is a local HTTPS endpoint using a test certificate and
  `-SkipCertificateCheck`; production must use a publicly trusted TLS
  endpoint.
- The release key is a locally generated real ed25519 key, not a
  production release key. Public release-key publishing/rotation remains
  an operational task.
- The payload is a marker script, not the full installer; this isolates the
  bootstrap trust gate (the installer apply path has its own tests/E2E).
- 102-side Headscale HTTP automation is not part of this run.

# V2 public release endpoint preflight failure modes (2026-12-11)

Scope: NO-GO #1's "published public-internet HTTPS endpoint" slice. The
product cannot deploy a public endpoint from here (it needs a domain, public
DNS and a CA-issued certificate), so this slice implements and tests the
**verifier** the deployment must pass: `v2 release preflight-public` /
`installer.VerifyPublicReleaseEndpoint`.

Tests: `internal/installer/v2/public_endpoint_test.go`; CLI
`internal/cli/v2_release_preflight_test.go`.

| ID | Failure mode | Result class | Observation |
|---|---|---|---|
| P1 | Endpoint is plain HTTP or redirects to HTTP | downgrade | URL scheme must be `https`; the verifier fetches the given HTTPS URL directly |
| P2 | Endpoint resolves to loopback/RFC1918/CGNAT/tailnet/ULA/link-local | private endpoint presented as public | every resolved address must be globally routable (`100.64.0.0/10` incl. Tailscale, `fc00::/7`, `10/8`, `192.168/16`, `127/8`, `169.254/16` rejected) |
| P3 | Certificate is self-signed or issued by a private CA | MITM | the chain must verify against the trust store in use; the default is the system store (`x509: certificate signed by unknown authority`) |
| P4 | TLS handshake succeeds but no verified chain is exposed | trust bypass | `resp.TLS.VerifiedChains` must be non-empty; a proxy/transport that skips verification fails closed |
| P5 | Endpoint returns non-200 | availability | only HTTP 200 is accepted |
| P6 | Endpoint serves a huge or endless body | resource exhaustion | body is capped at 1 MiB |
| P7 | Manifest binds another URL | substitution | `manifest.url` must equal the checked payload URL |
| P8 | Manifest signer is outside the trusted set | key confusion | `VerifyReleaseManifest` against the out-of-band trust set |
| P9 | Served payload digest differs from the manifest/expectation | tampering | `--expect-sha256` and `manifest.sha256` must match the served bytes |
| P10 | URL carries credentials | leak | `https://user:pass@host/...` is rejected |
| P11 | Endpoint redirects to HTTP or to a private address | scheme/address policy bypass (SSRF) | redirects are not followed (`CheckRedirect` returns `ErrUseLastResponse`), so a 3xx is rejected as a non-200 and the target is never fetched |
| P12 | A real public endpoint is claimed without one | false claim | this slice is PASS(unit + CLI); no public DNS/CA endpoint is deployed, so the row stays NOT IMPLEMENTED |

Pass criteria: P1–P12 demonstrated or explicitly scoped. A green preflight is
necessary but not sufficient: the endpoint still has to be deployed.

Evidence:
- `.tmp/e2e-public-endpoint/evidence/red-tls.log` — the transport was changed
  to `InsecureSkipVerify`; the private-CA test goes red
  ("private-CA certificate accepted", caught by the VerifiedChains guard).
- `.tmp/e2e-public-endpoint/evidence/red-address.log` — the
  publicly-routable guard was removed; every non-public address case goes red.
- `.tmp/e2e-public-endpoint/evidence/red-redirect.log` — the redirect guard
  was removed; the redirect test goes red (a 3xx is no longer rejected as
  such).
- `.tmp/e2e-public-endpoint/evidence/green.log` — the verifier tests green
  after restoring the guards (including the redirect test).
- CLI tests: missing `--url`, `--manifest-url` without a signer, and plain
  HTTP are rejected (`v2_release_preflight_test.go`).
- The test endpoints use a test CA/leaf for `releases.example.com` plus an
  injected resolver/dialer, so no real public host or DNS is contacted.
# V2 public DNS/CA endpoint deployment validation failure modes (2026-12-11)

Scope: NO-GO #1's "public DNS/CA endpoint deployment verification" slice.
`v2 release preflight-public` checks a running endpoint; this slice validates
the **deployment configuration before it goes live**: the DNS name really is
a public FQDN, the certificate actually chains to a CA trusted by the system
store, the SAN matches the name, the key matches the cert, and the validity
window is long enough to be worth deploying.

Tests: `internal/installer/v2/public_deploy_test.go`.

| ID | Failure mode | Result class | Observation |
|---|---|---|---|
| D1 | URL host differs from the configured DNS name | wrong endpoint | exact host equality (case-insensitive) is required |
| D2 | URL is not HTTPS or carries userinfo | downgrade/leak | rejected before any certificate work |
| D3 | Hostname is an IP literal | no public DNS name | `net.ParseIP` rejects |
| D4 | Hostname is `localhost`, `*.local`, `*.internal` or `*.home.arpa` | private name presented as public | rejected by the public-name predicate |
| D5 | Malformed FQDN (empty label, bad chars, no TLD, numeric TLD, >253 chars) | invalid DNS name | label/TLD validation rejects |
| D6 | Certificate SAN does not include the hostname | browser/client rejection | `x509.VerifyOptions.DNSName` is set; red when the SAN check is removed (`red-san.log`) |
| D7 | Certificate is self-signed or from a private CA | not publicly trusted | chain must verify against the trust store in use (default system store) |
| D8 | Certificate/private key mismatch | deploy but never handshake | public key from the parsed key must equal the leaf public key |
| D9 | Certificate about to expire | imminent outage | remaining validity must be >= `--renew-before` |
| D10 | Leaf is a CA certificate | misissued cert | `leaf.IsCA` is rejected |
| D11 | Missing/unreadable cert or key | broken deployment | fails before any network action |
| D12 | Real public DNS/CA deployment is claimed | false claim | this slice is PASS(unit); no domain/CA account is held here |

Pass criteria: D1–D12 demonstrated or explicitly scoped.

Evidence:
- `.tmp/e2e-public-deploy/evidence/red-dns.log` — public-name guard removed.
- `.tmp/e2e-public-deploy/evidence/red-san.log` — SAN check removed.
- `.tmp/e2e-public-deploy/evidence/green.log` — all cases green after restore.

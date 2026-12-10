# SSH User CA Failure Modes — Phase 3

This file is the failure-mode register required by the writing-tests skill.
Tests must bind to one of these rows. A row marked "not tested" must name the
existing covering test or the reason it is excluded.

| ID | Failure mode / mechanism | Trigger | Result class | Injection / observation |
|---|---|---|---|---|
| F1 | CA signs a certificate for an unauthorized user | Caller passes an active user with no grant on target Node | privilege escalation | Stub registry with user active but no node grant; assert signer refuses and no cert bytes returned |
| F2 | Certificate contains an unauthorized OS principal | Caller asks for principal of another Windows user on the Node | privilege escalation | Request principal `bob` for Node `A-alice`; assert refusal |
| F3 | Client-supplied UserID overrides WhoIs identity | Request JSON claims another user | identity confusion | Signed request carries claimed user different from verified WhoIs identity; assert verified identity wins / request rejected |
| F4 | Permanent or over-long certificate | TTL missing, zero, or above configured max | policy bypass | Sign with TTL=0 and TTL>max; assert refusal |
| F5 | Invalid/non-parseable client public key signs anyway | Garbage or wrong key type | malformed cert / DoS | Pass `not-a-key`; assert refusal before CA private key is used |
| F6 | CA private key leaves server or is logged | Signing result/config includes private key string | secret leak | Marshal request/response/config; assert no `PRIVATE KEY`, no `ca_key` |
| F7 | Renewal after user/device revocation issues a fresh cert | Revoke then renew with an old cert/key ID | unauthorized access persists | Revoke user, then renewal request; assert refusal |
| F8 | Expired certificate is renewed without reauthorization | Old cert past expiry passed to renewal | stale credential | Signed expired cert + no fresh authorization; assert refusal |
| F9 | Duplicate key IDs / non-unique serials | Two signs in same second with fixed ID | audit ambiguity | Sign twice deterministically; assert distinct key IDs |
| F10 | Windows `sshd -T` loses PQ-only KEX when CA directives added | Add `TrustedUserCAKeys` and `AuthorizedPrincipalsFile` to generated config | security regression | Generate config with CA fields; assert `KexAlgorithms` is still PQ-only and CA directives present |
| F11 | AuthorizedPrincipalsFile is missing or wrong principal | Node config generation omits file/principal | cert auth fails closed or wrong user allowed | Generate config params; assert principals file and exact allowed principal |
| F12 | Audit record missing or failed audit swallowed | Auditor returns error during issue/renew | unaccounted credential | Stub auditor error; assert issue/renew fails and no cert returned |

## Win32-OpenSSH capability evidence

Local probe (2026-12-10) using `S:\apps\llm\agentwork\dialhome\.run-v2\OpenSSH-Win64`
(OpenSSH_for_Windows_10.4p1, LibreSSL 4.3.3):

- `sshd -t -f <config with TrustedUserCAKeys and AuthorizedPrincipalsFile>` → exit 0.
- `sshd -T -f ...` shows `TrustedUserCAKeys`, `AuthorizedPrincipalsFile`,
  `PubkeyAuthentication yes`, and `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512`.
- Therefore CA directives do not force classical KEX in the generated config.

## Not tested / excluded

- Real `ssh-keygen -s` certificate issuance and SSH login with a signed cert
  is a Windows E2E item for later in Phase 3; it is not covered by unit tests
  here and will not be claimed as PASS until executed.
- KRL revocation is optional in the task book and is not implemented here;
  application-level revoke (Phase 1.3) remains the mandatory revocation path.

## Phase 3 implementation status (2026-12-10)

Implemented `internal/sshca` with typed verified identity, grant/policy and
revocation injection, TTL bounds, OpenSSH user certificate signing
(`golang.org/x/crypto/ssh`), unique key IDs, audit failure blocking issuance,
renewal rechecking revocation, and protected CA key persistence.
`internal/sshpolicy/v2` now emits `TrustedUserCAKeys` and
`AuthorizedPrincipalsFile` when configured while keeping the KEX list PQ-only.

Unit tests cover F1–F9 and F12. Red-green evidence:
- user/node authorization, principal, TTL/bad-key, renewal-revoke, audit
  failure tests were seen red against the initial stub (`sshca: not implemented`);
- unique key ID test failed with `duplicate certificate identifiers` when the
  sequence suffix was disabled;
- CA key persistence test failed with `CA key changed across reload` when the
  reload path was disabled;
- sshd CA config test failed when the CA directives were removed from the
  generator.

All restored tests pass; `go test ./... -count=1`, `GOOS=windows go build ./...`,
and `GOOS=linux go build ./...` pass.

### Real Win32-OpenSSH cert login E2E — PASS (2026-12-10, clean harness)

A clean harness under `.tmp/ca-clean/` used pinned portable OpenSSH 10.4p1,
freshly generated host/CA/client keys, and loopback `127.0.0.1:19446`.

Root cause of the earlier `Certificate does not contain an authorized
principal` failure was **Win32 OpenSSH strict file ACL checks**, not principal
logic or path separators: `authorized_keys` / `principals` had inherited
`BUILTIN\Users:(F)`. After `icacls /inheritance:r /grant takomi:F`, both
certificate-authentication paths succeeded.

Evidence:

1. Baseline pubkey (no cert), after ACL fix: `BASELINE_PUBKEY_OK`,
   `debug1: kex: algorithm: mlkem768x25519-sha256`, ssh exit 0.
2. `cert-authority` in `authorized_keys`: `CA_LOGIN_OK`,
   `debug1: kex: algorithm: mlkem768x25519-sha256`,
   `debug2: sign_and_send_pubkey: using private key ".../client" for certificate`,
   ssh exit 0.
3. `TrustedUserCAKeys` + `AuthorizedPrincipalsFile` (after `principals` ACL
   fix): `CA_TRUSTED_OK`, `debug1: kex: algorithm: mlkem768x25519-sha256`,
   ssh exit 0.

Before the ACL fix, sshd logged `Could not open authorized principals:
S:/.../principals`, proving the failure was file permission rather than an
invalid principal. Harness files/logs are in `.tmp/ca-clean/` (not committed).

**Production requirement discovered:** the installer/config generator must
tighten `authorized_keys`, `TrustedUserCAKeys`, `AuthorizedPrincipalsFile`, and
`principals` files to current-user-only ACLs (no inherited group write) or
Win32 OpenSSH silently rejects certificate authentication. This is added to
the sshd policy output contract.

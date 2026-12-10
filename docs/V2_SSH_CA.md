# V2 SSH User CA — operation paths

How the Node's loopback sshd authenticates a Controller's Shell/exec/PTY
using short-lived SSH **user certificates** instead of per-device
`authorized_keys` entries, and how the files are protected on Windows.

Implementation: `internal/sshca` (issue/renew), `internal/sshpolicy/v2`
(`TrustedUserCAKeys` / `AuthorizedPrincipalsFile` rendering + ACL
hardening), `internal/cli` (CA file discovery), E2E evidence in
`docs/V2_E2E_PHASE10_WINDOWS.md`.

## Node side layout

```
<data-dir>/
  keys/host_ed25519            # host key (sshd)
  keys/authorized_keys         # empty: certificate auth only
  ca/user_ca_ed25519[.pub]     # CA key pair
  ca/trusted_user_ca.pub       # CA public key (sshd TrustedUserCAKeys)
  ca/principals                # allowed principals (AuthorizedPrincipalsFile)
  sshd_config                  # generated, forward-slash paths
```

`v2 node run` discovers `ca/trusted_user_ca.pub` + `ca/principals`
automatically (`caFilesFor`). If exactly one of the pair exists, startup
fails closed rather than silently disabling certificate auth. Generated
sshd config is PQ-only (`KexAlgorithms mlkem768x25519-sha256,
sntrup761x25519-sha512`), loopback-only, key-only, no forwarding.

**Windows ACL requirement.** Win32-OpenSSH validates the ACLs of
`authorized_keys` / `TrustedUserCAKeys` / `AuthorizedPrincipalsFile`; an
inherited `BUILTIN\Users:(F)` ACE makes it report `Certificate does not
contain an authorized principal`. The runtime hardens these files
(`HardenCAFiles` → `icacls /inheritance:r /grant:r <user>:F`) before
starting sshd. Paths in `sshd_config` must use **forward slashes**: the
config parser treats backslashes as escapes (observed as an unreadable
principals file).

## Issuing a certificate (manual equivalent)

```bash
ssh-keygen -q -t ed25519 -N '' -f client_ed25519
ssh-keygen -q -s <data-dir>/ca/user_ca_ed25519 -I alice-1 -n <login-name> -V +30m client_ed25519.pub
ssh -p 2222 -i client_ed25519 -o CertificateFile=client_ed25519-cert.pub <login-name>@<node-tailnet-ip>
```

`-n <principal>` must match a line in `ca/principals` (the Node's OS login
name under `AllowUsers`). The control-plane signer (`internal/sshca`) adds
revocation checks, TTL bounds (default 300 s, max 900 s), a unique KeyID
and audit-before-issue; `Renew` re-checks revocation.

## Verification

```bash
# client side: negotiated KEX must be PQ
ssh -vv ... 2>&1 | grep 'kex: algorithm'      # mlkem768x25519-sha256
# server side: effective KEX must be PQ-only
sshd -T -f /path/sshd_config | grep -i kexalgorithms
```

Real E2E evidence (2026-12-10): `Accepted publickey for <user> ... 
ED25519-CERT ... ID alice-1 (serial 0) CA ED25519 ...`, with
`kex: algorithm: mlkem768x25519-sha256`; exec and a real conhost PTY both
worked. The earlier failure mode was the backslash-path bug, fixed and
pinned by `TestGenerateSSHDConfigNormalizesWindowsPaths`.

## Revocation

- User/device revocation is enforced at the bridge before sshd is dialed
  (`AuthorizeFor`), so a revoked user cannot reach the CA-protected sshd at
  all; active sessions are closed by the revoke operation.
- Certificate-level revocation lists (KRL) are **not implemented**; short
  TTLs plus bridge-level admission are the current control. Documented in
  the acceptance report.
- Renewal: `sshca.Signer.Renew` re-checks the identity and revocation state;
  tests cover expired/revoked renewal.

## Tests

`internal/sshca` (issue, TTL bounds, revocation, renew, audit failure),
`internal/sshpolicy/v2` (PQ-only rendering, CA directives, forward-slash
normalization, ACL hardening), plus the Windows E2E certificate login.
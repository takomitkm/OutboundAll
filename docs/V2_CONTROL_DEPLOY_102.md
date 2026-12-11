# 102 Control Plane Deployment (enrollment endpoint)

Scope: the 102-side enrollment service that the one-line installer calls
(`GET /enroll?token=...`) and that mints short-lived Headscale PreAuthKeys.
Management credentials stay on 102; Nodes never receive them.

Status: the unit generator, the tailnet-only listen constraint, the
endpoint itself and its live run against Headscale v0.29.8 are tested
(PASS(unit)/PASS(live endpoint)); an actual install on the 102 host has
**not** been executed here (UNVERIFIED) and the admin invite-creation
surface is local CLI only (no network authentication yet).

## Artifacts

| File | Purpose |
|---|---|
| `internal/control/v2/deploy.go` | `BuildSystemdUnit` (hardened unit) + `ValidateListenAddress` (tailnet-only) |
| `internal/control/v2/testdata/outboundall-control.service` | golden unit for the canonical config (golden-tested) |
| `v2 control serve` | TLS endpoint; validates TLS cert/key, HTTPS Headscale URL, API-key env var |
| `v2 admin invite create --user <id> --control-dir DIR` | creates a one-time invite, persists hash-only to `DIR/control.json` |

## Install steps (on 102)

1. Create the service account and directories:

   ```bash
   useradd --system --home /var/lib/outboundall --shell /usr/sbin/nologin outboundall
   install -d -m 0750 -o outboundall -g outboundall /var/lib/outboundall
   install -d -m 0750 -o root -g outboundall /etc/outboundall /etc/outboundall/tls
   install -m 0755 OutboundAll /usr/local/bin/outboundall
   ```

2. TLS material for the endpoint (a tailnet-issued cert is preferred; a
   self-signed cert works if every installer host trusts its CA):

   ```bash
   install -m 0640 -o root -g outboundall cert.pem /etc/outboundall/tls/cert.pem
   install -m 0640 -o root -g outboundall key.pem  /etc/outboundall/tls/key.pem
   ```

3. Headscale API key in an environment file, never in the unit or argv:

   ```bash
   umask 077
   printf 'OUTBOUNDALL_HEADSCALE_API_KEY=%s\n' "$(headscale apikeys create --expiration 720h | tail -1)" \
     > /etc/outboundall/control.env
   chown root:outboundall /etc/outboundall/control.env
   chmod 0640 /etc/outboundall/control.env
   ```

4. Install the generated unit (the checked-in golden shows the exact
   shape; adjust `--listen` to 102's tailnet IP):

   ```bash
   # The golden unit must also pass --admin-token-env OUTBOUNDALL_ADMIN_TOKEN
   # (add it to ExecStart; the unit generator does this when AdminTokenEnv
   # is set in ControlDeployConfig).
   install -m 0644 outboundall-control.service /etc/systemd/system/outboundall-control.service
   systemctl daemon-reload
   systemctl enable --now outboundall-control
   systemctl status outboundall-control --no-pager
   ```

5. Verify from another tailnet host (the endpoint is tailnet-only; a
   loopback/public bind is rejected at startup):

   ```bash
   curl --cacert ca.pem https://100.64.0.10:18443/enroll?token=... -H 'X-Verified-User: <user-id>'
   ```

6. Issue invites and hand the one-line command to the user. Remote,
   authenticated path (bearer from the env file):

   ```bash
   . /etc/outboundall/control.env
   curl --cacert ca.pem -X POST https://100.64.0.10:18443/admin/invite      -H "Authorization: Bearer $OUTBOUNDALL_ADMIN_TOKEN"      -d '{"user_id":"1"}'
   ```

   Local CLI path (OS-level access to the control dir):

   ```bash
   outboundall v2 admin invite create --user 1 --control-dir /etc/outboundall
   ```

## User-level install (no root) — verified on the real 102 host

On 2026-12-10 the documented system unit could not be installed because the
102 account has **no sudo** and the host has **no tailnet interface**. The
user-level variant was installed and verified instead:

```bash
# 1. user dirs + binaries
mkdir -p ~/outboundall/bin ~/.config/outboundall ~/.local/share/outboundall
install -m 0755 outboundall ~/outboundall/bin/outboundall
# 2. Headscale v0.29.8 as the user (loopback 18082, embedded DERP required)
# 3. control TLS cert (self-signed, SAN 127.0.0.1)
# 4. control.env 0600 with the API key, admin token and, for a self-signed
#    Headscale, SSL_CERT_FILE pointing at its CA:
#    OUTBOUNDALL_HEADSCALE_API_KEY=...
#    OUTBOUNDALL_ADMIN_TOKEN=...
#    SSL_CERT_FILE=/home/user/outboundall/hs/tls-cert.pem
# 5. user unit (Built by BuildUserSystemdUnit; WantedBy=default.target):
install -m 0644 outboundall-control.user.service ~/.config/systemd/user/outboundall-control.service
systemctl --user daemon-reload && systemctl --user enable --now outboundall-control
```

Observed on the host (2026-12-10):

- `systemctl --user is-active` → `active`; listener `127.0.0.1:18444`
  (18443 was occupied by an unrelated service on 102, so the test used 18444).
- `POST /admin/invite` with the bearer → 200 with a persisted invite;
  without it → 401.
- `GET /enroll?token=…` → 200 with a real `hskey-auth-…` minted by the
  host's Headscale v0.29.8; replay → 401; store had no raw token and the
  Headscale side listed the key.
- `--listen 0.0.0.0:18445` → refused by the tailnet-only policy
  ("binds all interfaces"), before binding.

Not exercised on 102: binding a **tailnet IP** (the host has no tailscale
interface). The policy is unit-tested; the loopback path is what ran. The
system-level unit (root) likewise remains uninstalled.

A failed Headscale issuance (e.g. missing `SSL_CERT_FILE` for a
self-signed control plane) consumes the invite: redeem happens before
issuance. This is fail-closed but means a transient error needs a fresh
invite.

## Automated user-level install (2026-12-11)

`v2 control install-user` (wrapped by `scripts/install-control-102.sh`)
automates the no-root path:

- validates loopback/tailnet listen, HTTPS Headscale, cert/key/CA files;
- copies the binary into `<base>/bin/outboundall` (0755, atomic);
- reads the Headscale API key and optional admin/policy secrets from
  protected files, writes a 0600 `control.env` (values never on argv/unit);
- writes the `BuildUserSystemdUnit` artifact (0644);
- runs `systemctl --user daemon-reload`, `enable`, `restart`;
- `--no-start` writes files without systemctl for dry verification.

The installer/CLI have red-green tests (placeholder produced no files and no
systemctl calls; restored implementation passes), including public-listen,
HTTP Headscale, insecure secret file, missing TLS, and systemctl-failure
cases. A local Linux wrapper install (`--no-start`) produced binary 0755,
env 0600, unit 0644. The new script has **not** been run against the real 102
systemd instance yet; the manual user-level install above remains the real
102 evidence. See `docs/V2_CONTROL_DEPLOY_AUTOMATION_FAILURE_MODES.md`.

## Automated system-level install (root, 2026-12-11)

`v2 control install-system` (wrapped by
`scripts/install-control-102-system.sh`) automates the root path:

- refuses non-Linux hosts and non-root operators **before** writing anything
  (a non-root operator gets "root is required"; use the user-level install);
- creates the service group/user when missing (`groupadd --system`,
  `useradd --system --gid … --no-create-home --shell /usr/sbin/nologin`) and
  re-verifies the lookup afterwards, so a command that "succeeds" without
  creating the account aborts the install;
- copies the binary 0755, writes a 0600 root-owned `control.env` with the
  secrets, installs the TLS certificate 0644 and the TLS key 0640 (chowned to
  the service user on the temp file, before the rename);
- writes the `BuildSystemdUnit` artifact 0644 (`User=`/`Group=`,
  `ProtectSystem=strict`, `ReadWritePaths=<state dir>`,
  `WantedBy=multi-user.target`);
- runs `systemctl daemon-reload`, `enable`, `restart`; `--no-start` skips
  them for dry verification.

Tests cover the write contract, the user/group creation path, the abort on a
failed `useradd`, the non-root refusal, the insecure-input table and the
non-Linux refusal. A local harness ran the real command as root inside an
unprivileged user namespace (`unshare -r`) and asserted every file mode plus
the unit contract, and confirmed the non-root run wrote nothing. The command
has **not** been run against the real 102 host: the agent has no root there.
See `docs/V2_CONTROL_SYSTEM_DEPLOY_AUTOMATION_FAILURE_MODES.md`.

## Invariants enforced in code

- `--listen` must be loopback or inside the tailnet prefixes
  (100.64.0.0/10, fd7a:115c:a1e0::/48); `0.0.0.0`/`::`/public IPs are
  rejected before the socket is bound.
- The unit carries only `EnvironmentFile=` and the env var NAME; the API
  key value never appears in the unit, store, logs or responses.
- Invites persist hash-only; a successful enrollment saves used state
  before minting the key, so a restart cannot replay it.
- The endpoint derives the bound user from the invite server-side; a
  conflicting `X-Verified-User` header is rejected with 403.

## Not implemented

- Network authentication for the admin invite-creation surface (today it
  is a local CLI; remote administration would need its own authn).
- A real 102 execution of `v2 control install-user` and an automated
  uninstall/rollback path; the install command and local harness are
  implemented and tested, but the manual user-level install above is still
  the real 102 evidence.
- A real 102 execution of `v2 control install-system`; the automation and its
  tests exist, but the 102 host is not reachable with root from here.
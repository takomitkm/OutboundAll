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
- An automated install/uninstall script for the 102 host; the steps above
  are manual.
# V2 Control API — operation paths

The Control API on 102 issues one-time, user-bound invites; the one-line
installer exchanges an invite for a short-lived Headscale PreAuthKey
through it. Management credentials stay on 102.

Implementation: `internal/control/v2` (service, durable store, HTTP
endpoint, Headscale issuer), `internal/cli` (`v2 admin invite create`,
`v2 control serve`), `internal/installer/v2` (`--enroll` exchange), the
hardened unit in `internal/control/v2/testdata/outboundall-control.service`.

## Invite lifecycle

```bash
# On 102: create a one-time invite bound to a Headscale user (persisted, hash only)
OutboundAll v2 admin invite create --user 1 --control-dir /etc/outboundall
# → TOKEN=<32 hex>, EXPIRES-AT=<30 min>, ONE-LINE=irm https://.../install.ps1?token=...

# Serve the enrollment endpoint over TLS (tailnet-only listen enforced)
OutboundAll v2 control serve \
  --listen 100.64.0.10:18443 \
  --store /etc/outboundall/control.json \
  --headscale-url https://headscale.example.com \
  --api-key-env OUTBOUNDALL_HEADSCALE_API_KEY \
  --tls-cert /etc/outboundall/tls/cert.pem \
  --tls-key  /etc/outboundall/tls/key.pem
```

Store document (`control.json`): invite `id`, **`token_hash`** (SHA-256),
`user_id`, `node_name`, `expires_at`, `used_at`, `revoked`, plus the Node
catalog. The raw token is never written; the lookup map is rebuilt on load,
and used/revoked invites are not re-inserted.

## Enrollment exchange

```
GET /enroll?token=<one-time-token>
    X-Verified-User: <user-id>        # optional consistency check
→ 200 {"node_id":"A-…","pre_auth_key":"hskey-…","expires_at":"…"}
→ 400 missing token | 401 invalid/expired/used/revoked | 403 user mismatch
→ 502 credential issuance failed
```

- The bound user is derived **server-side** from the invite; a conflicting
  header is rejected. No request can pick another user's identity.
- Ordering on success: redeem → persist used state → mint key. If the store
  write fails, no credential is issued (a restart cannot replay).
- `HeadscaleIssuer` posts `POST /api/v1/preauthkey` with the API key from
  the environment (`reusable=false`, `ephemeral=false`, user-bound, short
  expiry); non-200/malformed/missing-key fail closed with no secret echo.
- With a **self-signed** Headscale cert, set `SSL_CERT_FILE` in the
  service EnvironmentFile so the issuer trusts it; otherwise issuance
  fails with 502 (and the invite is already consumed: redeem happens
  before issuance).

Installer side (on A):

```bash
OutboundAll v2 node install --enroll --control-url https://100.64.0.10:18443 \
  --token <one-time-token> --data-dir <dir>
```

The key is held in memory, passed to the Node only via
`OUTBOUNDALL_TAILNET_AUTHKEY` in `cmd.Env`, and dropped after the run; the
plan carries only the env var **name**.

## Admin invite endpoint (authenticated)

When `v2 control serve` is started with `--admin-token-env ENV`, the same
TLS listener exposes an **authenticated** admin surface:

```
POST /admin/invite
    Authorization: Bearer <token from $ENV>
    {"user_id":"1"}
→ 200 {"invite_id","node_name","token","expires_at","one_line"}
→ 401 missing/wrong token (constant-time compare) | 400 bad body
→ 503 admin surface disabled (no --admin-token-env)
```

The bearer token comes from the environment named by `--admin-token-env`
and is never written to the store, unit or logs. A configured-but-empty
env refuses to start. The one-line command is returned once; the store
keeps only `token_hash`.

Real check (2026-12-10): TLS serve → `POST /admin/invite` with the bearer
returned 200 and a persisted invite, without the bearer 401, with
`--admin-token-env` omitted 503 even when presenting any token, and the
store held `token_hash` with zero occurrences of the raw token.

## Policy distribution endpoints (signed admission policy)

When `v2 control serve` is started with `--policy-key-env ENV` (64 hex
bytes = ed25519 private key in the environment), the same listener exposes:

```
GET /policy?user=<user-id>&node=<node-id>
→ 200 {"doc":<canonical policy document>,"sig":"<hex ed25519 signature>"}
→ 400 missing user/node | 503 policy signer not configured

POST /admin/policy
    Authorization: Bearer <token from $ENV>
    {"user_id":"1","node_id":"A-alice","stable_id":"42","node_key":"nodekey:..."}
→ 200 {"ok":true} | 401 missing/wrong bearer | 400 bad body | 503 admin surface disabled
```

`/policy` is public-read because the document is self-authenticating: a
Node only trusts its pinned Control public key, and the signature covers
the exact canonical document bytes. The document carries
`user_id`, `node_id`, `devices[]`, `issued_at`, `expires_at` and a
monotonic `serial` per user+node. Device grants persist in the store
(`policy_devices`) and the serial uses a time-based floor, so a Control
restart neither loses grants nor issues a stale serial. The signing key is
read from the environment only and never stored.

Before signing, `GET /policy` performs automatic device discovery through
the Headscale management API (`GET /api/v1/node`, same
`--headscale-url`/`--api-key-env` credentials as PreAuthKey issuance):
nodes are filtered by `user.id == user_id`, and each `(id, nodeKey)` pair
is registered for the requested Node. Discovery failure returns 503 (fail
closed); changed grants are persisted to `policy_devices`.
`POST /admin/policy` remains available as a manual override.

The Node side is configured with
`v2 node run --policy-url 'https://.../policy?node=A-alice' --policy-key policy.pub`;
on a fail-closed admission of an unknown device it pulls once (5 s rate
limit), verifies, applies and retries. Hard denials (revoked user/device,
PQ cap floor) never trigger a pull. Full design, failure modes and real
E2E evidence: `docs/V2_POLICY_PUSH.md` and
`docs/V2_POLICY_PUSH_FAILURE_MODES.md`.

## Discovery / catalog

`DiscoveryRegistry(service, userID)` converts the requesting user's catalog
entries into Controller anchors with strict host-key pins; entries for
other users are never returned. `AnchorFromCatalog` refuses entries
without a pin and copies the PQ-only KEX policy. See
`docs/CONTROLLER_MANUAL.md` for the controller commands.

## Deployment

Hardened systemd unit + manual install steps: `docs/V2_CONTROL_DEPLOY_102.md`.
Listen address must be loopback or inside the tailnet prefixes; `0.0.0.0`
and public IPs are rejected before binding.

## Failure modes and evidence

`docs/V2_INSTALLER_HOSTED_FAILURE_MODES.md` C1–C14 and H18–H25 (replay,
user binding, expiry, secret leak, store durability, tailnet-only,
cross-platform unit paths). Evidence: handler/store/issuer unit tests;
`HTTPEnroller` ↔ handler wire test; live run against Headscale v0.29.8
returning a real `hskey-auth-…`, replay 401, store with `used_at` and no
key material; `TestHeadscaleIssuerLive` against v0.29.7 and v0.29.8.
Policy discovery failure modes: `docs/V2_POLICY_PUSH_FAILURE_MODES.md`
D1–D12 (cross-user filtering, keyless nodes, fail-closed discovery,
secret-free errors, persistence).

## Not implemented

- Remote deployment of this admin surface (the code path is tested
  locally; a 102 rollout with a rotated admin token is an operational
  step). The local `v2 admin invite create` CLI remains available and is
  protected by OS-level access to the control dir.
- Automatic Node Catalog reporting from Nodes; the catalog is populated by
  Control-side code and tests.
- Background device-discovery polling: discovery runs synchronously before
  each `/policy` issuance. Device removal from Headscale is not propagated
  to a Node by discovery alone (policy application is additive; use
  `revoke-device`).
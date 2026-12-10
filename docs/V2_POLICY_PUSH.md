# V2 policy distribution — signed Control→Node admission policy

Status: implemented 2026-12-11; unit suites green; real multi-B E2E PASS.
Failure modes and their tests: `docs/V2_POLICY_PUSH_FAILURE_MODES.md`.

## Problem

With user-level authorization, a second device of an already-granted user
(B2) must be admitted without any operator action on the Node (A). The Node
must not accept a device just because it joined the same Headscale user:
there has to be a signed statement from Control naming that device for that
Node. The source of truth stays Control; the Node keeps enforcing locally
and fail-closed.

## Design

### Policy document and signature

Control owns an ed25519 signing key. For each `(user_id, node_id)` it builds:

```json
{
  "version": 1,
  "user_id": "1",
  "node_id": "e2e-node-policy",
  "devices": [
    {"stable_id": "1", "node_key": "nodekey:..."},
    {"stable_id": "2", "node_key": "nodekey:..."}
  ],
  "issued_at": "2026-12-10T19:56:00Z",
  "expires_at": "2026-12-10T20:01:00Z",
  "serial": 6
}
```

The canonical JSON is signed with ed25519 and returned as an envelope
`{"doc": <canonical doc>, "sig": "<hex signature>"}`. The signature covers
the exact document bytes; the Node verifies it against a pinned public key
before looking at any field.

### Control surface

`v2 control serve` gains two endpoints:

- `GET /policy?user=<user-id>&node=<node-id>` — returns the signed envelope.
  Public-read but self-authenticating: no bearer is required because the
  Node only trusts its pinned Control key. `Cache-Control: no-store`.
  503 when no policy signer is configured; 400 without both parameters.
- `POST /admin/policy` — authenticated device registration surface
  (`Authorization: Bearer <token from --admin-token-env>`), body
  `{"user_id","node_id","stable_id","node_key"}`. It records one device
  grant; repeated registration of the same stable ID updates its node key.
  This remains available as a manual override.

Before signing `GET /policy`, Control performs **automatic device
discovery** through the Headscale management API (`GET /api/v1/node`,
`Authorization: Bearer <management key>`): it reads the node list, keeps
only nodes whose `user.id` equals the requested `user_id`, and registers
each `(id, nodeKey)` pair for the requested application Node. A discovery
failure fails the policy request closed (503); changed grants are
persisted in the Control store (`policy_devices`). The node list is never
used as an authorization source by itself — the resulting document is
still signed and verified, and revocation precedence on the Node is
unchanged.

Server flags: `--policy-key-env ENV` (64 hex bytes = ed25519 private key,
environment only) together with the existing `--admin-token-env`. The
signing key is never accepted on argv and never written to the store.

### Node side

`v2 node run` gains `--policy-url` and `--policy-key FILE` (hex ed25519
public key; both required together). The Node constructs:

- `HTTPPolicyPuller`: HTTPS-only (plain HTTP is a test-only escape hatch),
  20 s timeout, 200-only, 64 KiB cap.
- `SyncingAuthorizer`: wraps the v3 authorizer. On a fail-closed denial of
  an unknown device it pulls `GET /policy?user=<peer.UserID>`, verifies,
  applies, and retries the admission once. Pulls are rate-limited to one
  per 5 s per Node. Hard denials (revoked user, revoked device, PQ
  capability floor) are returned by the inner authorizer and never trigger
  a pull, so a policy can never override a revocation.

`ApplySignedPolicy` is the enforcement point:

1. Verify signature, version, required fields, node binding and expiry.
2. Refuse if the user or Node is unknown or revoked.
3. Require a strictly increasing `serial` per `(user, node)`; a replayed
   document is rejected. Control derives the serial from a millisecond
   time floor, so a restarted Control process cannot issue a serial below
   one a Node already applied.
4. Validate every device entry first (stable ID non-empty; no existing
   record belonging to another user; no NodeKey mismatch); any conflict
   rejects the whole document atomically.
5. Add missing devices as active grants for the user, append the user to
   the Node's `authorized_users`, record the serial, and append a
   `policy-apply` audit event.
6. Revoked devices are never resurrected (a revoked record is skipped).

On success the Node's status shows `POLICY-SYNC = <timestamp>` (the same
marker used for local grant/revoke intent). Applied policy state is
in-memory by design: the persisted `authorize-v3.json` remains the local
registry and revocation store; after a restart the next denied device
re-pulls a fresh signed document.

## Operations

```bash
# Control (102): serve policy + admin surfaces over TLS
OutboundAll v2 control serve \
  --listen 127.0.0.1:18444 \
  --store /etc/outboundall/control.json \
  --headscale-url https://headscale.example.com \
  --api-key-env OUTBOUNDALL_HEADSCALE_API_KEY \
  --admin-token-env OUTBOUNDALL_ADMIN_TOKEN \
  --policy-key-env OUTBOUNDALL_POLICY_KEY \
  --tls-cert /etc/outboundall/tls/cert.pem \
  --tls-key  /etc/outboundall/tls/key.pem

# Control admin: register one device grant
curl --cacert control-ca.pem -X POST https://127.0.0.1:18444/admin/policy \
  -H "Authorization: Bearer $OUTBOUNDALL_ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"user_id":"1","node_id":"A-alice","stable_id":"42","node_key":"nodekey:..."}'

# Inspect the signed policy for one user+node
curl --cacert control-ca.pem \
  'https://127.0.0.1:18444/policy?user=1&node=A-alice'

# Node A: enable automatic admission
OutboundAll v2 node run --config config-v2.json --registry enroll-v2.json \
  --policy-url 'https://127.0.0.1:18444/policy?node=A-alice' \
  --policy-key policy.pub
```

A device that is not in the policy stays denied (the pull succeeds but no
grant is added, so the retry still fails). A device of a revoked user is
denied without any pull.

## Real E2E (2026-12-11)

Environment: Windows Node `e2e-node-policy` (tsnet, 100.64.0.4, bridge
`:2222`, sshd `127.0.0.1:19022`), Headscale v0.29.7 in WSL with embedded
DERP (loopback `18083`), Control `v2 control serve` over TLS at
`127.0.0.1:18444` with a test ed25519 policy key and admin bearer. Four
userspace `tailscaled` 1.106.4 controllers: B1/B2/B3 = Headscale user 1
(`e2e-alice`, node IDs 1/2/3), BOB = user 2 (`bob`, node ID 5), each with
its own SOCKS port and an SSH User CA certificate.

Before the run the Node's v3 registry had `devices: {}` (zero entries), and
Control held four registered device grants. No `v2 access` command was run
on the Node before the first connections.

Results (final build, run with the time-based serial floor):

- First contact: B1/B2/B3 granted on the first attempt; BOB granted on the
  second attempt (one transient `SOCKSv5 error: General SOCKS server
  failure`, retried successfully). The Node status showed
  `POLICY-SYNC = 2026-12-10T20:11:11Z` (B1's earlier pull at 20:10:35Z).
- The registry file still showed `file_devices=0`: the policy was applied
  in memory (the persisted document is only written when a local revoke
  mutates it).
- Four active sessions: `SESSIONS = active=4 users=2`.
- `v2 access revoke-user --data-dir ... 1` → `USER REVOKED user_id=1
  closed_sessions=3`; `SESSIONS = active=1 users=1`.
- New connections: B1/B2/B3 `granted=0` (all denied), BOB `granted=1`.
- Persisted registry after the revoke: `users {1: revoked, 2: active}`;
  `devices {1,2,3: user 1 active, 5: user 2 active}`;
  `policy_serial {"1|e2e-node-policy": 1796933435922,
  "2|e2e-node-policy": 1796933471296}` (millisecond-time-based); exactly
  **two** `policy-apply` audit events (`serial=1796933435922 added=3` for
  alice, `serial=1796933471296 added=1` for bob) and `revoke-user:1` with
  `closed=3 devices=3`. A third `policy-apply` event would mean a pull
  happened after the revocation; none did.
- Client processes for alice stayed in state `S` after the bridge closed
  their sessions — the known userspace-SOCKS EOF gap already recorded in
  `docs/V2_E2E_MULTI_B.md`; the Node's `SESSIONS` counters are the
  authoritative bridge state.

Run artifacts (local, not committed): `.tmp/e2e-policy/evidence/` contains
the raw registry, audit and status transcripts for the runs; the final
run is `run3-transcript.txt`.

### Control-side automatic discovery — live check (2026-12-11)

A separate live check exercised discovery against a real Headscale
v0.29.8 (same binary/commit as the single-Node re-run): with one node
`b1` (Headscale id `1`, NodeKey `nodekey:3e0a...`) enrolled under user
`1`, `v2 control serve` was started with a real Headscale management API
key and the policy signing key. No `/admin/policy` call was made. A single
`GET /policy?user=1&node=e2e-node-policy` returned a signed document with
**one discovered device**: `stable_id=1`, the node's current NodeKey; the
store's `policy_devices` then contained `{"1|e2e-node-policy": 1}`.
`TestHeadscaleNodeListerLive` also passed against the same Headscale (real
`/api/v1/node` shape, no fixture).

### B1 re-login on a new computer — live check (2026-12-11)

A new controller state `b1-new` (new machine/node keys, Headscale node id 2)
joined as user `e2e-alice`; the Node's registry contained only the old
device id 1. A newly signed SSH User CA certificate (`ID relogin-b1-new`)
was used from the new computer. `GET /policy` auto-discovered devices
1/2/3 (old B1, new B1, and the Node itself) with real NodeKeys, the Node
reported `POLICY-SYNC=2026-12-10T23:31:00Z`, and the new computer's SSH
returned `NEW_COMPUTER_OK`; the old B1 baseline returned `OLD_OK`. Full
evidence: `docs/V2_E2E_B1_RELOGIN.md`.

## Unit / integration coverage

- `internal/authorize/v3/policy_test.go`: round-trip and all rejection
  classes (wrong key, tamper, node mismatch, expiry, stale, conflict,
  revocation), atomicity of conflicting documents.
- `internal/control/v2/policy_test.go`: signed `/policy` serial progress,
  disabled signer, missing params, admin bearer matrix.
- `internal/control/v2/policy_discovery_test.go`: user filtering, skipped
  keyless nodes, NodeKey rotation, endpoint discovery, discovery failure
  fail-closed, discovered-grant persistence.
- `internal/control/v2/headscale_nodes_test.go`: real `/api/v1/node`
  request shape, HTTPS-only, malformed/non-200/oversize responses,
  secret-free errors, env-gated live API check.
- `internal/control/v2/headscale_nodes_test.go`: real `/api/v1/node`
  request shape, HTTPS-only, malformed/non-200/oversize responses,
  secret-free errors, env-gated live API check.
- `internal/node/v2/policy_sync_test.go`: pull on unknown device, no pull
  for bad signatures, no pull for revoked users, rate limiting, `OnApplied`
  observability.
- `internal/node/v2/policy_http_test.go`: HTTPS-only, user query, non-200,
  size limit.
- `internal/node/v2/policy_wiring_test.go`: `runtime.registryAuthorizer`
  wraps the v3 authorizer only when both the pinned key and puller exist.
- `internal/cli`: policy key loader validation and control-serve flag
  validation (bad key env refuses to start).

## Limits (not claimed)

- The delivery model is **pull on demand**, not a server-initiated push
  channel; a denied connection triggers the fetch.
- Device discovery is synchronous before each policy issuance; there is no
  background poller. A Headscale API outage makes `/policy` fail closed
  (503) rather than serve a stale device list.
- Policy application is additive; removing a device requires an explicit
  `revoke-device` on the Node. A device removed from Headscale is therefore
  not removed from a Node by discovery alone.
- Discovery uses the same Headscale management API key as PreAuthKey
  issuance; the key stays on the Control host and never reaches a Node.
- The E2E is a single-host harness with userspace clients and DERP transport;
  TUN clients and a real 102 deployment of the policy signer were not
  exercised.
- The local test uses `SSL_CERT_FILE` to trust the test certificates; this
  is a harness detail, not a product trust path.

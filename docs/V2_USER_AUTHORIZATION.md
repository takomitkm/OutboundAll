# V2 User Authorization — operation paths

How a Headscale **user** (not a device) is granted or denied Shell access to
a Node, how devices are bound to users, and how revocation works end to end.

Implementation: `internal/authorize/v3` (registry + `AuthorizeFor` bridge
adapter), `internal/revoke` (four operations + audit), `internal/node/v2`
(runtime wiring), IPC/CLI.

## Identity model

| Name | Type | Role |
|---|---|---|
| `UserID` | Headscale user id (decimal string) | **primary authorization key** |
| `StableID` / `NodeKey` | device identity from WhoIs | device binding; never a grant on its own |
| `LoginName` | display only | never used for decisions |
| `NodeID` | OutboundAll node identity (`transport.node_identity`) | grant target |

Registry document: `<data-dir>/authorize-v3.json`, schema 3, minimum peer
capability 152 (Tailscale v1.106 hybrid WireGuard). Example shape:

```json
{
  "schema_version": 3,
  "min_peer_capability_version": 152,
  "users": {"1": {"id": "1", "status": "active", "login_name": "alice"}},
  "nodes": {"A-alice": {"id": "A-alice", "status": "active",
             "os_user": "alice", "authorized_users": ["1"]}},
  "devices": {"3": {"stable_id": "3", "node_key": "nodekey:…",
             "user_id": "1", "status": "active"}}
}
```

Admission (`AuthorizeFor`) requires, in order: complete identity (StableID,
NodeKey, UserID) → capability floor → device record exists → device not
revoked → user known → **user not revoked** → device is not legacy-only →
device owner matches the claimed UserID → node key matches when recorded →
node exists and is active → the user is listed in the node's
`authorized_users`. Any miss fails closed with a typed error.

A new device of an already-granted user is **not** admitted by default: it
must be named in the Node's `devices` registry (three alice devices + one
bob device were verified end to end in `V2_E2E_MULTI_B.md`), and
`TestUnenrolledSiblingDeviceFailsClosed` pins that boundary. Automatic
admission of a new device is now provided by the signed Control→Node
policy: on a fail-closed denial the Node pulls a Control-signed
`PolicyDocument` for `(user_id, node_id)`, verifies it against its pinned
key, applies the listed devices (monotonic serial, revocation precedence)
and retries once. See `docs/V2_POLICY_PUSH.md`; the real E2E in that
document admits B2/B3 with no action on the Node.

## Grant and revoke operations

```bash
# Grant a user on a node (Control API path; local IPC records intent)
OutboundAll v2 node status --data-dir <dir>      # inspect sessions/users
OutboundAll v2 access revoke-user   --data-dir <dir> <user-id>
OutboundAll v2 access revoke-device --data-dir <dir> <stable-id>
OutboundAll v2 access revoke-node   --data-dir <dir> <node-id> [--mode expire|remove]
OutboundAll v2 node uninstall       --data-dir <dir> [--reset]
```

- `revoke-user`: marks the user revoked and atomically closes every pending
  lease and session of that user's devices, then persists the registry and
  appends `audit.jsonl` (`{"action":"revoke-user",...,"detail":"closed=N devices=M"}`).
- `revoke-device`: closes only that device's sessions; sibling devices of the
  same user keep working (`TestDeviceRevokeDoesNotAffectSibling`).
- `revoke-node` / `uninstall`: Node-level operations, separate from user and
  device revocation; the Headscale management client is injected (nil today,
  so the CLI fails explicitly rather than pretending success).

Revocation is fail-closed for future admissions and survives restart
because the registry is persisted; a second revoke is idempotent
(`TestDoubleRevokeIsSafe`).

## Evidence

- Real Windows E2E: `revoke-user` closed the active session
  (`closed_sessions=1`), the next connection produced no session, the audit
  line and registry state persisted, and a restart kept the user denied
  (`docs/V2_E2E_PHASE10_WINDOWS.md`).
- Same-host two-Node isolation: alice→A granted, alice→B denied,
  bob→B granted, bob→A denied, revoking alice on A did not affect B
  (`docs/V2_E2E_DUAL_NODE_SAME_HOST.md`).
- Model: TLC checks `NoUnauthorizedUserAccess`,
  `NoNewSessionAfterUserRevocation`, `UserRevocationClosesAllUserSessions`,
  `NoDeviceIdentityConfusion` (`formal/TLC-OutboundAllV2.log`).

## Failure modes and tests

`docs/V2_RECOVERY_FAILURE_MODES.md` S1–S10 (bridge ignores user revocation,
revoke-vs-reconnect race, restart loses revoked state, legacy device
bypass, …). Test suites: `internal/authorize/v3` (bridge/registry),
`internal/revoke`, `internal/node/v2/ipc`.
# V2 E2E — B1 re-login on a new computer (2026-12-11)

Scenario: Alice's B1 user logs in on a **new computer**. The new device must
join Headscale as the same user, obtain a **new SSH User CA certificate**,
be admitted through the Control-signed/auto-discovered policy, and connect —
without any operator action on Node A.

## Environment

| Component | Value |
|---|---|
| Control plane | Headscale **v0.29.8** (commit `5aeae67c551d681f79e14be45eddac093c604de8`), WSL `/tmp/hs298`, embedded DERP region 998 (`hs298`) |
| Node A | `e2e-node-hs298`, built from branch `v2` @ `5d859d9` (`GOOS=windows`), tailnet IP `100.64.0.3`, bridge `:2222`, sshd `127.0.0.1:19023` |
| Old controller | `b1-old`, independent tailscaled state, alice user 1, `100.64.0.1` (Headscale node id `1`) |
| New computer | `b1-new`, **new independent tailscaled state + machine/node keys**, alice user 1, `100.64.0.2` (Headscale node id `2`) |
| SSH User CA | Ed25519 CA from the Node data dir; the new computer used a **new client key pair** and a newly signed user certificate (`ID relogin-b1-new`, principal `takomi`) |
| Control | `v2 control serve` on `127.0.0.1:18448` with the policy signing key and Headscale management API key; `/policy` performs automatic device discovery (`GET /api/v1/node`) |

## Pre-state

The Node's v3 registry contained only the **old** device:

```json
{"devices": {"1": {"stable_id": "1", "node_key": "nodekey:202c...", "user_id": "1", "status": "active"}}}
```

The new computer's Headscale node (id `2`, NodeKey `nodekey:1369...`) was
absent. `b1-old` connected successfully as a baseline (`OLD_OK`).

## Sequence and results

1. Fresh Headscale v0.29.8 + user `e2e-alice` (id 1), allow-all ACL.
2. `b1-old` enrolled (Headscale id 1); `b1-new` enrolled from a separate
   state directory (Headscale id 2), both under user 1.
3. Node started with `--policy-url https://127.0.0.1:18448/policy?node=e2e-node-hs298`
   and the pinned policy public key; its registry still had only device 1.
4. New SSH key pair generated and signed by the Node's SSH User CA:
   certificate `relogin-b1-new` (serial 0, principal `takomi`).
5. Control discovery: `GET /policy?user=1&node=e2e-node-hs298` returned
   **3 devices** — old B1 (`stable_id=1`), new B1 (`stable_id=2`) and the
   Node's own Headscale node (`stable_id=3`) — all with their real
   NodeKeys. The Control store's `policy_devices` contained the same three
   entries.
6. **First connection from the new computer** through its own SOCKS port:
   `NEW_COMPUTER_OK` (exit 0). The Node's `POLICY-SYNC` became
   `2026-12-10T23:31:00Z`, showing the discovery policy was pulled and
   applied before admission.
7. Baseline old computer: `OLD_OK` (exit 0) — the old device still works.
8. Node status after the run: `RUNTIME=ready`, `TAILNET=ready ips=[100.64.0.3]`,
   `SESSIONS=active=0 users=0` (connections closed after the command).

## Verdict

**PASS** — B1 re-login on a new computer: new controller state, new Headscale
device under Alice, new SSH User CA certificate, automatic Headscale
discovery through the signed policy path, and successful connection. No
action was required on Node A.

## Evidence (workspace, not committed)

`.tmp/e2e-hs298/evidence/`: `relogin-summary.txt` (Headscale version/nodes,
policy devices, Control store, Node status, SSH output),
`relogin-ssh.log` (`NEW_COMPUTER_OK`), `relogin-old-baseline.log` (`OLD_OK`),
`relogin-policy.json`, `relogin-setup.log`.

## Limits

- Same-host harness with userspace tailscaled clients and DERP transport;
  TUN clients were not exercised.
- The Node's policy-applied state is in-memory (the persisted registry is
  only rewritten by a local revoke), matching the policy design; the
  Control store is the durable source for discovered device grants.

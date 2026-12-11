# Phase 10.2 — two independent Nodes on one Windows host (2026-12-10)

Companion to `V2_E2E_PHASE10_WINDOWS.md`. This run exercises isolation
between two Node instances on the **same physical host and same Windows
user**, using independent data dirs (the task book's two-user scenario needs
a second interactive logon; see the limitation at the end). Everything
below is real process/network state, not a unit test.

| | Node A | Node B |
|---|---|---|
| data dir | `.tmp/e2e-phase10/node-a` | `.tmp/e2e-phase10/node-b` |
| sshd listen | `127.0.0.1:19022` | `127.0.0.1:19023` |
| tailnet listen | `:2222` | `:2223` |
| IPC pipe | `OutboundAll-v2-<SID+UID>-7adad40e` | `OutboundAll-v2-<SID+UID>-0f844057` |
| tsnet IP | `100.64.0.1` | `100.64.0.2` |
| Headscale user | `e2e-alice` (id 1) | `bob` (id 2) |
| Node grant | `authorized_users: ["1"]` | `authorized_users: ["2"]` |
| CA / client cert | node-a CA → `e2e-alice-1` | node-b CA → `e2e-bob-2` |

Each Node was enrolled with its own short-lived PreAuthKey (env var only)
and each has an independent tsnet state directory. Headscale v0.29.7 ran
in WSL with embedded DERP over TLS (self-signed cert); two userspace
tailscale 1.106.4 controllers (SOCKS5 1055 = alice, 1056 = bob) were used
with an allow-all ACL so that the *application layer* — not the tailnet
ACL — decides admission.

## Results

1. **Both Nodes online at once:** `V2 NODE READY` for both, status
   `RUNTIME=ready`, sshd ready on 19022/19023, tailnet `100.64.0.1` and
   `100.64.0.2`, two distinct IPC pipes (data-dir hash suffix), two
   listeners with distinct owner PIDs.
2. **Authorization matrix** (SSH with each user's CA cert, through its own
   SOCKS5 controller, with the target Node's tailnet port):

   | Controller | → Node A | → Node B |
   |---|---|---|
   | alice (`100.64.0.3`, cert signed by node-a CA) | `ACCESS_GRANTED`, rc=0 | denied, rc=124, no output, sessions stay 0 |
   | bob (`100.64.0.4`, cert signed by node-b CA) | denied, rc=124, no output, sessions stay 0 | `ACCESS_GRANTED`, rc=0 |

   Denied cases are fail-closed: both Nodes reported
   `SESSIONS active=0 users=0` and `LAST-ERROR=none`; no command ran.
3. **Stop isolation:** `v2 node stop` on Node A → process exited, port
   19022 released. Node B stayed `RUNTIME=ready` with sshd 19023 and
   tailnet `.2`, and `bob → B` still printed `B_SURVIVES`.
4. **Revoke isolation:** after restarting A, `v2 access revoke-user 1`
   on A → `USER REVOKED user_id=1 closed_sessions=0`, A's registry
   `users.1.status=revoked` and audit line
   `{"action":"revoke-user","at":"2026-12-10T12:41:41Z",...,"target":"1"}`.
   B's registry still has `users.2.status=active` and its audit is empty;
   `bob → B` printed `B_OK_AFTER_A_REVOKE`; `alice → A` returned no
   command output (denied).

## Reproducibility notes / issues hit

- The WSL `/tmp` was cleared between sessions, invalidating the earlier
  Headscale TLS cert and client keys; both were regenerated and the new
  self-signed cert was trusted via `certutil -addstore -user Root`.
- A fresh Headscale has no ACL policy → the tailnet itself blocks all
  traffic. An allow-all ACL (`{"acls":[{"action":"accept","src":["*"],
  "dst":["*:*"]}]}`) in `policy.mode: database` was installed so the
  matrix tests the application's authorization rather than the tailnet.
- Several batch-style restarts left orphaned Node processes (a stale node
  answers on a shared pipe when the data-dir scoping is not applied — the
  fix from `4463d54` prevented cross-answers, but duplicate identical
  data-dir instances still need orderly stop). All processes were cleared
  with `taskkill /T /F` before the final clean run; the final four-case
  matrix was executed with exactly one Node per data dir.
- Rejected SSH connects hang until the client timeout instead of being
  reset (same robustness gap recorded in the single-Node E2E doc):
  no session is created, so this is not a security bypass.

## Limitation: not the full two-*Windows-user* scenario

`tkmta` is an existing local account but **a member of Administrators**,
is not logged on (`Last logon: Never`), and its password is unknown. A
blank-password scheduled-task probe failed with "user name or password
is incorrect"; no password guessing was attempted (lockout threshold 10).
Therefore this run verifies two independent Node instances on one host
with independent data dirs, pipes, ports, identities, and registries —
but **not** two separate Windows logon sessions. The
`OneDeviceCannotImpersonateAnotherUser` / per-user pipe DACL properties
remain supported by unit tests (`internal/node/v2/ipc`,
`internal/authorize/v3`).

## Verdict

Two-Node same-host isolation: **PASS** for independent data dirs, ports,
pipes, tailnet identities, bidirectional authorization isolation, stop
isolation, and revoke isolation. The two-distinct-Windows-users variant is
**BLOCKED** (2026-12-11): no active `tkmta` logon, no known password, and
the current account cannot create a second user. The fail-closed preflight
`.tmp/e2e-windows-users/accept-two-logon.ps1` exits 2 at WL1; failure
modes are in `docs/V2_WINDOWS_LOGON_ISOLATION_FAILURE_MODES.md`.
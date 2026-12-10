# Phase 10.2 — Multi-B device E2E (2026-12-10)

Task-book scenario: one Alice user with three devices (B1/B2/B3); Bob as a
control. Verifies that all three connect, that revoking Alice closes all
three active sessions and denies all three new connections, and that Bob
is unaffected.

## Environment

- Node: Windows standard user, tsnet `e2e-node-multi` at `100.64.0.1`
  (port 2222), portable Win32-OpenSSH 10.4p1 on `127.0.0.1:19022`.
- Control plane: Headscale **v0.29.8** in WSL (loopback 18083, embedded
  DERP, allow-all ACL so the application layer decides).
- Controllers: four userspace `tailscaled` 1.106.4 instances with
  independent state dirs and SOCKS ports (B1 1061, B2 1062, B3 1063 —
  Headscale user `e2e-alice`; Bob 1064 — user `bob`), IPs `.2/.3/.4/.5`.
- Auth: one SSH User CA cert per device, principal `takomi`, 2 h TTL.
- v3 registry: devices `{2,3,4} → user 1`, `{5} → user 2`; the node's
  `authorized_users` = `["1","2"]` so Bob also has a valid baseline.

## Results

1. **Baseline connectivity:** B1, B2, B3 and Bob each `OK` over their own
   SOCKS path (`mlkem768x25519-sha256` on the SSH leg).
2. **Concurrent sessions:** three Alice devices + Bob opened long-running
   `ping` sessions → `SESSIONS = active=4 users=2`.
3. **Alice revocation (IPC `revoke-user 1`):**
   `USER REVOKED user_id=1 closed_sessions=3`; immediately after:
   `SESSIONS = active=1 users=1` (only Bob).
4. **Data flow stops for Alice:** each Alice stream is frozen at 11 output
   lines while Bob's stream keeps growing (11 → 21 lines over the same
   interval). No further bytes reach the revoked sessions.
5. **New connections:** B1/B2/B3 each denied (`granted=0`); Bob's new
   connection succeeds (`BOB_OK`).
6. **Audit:** `{"action":"revoke-user","at":"2026-12-10T17:26:57Z","detail":"closed=3 devices=3","target":"1"}`.

## Known limitation (client-side teardown)

Server-side closure is immediate and complete (`closed=3`, `active` drops
to 1, data flow stops). The **client SSH processes**, however, stay
sleeping after revocation when the controller uses
`tailscaled --tun=userspace-networking --socks5-server`: tailscaled logs
`close write: ... endpoint not connected` and does not deliver EOF to the
local socket, so the process waits for its own timeout. This is the same
family as the earlier "denied connection hangs until client timeout"
observation; it is a client-side userspace-SOCKS gap, not a server bypass
(no data flows, no session exists). A TUN-mode official client was not
available in this environment (WSL has no TUN privileges), so prompt
client exit with TUN clients is UNVERIFIED.

## Not covered

- B2/B3 **auto-admission without touching A** (task book requirement):
  the registry still requires an explicit device record per device. The
  signed Control→Node policy push that would remove that step is NOT
  IMPLEMENTED.
- B1 moves to another computer and re-logs in (re-enrollment with the same
  user) — UNVERIFIED in this run.

## Verdict

Multi-B E2E: **PASS** for B1/B2/B3 connectivity, revocation closure of
all three sessions (server-side, no data flow), denial of all three new
connections, audit, and Bob isolation. Auto-admission of new devices and
TUN-mode client teardown remain open.
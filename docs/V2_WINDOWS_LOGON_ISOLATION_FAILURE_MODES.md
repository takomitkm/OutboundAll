# V2 two-distinct-Windows-logon isolation failure modes (2026-12-11)

Scope: NO-GO #3 — two OutboundAll Node instances on the same Windows host
must run in **two distinct Windows logon sessions** (different users, not
just two data dirs under one user). Acceptance script:
`.tmp/e2e-windows-users/accept-two-logon.ps1` (fail-closed, exit 2 =
environment blocked, exit 1 = assertion failure).

The existing `docs/V2_E2E_DUAL_NODE_SAME_HOST.md` covers two Nodes under the
same Windows user; it must not be counted as this test.

| ID | Failure mode | Result class | Observation |
|---|---|---|---|
| WL1 | No second interactive Windows logon exists | BLOCKED | `quser` / `Win32_LogonSession` must show an active console/RDP session for a user other than the current one; otherwise exit 2, no PASS |
| WL2 | Both Nodes share one logon session | invalid evidence | Node process tokens must have distinct user SIDs and distinct `SessionId`s; a same-user two-data-dir run is explicitly rejected |
| WL3 | Process owner does not match the intended user | identity confusion | `Win32_Process` owner SID/User for Node A/B equals the expected users; no reused process from a previous run |
| WL4 | Cross-user IPC is callable | access-control bypass | user A cannot open user B's named pipe; a status/stop/revoke call from A to B fails closed |
| WL5 | Data dirs are readable/writable by the other user | data leak | ACL checks: each data dir grants only its owner (plus SYSTEM/Administrators as OS baseline); user A cannot read B's registry, CA keys or tsnet state |
| WL6 | Cross-user authorization is admitted | access-control bypass | alice certificate → Node B denied; bob certificate → Node A denied; no command runs, sessions stay 0 |
| WL7 | Stop/revoke in one session affects the other | isolation failure | stop/revoke A leaves B ready and serving; B's registry/audit unchanged |
| WL8 | Ports/pipes/listeners collide across sessions | availability / identity confusion | distinct sshd ports, bridge listeners, IPC pipe names and tailnet IPs; no cross-answer |
| WL9 | Credentials/keys cross sessions | secret leak | each data dir has its own CA, host key, client cert and tsnet state; no shared readable key |
| WL10 | Orphan process survives cleanup | harness leak | both process trees stopped; ports freed; no stale pipe answers |
| WL11 | Same-user run counted as two-login PASS | false acceptance | the script requires distinct LogonSessionId/SID before the matrix, so the existing same-host two-data-dir run cannot satisfy it |
| WL12 | Red calibration does not red | test not proven | with only one active logon, the script must exit 2 (BLOCKED), never 0; the same-user two-Node evidence must be rejected by WL2 |

Pass criteria: WL1–WL12 all satisfied with two distinct interactive logon
sessions and real process/ACL/authorization evidence. If WL1 is unavailable,
the only legal output is **BLOCKED**, not a reduced-scope PASS.

## Live assessment (2026-12-11)

- `quser`: only `takomi` on console session 1; no `tkmta` session.
- `Win32_LogonSession` type 2/10: only the `takomi` session (LogonId
  8803558, started 2026-12-10 12:51:51).
- `tkmta`: enabled, `PrincipalSource=MicrosoftAccount`, profile exists,
  `LastLogon` empty; a member of Administrators. `takomi` is not an
  Administrator, so a second local account cannot be created.
- No password guessing was attempted (lockout threshold 10). An existing
  MicrosoftAccount SSO device entry is not an interactive password and was
  not used.
- Preflight `.tmp/e2e-windows-users/accept-two-logon.ps1 -SecondUser tkmta`
  exited **2**: `BLOCKED WL1_SECOND_LOGON` (evidence:
  `.tmp/e2e-windows-users/evidence/tkmta-preflight.log`, `quser.txt`,
  `administrators.txt`, `tkmta.txt`).
- The existing same-user two-Node run is explicitly **not** counted as this
  criterion.
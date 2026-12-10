# Phase 10.2 — real Windows single-Node E2E (2026-12-10)

First end-to-end run of the complete v2 Node chain on Windows under a
standard user, against a real Headscale control plane with an embedded DERP
relay. This is the run that found the defects listed at the end.

## Environment

| Component | Version / value |
|---|---|
| Host | Windows 11 build 10.0.26300.10248, standard user `takomi` (no UAC, no admin) |
| Node binary | `v2 node run`, built from branch `v2` @ `4463d54` (`GOOS=windows GOARCH=amd64`) |
| SSHD | portable Win32-OpenSSH **10.4p1-Preview** (`OpenSSH_for_Windows_10.4p1`), no `-D`, user directory |
| Control plane | Headscale **v0.29.7** in WSL Ubuntu, `server_url=https://127.0.0.1:18081` |
| TLS | self-signed cert (SAN `IP:127.0.0.1`, `DNS:localhost`), trusted in the Windows **CurrentUser Root** store (`certutil -addstore -user Root`) and via `SSL_CERT_FILE` on the Linux side |
| DERP | Headscale embedded DERP, region 999, served over TLS on the same port |
| Node tsnet | `tailscale.com v1.106.3` (embedded tsnet), hostname `e2e-node-a`, IP `100.64.0.5` |
| Controller (B) | official `tailscale` client **1.106.4** (Linux, `--tun=userspace-networking --socks5-server=127.0.0.1:1055`), IP `100.64.0.6` |
| Controller SSH | Ubuntu OpenSSH **10.2p1**, KEX `mlkem768x25519-sha256`, through `nc -X 5` SOCKS5 |
| Auth | SSH User CA: Ed25519 CA signs a 30-minute user cert, principal `takomi`; node sshd has `TrustedUserCAKeys` + `AuthorizedPrincipalsFile`, `AuthorizedKeysFile` empty |

Note on headscale version: the task book asks for v0.29.8+. This initial run
used v0.29.7; the full chain was re-run on **v0.29.8** on 2026-12-11 (see the
re-run section at the end), closing that deviation.

## Sequence and results

1. **User-level config + CA wiring.** Node data dir with `config-v2.json`
   (`mode=temporary`, `control_url=https://127.0.0.1:18081`), host key, CA
   key pair, `ca/trusted_user_ca.pub`, `ca/principals` (`takomi`). The CLI
   wires these files into `Runtime.CAFiles` (commit `fe6f6eb`).
2. **Enrollment.** One-time, 24 h, single-use Headscale PreAuthKey passed via
   the `OUTBOUNDALL_TAILNET_AUTHKEY` environment variable only. Node prints
   `V2 NODE READY ... state=ready`.
3. **Tailnet + DERP.** `tailscale ping 100.64.0.5` →
   `pong from e2e-node-a-3 (100.64.0.5) via DERP(local) in 2ms / direct
   connection not established`. Real DERP path (TLS), not a localhost
   forwarder.
4. **Bridge + user-level authorization.** The controller's numeric Headscale
   node id (`6`) is enrolled as a v3 device bound to user `1`; the node's
   `transport.node_identity` (`e2e-node-a`) carries the grant
   `authorized_users: ["1"]`. Admission requires all of: verified owner,
   user not revoked, explicit node grant, device key match, PQ capability
   floor (152), app allowlist — then dials the loopback sshd.
5. **SSH User CA over PQ KEX.** Controller → SOCKS5 → tailnet → bridge →
   `127.0.0.1:19022`; client log:
   `kex: algorithm: mlkem768x25519-sha256`,
   `Server accepts key: ...-cert.pub ED25519-CERT`,
   `Authenticated to 100.64.0.5 (via proxy) using "publickey"`.
   Native sshd log:
   `Accepted publickey for takomi from 127.0.0.1 ... ED25519-CERT ... ID e2e-b1-1 (serial 0) CA ED25519 ...`
   (six accepted cert sessions across the run).
6. **exec / PTY.** `cmd /c hostname` → `tkmnopc`,
   `whoami` → `tkmnopc\takomi`, `echo EXEC_OK` → `EXEC_OK`; `ssh -tt` run
   allocates a real conhost PTY (`PTY_OK` with console escape sequences).
7. **User revocation (IPC, user-level).** With one active session:
   `v2 access revoke-user --data-dir ... 1` →
   `USER REVOKED user_id=1 closed_sessions=1`, status immediately
   `SESSIONS active=0 users=0`, audit line
   `{"action":"revoke-user","at":"2026-12-10T11:40:23Z","detail":"closed=1 devices=1","target":"1"}`,
   registry persisted `"status": "revoked"`.
8. **Revocation persists across restart.** Registry reload keeps the user
   revoked after a restart; a reconnect attempt yields no session and no
   shell output (fail closed).
9. **Graceful stop + process tree cleanup.** `v2 node stop` (IPC) acked in
   0.36 s, the node process exits within 1 s, port 19022 is released and no
   session-1 `sshd.exe` remains. (Forced `taskkill /F` of the node does leave
   orphaned `sshd.exe` listeners — use the IPC stop.)
10. **Restart recovery.** Restart without any auth key reuses the persisted
    tsnet state: `V2 NODE READY`, same tailnet IP `100.64.0.5`, sshd ready.
11. **Dry-run purity.** `v2 node install --dry-run` prints the plan and
    writes nothing (fixed in `7d8b70d`).

## Defects found and fixed by this run

| # | Defect | Symptom | Fix |
|---|---|---|---|
| 1 | `canonicalTo()` dropped `Transport` | `v2 node run` never started: `transport.report_ttl_seconds must be 1..300` from the provider's own validation | copy the block; `TestCanonicalToCopiesTransport` |
| 2 | named-pipe prefix `\.\pipe\` (raw string, one backslash) | `CreateNamedPipe`: ERROR_INVALID_NAME | `\\.\pipe\` |
| 3 | `net.FileListener` on a pipe handle | `An operation was attempted on something that is not a socket` | real `namedPipeListener` (CreateNamedPipe/ConnectNamedPipe, re-armed per accept) + Windows round-trip test |
| 4 | pipe name per-user only | stale node answered `stop` for a newer one; two nodes shared one IPC endpoint | name = user + `sha256(dataDir)[:4]`; `TestNodeIPCNameIsPerDataDir` |
| 5 | IPC `OpStop` stopped runtime only | node process lingered after `v2 node stop` (3 nodes stayed alive in the run) | `Server.Stopped()` + CLI exit; `TestStopOpSignalsProcessExit` |
| 6 | sshd_config backslash paths | `AuthorizedPrincipalsFile` unreadable → `Certificate does not contain an authorized principal` | normalize to forward slashes; `TestGenerateSSHDConfigNormalizesWindowsPaths` |

## Known gaps (not PASS)

- **Denied reconnect hangs** until the client timeout instead of being reset:
  the bridge opens no session (fail closed, `active=0`) but the TCP side is
  not closed promptly on the tsnet Windows path. Recorded as a robustness
  gap, not a security bypass.
- **One-line installer + Control API enrollment** was not used: the node was
  configured manually (short-lived PreAuthKey). Installer auto-enrollment is
  NOT IMPLEMENTED.
- **OutboundAll controller CLI (`controller login/shell/exec`)** was not the
  data path; the official Tailscale client in userspace mode + SOCKS5 was.
- **Hybrid WireGuard handshake evidence** was not captured
  (`PQ-WIREGUARD evidence=""`); only the SSH leg's ML-KEM KEX is evidenced.
- **Multi-user, multi-B, DERP outage** scenarios were not run.

## Raw evidence (workspace, not committed)

`.tmp/e2e-phase10/`: `node-a/logs/node.out.log` (`V2 NODE READY`),
`node-a/logs/sshd.log` (accepted cert lines), `node-a/logs/audit.jsonl`,
`node-a/authorize-v3.json`, `ssh-success.log`, `ssh-pty.log`,
`revoke-e2e.sh`. Headscale state: WSL `/tmp/hs` (db, TLS cert).

## Re-run on Headscale v0.29.8 (2026-12-11) — closes NO-GO #7

Purpose: re-run the complete single-Node chain on the required **v0.29.8**
control plane (the 2026-12-10 run above used v0.29.7).

Environment: Windows standard user `takomi`; Node `e2e-node-hs298`, built
from branch `v2` @ `b5beb8e` (`GOOS=windows GOARCH=amd64`), portable
OpenSSH 10.4p1 on `127.0.0.1:19023`; Headscale **v0.29.8** (commit
`5aeae67c551d681f79e14be45eddac093c604de8`) in WSL at
`https://127.0.0.1:18083` with embedded DERP region 998 (`hs298`);
controller `b1` = official tailscale 1.106.4 userspace, SOCKS `1071`,
`100.64.0.1`; SSH User CA Ed25519, principal `takomi`; Node tailnet IP
`100.64.0.2`.

Results (raw evidence in `.tmp/e2e-hs298/evidence/`):

| Step | Result |
|---|---|
| Control plane / enrollment | `headscale version v0.29.8`; `nodes list` shows `b1` and `e2e-node-hs298`, both user `e2e-alice`, IPs `100.64.0.1` / `100.64.0.2`, online; one-time PreAuthKey passed via `OUTBOUNDALL_TAILNET_AUTHKEY` only; Node printed `V2 NODE READY ... state=ready` |
| Tailnet + DERP | `pong from e2e-node-hs298 (100.64.0.2) via DERP(hs298) in 1-3ms` (3 pings), `direct connection not established` |
| SSH User CA / PQ KEX | client `kex: algorithm: mlkem768x25519-sha256`, `Authenticated to 100.64.0.2 (via proxy) using "publickey"`; sshd log 5 × `Accepted publickey for takomi ... ED25519-CERT ... ID e2e-hs298-b1 (serial 0) CA ED25519 ...` |
| exec | `EXEC_OK`; `hostname` = `tkmnopc`; `whoami` = `tkmnopc\takomi` |
| PTY | `PTY_OK`, `pty_bytes=382 has_esc=True` (real console allocation) |
| User revocation | `SESSIONS active=1 users=1` → `USER REVOKED user_id=1 closed_sessions=1` → `active=0 users=0`; new connection produces no output (`denied_output=0`, timeout exit 124 — the known denied-reconnect hang); audit `{"action":"revoke-user",...,"detail":"closed=1 devices=1"}`; registry persists `"status": "revoked"` |
| Revocation across restart | restart without any auth key reuses tsnet state, same IP `100.64.0.2`; reconnect still produces no output |
| Graceful stop | `V2 NODE STOP ACCEPTED`; `stop_ack_ms=131`; `node_process_alive=False`; `port_19023_listeners=0`; `sshd_procs_for_data_dir=0` |
| Restart recovery | `V2 NODE READY`, `TAILNET ready=true ips=[100.64.0.2]`, sshd ready |
| Dry-run purity | `dryrun_exit=0`; `dryrun_target_exists_after=False`; plan printed with `reuse-state=false` and no files written |

Verdict: **PASS** for the full single-Node chain on Headscale v0.29.8. This
closes the version-floor deviation; the known gaps listed above (denied
reconnect hang, installer auto-enrollment not used, OutboundAll controller
CLI not the data path, no hybrid WireGuard evidence in this run) remain
unchanged.
# Phase 5/8 Failure Modes — One-line Install and User Autostart

| ID | Failure mode | Trigger | Result class | Observation / injection |
|---|---|---|---|---|
| I1 | Remote script executed without signature/hash verification | `irm ... | iex` with bad token/tampered payload | RCE / supply chain | Bootstrap verifier must reject unsigned/wrong hash before execution |
| I2 | Token leaked to logs/process args | Installer command line includes admin or enrollment secret beyond the one-time token | secret leak | Plan/command output contains only the short-lived token, never admin token |
| I3 | Two Windows users install on same machine and collide on SSHD port | Both choose 19022 without reservation | service failure | Port allocator consults reservation directory and per-user config; conflict detected before start |
| I4 | Port reservation leaks after failed install | Apply fails between reserve and write config | permanently blocked port | Rollback deletes only reservations owned by this install |
| I5 | Reinstall overwrites identity material | Install runs when tsnet state/host key exists | identity loss / duplicate node | Plan detects existing identity and reuses it unless explicit reset |
| I6 | Autostart command starts wrong role | HKCU Run value points to v1 `node run` instead of `v2 node run ...` | silent wrong service | Generate and verify exact v2 command line |
| I7 | Autostart install not idempotent | Run install twice | duplicate entries / config churn | Install twice; status remains enabled with one entry |
| I8 | Uninstall removes another user's data | `node uninstall` broad-deletes shared dir | data loss | Uninstall scoped to current user's data dir and explicit confirmation flag |
| I9 | Install reports READY without verifying listeners/IPC | sshtsnet/bridge not actually up | false success | Verify checks IPC + sshd listener + tailnet status before READY |
| I10 | Failure rollback leaves process tree alive | Apply fails after sshd started | orphan process | Rollback terminates tracked process tree and records cleanup |
| I11 | Autostart only works while logged on | Claiming unattended service | false capability | Docs/status must state user-level autostart runs after logon only |
| I12 | One-line installer requires UAC/admin | Installer writes HKLM/system service | blocked deployment | Use HKCU Run + user data dir only |

## Minimal verifiable implementation

- `internal/installer/v2`: `Plan` (resolves token, data dir, port, identity
  state, bootstrap verification), `Apply` (creates config/identity/autostart),
  `Verify` (status via IPC/listener), `Rollback`.
- `internal/cli`: `v2 node install --token ... --data-dir ... [--dry-run]` and
  `v2 node start` (starts detached user-level process), `v2 node uninstall`.
- Windows autostart uses a **v2-specific** HKCU Run entry. No system service,
  no HKLM, no UAC.

Real HTTPS installer hosting/signature verification and 102 E2E remain
injected; the local verifier enforces the contract with a SHA-256 manifest.

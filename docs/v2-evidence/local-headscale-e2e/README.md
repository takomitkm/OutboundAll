# Local isolated Headscale/DERP E2E — 2026-12-09

Purpose: exercise the full v2 Node chain on Windows as a standard user, without
touching any production Headscale/VPS/tailnet state.

## Environment

| Item | Value |
|---|---|
| Headscale | v0.29.8 (`5aeae67...`), user-space binary in WSL Ubuntu, SQLite in `/home/takomi/hs-test`, `server_url=http://127.0.0.1:18080` |
| DERP | Public DERP map from `controlplane.tailscale.com` (Headscale fetched over WSL direct network); no local DERP server |
| WSL client | Tailscale 1.106.3 `tailscaled --tun=userspace-networking --socks5-server=127.0.0.1:1055`, node `v2-wsl-client` = 100.64.0.1, StableID fallback `1` |
| Windows Node | `OutboundAll v2 node run`, standard user `tkmnopc\takomi` (not admin), Win32-OpenSSH 10.4 portable `sshd.exe` (complete package, no `-D`), hostname `v2-win-node` = 100.64.0.2, sshd `127.0.0.1:19022`, bridge tailnet `:2222` |
| Controller | `OutboundAll v2 controller` from the same Windows host, Win32-OpenSSH 10.4 `ssh.exe` |
| Test forwarder | WSL Python TCP listener `127.0.0.1:19023` → SOCKS5 127.0.0.1:1055 → Node `100.64.0.2:2222` (test harness; not product code) |

## What was run (raw logs in this directory)

1. `controller-pin.log`: `v2 controller pin` wrote/verified `known_hosts-v2`
   from the Node host public key; `PIN = OK`.
2. `controller-status.log`: `v2 controller status --probe` → `PQ-KEX = PASS`,
   `PIN = OK`, probe `READY`.
3. `controller-exec.log`: `v2 controller exec` → `V2_FULL_CHAIN_OK`,
   `tkmnopc\takomi`, host `tkmnopc`, rc=0.
4. `controller-shell.log`: `v2 controller shell` (PTY requested; stdin was a
   pipe in this harness) → cmd banner + `V2_PTY_FULL_CHAIN_OK`, rc=0.
5. `ssh-vvv-fullchain.log`: actual full-chain `ssh -vvv` shows `kex: algorithm: mlkem768x25519-sha256`, host key `ssh-ed25519`, authenticated publickey, command output `KEX_FULL_CHAIN_OK`.
6. `windows-hybrid-lines.txt` + `wsl-hybrid-lines.txt`: same-second dual-end
   logs (`06:48:47`) — WSL `Sending handshake initiation (hybrid)` /
   `Received handshake response (hybrid)`, Windows `Received handshake
   initiation (hybrid)` / `Sending handshake response (hybrid)`.
7. `node-verbose.log`: full v2 Node verbose tsnet log (26 KB).
8. `headscale-nodes.txt`: Headscale node list (both nodes online).
9. `windows-whoami-groups.txt`: standard user, `BUILTIN\Users` only (no admin
   group).
10. `windows-listeners.txt`: sshd `127.0.0.1:19022` only; no host listener on
   the tailnet port 2222.

## Limitations

- The Controller reached the Node through a WSL userspace-tailscale +
  SOCKS5 **test forwarder** (127.0.0.1:19023); the product Controller still
  uses its normal external OpenSSH binary and strict argv. This is a local
  harness, not a production deployment.
- DERP was public Tailscale DERP; only the control plane (Headscale) is local
  isolated.
- No Windows before/after full host-state snapshot was captured for this new
  run; the old bridge-only snapshot is `docs/v2-evidence/windows/`.

This closes the "Windows full Node success path" gap at PoC level.

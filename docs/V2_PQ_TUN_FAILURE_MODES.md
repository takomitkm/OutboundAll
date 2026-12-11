# V2 PQ acceptance — TUN-mode extension failure modes (2026-12-11)

Scope: the task-book §10.3 requirement still open in NO-GO #6 — a
**TUN-mode** client (not userspace-networking) and a **direct (non-DERP)**
path. The acceptance script is `.tmp/e2e-pq-tun/accept-tun.sh`; it fails
closed on every check below and prints the failing predicate.

| ID | Failure mode | Result class | Injection / observation |
|---|---|---|---|
| T1 | TUN device cannot be created (no `/dev/net/tun`, no CAP_NET_ADMIN) | environment blocked, must not silently fall back to userspace | `ip tuntap add` / `ip link show tailscale0` fails; script reports `TUN_DEVICE_MISSING` |
| T2 | Tailscaled launched in userspace mode but claimed as TUN | false acceptance | `tailscale status --json` / interface check shows no `tailscale0` with a TUN device; script fails `TUN_MODE_NOT_ACTIVE` |
| T3 | Client uses DERP instead of a direct path | false acceptance | `tailscale ping` output contains `via DERP`; script requires a non-DERP `pong ... via <ip:port>` and reports `DIRECT_PATH_MISSING` |
| T4 | WireGuard hybrid handshake absent or classical | PQ regression | client and Node verbose logs lack `(hybrid)` initiation/response; script fails `HYBRID_HANDSHAKE_MISSING` |
| T5 | SSH negotiates classical KEX or certificate auth is skipped | PQ/identity regression | `ssh -vvv` lacks `kex: algorithm: mlkem768x25519-sha256`; script fails `PQ_SSH_KEX_MISSING` |
| T6 | Node's effective sshd KEX is not PQ-only | policy drift | `sshd -T` lacks `KexAlgorithms mlkem768x25519-sha256,...`; script fails `SSHD_KEX_MISMATCH` |
| T7 | TUN client is not listed in the v3 registry / wrong NodeKey | admission failure | connection produces no session and fail-closed denial; script fails `ADMISSION_DENIED` |
| T8 | WSL NAT/firewall prevents direct UDP, only DERP works | environment limitation | `tailscale netcheck`/ping shows DERP; script records the path as DERP and fails T3; this must be reported as a gap, never claimed as direct |
| T9 | Node IP reached through a stale SOCKS/userspace path rather than the TUN interface | invalid evidence | script records `ip route get <node-ip>` and requires `dev tailscale0`; otherwise `NOT_VIA_TUN` |
| T10 | Client capability below 152 while admitting | downgrade | client `tailscale status --json` self/peer Cap < 152; script fails `CAP_BELOW_FLOOR` |

Pass criteria (all required):

1. `tailscale0` exists and is UP; `ip route get <node-ip>` uses `dev tailscale0`.
2. `tailscale status --json` client and Node both report Cap 152 (or higher).
3. `tailscale ping` succeeds via a **non-DERP** endpoint.
4. Client and Node logs both contain `(hybrid)` WireGuard initiation/response.
5. SSH through the TUN interface negotiates `mlkem768x25519-sha256`, authenticates with the SSH User CA certificate, and executes a command.
6. `sshd -T` on the Node shows the PQ-only KEX pair.

The direct-path criterion in T3/T8 is covered by a separate two-namespace
bridge run (`docs/V2_PQ_DIRECT_FAILURE_MODES.md`), not by this same-host
TUN client.

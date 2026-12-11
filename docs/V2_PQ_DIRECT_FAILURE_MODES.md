# V2 PQ acceptance — direct (non-DERP) path failure modes

Scope: task-book §10.3 / NO-GO #6 direct-path evidence. The acceptance
script is `.tmp/e2e-direct/accept-direct.sh`; it fails closed and never
counts a DERP result as a direct-path success.

The direct test uses two Linux network namespaces on one WSL host, joined by
a Linux bridge. Each namespace has its own TUN-mode `tailscaled` and its own
UDP endpoint (`10.200.0.10`, `10.200.0.11`), making the peers UDP-reachable
without the host loopback/DERP shortcut. Headscale runs in the root namespace
on `10.200.0.254:18083`; a namespace-to-namespace SSH endpoint runs `sshd`
with PQ-only KEX and SSH User CA authentication.

| ID | Failure mode | Result class | Injection / observation |
|---|---|---|---|
| DIR1 | No UDP reachability between peers | environment failure | `tailscale ping` reports `via DERP` or no pong; script requires `pong ... via 10.200.0.x:port` |
| DIR2 | DERP path accepted as direct | false acceptance | script rejects any ping line containing `derp`/`relay`, using a fail-closed grep |
| DIR3 | TUN mode not active | false acceptance | `tailscale status --json` must report `TUN=true` inside each namespace; interface `tailscale0` must be UP |
| DIR4 | Wrong namespace/endpoint | invalid evidence | `ip netns exec nsA ip addr` and `nsB` must show distinct `10.200.0.10/24` and `10.200.0.11/24`; script checks both |
| DIR5 | WireGuard handshake classical | PQ regression | client logs must contain `(hybrid)` initiation/response after direct path; script fails `HYBRID_MISSING` |
| DIR6 | SSH KEX downgraded | PQ regression | `ssh -vvv` must show `mlkem768x25519-sha256`; script fails `PQ_SSH_KEX_MISSING` |
| DIR7 | SSH User CA bypassed | identity regression | sshd must enforce `TrustedUserCAKeys` + `AuthorizedPrincipalsFile`; a key without a cert is rejected (negative test) |
| DIR8 | Capability below 152 | downgrade | both clients must be Tailscale 1.106.4 (Cap 152); status must show active peer, not below-floor denial |
| DIR9 | Control endpoint unreachable from namespace | environment failure | Headscale TLS SAN must include bridge IP `10.200.0.254`; clients fail to login otherwise |
| DIR10 | Stale DERP map used | false evidence | Headscale serves a custom dead DERP region (`dead-direct`, host `127.0.0.1`, no 443 listener; `derp.server.enabled=false`); the script records the map and rejects any relay in ping |
| DIR11 | sshd effective KEX not PQ-only | policy drift | `sshd -T` inside server namespace must show the exact PQ-only KEX list |
| DIR12 | Authorization not bound to direct peer | admission failure | SSH over tailnet IP must succeed only with the CA-signed cert for principal `takomi`; unrelated cert/key denied |

Pass criteria: all script checks PASS, including direct UDP ping, hybrid
handshake in both directions, PQ SSH KEX, CA certificate login, and PQ-only
sshd effective config. Any DERP fallback is a FAIL.

## Live result (2026-12-11)

Two network namespaces on WSL, bridge `10.200.0.254/24`, peers
`10.200.0.10/24` (`direct-a`) and `10.200.0.11/24` (`direct-b`), both
TUN-mode `tailscaled 1.106.4`, Headscale v0.29.8 at `10.200.0.254:18083`.

`accept-direct.sh` returned **acceptance_exit=0** with all DIR checks PASS:

- measured path: `pong from direct-b (100.64.0.2) via 10.200.0.11:45031 in 0s`
  in `/root/direct-e2e/ping-direct.log`; the file contains no `DERP`/`relay`;
- client status: `active; hybrid-pq; direct 10.200.0.11:45031`;
- hybrid handshake both ends: `[IqVim]` initiator/responder pair and
  `[ss2Ye]` server pair, both `(hybrid)`;
- SSH: `kex: algorithm: mlkem768x25519-sha256`, CA-certificate auth,
  `DIRECT_PQ_OK`; `sshd -T` shows the PQ-only pair;
- negative: bare key without certificate → `Permission denied (publickey)`
  (script records `NO_CERT_DENIED`).

Raw evidence: `.tmp/e2e-direct/evidence/direct-summary.txt`,
`accept-direct.sh` check logs, `direct-ssh.log`, `sshd-T.log`,
`negative-nocert.log`, `ping-direct.log`.

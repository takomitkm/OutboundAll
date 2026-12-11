# PQ Acceptance (task book §10.3) — collected evidence

Run: 2026-12-11, Windows Node (tsnet) + WSL userspace tailscale clients +
Headscale, all on one host. This is the §10.3 evidence set; it is not a claim
that the version numbers alone prove PQ.

## 1. Versions

| Component | Version | Source |
|---|---|---|
| Node tailnet stack | `tailscale.com v1.106.3` (`IPNVersion: 1.106.3-dev20261210-gfe6f6ebfa-dirty`, built from this repo) | tsnet Hostinfo log line |
| Controller (B1) | `tailscale 1.106.4-t88274021a-g0d21e28df` | `tailscale version --json` |
| Below-floor client | `tailscale 1.104.7` | `tailscale version --json` |
| Headscale | `v0.29.7` (this run). The enrollment API was separately verified against **v0.29.8** (`TestHeadscaleIssuerLive`) | `headscale version` |
| OpenSSH (Node) | `OpenSSH_for_Windows_10.4p1` | `sshd -V` |

## 2. CapabilityVersion

- Controller B1: `"cap": 152` (self), and the Node peer as seen in its
  netmap: `peer e2e-node-pq  Cap 152`.
- Below-floor client: `"cap": 148`.

The registry floor is 152 (`min_peer_capability_version`), so 152 passes and
148 is below it.

## 3. WireGuard hybrid handshake — both ends

Node (responder), tsnet log:

```text
2026/12/11 01:55:11 wg: [v2] [NhM7y] - Received handshake initiation (hybrid)
2026/12/11 01:55:11 wg: [v2] [NhM7y] - Sending handshake response (hybrid)
```

Controller B1 (initiator), verbose tailscaled log:

```text
2026/12/11 01:55:11 wg: [+73MT] - Sending handshake initiation (hybrid)
2026/12/11 01:55:11 wg: [+73MT] - Received handshake response (hybrid)
```

Both sides of the same handshake (`[NhM7y]` = controller seen by the Node,
`[+73MT]` = Node seen by the controller), same timestamp. The label
`(hybrid)` is the ML-KEM-768 hybrid initiation/response.

## 4. SSH KEX — negotiated and effective

Client (`ssh -vvv`, via SOCKS to the tailnet):

```text
debug1: kex: algorithm: mlkem768x25519-sha256
Authenticated to 100.64.0.1 (via proxy) using "publickey".
```

Node effective config (`sshd -T`):

```text
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512
```

Controller effective config (`ssh -G` with the product's pinned flags):

```text
kexalgorithms mlkem768x25519-sha256,sntrup761x25519-sha512
```

## 5. Below-floor negative test

Old client (`tailscale 1.104.7`, cap 148, device **registered** in the v3
registry so the only remaining gate is capability/PQ):

- Its own log shows **classical** initiations, never `(hybrid)`:
  `Sending handshake initiation` → `Handshake did not complete after 5
  seconds, retrying (try 3/4/5)`.
- `tailscale status`: `e2e-node-pq ... active; relay "multi", tx 1248 rx 0`
  — it sends, the Node never completes a handshake.
- SSH through its SOCKS: `nc: connection failed, SOCKSv5 error: General
  SOCKS server failure`; `old-exit=255`, no command output.
- Node session table stays `active=0`; nothing ran.

Control with the 1.106.4 client (cap 152) using the same certificate:
`new-exit=0`, `NEW_OK`, and the Node log shows the hybrid
initiation/response above. So the denial is the PQ capability floor, not
the identity/authorization path.

## TUN-mode client extension (2026-12-11)

The remaining userspace-only limitation was partially closed with a real
TUN-mode client running as root in WSL (mirrored networking, `cap_net_admin`):
`tailscaled --tun=tailscale0` with a real `tailscale0` interface, Headscale
v0.29.8, and a Node built from branch `v2`. Failure modes and the fail-closed
acceptance script are in `docs/V2_PQ_TUN_FAILURE_MODES.md` and
`.tmp/e2e-pq-tun/accept-tun.sh`.

Results (evidence: `.tmp/e2e-pq-tun/evidence/`):

- TUN device: `tailscale0` UP; `ip route get 100.64.0.2` → `dev tailscale0 table 52`.
- Client status: `TUN=true` in `tailscale status --json`; verbose status showed
  `100.64.0.2 ... active; hybrid-pq` (the earlier status dump predates login
  and is not used as evidence).
- WireGuard: `wg: [pNW25] - Sending handshake initiation (hybrid)` and
  `Received handshake response (hybrid)` on the TUN client; both ends use
  CapabilityVersion 152 semantics via Tailscale 1.106.4 / 1.106.3.
- SSH over the TUN interface (not SOCKS): `ssh -vvv` negotiated
  `mlkem768x25519-sha256`, authenticated with the SSH User CA certificate,
  and printed `TUN_PQ_OK`.
- Node still enforces `PQ-WIREGUARD require=true`; `sshd -T` effective config
  remains the PQ-only KEX pair from section 4.
- Acceptance script: 8/9 checks PASS; the single failure is **T3 direct path**:
  `tailscale ping -c 5` reported `via DERP(hs298)` for all 5 pongs and
  `direct connection not established`. `tailscale netcheck` confirmed UDP
  works, but both peers are on the same host/network namespace, so WSL's
  magicsock selected DERP. This is a genuine environment limitation, not a
  TUN-mode or PQ failure; the script deliberately fails rather than
  substituting a DERP result for a direct-path claim.

Verdict: **TUN-mode PQ PASS; direct (non-DERP) path UNVERIFIED on this
harness**. The direct-path criterion is covered by the separate two-namespace
run below; no proxy evidence is counted as direct.

## Direct (non-DERP) path extension (2026-12-11)

Two UDP-reachable peers were created as separate Linux network namespaces on
the same WSL host, connected by a bridge (`10.200.0.10/24` and
`10.200.0.11/24`). Each namespace runs a **TUN-mode** `tailscaled`
1.106.4; Headscale v0.29.8 runs in the root namespace at
`10.200.0.254:18083`. Headscale serves a custom DERP map with one
deliberately dead region (`dead-direct`, host `127.0.0.1`, no 443 listener;
`derp.server.enabled: false`), so DERP fallback cannot mask the direct path.
The acceptance script rejects any DERP/relay line in the measured path.

Failure modes and the fail-closed acceptance script are in
`docs/V2_PQ_DIRECT_FAILURE_MODES.md` and
`.tmp/e2e-direct/accept-direct.sh`; raw evidence is in
`.tmp/e2e-direct/evidence/`.

Observed results (all script assertions PASS, `acceptance_exit=0`):

- Namespaces/bridge: `directA 10.200.0.10/24`, `directB 10.200.0.11/24`.
- Client status: `direct-a` sees peer `direct-b` as
  `active; hybrid-pq; direct 10.200.0.11:45031` (no DERP in the measured
  `tailscale ping` round).
- `tailscale ping` measured round:
  `pong from direct-b (100.64.0.2) via 10.200.0.11:45031 in 0s`.
- Hybrid WireGuard on both ends, same handshake IDs:
  client `wg: [IqVim] - Sending handshake initiation (hybrid)` /
  `Received handshake response (hybrid)`; peer
  `wg: [ss2Ye] - Received handshake initiation (hybrid)` /
  `Sending handshake response (hybrid)`.
- SSH over the direct tailnet path: `ssh -vvv` negotiated
  `mlkem768x25519-sha256`, authenticated with the SSH User CA certificate,
  and printed `DIRECT_PQ_OK`; `sshd -T` shows the PQ-only KEX pair.
- Negative auth check: the same client key without a certificate is
  rejected (`Permission denied (publickey)`; `NO_CERT_DENIED`).
- Capability/version: both tailscaled daemons are
  `v1.106.4-t88274021a-g0d21e28df`.

Verdict: **direct (non-DERP) path PASS on the two-namespace harness**. The
102 deployment is not part of this two-namespace run; it is covered by the
separate `## 102 control-plane PQ run` section below.

## 102 control-plane PQ run (2026-12-11)

The remaining NO-GO #6 item was "102 in the PQ run". This run uses the
remote 102 host, not the same-host WSL control plane.

Environment:

- **102** (`debian-h61`, `192.168.1.102`) runs Headscale v0.29.8 as the
  unprivileged `user` account on `127.0.0.1:18082`; embedded DERP region
  995 `hs102`; TLS subject `CN=outboundall-102e2e`.
- WSL exposes 102 through an SSH local-forward at `0.0.0.0:18082`; the
  Windows Node and WSL controller both use `https://127.0.0.1:18082`.
- Windows Node `e2e-node-102` is `100.64.0.1`; WSL TUN controller
  `c102-client` is `100.64.0.2`. The measured path is
  `pong from e2e-node-102 (100.64.0.1) via DERP(hs102)` with
  `direct connection not established`.

Capability and versions (controller `tailscale debug netmap`, current run):

```text
self_cap=152
self_version=1.106.4-t88274021a-g0d21e28df
node_cap=152
node_version=1.106.3-dev20261211-g03f2e30d4-dirty
derp_region=995
derp_host=127.0.0.1
```

The Node peer Cap 152 is the Node's advertised capability; the controller
self Cap is 152. Both are at or above the registry floor 152.

Hybrid WireGuard, both directions, from the controller's verbose
`tailscaled.log` (the Node's tsnet log did not emit per-handshake lines in
this run; the controller's received/sent hybrid lines are the Node-side
cryptographic proof):

```text
wg: [s9KgF] - Sending handshake initiation (hybrid)
wg: [s9KgF] - Received handshake response (hybrid)
wg: [s9KgF] - Received handshake initiation (hybrid)
wg: [s9KgF] - Sending handshake response (hybrid)
```

The first pair is controller→Node (controller initiation, Node response);
the second pair is Node→controller (Node initiation, controller response).
A classical responder cannot produce the hybrid response, and a classical
initiation cannot be accepted by the hybrid initiator.

SSH (through the TUN interface over `DERP(hs102)`):

```text
debug1: kex: algorithm: mlkem768x25519-sha256
Authenticated to 100.64.0.1 ([100.64.0.1]:2222) using "publickey".
PQ102_OK
```

Node effective config:

```text
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512
```

Negative KEX test: a classical-only client
(`KexAlgorithms=curve25519-sha256`) is rejected with
`kex: algorithm: (no match)` / `Their offer: mlkem768x25519-sha256,...`;
no marker runs. Red calibration `FORCE_CLASSICAL=1` makes the positive
SSH use classical KEX and fails the PQ KEX check (`acceptance_exit=1`);
the normal run passes all P102 checks (`acceptance_exit=0`).

Acceptance script: `.tmp/e2e-102/accept-pq-102.sh`; failure modes:
`docs/V2_PQ_102_FAILURE_MODES.md`; raw evidence:
`.tmp/e2e-102/evidence/pq/` (`summary.txt`, `green.log`,
`red-classical.log`, `netmap.json`, `controller-hybrid.txt`,
`ssh-pq102.log`, `negative-classical.log`, `sshd-T.log`,
`102-version.txt`, `tls-subject.txt`).

## Limits / not claimed

- The original DERP-path run above used region `multi`; the TUN-mode run used
  the local Headscale embedded DERP `hs298` because direct UDP was not
  established between the same-host peers.
- Clients in the original run used `--tun=userspace-networking`; the TUN
  extension above is a separate run with a real `tailscale0`.
- The original/TUN/direct runs are single-host harnesses; 102 is included
  in the separate §102 run above. The original Headscale was v0.29.7
  (v0.29.8 is verified in the TUN and 102 runs and for the enrollment API).
- Version numbers alone are not presented as proof: the evidence is the
  negotiation logs, effective configs, and the negative test.
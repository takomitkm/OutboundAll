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

## Limits / not claimed

- The path used was **DERP** (region `multi`); direct UDP was not
  established on this host. Hybrid WireGuard evidence is for the DERP
  path.
- Clients ran in `--tun=userspace-networking` mode (no TUN privileges in
  WSL); a TUN-mode client was not exercised.
- This is a single-host harness; 102 was not part of this run, and the
  Headscale version here is v0.29.7 (v0.29.8 is separately verified for
  the enrollment API only).
- Version numbers alone are not presented as proof: the evidence is the
  negotiation logs, effective configs, and the negative test.
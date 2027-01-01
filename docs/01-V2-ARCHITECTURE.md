# OutboundAll v2 — Architecture and Security Design

> **Current status (2026-12-10):** this architecture is implemented on `v2`:
> tsnet+bridge Node (`v2 node run/install/status/stop/uninstall`), user-level v3
> authorization with four revoke operations, SSH User CA, Control API
> (`/enroll`, `v2 admin invite create`, `v2 control serve`) and the hardened 102
> unit. Real Windows E2E evidence: [V2_E2E_PHASE10_WINDOWS.md](V2_E2E_PHASE10_WINDOWS.md).
> Remaining production gaps: [V2_FINAL_ACCEPTANCE.md](V2_FINAL_ACCEPTANCE.md).
>
> **Addendum (2027-01-01):** the Node now also supports optional, explicitly
> configured tailnet-to-loopback UDP forwarding alongside the TCP/SSH bridge.
> It is off by default and reuses the same `tsnet.Server` and application
> authorization/revocation gates. See §4.7 and §9.


**Status:** implementation design / ADR baseline  
**Date:** 2026-12-04  
**Target branch:** `v2` (or a new `v2-tsnet` branch if `v2` already exists)  
**Base:** current `main`, after a fresh fetch and audit  
**Primary goal:** provide a Transport abstraction with intelligent PQ-gated path selection for the Controller-to-Node path — userspace Tailscale direct/DERP by default, with a delay-machine application relay as fallback — while retaining the existing OpenSSH server/client as the Shell protocol. The v1-style SSH `-N -R` reverse loop is deliberately retired and not used in v2.
**Security goal:** preserve the ordinary-user / no-UAC / no-TUN / no-host-listener constraints, and require an explicit post-quantum (PQ) confidentiality assertion on every admitted transport tier.

> This document supersedes earlier v2 architecture notes where they did not specify post-quantum requirements. It does not claim that the whole system is formally verified or that every Tailscale control-plane operation is post-quantum.

---

## 1. Executive decision

Build v2 as a **transport/topology migration with a PQ-gated path-selection framework**, not an SSH protocol rewrite.

Keep the proven v1 OpenSSH data plane:

- Node runs a rootless `sshd`, bound only to `127.0.0.1:<sshd-port>`.
- Controller continues to invoke the platform OpenSSH `ssh.exe` / `ssh` client.
- SSH remains responsible for Shell, PTY, `exec`, SSH authentication, and SSH channel encryption.
- Do not replace SSH with gRPC, a custom Shell protocol, `ListenSSH`, or a new ConPTY implementation.

Replace the old reverse-SSH-only access path with a **selected transport**:

- **Tier 1 (default): Tailscale / tsnet.** Embed `tailscale.com/tsnet` in the Node process. Use `tsnet.Server.Listen("tcp", ":<tailnet-port>")` to create a userspace, tailnet-only listener. Accept each tailnet TCP connection in OutboundAll and check its peer identity with `WhoIs` before forwarding it to loopback `sshd`. Tailscale itself owns the sub-path choice inside Tier 1, in this order: (1) direct UDP P2P via STUN/disco hole punching; (2) native Tailscale Peer Relay when the destination Node opts in with `tailnet.peer_relay_port` and the Headscale grant authorizes it — the destination Node can relay traffic bound to itself, so no third relay machine is required; (3) ordinary DERP as the final fallback. OutboundAll does not run a parallel Direct/Relay/DERP state machine; it only reads Tailscale's own status for diagnostics. All Tier 1 sub-paths preserve end-to-end WireGuard (and hybrid PQ with v1.106+ peers).
- **Tier 2 (permanently retired): v1-style SSH reverse loop.** The numeric ID is kept as a permanent gap so historical reports/decisions remain unambiguous, but v2 does not create `ssh -N -R` loops and does not publish the Node's loopback sshd onto the delay machine.
- **Tier 3 (fallback): delay-machine application relay.** If Tier 1 is unavailable or not PQ-compliant, the delay machine terminates the transport connection and forwards the SSH byte stream at the application layer. The delay machine must be able to reach the Node over the tailnet (direct/DERP); the Node publishes the tailnet listener, not the loopback sshd. This tier has a real middlebox in the data path and must be labelled as such. Its PQ property comes from the hybrid WireGuard handshake on the tailnet legs; it does not provide an end-to-end SSH session through the delay machine.

The intended Tier 1 topology is:

```text
Controller (official Tailscale client already joined to tailnet)
  ssh.exe -p <tailnet-port> <os-user>@<node-magicdns-or-tailnet-ip>
                  |
                  v
        Tailscale userspace mesh
   (direct WireGuard or self-hosted DERP path)
                  |
                  v
Node: tsnet.Server.Listen("tcp", ":<tailnet-port>")
                  |
        OutboundAll TCP bridge
        - WhoIs peer identity check
        - application allowlist / policy
        - connection/session accounting
                  |
                  v
127.0.0.1:<sshd-port>
                  |
         existing rootless OpenSSH sshd
                  |
           current OS user's Shell
```

There are three independent access gates on every tier:

1. Network/ACL policy: which authenticated peers may reach the Node service (Tailscale ACL on Tier 1; delay-machine tunnel identity/allowlist on Tiers 2–3).
2. OutboundAll bridge authorization: which authenticated peer identity is permitted by the application policy.
3. OpenSSH public-key authentication: which Controller manager key may authenticate as the OS user.

None of these gates substitutes for the others. Tier 1 uses an OutboundAll TCP bridge into loopback `sshd`; Tier 3 uses a delay-machine application relay which reaches the Node over the tailnet and then dials the same loopback SSH endpoint. The delay machine is a configured role, not a hardcoded host: the current deployment uses the Linux machine called `102`, but the code must accept any host that can run the delay service.

---

## 2. Constraints and non-goals

### 2.1 Hard constraints

- Must run as a standard Windows user; no UAC elevation.
- No Windows service, driver, Wintun/TUN device, system network interface, system route, system DNS change, or firewall rule is required by the Node runtime.
- No public-IP or LAN-facing SSH listener. The only SSH daemon socket is literal loopback.
- The Tailscale Tier 1 listeners (TCP SSH bridge and optional configured UDP
  forwards) must be provided by `tsnet` userspace networking and must not appear
  as host OS TCP/UDP listeners. The optional native Peer Relay server remains
  the sole opt-in host UDP listener, as documented below.
- Tier 3 relay listeners exist only on the configured delay machine; Node-side SSH remains loopback-only and standard-user-only. No SSH reverse listener is created.
- Node may make outbound control/data-plane connections to Headscale / DERP / peers / the configured delay machine.
- Path selection is distributed: the Node agent probes all tiers and reports signed/authenticated health facts; the delay machine holds the path registry and selects the active tier. The Node must never infer tier selection from a local timer alone, and the delay machine must never claim a tier that the Node did not report as ready.
- Any selected tier must have a passing PQ assertion and downgrade-negative test. A tier without a PQ assertion is ineligible for selection even if connectivity succeeds.
- A normal Controller can use the official Tailscale client and stock OpenSSH; do not require a custom Controller network stack in phase 1.
- Do not run project operations on the Controller machine when the task is intended for a remote Node. The Controller only opens SSH and executes the requested remote commands.
- Only remote Shell/PTY/exec is in the v2 MVP. Do not silently reintroduce SFTP, arbitrary TCP forwarding, SOCKS, agent forwarding, or X11.
- Optional UDP forwarding (§4.7) is explicitly configured and loopback-target-only; it is not a general-purpose IP forwarder or transparent proxy.

### 2.2 Explicit non-goals

- Keep v1 reverse SSH on `main` as legacy; v2 deliberately does not reintroduce it. Tier 2 is a permanent gap and Tiers 1/3 share the same authorization/PQ model.
- Do not implement a new SSH server or SSH wire protocol.
- Do not use Tailscale `ListenSSH`; the Windows build tag / runtime support restriction from the v1.106.3 PoC makes it unusable for the Windows Node target.
- Do not fork Tailscale or implement a private WireGuard/Noise/ML-KEM handshake.
- Do not add HACL*, EverCrypt, libcrux, or a hand-written cryptographic implementation merely to claim that OutboundAll uses formally verified crypto. The chosen network/SSH stacks own those cryptographic operations.
- Do not claim complete post-quantum authentication: the current Tailscale signature and OpenSSH public-key authentication paths remain classical.
- Do not claim that the complete product is formally verified. Only name the exact protocol models, primitive implementations, and application state-machine properties that have actually been checked.

---

## 3. Why retain OpenSSH

The existing `main` branch already contains a working rootless OpenSSH lifecycle and an external OpenSSH Controller path. The `SSH_BACKEND_MATRIX.md` reports real tests of Linux Debian 13 rootless `sshd` and Windows Win32-OpenSSH, including Shell, PTY, exec, and key-only authentication.

`tsnet` Windows PoC established that the Node can create tailnet-only TCP and
UDP listeners without TUN or UAC. `tsnet.Server.Listen` returns a standard
`net.Listener` and `tsnet.Server.ListenPacket` returns a standard
`net.PacketConn`, so the smallest migration is a byte-transparent L4 bridge into
the existing loopback SSH daemon, plus an optional application-layer UDP
datagram forwarder into explicitly configured loopback UDP services.

Do not turn this into a custom RPC Shell merely because `ListenSSH` is not available on Windows. `ListenSSH` is a separate Tailscale-provided SSH implementation; it is not a requirement for using ordinary TCP listeners or for running OpenSSH over the tailnet.

---

## 4. Runtime architecture

### 4.1 Node lifecycle

One OutboundAll Node process supervises:

1. The existing portable OpenSSH files and per-user SSH configuration.
2. The existing loopback-only `sshd` child process.
3. The embedded `tsnet.Server` instance and its state directory (Tier 1).
4. The Tier 1 tailnet listener and bridge workers.
5. The Tier 3 delay-machine application-relay client registration (reachable via tailnet).
7. The tier probe agent, local tier state, and the signed/authenticated reports sent to the delay machine.
8. The application authorization registry and active-session registry.
9. For the control channel and Tier 3 SSH legs, acquisition and validation of the portable OpenSSH client: the v2 runtime must not trust a PATH `ssh.exe`; it must use the pinned, SHA-256-verified, PQ-capable package obtained by `internal/openssh`, with `ssh -Q kex` / `ssh -V` preflight before any tunnel or relay connection.

Use the existing single-instance lock, supervisor state machine, restart/backoff behavior, logging, error model, process cleanup, Windows Job Object handling (where present), user-level autostart, data-directory handling, and file ACL hardening. Adapt these rather than creating duplicate lifecycle frameworks.

`tsnet` state is per-device identity material. Store it in a protected per-user data directory, e.g. `%LOCALAPPDATA%\OutboundAll\v2\tsnet-state`. Never copy it to another Node, commit it, include it in diagnostics, or treat it as a portable config file.

### 4.5 Transport path-selection control plane

Define a small `Transport` abstraction with lifecycle (`Probe`, `Start`, `Status`, `Close`) and a `PathSelection` state machine. It must not change the Shell protocol: every tier ultimately delivers a TCP byte stream to the same loopback `sshd` admission path.

- **Path report (Node → delay machine):** for each tier, report `{tier, pq_assertion, reachability, latency, last_success, version_facts, error_category}`. `pq_assertion` is a structured verdict (`PASS`, `FAIL`, `UNVERIFIED`) plus the evidence reference; it is never a free-form “connected” string. Reports are authenticated with the Node enrollment identity and include a monotonic sequence number.
- **Path decision (delay machine → Node):** the delay machine validates reports, refuses stale/forged data, selects the highest-priority tier whose `pq_assertion=PASS` and reachability is healthy, and returns `{selected_tier, decision_id, expires_at, reason}`. Only the delay machine selects the active tier; the Node applies the decision and re-probes continuously.
- **Fail-closed switch:** if the selected tier loses PQ or reachability, the delay machine reselects the next eligible tier. If no tier is eligible, the service is marked `NO_TRANSPORT` and no new Shell session is admitted. The delay machine never falls back to a classical-only transport to “keep connectivity”.
- **Tier 2 semantics (retired):** no reverse-forward process is started. Reports/decisions containing Tier 2 are rejected by the current Validator as a retired tier.
- **Tier 3 semantics: the delay machine terminates each leg and relays the SSH byte stream. It is explicitly labelled as a middlebox; audit records must say which leg(s) were terminated on the delay machine. Tier 3 is eligible only when every terminated leg has a passing PQ KEX assertion.
- **Delay machine identity:** the delay role is configured, not hardcoded. The current deployment may use Linux `102`; replacing it with another host is a config/credential change, not a code change.

### 4.6 Tier 1 listener and bridge

The Node creates a listener similar to:

```go
ln, err := tsServer.Listen("tcp", ":2222") // example only; use config
```

The exact port belongs to the v2 config. It is a tailnet listener, not a host OS listener.

For each accepted Tier 1 connection:

1. Apply an early connection cap and lifecycle cancellation check.
2. Obtain the remote peer address from the accepted `net.Conn`.
3. Resolve the address to a Tailscale peer identity using the `tsnet` / `LocalClient.WhoIs` API supported by the pinned dependency.
4. Fail closed if WhoIs fails, returns incomplete identity data, the peer is not in the expected tailnet, or the application allowlist denies it.
5. Record the authenticated peer identity and a new OutboundAll session ID.
6. Only after authorization, dial `127.0.0.1:<sshd-port>`.
7. Copy bytes bidirectionally until EOF, cancellation, deadline, or error.
8. Correctly propagate TCP half-close where supported; do not cause a one-way EOF to truncate valid SSH output.
9. Close both ends and remove the active session entry on every exit path.

Do not dial the local `sshd` before peer authorization. A failed identity check must never degrade into an unauthenticated localhost connection.

### 4.7 Optional UDP forwarding (separate feature from the TCP/SSH bridge)

The TCP/SSH bridge described in §4.6 remains the sole Shell path and is
unchanged. In addition, the Node supports **opt-in, explicitly configured UDP
datagram forwarding** from authorized tailnet peers to literal-loopback local
UDP services. It is disabled by default: with no `node.udp_forwards` mappings,
no UDP listener is created.

`Provider.ListenPacket(network, addr)` uses the pinned `tsnet.Server.ListenPacket`
API (`udp`, `udp4`, `udp6` on `tailscale.com v1.106.3`) on the **same**
`tsnet.Server` — no second Tailscale identity. The address must be one of the
Node's own tailnet IPs obtained from `Provider.Status()`; wildcards and host
interface addresses are rejected. Each configured mapping gets its own tailnet
listener bound to an explicit tailnet IP and configured port.

```text
Authorized tailnet peer (UDP datagram to Node tailnet IP : listen_port)
  -> Tailscale userspace mesh (direct / DERP)
  -> tsnet PacketConn (tailnet-only; no host socket, no TUN)
  -> OutboundAll UDP forwarder
     - WhoIs on PacketConn.ReadFrom() remote address (never payload data)
     - application authorization (v3 user/device policy)
     - path admission gate (when configured)
     - global + per-peer concurrency limits
     - atomic revocation re-check
  -> loopback UDP socket -> 127.0.0.1:<target_port>
  -> reply returns to the originating tailnet peer
```

Every new UDP flow `(forward_id, remote_peer_address)` passes the same gates as
a TCP bridge connection in the same order: fail-closed WhoIs resolution,
application authorization, path admission, global and per-peer limits, and an
atomic revocation re-check before the flow is registered. There is no identity
or authorization cache, so revocation takes effect immediately. `MarkRevoked`,
`RevokePeer`, `RevokeAll`, `Bridge.Close`, and `Runtime.Stop` all tear down UDP
flows with the same completion semantics as TCP sessions.

Bounds and datagram semantics: bounded active and pending flows (using the
existing bridge `max_connections` and `per_peer_limit`), idle expiry (using
`max_idle_seconds`), bounded buffers, no stream concatenation/splitting,
zero-length datagrams preserved as valid datagrams, and explicit truncation
handling. There is no arbitrary remote-target proxy or open UDP relay.

**Source-identity boundary:** the local UDP service sees OutboundAll as its
source address, not the original remote peer. This is application-layer UDP
forwarding, **not** source-address-preserving packet routing. Only TCP and UDP
application forwarding are provided; this feature does not provide arbitrary IP
protocol forwarding, ICMP, transparent process interception, or system-wide VPN
functionality.

### 4.3 Critical source-identity boundary

The SSH daemon sees the bridge as `127.0.0.1`, not the original tailnet peer. Therefore:

- `authorized_keys` `from=` restrictions cannot identify the original Controller address.
- `sshd` logs are not the authoritative record of the original Tailscale peer.
- Peer allowlisting and source attribution must happen in the bridge before dialing `sshd`.
- Audit records must include the bridge-verified Tailscale stable identity / node key reference, not merely the loopback address.
- The SSH public key remains a separate authentication factor. Do not remove it because `WhoIs` succeeded.

The bridge is a security boundary and must be small, auditable, and covered by unit, race, fuzz, and lifecycle tests. It must not parse or rewrite SSH packets.

### 4.4 Controller and selected tier

Initial Controller behavior:

- Resolve the Node through the transport selected by the delay machine:
  - Tier 1: Tailscale MagicDNS name or tailnet IP, then the Node's tailnet TCP port.
  - Tier 3: delay-machine relay endpoint; the Controller terminates SSH at the delay machine, and the delay machine reaches the Node over the tailnet. The middlebox label is mandatory.
- Invoke the existing system OpenSSH client through `exec.Command` with the approved PQ KEX allowlist.
- Preserve existing `shell`, `exec`, PTY, and machine alias behavior.
- Use a dedicated OutboundAll `known_hosts` file and strict host-key pinning.
- Do not use `StrictHostKeyChecking=accept-new` as the production enrollment/trust model.
- Report the selected tier in `controller status`; when Tier 3 is active, label the delay machine as an application relay (middlebox).

A future optional Controller-side `tsnet` mode may expose a local loopback proxy so the Controller does not need the official Tailscale client for Tier 1. That is a distinct follow-up and must not block v2 transport migration.

---

## 5. Post-quantum security requirements (P0, not optional decoration)

### 5.1 Data-plane hybrid handshake

Tailscale v1.106 introduced a hybrid WireGuard handshake for device-to-device traffic. When **both endpoints** run Tailscale v1.106 or newer, the handshake combines the existing WireGuard/X25519 operations with an ephemeral ML-KEM-768 key agreement. If either endpoint is older, the connection falls back to the standard non-PQ WireGuard handshake.

The Node PoC used `tailscale.com v1.106.3`, which is above this client-version floor. The Controller's official Tailscale client must also be v1.106 or newer. The two endpoint versions—not the DERP version—determine whether the device-to-device hybrid handshake is available.

**Critical Headscale compatibility correction:** the earlier PoC used Headscale v0.29.7. Headscale v0.29.8 (released 2026-11-26) fixes per-peer capability-version reporting; Tailscale v1.106 relies on per-peer capability versions to select features such as hybrid WireGuard handshakes. The v2 deployment baseline must upgrade Headscale to **v0.29.8 or later** before accepting a PQ data-plane claim. The previous v0.29.7 echo/DERP test established connectivity, not that the hybrid handshake was negotiated.

Required v2 policy:

- Pin the `tailscale.com` dependency to a reviewed v1.106-or-later release. Initially reproduce with the PoC's v1.106.3, then take a patched compatible release after a source/security audit.
- Require the official Controller Tailscale client to be v1.106 or later.
- Require Headscale v0.29.8 or later.
- Keep the Node and Controller as the only devices permitted to reach this service port, unless each additional permitted peer meets the same version requirement.
- Treat any peer version below the floor as a deployment failure, not as a harmless compatibility mode.
- Do not state “PQC enabled” from version numbers alone. Observe and retain a per-peer successful hybrid-handshake signal on both ends.
- In a test environment, deliberately connect a pre-v1.106 peer and prove that the downgrade/fallback is detected and rejected by the deployment policy.

Tailscale exposes implementation metrics including `wireguard_handshake_hybrid_initiator_completed` and `wireguard_handshake_hybrid_responder_completed` in its current source. Use the actual observability surface available in the pinned `tsnet` build (local metrics/debug API or daemon log); inspect the pinned source rather than inventing a public method. At minimum, the integration test must capture evidence that the hybrid initiator and responder handshake completed for the tested peer pair. A generic “connection established” log, `PeerStatus.Relay`, `CurAddr`, `PeerStatus.Addrs`, or successful ping/TCP echo is not PQ evidence.

### 5.2 OpenSSH hybrid KEX as an independent application-layer layer

The Shell data stream is protected by SSH on **every tier**. OpenSSH added `mlkem768x25519-sha256` in 9.9 and made it the default in 10.0. OpenSSH 10.1 warns when a non-PQ KEX is selected. The project must make this explicit instead of depending on defaults.

For the OutboundAll-managed SSH client and server, configure only PQ-capable KEX algorithms, for example:

```text
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512
```

This policy deliberately excludes classical-only KEX fallbacks. It applies to:

- Tier 1 Controller→Node Shell SSH over the tailnet.
- Tier 3 the Controller↔delay SSH leg and the delay↔Node leg (the latter travels over the tailnet); each leg must show an approved PQ KEX.

Validate that the actual installed `ssh.exe` and managed `sshd.exe` both list the required algorithms. If either side lacks a mutually supported PQ algorithm, fail closed with a clear `PQCUnsupported` diagnostic; do not retry with X25519-only or a legacy KEX.

Minimum capability: OpenSSH 9.9 for ML-KEM KEX support; recommended baseline is a current supported 10.x build. The existing Windows preview package is not an acceptable production default if a supported stable Win32-OpenSSH package with the same required algorithm is available. Update the existing fixed-version + SHA-256 package manifest only from a real upstream release asset; never invent a hash. Controller preflight must inspect the actual `ssh.exe` selected by PATH/config and report its version and KEX support. For Node and delay machines, OutboundAll must use its own pinned portable OpenSSH package; it must not rely on the host PATH `ssh.exe`, because the Windows system OpenSSH 9.5p2 has no PQ KEX.

Integration test requirements:

- Capture `ssh -vvv` output and assert the negotiated algorithm is `mlkem768x25519-sha256` (or the other explicitly allowed PQ hybrid algorithm).
- Verify the SSH server's effective configuration, not just the source template (`sshd -T` on the generated config).
- Verify Controller effective config (`ssh -G` for the actual alias/target).
- Add a negative test with a client/server that has no shared PQ KEX and verify connection failure without classical fallback.

The SSH KEX is an independent second confidentiality layer. It remains useful even when the outer tailnet hybrid handshake is enabled.

### 5.3 What is and is not post-quantum today

| Layer / property | v2 target | Status and limit |
|---|---|---|
| Tier 1 Node ↔ Controller tailnet data traffic | Tailscale v1.106+ hybrid WireGuard handshake: X25519 + ephemeral ML-KEM-768 | PQ confidentiality against HNDL only when both peers support and actually negotiate hybrid mode. Direct and DERP paths are both eligible; DERP is a packet relay, not the crypto endpoint. |
| Tier 3 delay-machine application relay | Approved PQ KEX on every terminated SSH leg | Delay machine is a real middlebox; audit/status must label it. No end-to-end SSH through the delay machine; PQ is per-leg only. |
| SSH Shell session key exchange (all tiers) | OpenSSH PQ hybrid KEX; no classical fallback in OutboundAll config | PQ confidentiality for Shell stream, subject to actual negotiated KEX. |
| Headscale coordination/control plane | Current Tailscale docs describe Noise-based classical X25519 | Not PQ as of this design date. It carries coordination/identity metadata; do not claim all control-plane state is HNDL-safe. |
| Tailscale signatures / Tailnet Lock | Ed25519 | Not PQ signatures yet. |
| SSH host-key signature | Existing Ed25519 host key, pinned out of band at enrollment | Classical authentication. PQ KEX does not make signatures PQ. |
| SSH manager/user key authentication | Existing Ed25519 key | Classical authentication. It does not create the same HNDL confidentiality exposure, but a future cryptographically relevant quantum computer could forge classical signatures and impersonate a party in new sessions. |
| Symmetric session ciphers | Existing reviewed AEAD from Tailscale/OpenSSH | Symmetric cryptography is not the main Shor-vulnerable layer; use library defaults and supported strong key sizes. |
| DERP | Encrypted WireGuard packets are relayed between endpoints | DERP is a transport relay, not the WireGuard cryptographic endpoint. PQ property comes from both client endpoints and negotiated handshake, not from merely running a new DERP binary. |

This is a **PQ confidentiality** plan, not a claim of complete PQ authentication. Do not invent a PQ SSH signature algorithm or put an experimental signature library into the production authentication path. Track a future migration to standardized PQ signatures (e.g. ML-DSA / SLH-DSA) when the complete SSH, host-key, user-auth, and device-enrollment ecosystem supports them.

### 5.4 TLS and Go build metadata

Go's `crypto/tls` supports X25519MLKEM768 by default from Go 1.24 (and additional hybrid groups from Go 1.26), unless explicitly disabled or `CurvePreferences` is restricted. This is relevant to TLS connections such as DERP HTTPS or management endpoints; it does **not** upgrade Tailscale's Noise-based coordination/control plane or replace the device-to-device hybrid WireGuard handshake.

A 2026 Tailscale packaging issue demonstrated that a `DefaultGODEBUG=tlsmlkem=0` build setting can silently disable Go TLS ML-KEM; the Tailscale maintainers closed it after removing the accidental build setting and adding a regression test. For OutboundAll's own Go binary and any self-built DERP binary:

- Inspect `go version -m <binary>` and the embedded build info.
- Reject an unexpected `DefaultGODEBUG=tlsmlkem=0` (and inspect explicit `CurvePreferences` / GODEBUG overrides).
- Do not assume that because the build uses Go 1.27, every TLS connection necessarily negotiated a hybrid group.
- Record this as a TLS transport check, separate from the WireGuard hybrid-handshake evidence.

---

## 6. Formal verification and high-assurance component plan

The product will consume existing cryptographic implementations and models. It will not write its own crypto. The security record must distinguish a proved protocol model, a verified primitive implementation, a verified implementation fragment, a model-checked application state machine, and ordinary testing.

### 6.1 What we can legitimately reuse

**WireGuard protocol verification (Tamarin and computational analyses).** The WireGuard project publishes a Tamarin symbolic model and proof of properties including key agreement/authenticity, key secrecy, forward secrecy, session uniqueness, and identity hiding. It also lists computational analyses, including an ACCE-like CryptoVerif proof of transport-message secrecy, forward secrecy, mutual authentication, and replay resistance. These are valuable independent protocol analyses.

Limit: these proofs concern the modeled WireGuard protocol/variants. They are not automatically proofs of Tailscale's v1.106 hybrid-handshake extension, its Go implementation, Headscale, DERP, the Windows runtime, or OutboundAll's bridge. The v1.106 hybrid extension requires its own review/model evidence before claiming that extension is formally verified.

**Go WireGuard implementation verification research.** Published work on sound verification of security protocols describes translating a Tamarin model into I/O specifications and mechanically verifying a substantial part of the official Go WireGuard key-exchange implementation. This is evidence that implementation-level verification is possible and relevant to the Go ecosystem; it is not blanket proof of every Tailscale fork/version or the new hybrid extension. Record the exact paper and code/revision before making any claim about coverage.

**HACL* / EverCrypt.** HACL* is written in F*, with verified C output for specific cryptographic primitives; EverCrypt combines HACL* and Vale-verified assembly behind provider APIs. Its documentation lists production deployments, including parts of the Linux kernel and WireGuard-related systems, while also describing it as an actively developed research project. It is a real formally verified crypto component—not a label that automatically attaches to every WireGuard implementation.

Limit: OutboundAll v2 uses `tsnet` / `wireguard-go` and OpenSSH. It does not currently link to HACL* / EverCrypt. Do not claim it does. Replacing Tailscale's Go crypto primitives with C FFI would be a separate crypto-engine project with substantial integration, ABI, side-channel, portability, and regression risk. It is not justified for this bridge-only application.

**libcrux.** This Rust high-assurance library combines verified HACL*-generated code with Rust code verified using hax for specified properties. At the date of this plan, its crates are still pre-1.0 / pre-release. It is worth tracking, especially for ML-KEM or future Rust cryptographic components, but is not an approved production dependency for this MVP and is not a drop-in replacement for OpenSSH or Tailscale's internal crypto implementation.

### 6.2 What v2 must formally model

Use **TLA+ / TLC** for OutboundAll's distributed lifecycle and authorization state machine. This is the right abstraction for the application-level state and revocation races; it is not a cryptographic proof.

Create a small model covering at least:

- `NodeStopped`, `Starting`, `TailnetReady`, `ListenerReady`, `Draining`, `Stopping`, `Failed` lifecycle states.
- `UnknownPeer`, `WhoIsPending`, `AuthorizedPeer`, `DeniedPeer` connection authorization states.
- `Tier1Probe`, `Tier3Probe`, `PathReport`, `PathDecision`, and `Switching` path-selection states.
- Session creation only after successful identity resolution, allowlist authorization, and a currently valid delay-machine path decision whose selected tier has `pq_assertion=PASS`.
- A delay-machine decision is valid only within its `expires_at` and from the configured delay identity; stale or forged decisions fail closed.
- Revocation preventing new sessions and closing every tracked active session according to the documented policy.
- No connection reaches the local SSHD before authorization.
- A WhoIs error, unknown identity, stale policy, tier PQ failure, stale path decision, or shutdown event fails closed.
- Every accepted connection is eventually either rejected/closed or represented in the active-session registry (within the model's fairness assumptions).
- Listener shutdown and process restart do not leave orphaned sessions or child processes.

Required invariants (names are illustrative; give the model stable identifiers):

1. `NoUnauthenticatedLocalDial`: local SSHD dial implies the peer was authenticated and authorized for that session.
2. `NoNewSessionAfterRevocation`: after a peer's revocation linearization point, no new session for that peer can be admitted.
3. `RevocationClosesTrackedSessions`: once revoke completes, no tracked session for that peer remains active.
4. `NoListenerOutsideTailnet`: the architecture exposes no public/LAN SSHD socket; verify this one primarily through runtime tests because TLA+ cannot inspect the OS socket table.
5. `NoCredentialConfusion`: Tailscale node identity, SSH host key, Controller manager key, Headscale enrollment key, and OutboundAll app identity are distinct objects with no cross-use.
6. `ShutdownIsTerminal`: after Node shutdown begins, no new bridge session can become active.
7. `NoSessionWithoutValidPath`: no session is active unless the delay machine issued a currently valid decision for a tier with a passing PQ assertion.
8. `NoClassicalFallback`: no tier with `pq_assertion != PASS` can be selected, regardless of reachability.
9. `NoStaleDecision`: an expired or forged delay-machine path decision cannot authorize a new session.

Run TLC in CI with bounded but meaningful state spaces. Keep the model, TLC configuration, checked properties, and CI log in the repository. The report must say exactly which invariants were checked and with what bounds.

### 6.3 Formal methods that are deliberately not in the MVP

- Do not build a new cryptographic handshake; therefore do not create an unnecessary bespoke Tamarin protocol just to say Tamarin is used.
- Do not claim a TLA+ model proves the Go implementation. A refinement proof connecting the implementation to the model has not been established. Combine model checking with tests and code review.
- Do not claim Rust's type system, Go's memory safety, `go vet`, fuzzing, CodeQL, or static analysis is formal verification. They are valuable complementary checks.
- Do not add miTLS as the TLS stack. It is not the production TLS implementation used by this architecture and would not replace `tsnet` or OpenSSH.

---

## 7. Identities, keys, and credential separation

Keep the following identities separate. They must have separate types, storage, rotation, revocation, and audit semantics.

| Identity / secret | Purpose | Storage / rule |
|---|---|---|
| Tailscale node identity + `tsnet` state | Node membership and tailnet transport identity | Per-Node protected state directory; never clone/share/export. |
| SSH host private key | Identifies the SSH server to Controller | Node-only private key; Controller pins fingerprint during authenticated enrollment. |
| Controller manager SSH key | Authenticates the operator/client to SSHD | Controller-only private key; public key installed on intended Node. |
| Headscale PreAuthKey | One-time or short-lived node enrollment | In-memory during enrollment where possible; never log, commit, or keep in normal config. |
| OutboundAll application identity/credential | Maps a tailnet device to an application-managed Node/Controller record | Separate from Tailscale and SSH keys; protect and rotate independently. |
| OutboundAll session ID / grant | Tracks an admitted Shell session and revocation | Ephemeral, auditable, never a substitute for peer authentication. |

A Tailscale identity is not permission to run a Shell. An SSH key is not permission to bypass bridge peer authorization. A Headscale PreAuthKey is not a runtime session credential.

### 7.1 Enrollment

For the first working v2 milestone, use a manually created short-lived Headscale PreAuthKey with the narrowest suitable tag/ACL. Do not prematurely build a full Headscale API controller before the data path and authorization invariants work.

Enrollment sequence:

1. User initiates Node enrollment locally.
2. Node receives a short-lived enrollment credential through an explicit secure input path.
3. `tsnet` joins the intended Headscale control server and writes its state under the protected v2 state directory.
4. OutboundAll verifies the node's resolved tailnet identity against the expected tailnet/tag policy.
5. SSH host-key fingerprint is displayed out of band and pinned in the Controller registry.
6. Manager public key is provisioned separately.
7. Enrollment credential is discarded and never written to logs or a persistent application config.
8. The application registry records the Node identity, SSH fingerprint, supported software versions, and status.

Automating Headscale API integration is a later phase. Headscale's registry and OutboundAll's application registry have distinct responsibilities; do not pretend Headscale replaces the application registry.

### 7.2 Revocation

Implement two separate operations:

- **Application/session revoke:** deny future bridge sessions for a peer and actively close every bridge TCP connection already associated with it. This is the revocation path whose latency OutboundAll can control and test.
- **Tailnet/device revoke:** expire/remove the corresponding device in Headscale and ensure it can no longer establish new tailnet connectivity. This is a control-plane operation and may not synchronously terminate every already-established TCP stream; the bridge session registry must still close active Shell sessions.

The target “revoke completes in under 1 second” is a test objective, not a guarantee. Measure it under active PTY/exec load, publish p50/p95/max, and define a fail condition. If the process cannot prove that a connection was closed, report revocation as incomplete rather than successful.

---

## 8. SSHD policy

Retain the existing rootless SSHD configuration and hardening. The generated config must continue to use literal loopback binding and key-only authentication. Example policy points (adapt to actual OpenSSH platform semantics):

```text
ListenAddress 127.0.0.1
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
PermitRootLogin no
AllowTcpForwarding no
AllowAgentForwarding no
X11Forwarding no
PermitTunnel no
GatewayPorts no
```

Preserve PTY support and the existing Shell/exec behavior. Do not disable PTY to simplify testing. Disable unused SFTP/subsystems and other channels only after auditing current product behavior and tests; the v2 MVP is Shell/PTY/exec.

Set the SSH `KexAlgorithms` policy described in §5.2. Keep host-key trust strict, retain host-key persistence across Node restarts, and avoid silently generating a new host identity on every launch.

---

## 9. Configuration and registry migration

Keep `config_version=1` for the old reverse-SSH topology. Introduce `config_version=2` for the tailnet/bridge topology; do not reinterpret v1 fields in place.

Illustrative v2 shape (not a final schema; reconcile against repository conventions):

```yaml
version: 2
node:
  enabled: true
  tailnet:
    control_url: "https://headscale.example.invalid"
    state_dir: "<platform-data-dir>/v2/tsnet-state"
    listen_address: ":2222"
  sshd:
    listen_address: "127.0.0.1:19022"
    host_key_file: "<platform-data-dir>/ssh/ssh_host_ed25519_key"
    authorized_keys_file: "<platform-data-dir>/ssh/authorized_keys"
  bridge:
    max_connections: 16
    whois_timeout: "3s"
    require_authorized_peer: true
  udp_forwards:
    - listen_port: 9000
      target: "127.0.0.1:9001"
      family: "ipv4"   # optional; ipv4 (default) or ipv6
  security:
    require_tailnet_client_version: "1.106.0"
    require_pq_wireguard_handshake: true
    require_pq_ssh_kex: true
    allowed_ssh_kex:
      - "mlkem768x25519-sha256"
      - "sntrup761x25519-sha512"
```

Rules:

- Treat the above as a design sketch. Use the repository's actual schema style and strict validation.
- Enforce literal loopback for the SSHD local endpoint.
- Reject wildcard, LAN, public, or non-loopback SSHD addresses.
- The tailnet listener is configured separately and is created only through `tsnet`.
- `node.udp_forwards` is optional and empty by default; each entry requires a
  real `listen_port` (1..65535) and a literal `127.0.0.1:<port>` target, an
  optional `family` of `ipv4` (default) or `ipv6`, and unique
  `(listen_port, family)` pairs. Duplicate or malformed mappings are rejected.
- Validate version floors, port ranges, state directory permissions, and incompatible topology settings.
- Migrate by writing a new v2 config atomically and preserving a backup. Never destroy v1 state during v2 setup.
- Do not copy v1 reverse tunnel secrets into v2.

Controller machine records should replace relay/ProxyJump anchors with a direct tailnet target:

- Stable machine ID / display name.
- Tailnet DNS name or tailnet address.
- Tailnet SSH port.
- OS SSH username.
- Pinned SSH host-key fingerprint.
- Expected Tailscale peer identity / stable node reference.
- Required minimum Tailscale and OpenSSH versions.
- Optional notes / shell metadata.

Preserve user-facing aliases and `shell` / `exec` command semantics wherever possible.

---

## 10. Reuse / replace matrix

| Existing `main` component | v2 treatment | Rationale |
|---|---|---|
| `internal/cli` | Adapt | Keep CLI shape; add v2 lifecycle/enrollment/status and version diagnostics. |
| `internal/config` | Extend with v2 schema | Do not reinterpret v1 config. |
| `internal/identity` | Reuse for host/device facts; add typed network identity separately | Hardware facts are not Tailscale identity. |
| `internal/crypto` | Audit; do not add custom crypto | Let Tailscale and OpenSSH own the cryptographic protocol. |
| `internal/openssh` | Reuse and update package pin/hash | Continue managed portable OpenSSH deployment; add PQ KEX capability tests. |
| `internal/supervisor` | Adapt | Manage `sshd`, `tsnet`, bridge, lifecycle, connection cleanup. |
| `internal/platform` | Reuse | Data directories, file ACLs, process/platform utilities. |
| `internal/logging` | Reuse / extend | Redact credentials and add peer/session identifiers plus PQ evidence. |
| `internal/lockfile` | Reuse | Keep single-instance behavior. |
| `internal/autostart` | Reuse | User-level startup only. |
| `internal/controller` | Adapt | Keep external SSH executable; replace relay/ProxyJump anchors with direct tailnet endpoints. |
| `internal/relay` | Retire SSH byte-relay responsibilities | Headscale + DERP provide the network/control infrastructure; no OutboundAll SSH reverse tunnel relay. |
| forced-command tunnel helper / tunnel `authorized_keys` entries | Retire | No longer needed for `ssh -N -R` node tunnels. |
| port allocator / relay port pairs | Retire | No reverse-tunnel port allocation. |
| `ssh -N -R` runner | Retire | Replaced by `tsnet` listener + local bridge. |
| `machines.json` | Migrate | Keep aliases, replace Relay/ProxyJump with tailnet endpoint and SSH fingerprint. |

Do not delete v1 files while v1 maintenance is still required. Prefer separating v1 and v2 code paths until v2 passes the acceptance matrix.

---

## 11. Security boundaries and threat model

Protect against:

- Untrusted public/LAN clients trying to reach SSHD.
- An unauthorized tailnet peer trying to open a Shell.
- A compromised or revoked peer reusing an established bridge connection.
- Identity confusion between tailnet node identity, SSH host identity, Controller key, and enrollment secret.
- HNDL capture of SSH or tailnet data traffic.
- Downgrade to classical-only KEX due to old binaries or permissive configuration.
- Malformed or adversarial TCP/UDP streams causing goroutine, socket, or flow exhaustion.
- Unauthorized tailnet peers reaching a configured loopback UDP service.
- Shutdown/restart races that leave orphaned SSH sessions.
- Leakage of `tsnet` state, Headscale PreAuthKeys, SSH private keys, or environment secrets through logs/config/backups.

Out of scope / external dependencies:

- Compromise of the Node's current OS user account or kernel.
- Compromise of the Controller endpoint or its private key.
- Bugs in Go, OpenSSH, Tailscale, Headscale, DERP, Windows, or the underlying cryptographic implementations beyond the chosen mitigations.
- Complete post-quantum signatures/authentication before supported PQ signature algorithms are integrated end-to-end.
- PQ security of the Headscale coordination plane as it exists on the date of this design.

Audit log records should include timestamp, Node ID, tailnet peer stable identity, application policy result, SSH username, SSH host-key fingerprint ID, session ID, outcome, close reason, software versions, and the recorded hybrid-KEX evidence where available. Never log secrets, private keys, auth keys, passwords, or full environment blocks.

---

## 12. Migration strategy

1. Keep `main` as v1 maintenance. Do not rewrite `main` in place.
2. Fetch remote state and inspect all local changes before creating the v2 branch.
3. Create `v2` from current `main` HEAD only if it does not already exist. If an existing v2 branch exists, inspect it; do not overwrite it.
4. Build the tsnet/bridge provider behind a v2 config version and isolated test data directory.
5. Keep v1 Node and Controller functionality unchanged while v2 is being built.
6. Upgrade the test Headscale server to v0.29.8+ before validating v1.106 hybrid peer capability negotiation.
7. Validate no-UAC/no-TUN/tailnet-only listening again on Windows after the real v2 lifecycle is integrated (the previous PoC is not a substitute for product tests).
8. Pass the security and PQ acceptance gates in the companion execution plan.
9. Only then prepare explicit migration tooling and a release note explaining how users move from v1 reverse relay to v2 tailnet direct access.

---

## 13. Go / no-go criteria

**GO** only when all are true:

- Windows standard-user Node starts without UAC.
- No new TUN/Wintun, driver, host network interface, system route, DNS, service, firewall rule, or system-level autorun is created.
- SSHD listens only on `127.0.0.1:<port>`.
- Tailnet listener is reachable only from an authorized tailnet peer; it does not appear as a host OS listener.
- Bridge checks `WhoIs` and application policy before dialing SSHD or creating a UDP flow.
- SSH Shell / PTY / exec work through the bridge using existing OpenSSH.
- Both Tailscale endpoints meet the v1.106 floor, Headscale is v0.29.8+, and hybrid WireGuard handshake evidence is captured for both sides.
- SSH client and server negotiate an allowed PQ KEX; classical-only fallback is rejected.
- TLA+ state model checks the documented invariants and CI preserves logs.
- Connection cleanup, active-session revoke, and restart tests pass.
- The final report distinguishes proven/model-checked properties from tested-but-unproven behavior.

**NO-GO** if any PQ requirement silently downgrades, if the bridge ever dials SSHD before authorization, if a host-visible non-loopback listener appears, if a credential is shared across identity domains, or if the test report cannot show what was actually negotiated.

---

## 14. Upstream references

All statements below were checked on 2026-12-04. Re-check before release because protocol and platform support can change.

- Tailscale, *Post-quantum key exchange in Tailscale v1.106* (2026-12-03): https://tailscale.com/blog/pqc-key-exchange
- Tailscale, *Post-quantum cryptography* (validated 2026-12-03): https://tailscale.com/docs/concepts/post-quantum-cryptography
- Headscale v0.29.8 release notes (2026-11-26): https://github.com/juanfont/headscale/releases/tag/v0.29.8
- Headscale changelog: https://github.com/juanfont/headscale/blob/main/CHANGELOG.md
- OpenSSH post-quantum guidance: https://www.openssh.org/pq.html
- OpenSSH release notes (10.6p2 released 2026-11-05): https://www.openssh.org/releasenotes.html
- Tailscale v1.106 source metrics for hybrid handshake completions: https://github.com/tailscale/tailscale/blob/main/wgengine/wgcfg/device.go
- WireGuard formal verification overview: https://www.wireguard.com/formal-verification/
- WireGuard formal verification paper: https://www.wireguard.com/papers/wireguard-formal-verification.pdf
- Sound verification of security protocols / Go WireGuard implementation (IEEE S&P 2023): https://ieeexplore.ieee.org/document/10179325
- HACL* / EverCrypt manual: https://hacl-star.github.io/
- HACL* / EverCrypt overview: https://hacl-star.github.io/HaclValeEverCrypt.html
- libcrux Rust repository and status: https://github.com/celabshq/libcrux
- Go 1.24 release notes (`crypto/tls` hybrid ML-KEM support): https://go.dev/doc/go1.24
- Tailscale issue documenting the accidental `tlsmlkem=0` packaging setting and its closure: https://github.com/tailscale/tailscale/issues/20067
- Win32-OpenSSH release assets: https://github.com/PowerShell/Win32-OpenSSH/releases


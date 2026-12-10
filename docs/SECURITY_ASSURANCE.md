# Security Assurance — OutboundAll v2

> **Current status (2026-12-10):** add the user-level authorization model to
> the assurance picture: TLC PASS(model) with `NoUnauthorizedUserAccess`,
> `NoNewSessionAfterUserRevocation`, `UserRevocationClosesAllUserSessions`,
> `NoDeviceIdentityConfusion` (`formal/TLC-OutboundAllV2.log`); real Windows
> E2E for CA auth, revocation and restart recovery
> ([V2_E2E_PHASE10_WINDOWS.md](V2_E2E_PHASE10_WINDOWS.md)).
> Overall state: [V2_FINAL_ACCEPTANCE.md](V2_FINAL_ACCEPTANCE.md).


**Date:** 2026-12-05 (supersedes the 2026-12-04 text; Stage G model alignment)
**Language rule:** this document distinguishes a proved protocol model, a
verified primitive implementation, a model-checked application state machine,
and ordinary testing. The product is **not** described as "formally verified".

## 1. What v2 actually provides

- Transport: upstream `tailscale.com/tsnet` v1.106.3 (pinned); self-hosted
  Headscale v0.29.8+ and self-hosted DERP for tests.
- Shell: existing rootless OpenSSH `sshd` (loopback-only) and the external
  `ssh.exe` / `ssh` client. v2 adds a byte-transparent TCP bridge with WhoIs
  peer authorization.
- Crypto: OutboundAll v2 writes **no** cryptographic primitives. Tailscale and
  OpenSSH own WireGuard/Noise, ML-KEM, KEX, ciphers and signatures.

## 2. External protocol verification — exact coverage and limits

| Source | Claim that is supported | Claim that is NOT supported |
|---|---|---|
| WireGuard Tamarin model (wireguard.com/formal-verification) | Base WireGuard protocol: key agreement/authenticity, key secrecy, forward secrecy, session uniqueness, identity hiding under the published model. Computational analyses (CryptoVerif / ACCE-like) cover transport-message secrecy, FS, mutual authentication, replay resistance for the analyzed variants. | Does not automatically prove Tailscale v1.106's hybrid X25519+ML-KEM-768 extension, Headscale, DERP, the Windows runtime, or OutboundAll's bridge. |
| Published Go WireGuard verification research (IEEE S&P 2023) | Substantial part of the official Go WireGuard key-exchange implementation was mechanically verified against an I/O spec derived from a Tamarin model. | Does not prove every Tailscale version/fork or the v1.106 hybrid extension unless the exact source revision is mapped to the proof. We have not performed that mapping. |
| HACL* / EverCrypt | Formally verified F*→C / assembly crypto primitives are real and used in some production systems. | OutboundAll v2 does **not** link HACL*/EverCrypt. Do not claim it does. C FFI replacement is out of scope. |
| libcrux | Verified Rust crypto library with hax-based verification; worth tracking. | Pre-1.0 at this date; not added to the production dependency graph. |
| Tailscale v1.106 hybrid handshake review | Vendor states protocol change was reviewed with a cryptographer. | Review is not a machine-checked formal proof. Hybrid handshake evidence must be observed at runtime (metrics/logs) — see acceptance A10. |

## 3. v2 model checking (what we did check)

`formal/OutboundAllV2.tla` + `formal/OutboundAllV2.cfg` model the v2 Node
lifecycle and bridge admission/authorization state machine with TLA+/TLC. The
model was aligned with the Stage A hardening implementation on 2026-12-05:
pending admission leases count against the global cap; WhoIs binds a pending
lease to a StableID and enforces the per-peer cap; `LocalDial` is a real state
transition available only for authorized, non-revoked active sessions;
`RevokePeer` atomically drops bound pending leases and active sessions.

Checked invariants (10):

- `TypeInvariant`
- `NoUnauthenticatedLocalDial`
- `NoNewSessionAfterRevocation`
- `RevocationClosesTrackedSessions`
- `NoPendingBindAfterRevocation`
- `NoCredentialConfusion`
- `ShutdownIsTerminal`
- `NoListenerBypass`
- `GlobalCapRespected`
- `PerPeerCapRespected`

Bounds/assumptions: 2 peers, max 3 connections, per-peer limit 2; revocation
linearization point is the `RevokePeer` action; WhoIs may fail and fail-closed
is modeled. See `formal/README.md`.

**TLC run (2026-12-05, real log)**: `java
-XX:+UseParallelGC -cp tla2tools-1.7.1.jar tlc2.TLC -config OutboundAllV2.cfg
OutboundAllV2.tla` → "Model checking completed. No error has been found."
28450 states generated, 3501 distinct states, depth 19, exit=0.
Log: `formal/TLC-OutboundAllV2.log`. The local host only has Java 8, so
tla2tools v1.7.1 / TLC 2.16 was used; CI downloads tla2tools v1.8.0 and runs
the same model. Do not claim A17 passed without a real TLC log.

## 4. Implementation-boundary tests (not formal proof)

- `internal/bridge/v2`: unknown peer and WhoIs failure reject before local
  dial; unauthorized peer rejected; allowed peer bridges bytes; revoke closes
  sessions; global pending+active cap; per-StableID limit; revoke-between-
  WhoIs-and-register race keeps the dial counter at zero; loopback validator.
- `internal/config/v2` / `internal/configv2`: loopback-only SSHD, tailnet-only
  listener, PQ guards mandatory, non-PQ KEX rejected, config_version=2,
  v1→v2 migration round-trip with no secret leak.
- `internal/identity/v2`: enrollment secret never serialized/formatted;
  session IDs validated; identity domains have distinct Go types; CapVer 152
  hard floor.
- `internal/sshpolicy/v2`: PQ-only KEX list and effective-config checks;
  `PermitRootLogin no`, no SFTP subsystem, no forwarding.
- `internal/controller/v2`: strict argv with `KexAlgorithms=...` (PQ-only),
  `StrictHostKeyChecking=yes`, dedicated `known_hosts-v2`, HostKeyAlias pin;
  known_hosts fingerprint verification; error categories; `ssh -G` effective
  KEX check; real exec E2E when a host sshd can bind (Linux CI).
- `internal/enroll/v2`: application registry authorization and revoke.
- `internal/tailnet/v2`: provider lifecycle and fail-closed status.
- `internal/node/v2`: runtime state machine, `sshd -t`/`-T` gating, rollback,
  idempotent Stop, Windows directory ACL inheritance fix.

These tests, `go vet`, race/fuzz runs, and TLC model checking are **evidence**,
not formal verification.

## 5. Post-quantum claim precision

- PQ **confidentiality** goal: Tailscale v1.106+ hybrid WireGuard data plane
  (both peers must negotiate) + OpenSSH PQ hybrid KEX (no classical fallback).
- **Not PQ**: Tailscale Headscale coordination plane (Noise/X25519), Ed25519
  device signatures / Tailnet Lock, SSH host-key signature, SSH manager-key
  authentication, and the Go TLS control connections to non-PQ endpoints.
- Do not say "PQ-secure product". Say: "v2 targets PQ confidentiality for the
  tailnet data plane and Shell session key exchange, subject to observed
  hybrid negotiation; authentication/control-plane signatures remain classical."

## 6. Accurate summary sentence

"The base WireGuard protocol has published formal analyses; selected v2
lifecycle and authorization invariants are modeled in TLA+ and
TLC-verified (2026-12-05, 28450 states / 3501 distinct, depth 19); the Go
implementation is additionally unit-tested, race/fuzz-tested, and reviewed;
cryptographic operations are delegated to upstream Tailscale and OpenSSH."

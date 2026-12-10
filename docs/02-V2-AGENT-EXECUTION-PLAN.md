# OutboundAll v2 — Coding Agent Execution Plan

> **Current status (2026-12-10):** the plan was executed through Phase 10 with
> deviations recorded in [V2_PRODUCTION_GAP_AUDIT.md](V2_PRODUCTION_GAP_AUDIT.md)
> (Tier 2 retired, Control API/invite/endpoint added, CI gates extended).
> Acceptance state: [V2_FINAL_ACCEPTANCE.md](V2_FINAL_ACCEPTANCE.md).


**Purpose:** hand this document to the coding agent as the execution contract.  
**Architecture source of truth:** [`01-V2-ARCHITECTURE.md`](./01-V2-ARCHITECTURE.md)  
**Date:** 2026-12-04  
**Target branch:** `v2` (or `v2-tsnet` only if an existing `v2` branch makes that safer)  
**Do not modify `main` for this task.**

## 0. Mission and non-negotiable decisions

Implement OutboundAll v2 as a transport/topology migration with a PQ-gated path-selection framework (Tier 1 Tailscale, Tier 3 delay relay; Tier 2 is a permanent retired gap):

- Tier 1 (default): userspace Tailscale `tsnet` listener + local TCP bridge, replacing reverse SSH as the preferred path. Prefer direct WireGuard; DERP is an accepted Tier 1 sub-path because it preserves Tailscale semantics and hybrid WireGuard PQ.
- Tier 2 (permanently retired): v1-style SSH `-N -R` reverse loop is not implemented in v2; its numeric ID is a gap only.
- Tier 3 (fallback): delay-machine application relay. The delay machine terminates the transport and relays the SSH byte stream; it reaches the Node over the tailnet (direct/DERP), never by publishing the Node's loopback sshd. Audit/status must label it as a middlebox.
- Path selection is distributed: Node agents report tier reachability/PQ evidence; the delay machine validates reports and selects the active tier. No tier is eligible without a passing PQ assertion; no classical fallback is allowed to preserve connectivity.
- Keep the existing Node rootless OpenSSH `sshd` bound only to `127.0.0.1`.
- Keep the existing Controller external `ssh.exe` / `ssh` invocation.
- Do not implement custom gRPC Shell, custom SSH, `ListenSSH`, custom ConPTY, or a new cryptographic handshake.
- Use Tailscale v1.106+ hybrid WireGuard data-plane handshake and PQ-only SSH KEX policy as explicit release gates.
- Headscale must be v0.29.8 or newer for Tier 1. The former v0.29.7 PoC predates the per-peer capability-version fix required for reliable v1.106 hybrid-handshake feature selection.
- Node and delay-machine SSH clients must come from OutboundAll's pinned, SHA-256-verified portable OpenSSH package with PQ KEX capability checked before use; do not trust a PATH `ssh.exe` such as Windows System32 OpenSSH 9.5p2, which lacks PQ KEX.
- Preserve v1 on `main`; implement v2 on a new branch.
- Keep all v2 state and test data isolated from any existing v1 installation.

Do not ask the user to approve routine implementation choices. Resolve repo-specific details by inspecting the code, documenting the choice, executing the tests, and reporting evidence. Ask only if a destructive action or a decision outside the constraints is unavoidable. Never discard local user changes.

## 1. Mandatory safety rules before touching the repository

Run and record:

```bash
git status --short --branch
git branch --show-current
git remote -v
git fetch --all --prune
git log -1 --oneline --decorate main
git branch --list 'v2*'
git branch -r --list 'origin/v2*'
```

Rules:

1. If the worktree is dirty, inspect every diff and untracked file. Do not `reset`, `clean`, overwrite, or silently stash user work.
2. If a local or remote v2 branch exists, inspect it and determine whether it already contains work. Do not recreate or force-push over it.
3. If no suitable v2 branch exists, create it from the fetched current `main` HEAD. Prefer `v2`; use `v2-tsnet` only if an existing branch naming conflict requires it.
4. Record the exact base commit and branch name in the final report.
5. Do not modify `main`, old tags, or published commits.
6. Do not run deployment or destructive tests against the user's existing VPS/Headscale state. Use an isolated test Headscale namespace/database or a disposable test server.

## 2. Repository audit — do this before implementing

Read at minimum:

- `README.md`
- `docs/ARCHITECTURE.md`
- `docs/SECURITY_MODEL.md`
- `docs/PROTOCOL.md`
- `docs/CONFIG_SCHEMA.md`
- `docs/MANUAL.md`
- `docs/SSH_BACKEND_MATRIX.md`
- `go.mod`
- `internal/config/`
- `internal/cli/`
- `internal/identity/`
- `internal/crypto/`
- `internal/openssh/`
- `internal/supervisor/`
- `internal/controller/`
- `internal/relay/`
- `internal/platform/`
- `internal/logging/`
- `internal/autostart/`
- `internal/lockfile/`

Produce a short `docs/V2_REPO_AUDIT.md` before broad refactoring. It must identify:

- Actual main branch architecture and reusable packages.
- Existing SSHD configuration and current Windows OpenSSH package version/hash.
- Existing process supervision and Windows child-process cleanup behavior.
- Existing configuration migration and data directory patterns.
- All Relay / reverse-tunnel assumptions that must be replaced by Tier 1/Tier 3; none of them are reintroduced.
- Existing `internal/openssh` pinned portable package acquisition (version + SHA-256) and `CheckClientPQKEX` to reuse for the signed path control channel and Tier 3 SSH legs.
- Existing tests that prove Shell, PTY, exec, key-only authentication, autostart, and cleanup.
- Every place where the code assumes a Relay address or remote port.
- Any existing encryption/crypto package that is unused or not on the active data path.

Do not infer from old docs if code differs. Update the docs to match the actual implementation plan.

## 3. External prerequisite and PQ baseline audit

Before implementation, validate the real test infrastructure.

### 3.1 Required version floors

- Tier 1 default path: Node embedded `tailscale.com/tsnet` v1.106 or newer. First reproduce with the previously tested v1.106.3 dependency, then select a reviewed patched compatible version.
- Tier 1 Controller official Tailscale client: v1.106 or newer.
- Tier 3 the Controller↔delay and delay↔Node SSH legs: OpenSSH PQ hybrid KEX only; the delay↔Node leg travels over the tailnet.
- Delay machine: the configurable host running the path registry and (for Tier 3) the application relay. The current deployment may be Linux `102`, but no code may hardcode that identity; configuration and credentials define it.
- Signed/authenticated Node path reports and delay-machine path decisions; no stale/forged decisions may authorize a session.
- Headscale: **v0.29.8 or newer**. Upgrade the former v0.29.7 test instance before using it for PQ tests.
- Controller SSH client and Node SSH server: OpenSSH 9.9+ with `mlkem768x25519-sha256`; prefer current supported 10.x stable builds.
- Windows portable OpenSSH package: prefer a current stable Win32-OpenSSH release (the 10.4.0.0 line was available in October 2026) rather than the old 10.0 preview, provided the actual archive is signed/hashed and passes rootless tests. Do not invent a version or SHA-256; obtain the exact archive and hash from the upstream release asset.

Check the current Headscale changelog/release notes before changing the server:

- v0.29.8 changed peer capability-version reporting.
- Tailscale v1.106 uses peer capability versions to select per-peer features such as hybrid WireGuard handshakes.
- An incorrect per-peer version can prevent a v1.106 client from connecting to an older client.

### 3.2 Verify data-plane hybrid handshake, not just connectivity

Tailscale v1.106+ adds an ephemeral ML-KEM-768 contribution to its WireGuard handshake. Both peers must support it. Older peers cause standard WireGuard fallback.

Tailscale source currently names hybrid completion metrics:

```text
wireguard_handshake_hybrid_initiator_completed
wireguard_handshake_hybrid_responder_completed
```

Inspect the exact pinned dependency and find how these counters are exposed to the Node / Controller test environment. Use the available supported metrics/debug/logging surface. Do not invent an API method. If no public metric endpoint is exposed by `tsnet`, write a test-only observer/hook or source-level integration test that does not modify the production protocol behavior.

For a two-peer session, collect evidence from both endpoints that hybrid handshake completion occurred. A successful TCP Echo, 100/100 requests, `Relay`, `CurAddr`, `PeerStatus.Addrs`, DERP log entries, or version number alone is not sufficient evidence.

Required negative test:

- Tier 3 fail-closed PQ assertion: every SSH leg (`ssh -vvv`) and the tailnet hybrid handshake must show an approved PQ signal; classical-only peers are rejected. No "connected" claim without evidence.
- Tier 1 negative test: connect a pre-v1.106 peer; demonstrate the classic fallback or failed compatibility behavior that the pinned code actually produces, then confirm deployment policy marks it non-compliant and blocks it from the Shell service.

If an explicit per-peer negotiated hybrid indicator cannot be obtained, report the data-plane PQ gate as **UNVERIFIED / NO-GO**. Do not paper over the gap with a log message that merely says “connected”.

### 3.3 Headscale / DERP separation

- Upgrade Headscale to v0.29.8+ before v1.106 hybrid testing.
- Keep self-hosted DERP as a packet relay. It is not the crypto endpoint and its binary version alone does not prove PQ.
- Retain the previous DERP-only network test as a routing test, then repeat it after the Headscale upgrade while collecting hybrid-handshake evidence.
- Keep Headscale coordination-plane crypto limitations explicit: current Tailscale documentation describes its coordination connection as Noise-based classical X25519. Do not claim the entire control plane is PQ.

### 3.4 Go TLS metadata check

Go `crypto/tls` enables hybrid ML-KEM key exchange by default from Go 1.24 when defaults are not overridden. Tailscale had a 2026 packaging issue where a baked `DefaultGODEBUG=tlsmlkem=0` disabled TLS ML-KEM; maintainers closed it after removing the accidental setting and adding a regression test.

For OutboundAll and self-built DERP binaries:

```bash
go version -m ./path/to/binary
```

Inspect build metadata and source for:

- `DefaultGODEBUG=tlsmlkem=0` or equivalent downgrade.
- `GODEBUG=tlsmlkem=0` at runtime / launch environment.
- Explicit `tls.Config.CurvePreferences` that exclude hybrid groups.

This is a TLS transport check only. It does not change the Headscale coordination protocol's documented X25519 property, nor replace the WireGuard data-plane check.

## 4. Phase A — configuration and identity model

Implement v2 config as a new version. Never reinterpret the v1 schema in place.

Tasks:

1. Add a strict `config_version=2` schema for tailnet control URL, tsnet state directory, tailnet listen port, loopback SSHD endpoint, bridge policy, client-version floor, and PQ requirements.
2. Keep the SSHD bind validator strict: only a literal loopback address is accepted.
3. Reject public, LAN, wildcard, or non-loopback SSHD addresses.
4. Keep the `tsnet` listener separate from the SSHD loopback address.
5. Add explicit security settings for `require_pq_wireguard_handshake` and `require_pq_ssh_kex`; defaults must be `true` in production mode.
6. Add a typed representation for each identity: `TailnetPeerIdentity`, `SSHHostIdentity`, `ControllerSSHIdentity`, `HeadscaleEnrollmentSecret`, `OutboundAllNodeIdentity`, and `SessionID` (use repository naming conventions).
7. Prevent secret strings from entering generic `String()` formatting, error wrapping, JSON serialization, logs, config dumps, or diagnostics.
8. Implement atomic v1-to-v2 config creation/migration with a backup. Do not copy v1 relay keys into v2.
9. Keep `tsnet` state under a protected per-Node v2 data path. Add tests that reject symlinks/reparse-point escapes where the platform layer supports them.

Do not store Headscale PreAuthKeys or private SSH keys in normal YAML/JSON config.

## 5. Phase B — tsnet provider lifecycle

Implement a small provider abstraction around the pinned `tsnet.Server` dependency.

Requirements:

- One Node process owns one `tsnet.Server` instance.
- Set an explicit, stable hostname / tags consistent with the app enrollment model.
- Configure the intended Headscale control URL using documented tsnet options supported by the pinned version.
- Use an isolated state directory and persistent per-Node state.
- Ensure state is created with restrictive permissions/ACLs.
- Support graceful close and process restart.
- A copied state directory must not be treated as a second valid Node identity. Document this and test identity persistence across restart plus fresh identity on a new state path.
- Expose only the minimum status/identity information required by the application.
- Do not turn on system networking, TUN, routes, DNS, service install, or host listeners.
- Do not start the bridge until the tailnet server reports ready and the expected Node identity is validated.

Add provider tests around start, failure, cancellation, restart, and close. Do not mix Tailscale identity with OutboundAll's hardware/host facts.

## 6. Phase C — TCP bridge (security-critical)

Implement a dedicated bridge package with narrow responsibilities.

### 6.1 Accept and authorize order

For every connection, the order must be:

```text
Accept
  -> enforce concurrency cap / state check
  -> resolve remote peer with WhoIs
  -> validate tailnet + stable peer identity
  -> evaluate OutboundAll peer allowlist / status / grants
  -> register session
  -> Dial 127.0.0.1:<sshd-port>
  -> bidirectional byte copy
  -> close / unregister
```

No local SSHD dial is allowed before WhoIs and application authorization succeed.

### 6.2 Implementation requirements

- Use a context-aware timeout for WhoIs.
- Fail closed on API errors, empty identity, stale/revoked identity, unknown peer, or policy lookup error.
- Do not authorize by tailnet IP alone. Bind policy to stable Tailscale peer/node identity and expected tailnet/user/tag attributes that the pinned API provides.
- Bound active connections, idle lifetime, and per-peer connections.
- Do not allocate unbounded goroutines or buffers per incoming socket.
- Handle `io.Copy` errors, EOF, half-close, context cancellation, and bridge shutdown correctly.
- Ensure `Close` unblocks all goroutines and sockets.
- Ensure the SSHD local dial target is a prevalidated literal `127.0.0.1` address.
- Track active session IDs by peer identity so revoke can close the actual bridged connection.
- Preserve the remote peer identity in structured logs; never claim SSHD saw that peer address.
- Return deterministic, non-secret error codes to the CLI/status API.

### 6.3 Required bridge tests

- Allowed peer reaches SSHD.
- Unknown peer rejected before local dial.
- WhoIs timeout/error rejected before local dial.
- Peer removed/revoked while a connection is pending.
- Peer revoked during an active SSH session.
- Max connection cap enforced without leaking permits.
- Half-close from either direction preserves remaining traffic.
- SSH client disconnect cleans both sockets and session map.
- Node shutdown closes all accepted tailnet connections and local SSHD connections.
- Race detector passes under concurrent connect/revoke/shutdown.
- Fuzz any custom address / identity parsing; avoid writing a custom protocol parser.

## 7. Phase D — OpenSSH integration with PQ KEX

Reuse the existing OpenSSH installation/config code, but make its KEX policy explicit.

### 7.1 Server

- Continue running portable `sshd` as the current standard OS user.
- Bind only to `127.0.0.1:<local-port>`.
- Keep existing host-key persistence and authorized_keys management.
- Preserve Shell, PTY, and exec.
- Disable password and keyboard-interactive auth.
- Disable TCP forwarding, agent forwarding, X11 forwarding, tunnel devices, and unused subsystems for the Shell-only MVP.
- Set the allowed PQ KEX list in generated `sshd_config`:

```text
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512
```

- Query the effective server config with `sshd -T -f <generated-config>`; assert the resulting `kexalgorithms` contains only the approved list.
- Never start a server if the actual binary lacks a required algorithm.

### 7.2 Controller

- Continue `exec.Command` with the selected external `ssh.exe` / `ssh` binary.
- Resolve the exact executable path and print it in diagnostics.
- Preflight `ssh -V` and `ssh -Q kex` before connecting.
- Generate/use an OutboundAll-specific SSH config with the PQ-only KEX allowlist.
- Use strict host-key checking and a dedicated known_hosts file.
- Pin the SSH host fingerprint during enrollment; do not auto-accept an unknown key on first production connection.
- Validate effective client config with `ssh -G <alias>`.
- If the system client is too old or config disables PQ KEX, fail with a remediation message. Do not silently fall back.

### 7.3 PQ acceptance tests

- Assert actual `ssh -vvv` session output includes one approved hybrid KEX, preferably `mlkem768x25519-sha256`.
- Assert no classical-only KEX is allowed by the generated configs.
- Use a test client restricted to classical KEX and verify that it cannot connect.
- Use a test server restricted to classical KEX and verify that it cannot connect.
- Verify ordinary Shell, PTY, exec, Unicode, large stdout/stderr, stdin, cancellation, and non-zero exit status after PQ-only KEX is enabled.
- Do not describe the SSH host/user signature algorithms as PQ; they remain Ed25519/classical in this iteration.

## 8. Phase E — Controller anchor migration

Replace Relay / ProxyJump anchors with direct Tailnet anchors.

New anchor fields should include:

- Alias.
- Stable OutboundAll Node ID.
- Tailscale MagicDNS name or tailnet IP.
- Tailnet listener port.
- OS SSH user.
- SSH host-key fingerprint.
- Expected tailnet peer stable identity / key reference.
- Minimum Tailscale client version.
- Minimum OpenSSH client version / allowed KEX list.
- Optional display / shell metadata.

Keep user-facing `shell`, `exec`, and alias semantics. Remove `ProxyJump` only for v2 anchors. Do not break the v1 code path while the main branch remains v1.

The Controller should verify that it is talking to the enrolled host key before passing user commands to SSH. A tailnet DNS name is a locator, not an SSH trust anchor.

## 9. Phase F — enrollment and application registry

First deliver an explicit, manual short-lived PreAuthKey enrollment flow. Do not overbuild Headscale API automation before the data path works.

Enrollment requirements:

- One-time or short-lived Headscale enrollment key.
- No secret in command-line process listings where avoidable; prefer protected interactive input or a supported environment/pipe mechanism.
- Never log or serialize the key.
- Validate the enrolled node's expected tailnet, tag/user context, and stable peer identity.
- Persist `tsnet` state only in the protected node state directory.
- Pin SSH host-key fingerprint separately.
- Provision Controller SSH public key separately.
- Record capability versions / required PQ status in the OutboundAll registry.
- Discard the enrollment secret after successful use.

Do not confuse Headscale's node registry with the OutboundAll app registry. The app registry owns machine display names, allowlist state, manager key associations, host-key pin, required version floor, and session policy.

Automation through Headscale API is a later phase. If implemented, use an explicit least-privilege API credential, redact it everywhere, and add revocation tests.

## 10. Phase G — session revocation and lifecycle

Implement application revoke as an active data-path operation:

1. Mark the peer revoked in the application registry.
2. Prevent new sessions for the peer immediately.
3. Find all active bridge sessions associated with that identity.
4. Close both ends of every matching bridged TCP connection.
5. Wait for bridge workers and SSHD child/session cleanup as required by the existing process model.
6. Report completion only after the session registry has no active sessions for that peer.

Tailnet device revocation is a separate Headscale operation. Do not assume that a control-plane revoke instantaneously destroys existing application TCP streams.

Tests:

- Revoke with idle session.
- Revoke during interactive PTY.
- Revoke during long-running exec.
- Revoke during high-output exec.
- Revoke simultaneous with Node shutdown.
- Revoke simultaneous with Controller reconnect.
- Record actual completion latency p50/p95/max over repeated runs. The target `<1s` is a target, not a claim; fail or document if measurements miss it.

Reuse existing Windows Job Object / process cleanup for SSHD descendants. Confirm a killed bridge socket actually terminates the SSHD channel/process; do not assume.

## 11. Phase H — formal verification / assurance work

Do not add cryptography libraries to the data path. The v2 application bridge should not implement encryption, hashes, KEX, signatures, or custom authentication protocols.

### 11.1 TLA+ model (required)

Add a model under `formal/` or repository's existing formal-methods convention. Use TLA+ / TLC to model:

- Node lifecycle and listener transitions.
- Peer identity resolution.
- Authorization before local SSHD dial.
- Active sessions and peer revocation.
- Shutdown and restart races.
- Credential/identity separation.

Check at least these invariants:

```text
NoUnauthenticatedLocalDial
NoNewSessionAfterRevocation
RevocationClosesTrackedSessions
NoCredentialConfusion
ShutdownIsTerminal
```

Model the revocation linearization point explicitly. If the model assumes fairness or bounded concurrency, record the assumptions and TLC bounds in the README/report.

TLA+ model checking is not a refinement proof of the Go implementation. Add tests that exercise each modeled invariant at the implementation boundary, and state this limitation.

### 11.2 Existing protocol verification — document exact coverage

Add `docs/SECURITY_ASSURANCE.md` documenting:

- WireGuard Tamarin symbolic model: which base protocol properties are proved, and that this does not automatically prove Tailscale v1.106's hybrid extension or OutboundAll.
- WireGuard computational analyses: exact model/variant and properties; do not generalize beyond the paper.
- Published verification of a substantial part of the official Go WireGuard key-exchange implementation: do not imply that Tailscale v1.106.3 or all vendored code is covered unless the exact source revision is mapped to the proof.
- HACL* / EverCrypt: formally verified C/ASM crypto components exist and are used in some production systems, but OutboundAll's tsnet/OpenSSH path does not directly link them in this design.
- libcrux: pre-release at this date; track but do not add to the production dependency graph.
- Tailscale v1.106 hybrid-handshake review: the vendor blog says the protocol change was reviewed with a cryptographer; review is not a machine-checked formal proof.
- TLA+ model: exact OutboundAll state invariants checked and TLC configuration.
- Tests/fuzz/static analysis: valuable evidence but not formal proof.

Do not call the product “formally verified”. Use a precise statement such as: “The base WireGuard protocol has published formal analyses; selected OutboundAll lifecycle invariants are TLC model-checked; the application implementation is additionally tested and reviewed.”

### 11.3 CI gates

At minimum:

- `go test ./...`
- `go test -race ./...` for packages that can run under race detector.
- `go vet ./...`
- Static analysis already used by the repository; do not remove existing linters.
- Bridge fuzz targets with a bounded CI fuzz run and reproducible seed corpus.
- TLA+ TLC model check; CI fails on invariant violation.
- SSH effective-config tests and PQ-only negative tests.
- Tailscale hybrid-handshake metrics/log evidence integration test.
- Dependency audit / vulnerability check for Tailscale, OpenSSH package, Headscale test setup.

Do not create a CI workflow that claims a test passed when the required tool was not installed. Fail clearly or run it in a pinned CI environment.

## 12. Documentation changes

Update / add:

- `docs/ARCHITECTURE.md` — v2 topology and a clear v1/v2 section.
- `docs/SECURITY_MODEL.md` — peer identity vs SSH identity, bridge trust boundary, tailnet ACL, active revoke, secrets.
- `docs/PROTOCOL.md` — mark reverse-SSH protocol v1 legacy; document v2's Tier 1 upstream Tailscale/OpenSSH protocol and the explicit Tier 3 delay-relay fallback. Do not invent an OutboundAll cryptographic protocol.
- `docs/CONFIG_SCHEMA.md` — version 2 fields and validation.
- `docs/MANUAL.md` — enrollment, Controller usage, revoke, troubleshooting, PQ version floor.
- `docs/SSH_BACKEND_MATRIX.md` — exact OpenSSH versions / Windows / Linux / PQ KEX outcomes.
- `docs/SECURITY_ASSURANCE.md` — proof vs model-checking vs implementation testing and coverage limits.
- `formal/` — TLA+ model, TLC config, checked property list.
- `docs/V2_REPO_AUDIT.md` — actual repository audit.

README must not claim that the system is PQ-secure without saying it refers to the data plane and Shell confidentiality, that both Tailscale peers must be v1.106+, Headscale must be v0.29.8+, and that signatures/control plane are still classical.

## 13. Acceptance matrix

| ID | Area | Test | Pass condition |
|---|---|---|---|
| A01 | Branch safety | Inspect git status, branches, base commit | v2 isolated; no user changes discarded; main unchanged |
| A02 | Windows privilege | Run Node as standard user, Medium integrity | No UAC/elevation required |
| A03 | Host network state | Before/after interface, routes, DNS, services, drivers, firewall, autorun | No prohibited system changes |
| A04 | Socket exposure | Inspect OS listener table | Only `127.0.0.1:<sshd-port>` is host-visible; no host listener on tailnet port |
| A05 | tsnet | Restart and identity persistence | Same state path retains Node identity; new state path creates independent identity |
| A06 | Tailnet access | Authorized / unauthorized peer attempts | Only the intended peer can reach the service; unauthorized peer is denied before SSHD dial |
| A07 | WhoIs | Timeout, API failure, unknown identity | Fail closed; no local SSHD dial |
| A08 | SSH | Shell / PTY / exec / stdin / output / exit status | Existing semantics preserved |
| A09 | SSH PQ | Capture negotiated SSH KEX | PQ hybrid KEX observed; classical-only peer fails |
| A10 | WireGuard PQ | Metrics/logs from both peers | Hybrid initiator and responder completion observed |
| A11 | Headscale compatibility | Use v0.29.8+ | Per-peer capability feature selection works; no v0.29.7-only assumption |
| A12 | WireGuard downgrade | Add a pre-v1.106 test peer | Downgrade detected; production policy blocks/flags non-PQ peer |
| A13 | DERP-only | Force UDP unavailable and use self-hosted DERP | TCP Shell works; hybrid handshake evidence still present |
| A14 | Reconnect | Drop network and restore | Recovery works within measured target; no leaked bridge workers |
| A15 | Revocation | Revoke active PTY and exec | All matching bridge sessions close; measured latency reported |
| A16 | Shutdown | Stop Node during active session | Listener, bridge sockets, SSHD and child processes terminate cleanly |
| A17 | Formal model | Run TLC | All required invariants pass under documented model bounds |
| A18 | Race / fuzz | Run race tests and bridge fuzz corpus | No data races, panics, unbounded resource growth, or leaked sockets |
| A19 | Secret handling | Scan logs/config/backups/repo | No PreAuthKey/private keys/tsnet state leaked |
| A20 | v1 compatibility | Run main branch baseline tests | v1 remains unchanged and operational |
| A21 | Transport selection | Node probes Tier 1 and Tier 3; delay machine selects active tier | Tier 1 preferred; Tier 3 selected only on Tier 1 failure; Tier 2 never selected (retired gap); tier identity visible in status |
| A22 | Distributed path control | Stale/forged path decisions, missing Node report | Rejected; no new session admitted; `NO_TRANSPORT` when no eligible tier |
| A24 | Tier 3 relay labelling | Relay path through delay machine | Status/audit marks delay machine as application middlebox; every terminated KEX shows PQ |
| A25 | OpenSSH acquisition | Replace PATH ssh with pinned portable package | Node/delay use pinned SHA-256-verified PQ-capable `ssh.exe`; system 9.5p2 is never selected |

Tier 2 is a retired numeric gap, not a selectable tier. Historical Tier 2 evidence remains in git history only.

See `docs/V2_TRANSPORT_LADDER_STATUS.md` for which of A21–A25 are implemented in the current branch state. Do not mark A21–A25 PASS from unit tests alone; E2E evidence is required.

A09, A10, and A24 are independent PQ gates. Passing one gate does not prove the others.

## 14. Suggested implementation order

Do not attempt every subsystem in a single unreviewable patch. Use small commits, each building and testing:

1. `docs: record v2 repository audit and security decisions`
2. `config: introduce isolated v2 schema and identity types`
3. `tailnet: add tsnet provider lifecycle`
4. `bridge: add WhoIs-gated loopback SSH bridge`
5. `sshd: enforce PQ-only KEX and loopback policy`
6. `controller: add direct tailnet SSH anchors and strict host pinning`
7. `enrollment: add short-lived Headscale enrollment and app registry`
8. `session: add active bridge session revoke and cleanup`
9. `transport: add Transport abstraction, Node tier probes, and delay-machine path registry/decision protocol`
10. `transport: add Tier 3 labelled delay-machine relay reachable over the tailnet`
11. `openssh: wire v2 Node/delay acquisition to pinned portable OpenSSH and verify PQ KEX capability`
12. `formal: add TLA+ lifecycle, authorization, and path-selection model`
13. `test: add hybrid WireGuard, SSH PQ, and transport downgrade/negative acceptance suite`
14. `docs: finalize security assurance, operation, migration, and release docs`

Do not merge a later phase if an earlier security invariant is still failing. Avoid giant mechanical rewrites: retain packages that already satisfy the v2 requirement.

## 15. Commands and diagnostics to include in the final report

Report the exact outputs or compact excerpts for:

```bash
go version
go list -m tailscale.com
go version -m ./path/to/outboundall
ssh -V
ssh -Q kex
sshd -T -f <generated-sshd-config>
ssh -G <outboundall-alias>
```

On Windows, also report:

- Exact `ssh.exe` and `sshd.exe` paths selected.
- Actual Win32-OpenSSH file/package version and SHA-256.
- User token elevation / integrity result.
- Before/after OS listener table.
- Before/after network interfaces, routes, DNS, services, drivers, firewall rules, and autorun artifacts relevant to the tests.

For WireGuard hybrid evidence, include the exact metric names/counter delta or exact log excerpt from each peer, and the Tailscale versions of both peers plus Headscale version. Do not redact away the evidence that proves the negotiated mode; do redact secrets and private identifiers.

For SSH hybrid evidence, include the `kex: algorithm:` line from an actual successful connection and the classical-only negative-test failure.

For formal verification, include the TLC version, command, model config/bounds, checked invariants, and CI artifact/log location.

## 16. Final report format

The final report must include:

1. Branch name and base commit.
2. Commits made and major files changed.
3. v1 preservation result.
4. Architecture actually implemented (not planned architecture).
5. Tailscale / Headscale / DERP / OpenSSH exact versions.
6. Windows no-UAC and no-system-networking evidence.
7. SSH PQ KEX evidence and downgrade-negative-test evidence.
8. WireGuard hybrid handshake evidence from both endpoints and Headscale capability-version compatibility result.
9. Formal-methods inventory: exact proof/model source, checked properties, implementation coverage limits.
10. Unit/integration/race/fuzz/TLC test results with raw commands and exit codes.
11. Known gaps, failures, skipped tests, and why.
12. Whether each acceptance ID A01–A20 passed, failed, or remains unverified.

Never mark a requirement “passed” because the code compiles or because the architecture is theoretically capable of meeting it. If a required PQ indicator, formal-model check, or Windows runtime test cannot be produced, state **UNVERIFIED** and do not call the v2 milestone GO.


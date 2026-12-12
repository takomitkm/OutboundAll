# OutboundAll v2 — Production Acceptance Report

Status: **Production NO-GO** (see the NO-GO list at the end). No security
acceptance criterion was lowered to reach a GO.

> **Independent evidence audit (2026-12-12, HEAD `25d4634`):** the audited
> baseline and all evidence conclusions are recorded in
> `docs/V2_EVIDENCE_AUDIT.md`; unclosable production items are itemized in
> `docs/V2_ACCEPTANCE_EXCEPTIONS.md`. The audit found a **REGRESSION** in the
> bridge idle-timeout path (`internal/bridge/v2/bridge.go:335-386`, reproduced
> by `scripts/audit_idle_timeout_probe.sh`): with a nonzero idle timeout a
> quiet session closes at `idle/4`, not at the configured timeout, and no
> tracked test covers that path. This report retains the historical statuses
> below but they must be read with that finding and the audit's evidence-tier
> limits. Verification tiers: **Code Verified** (unit/integration/static),
> **Environment Verified** (real OS/network/deployment; local VM/namespace
> runs are a subclass), **Production Verified** (real credentials, HSM, public
> DNS/CA, target hosts). A PASS in one tier is not a PASS in a higher tier.

Status classes (task book §10.4):

- **PASS** — real end-to-end evidence (host/process-level, not only unit).
- **PASS(unit)** — unit/integration tests.
- **PASS(model)** — TLC model check.
- **UNVERIFIED** — insufficient evidence.
- **BLOCKED** — environmental.
- **NOT IMPLEMENTED** — the capability does not exist yet.

Evidence references: `docs/V2_E2E_PHASE10_WINDOWS.md` (real single-Node run,
2026-12-10), `docs/V2_E2E_TUN_TEARDOWN.md` (real TUN client revocation
teardown, 2026-12-11), `docs/V2_E2E_REMOTE_102_OUTAGE.md` (remote 102
service outage + network partition, 2026-12-11),
`formal/TLC-OutboundAllV2.log`, `docs/V2_TRANSPORT_LADDER_STATUS.md`, CI
run 48640250035 (all jobs green; historical), and the unit suites named below.
At the audited HEAD `25d4634` the current CI run is
[`48785040992`](https://github.com/takomitkm/OutboundAll/actions/runs/48785040992)
(5/5 green); see `docs/V2_EVIDENCE_AUDIT.md` for evidence-tier boundaries and
raw-log gaps.

## 1. Identity and authorization

| Item | Status | Evidence |
|---|---|---|
| Typed identity separation (StableID / NodeKey / UserID / LoginName) | PASS(unit) | `internal/identity/v2` |
| User-level v3 registry as the authorization source (fail closed, PQ cap floor) | PASS(unit) | `internal/authorize/v3` tests |
| Bridge authorizes through the same v3 registry that revocation mutates (S1/S7) | PASS (real E2E) + PASS(unit) | `AuthorizeFor`; E2E user revocation closed the session and denied reconnects; `TestBridgeAuthorizeUsesUserLevelRevocation` |
| Device revocation closes only that device's sessions | PASS(unit) | `TestDeviceRevokeDoesNotAffectSibling`, `TestDoubleRevokeIsSafe` |
| User revocation closes all of that user's sessions at the linearization point | PASS (real E2E) + PASS(model) | `closed=1`, `active=0`, audit line; `UserRevocationClosesAllUserSessions` (TLC) |
| Node revocation / uninstall scoped to one Node | PASS(unit) | `internal/revoke` tests; real Headscale client is injected as nil in the CLI → the op fails explicitly |
| Headscale-node revocation via the management API | NOT IMPLEMENTED | the Headscale client is supplied by the Control API phase; nil today |

## 2. SSH User CA

| Item | Status | Evidence |
|---|---|---|
| CA issue/renew with revocation checks, TTL bounds, audit | PASS(unit) | `internal/sshca` |
| Windows OpenSSH certificate login (`TrustedUserCAKeys` + principals, ACL hardening) | PASS (real E2E) | `Accepted publickey ... ED25519-CERT ... ID e2e-b1-1`; `Certificate does not contain an authorized principal` was a *path-escaping* defect, fixed |
| CA file ACL hardening before sshd start | PASS (real E2E) | `HardenCAFiles` + real login |
| KRL revocation | NOT IMPLEMENTED (optional; revocation is via CA policy/admission) |

## 3. Control API / enrollment / discovery

| Item | Status | Evidence |
|---|---|---|
| One-time, hashed, user-bound invite token (single use, expiry, revoke) | PASS(unit) | `internal/control/v2` (red-green shown in the audit log) |
| Node catalog separated from the Headscale DB, strict host-key pins | PASS(unit) | same |
| Controller discovery filtered by verified user, PQ policy copied | PASS(unit) | same |
| Automatic device discovery from Headscale for signed policy grants | PASS(unit) + PASS(live) | `HeadscaleNodeLister` + `SyncPolicyDevicesFromHeadscale`: user filtering, keyless-node skip, NodeKey rotation, discovery failure fail-closed, persistence; live run against Headscale v0.29.8 with enrolled node `b1`: `GET /policy` returned `stable_id=1` with the real NodeKey and the store held a `policy_devices` entry for user 1 on node `e2e-node-policy` — `docs/V2_POLICY_PUSH.md` |
| Durable control store (invites hash-only, revocation/used state, catalog pins) | PASS(unit) | `control.Save`/`LoadService`; tests for hash-only file, replay-after-reload, revoked-after-reload, pin survival; revert checks red |
| Headscale HTTP PreAuthKey issuance (`HeadscaleIssuer`) | PASS(unit) + PASS(live) | httptest matrix (auth header, single-use/non-ephemeral/expiry/user binding, fail closed) plus env-gated live test creating a real key on Headscale v0.29.7 and v0.29.8 |
| 102 enrollment HTTP endpoint (`/enroll` + `v2 control serve`) | PASS(unit) + PASS(live endpoint) | handler tests (user derived from invite, header mismatch 403, replay 401, expiry, method, no secret echo, persisted used state) and a live TLS run against real Headscale v0.29.8 returning a real `hskey-auth-...`; replay 401; store had used state and no key material |
| 102 deployment unit + tailnet-only exposure | PASS(unit) + PASS(live user-level install) | hardened **system** unit generator with golden artifact and `systemd-analyze verify`; **user-level** unit (`BuildUserSystemdUnit`) installed and verified on the real 102 host (`systemctl --user active`, `/admin/invite` 200/401, `/enroll` 200 with a real `hskey-auth-…`, replay 401, `0.0.0.0` refused). The root **system-level install automation** is PASS(unit + local root-path harness) but has not been run on 102 (no root there); tailnet-IP binding not exercised (no tailnet interface on 102) |
| Node catalog auto-report | NOT IMPLEMENTED | |
| `--discover` writing/refreshing the machine cache | NOT IMPLEMENTED | |
| Short-lived manual enrollment | PASS (real E2E) | one-time 24 h key, env var only |

## 4. Node IPC and revocation control

| Item | Status | Evidence |
|---|---|---|
| Protected IPC (Windows named pipe DACL current SID; Linux UDS 0600 + peer UID) | PASS(unit) | `internal/node/v2/ipc` |
| Windows named pipe: create, round trip, per-data-dir scoping | PASS (real E2E) + Windows round-trip test | status/stop/revoke over the pipe; `TestNamedPipeRoundTrip`, `TestNodeIPCNameIsPerDataDir` |
| `v2 node status/logs/stop/uninstall` CLI | PASS (real E2E for status/stop; unit for logs/uninstall) | E2E: stop acked in 0.36 s, process exited, port freed, no sshd orphan |
| `v2 access revoke-user` over IPC | PASS (real E2E) | `closed_sessions=1`, audit, persisted |
| Multi-B devices under one user (B1/B2/B3 → Bob control) | PASS (server-side) + PASS (real TUN client teardown) | `docs/V2_E2E_MULTI_B.md`: 3 alice certs + bob via independent SOCKS controllers; `active=4 users=2` → revoke → `closed=3`, `active=1 users=1`, alice streams frozen, bob stream growing, B1/B2/B3 new connections denied, bob new connection OK, audit `closed=3 devices=3`. Client-side prompt exit with userspace-SOCKS controllers is a known gap (no EOF). The production TUN client is now measured in a network namespace: `closed_sessions=1`, `active=0`, SSH exited in 57 ms with `closed by remote host`, new connection denied (`docs/V2_E2E_TUN_TEARDOWN.md`; root-namespace reproduction 8 ms) |
| Signed policy distribution for automatic multi-B admission | PASS(unit) + PASS (real E2E) | `docs/V2_POLICY_PUSH.md`: registry starts with `devices: {}`; a Control-signed policy holds four device grants; B1/B2/B3 (alice) and BOB (bob) admitted with **no action on the Node**; revoke alice → `closed_sessions=3`, `active=1 users=1`, three new alice connections denied, bob still granted; persisted registry has 3+1 policy-applied devices and exactly two `policy-apply` events (no post-revoke pull). Failure modes/tests: `docs/V2_POLICY_PUSH_FAILURE_MODES.md` |
| B1 re-login on a new computer | PASS (real E2E) | `docs/V2_E2E_B1_RELOGIN.md`: new independent controller state `b1-new` (Headscale id 2, new NodeKey) + new SSH User CA certificate; Node registry had only old device id 1; Control `/policy` auto-discovered devices 1/2/3; new-computer SSH returned `NEW_COMPUTER_OK` and Node `POLICY-SYNC` was set; old B1 baseline `OLD_OK` |
| Second Windows user isolation on one machine | BLOCKED (two independent Node instances: PASS) | `docs/V2_E2E_DUAL_NODE_SAME_HOST.md`: two Nodes on one host with separate data dirs / ports / pipes / identities / grants, mutual authorization denial, stop isolation and revoke isolation all PASS. The two-distinct-Windows-logon variant is **BLOCKED**: no active console/RDP session for `tkmta` (`quser` has only `takomi`; `Win32_LogonSession` type 2 only for `takomi`), `tkmta` is a MicrosoftAccount admin with no known password, and the current `takomi` account is not an Administrator; no password guessing. Fail-closed preflight `.tmp/e2e-windows-users/accept-two-logon.ps1` exits **2 (BLOCKED)** — `tkmta-preflight.log`. Failure modes: `docs/V2_WINDOWS_LOGON_ISOLATION_FAILURE_MODES.md` |

## 5. Installer and autostart

| Item | Status | Evidence |
|---|---|---|
| Plan/apply/verify/rollback, SHA-256 bootstrap gate, port reservation, injection-proof verification hook | PASS(unit) | `internal/installer/v2` |
| Dry-run writes nothing | PASS (real Windows binary) | fixed `7d8b70d`; `TestDryRunPlanWritesNothing` |
| HKCU Run autostart generation/validation (no admin, no UAC) | PASS(unit) | `BuildAutostartCommand`/`ValidateAutostartSpec` |
| Signature-verified release manifest (HTTPS URL, SHA-256, ed25519 signer, expiry; URL bound into the signed bytes) | PASS(unit) | `installer.VerifyRelease`/`ValidateRelease`; red-green: tampered payload and URL swap were assertion-red when verification was disabled |
| Hosted bootstrap gate (validate → fetch HTTPS-only with size cap → verify → apply) | PASS(unit) | `runBootstrapInstall` + `HTTPSFetcher`; tests prove no fetch/apply before validation and no apply on tamper |
| Automatic Control API enrollment (one-time invite → short-lived PreAuthKey, user-bound, single-use) | PASS(unit) | `control.EnrollNode` + `HTTPEnroller`; wrong user/expiry/replay fail closed |
| Enrollment key confinement (env-only, never in plan/argv/config/log) | PASS(unit) | `PrepareEnrollment` plan carries only the env NAME; `launchDetachedNode` env seam test; red-green on both |
| Local hosted bootstrap chain (HTTPS manifest + real ed25519 release key + PowerShell verifier gate) | PASS (real local E2E) | `docs/V2_HOSTED_BOOTSTRAP_E2E.md`: HTTPS endpoint served a signed manifest; `scripts/install.ps1` called `OutboundAll v2 release verify` (`installer.VerifyReleaseWithTrustedSigner`) before execution; valid payload executed (`RELEASE_PAYLOAD_OK`), wrong signer and tampered payload rejected with no marker; HTTP downgrade rejected |
| Local public-interface HTTPS release endpoint + real ed25519 signing | PASS (real local E2E) | `v2 release sign` (PKCS#8/hex key, canonical URL+SHA signature), `v2 release verify-manifest` before payload fetch, `scripts/release_static_server.py` TLS static host, `scripts/install.ps1` end-to-end: `MANIFEST VERIFIED` → `RELEASE VERIFIED` → payload; URL swap rejected with no payload request (server log), wrong signer/tampered/expired/HTTP/traversal/POST all fail closed. Red/green: signer signs SHA-only and precheck-shape-only are assertion-red; failure modes `docs/V2_HOSTED_PUBLIC_ENDPOINT_FAILURE_MODES.md` |
| Release manifest signer distribution/rotation (multi-key trust set) | PASS(unit + CLI + bootstrap argument propagation) | `VerifyReleaseWithTrustedSigners`: empty/malformed/duplicate trust set rejected; old-only, old+new overlap, new-only rotation matrix; signer must be in set; case/space normalized. CLI accumulates repeated/comma `--trusted-signer`; `install.ps1 -TrustedSigner` passes one flag per key. Red: first-only placeholder failed overlap/malformed/duplicate/CLI tests (`docs/V2_RELEASE_SIGNER_ROTATION_FAILURE_MODES.md`, `.tmp/e2e-release-rotation/evidence/`) |
| External/HSM release signer custody boundary | PASS(unit + CLI) | `ReleaseSigner` + `ExecSigner`: OutboundAll never reads the private key; external command receives only canonical `URL+"\n"+SHA` on stdin; hex signature pinned/verified against `--signer-pub`; nonzero/malformed/wrong-key/timeout/oversize fail closed; `--key` and `--signer-command` mutually exclusive. Fake-command red/green: `docs/V2_RELEASE_KEY_CUSTODY_FAILURE_MODES.md`, `.tmp/e2e-custody/evidence/`. Actual HSM hardware/custody ceremony NOT IMPLEMENTED |
| 102 Headscale HTTP automation behind `KeyIssuer` | PASS(unit composition) + PASS(live endpoint) | `TestEnrollerControlHeadscaleIssuerIntegration`: real `HTTPEnroller` → real Control `/enroll` handler → real `HeadscaleIssuer` → HTTP(S) Headscale API; verifies path/method, bearer, `user`, `reusable=false`, `ephemeral=false`, short expiry, replay 401, header mismatch 403, malformed-key fail-closed; red by changing the issuer path (assertion 502). Live 102 `control serve` → real Headscale v0.29.8 PreAuthKey is in `docs/V2_CONTROL_DEPLOY_102.md`; failure modes `docs/V2_CONTROL_HTTP_AUTOMATION_FAILURE_MODES.md` |
| 102 user-level control deployment automation | PASS(unit + local wrapper harness) | `v2 control install-user` + `scripts/install-control-102.sh`: validates loopback/tailnet listen and HTTPS; copies binary 0755 atomically; secrets from protected files only → 0600 env; hardened user unit 0644; daemon-reload/enable/restart; `--no-start` dry. Red: placeholder wrote no files/no systemctl and four tests were assertion-red; green after implementation. Failure modes `docs/V2_CONTROL_DEPLOY_AUTOMATION_FAILURE_MODES.md`. Real 102 execution/uninstall not run yet |
| 102 system-level control deployment automation (root) | PASS(unit + local root-path harness) | `v2 control install-system` + `scripts/install-control-102-system.sh`: refuses non-Linux and non-root before any write; creates the `outboundall` system group/user when missing (`groupadd`/`useradd`, re-verified by lookup); binary 0755, env 0600 root-only, TLS cert 0644 and key 0640 chowned to the service user before the rename; hardened unit (`User=`/`Group=`, `ProtectSystem=strict`, `ReadWritePaths=<state dir>`, `WantedBy=multi-user.target`); `systemctl daemon-reload/enable/restart`; secrets only in the env file. Local harness ran the real install as root inside an unprivileged user namespace: every mode/unit assertion PASS and the non-root run refused without writing anything (`evidence/harness.log`). Failure modes `docs/V2_CONTROL_SYSTEM_DEPLOY_AUTOMATION_FAILURE_MODES.md`. Real root execution on 102 stays BLOCKED (no root on that host) |
| Public release endpoint preflight (public CA + globally routable) | PASS(unit + CLI) | `VerifyPublicReleaseEndpoint` / `v2 release preflight-public`: HTTPS-only, rejects loopback/RFC1918/CGNAT/tailnet/ULA/link-local addresses, does not follow redirects (no scheme/address policy bypass), requires a certificate chain that verifies against the trust store in use (default system store, so a private CA is rejected), caps the body at 1 MiB, and optionally verifies the hosted manifest against the trusted signer set and binds its URL/digest to the served payload. Test CA + leaf for `releases.example.com` with an injected resolver/dialer; red: `InsecureSkipVerify` made the private-CA test red, removing the address guard made every non-public case red, and removing the redirect guard made the redirect case red (`docs/V2_PUBLIC_ENDPOINT_PREFLIGHT_FAILURE_MODES.md`, `.tmp/e2e-public-endpoint/evidence/`). A real public DNS/CA endpoint is still NOT DEPLOYED |
| Release signing/distribution ceremony driver | PASS(unit) | `RunReleaseCeremony` / `WriteCeremonyArtifacts`: fails closed on non-HTTPS URL, empty payload, expired/over-long manifest, signer outside the trust set, malformed/duplicate sets and a rotation that would drop the signing key; self-verifies the manifest under both the current and next trust sets and writes the exact signed bytes plus a secret-free audit record (`docs/V2_RELEASE_CEREMONY_FAILURE_MODES.md`, red/green `.tmp/e2e-ceremony/evidence/`). No real operator ceremony or HSM is claimed |
| Public DNS/CA deployment config validation | PASS(unit) | `ValidatePublicDeploy`: offline pre-deploy check that the URL host matches the configured public DNS name, rejects IP literals/private suffixes/malformed FQDNs, verifies the certificate SAN covers the name, the cert chains to the trust store in use, the key matches the cert, the leaf is not a CA and the validity window covers `--renew-before`. Test CA/leaf fixtures with injected roots; red: removing the public-DNS guard and the SAN guard each made the corresponding tests red (`docs/V2_PUBLIC_DEPLOY_VALIDATION_FAILURE_MODES.md`, `.tmp/e2e-public-deploy/evidence/`). No domain/CA account is held here |
| Published public-internet HTTPS endpoint (public DNS/CA) + actual production HSM hardware/custody ceremony + key distribution infrastructure/rotation ceremony | NOT IMPLEMENTED | no public DNS/CA endpoint is deployed (the preflight verifier, deploy-config validation and ceremony driver exist and are tested); local E2E used a local static HTTPS host and local ed25519 key; production HSM custody/ceremony and the operator-run distribution/rotation ceremony remain |
| Real autostart install/restart-on-logon | BLOCKED (install + HKCU Run command replay PASS; actual logoff/reboot not run) | `v2 node install` end-to-end now reaches READY after fixes (valid config, host key/authorized_keys, portable PQ sshd, `enroll-v2.json` registry): `.tmp/e2e-autostart/evidence/install6.log`. Exact HKCU Run value includes `--sshd` and `enroll-v2.json`; replay of that value reached Node READY (`accept-replay.log` A1–A5, A9). **BLOCKED A10_REAL_LOGON**: no logoff/reboot in this session, so a real logon restart is not claimed. A fail-closed post-logon verifier now exists (`scripts/verify-autostart-logon.ps1`, L1–L11 in `docs/V2_AUTOSTART_LOGON_EVIDENCE_FAILURE_MODES.md`): `prepare` captures the pre-logon id set plus SHA-256 of tsnet state/host key/enrollment/config; `verify` rejects a reused logon id or identity churn; its offline selftest is green with same-logon/changed-key/missing-file red cases. A10 still needs a human to perform the logoff/reboot and run `verify`. On 2026-12-11 the user explicitly chose **暂不安排** (defer) for a real logoff/reboot window; A10 therefore remains deliberately BLOCKED, not silently dropped. Failure modes `docs/V2_AUTOSTART_INSTALL_FAILURE_MODES.md` |

## 6. Transport ladder and PQ

| Item | Status | Evidence |
|---|---|---|
| Tier 1 (tailnet direct/DERP) and Tier 3 (delay relay over tailnet), Tier 2 retired | PASS (prior E2E, ladder doc) | `V2_TRANSPORT_LADDER_STATUS.md`; `ssh-reverse` rejected |
| Signed path reports/decisions, arbiter with hysteresis | PASS(unit) + PASS(model) | `internal/transport/v2` tests; TLC path-gate invariants |
| Real DERP path in this E2E | PASS | `pong ... via DERP(local)`; traffic went over DERP (direct not established) |
| PQ-only SSH KEX on the Node leg | PASS (real E2E) | `kex: algorithm: mlkem768x25519-sha256`; sshd effective `KexAlgorithms` gated |
| Hybrid WireGuard handshake evidence (both ends) | PASS (DERP path) | `docs/V2_PQ_ACCEPTANCE.md`: Node log `Received handshake initiation (hybrid)` / `Sending handshake response (hybrid)` and controller log `Sending handshake initiation (hybrid)` / `Received handshake response (hybrid)` at the same timestamp; both peers `Cap 152`; `ssh -vvv` `kex: mlkem768x25519-sha256`; `sshd -T` and `ssh -G` both show the PQ-only pair; below-floor client (1.104.7, cap 148) cannot complete a hybrid handshake (`tx 1248 rx 0`, no session) while the cap-152 client succeeds |
| TUN-mode client PQ evidence | PASS (real E2E, non-direct path) | `docs/V2_PQ_ACCEPTANCE.md` TUN section: root WSL `tailscaled --tun=tailscale0`, `TUN=true`, `ip route ... dev tailscale0`, hybrid WireGuard initiation/response, `ssh -vvv` PQ KEX and `TUN_PQ_OK`; `accept-tun.sh` 8/9 PASS with only the direct-path check failing |
| Direct (non-DERP) path PQ | PASS (two-namespace real E2E) | `docs/V2_PQ_ACCEPTANCE.md` direct section: two TUN tailscaled peers on bridge `10.200.0.0/24`; measured `pong ... via 10.200.0.11:45031` (no DERP), `active; hybrid-pq; direct ...`, hybrid handshake both ends, PQ SSH KEX and `DIRECT_PQ_OK`, `NO_CERT_DENIED`; `accept-direct.sh` all checks PASS |
| 102 control-plane PQ evidence | PASS (real E2E, 102) | `docs/V2_PQ_ACCEPTANCE.md` §102: Headscale v0.29.8 on `debian-h61` (TLS `CN=outboundall-102e2e`, DERP region 995 `hs102`); path `via DERP(hs102)`, no direct; netmap self/Node `Cap 152` (1.106.4 / 1.106.3-dev); controller log has both hybrid directions (`Sending/Received handshake … (hybrid)`); `ssh -vvv` `kex: mlkem768x25519-sha256` + `PQ102_OK`; Node `sshd -T` PQ-only; classical KEX rejected; red `FORCE_CLASSICAL=1` fails the PQ KEX check. Failure modes: `docs/V2_PQ_102_FAILURE_MODES.md` |
| Below-capability negative test | PASS(unit) | `ErrCapTooOld` paths |
| Headscale/DERP outage recovery E2E | PASS (local DERP + direct path + remote 102) | `docs/V2_E2E_OUTAGE.md`: Headscale+DERP killed → `/health` 000, session output frozen (11 lines over 10 s), new connection runs no command and creates no session; restart → health 200 in 2 s, new SSH works in 2 s, reconnect logs both ends (`netmap received` / `lite map update` / `new contact via derp`), and the pre-outage session resumes (11 → 38 lines). Direct-path outage: `docs/V2_E2E_DIRECT_OUTAGE.md` — blackhole on `10.200.0.11`, control `/health` 200 throughout, no pong/DERP, frozen `53→53` over 12 s, new SSH rc 124; recovery direct ping, new SSH rc 0, session resumed `53→106` after 21 s. Remote 102: `docs/V2_E2E_REMOTE_102_OUTAGE.md` — service stop (client 000, 102 host alive) freezes `19→19`, new SSH rc 124, restart resumes `19→45`; `tc` egress drop to 192.168.1.102 (client 000, 102 loopback 200 via Windows SSH) freezes `45→45`, new SSH rc 124, filter removal + tunnel restart resumes `45→96`; final both 200 |

## 7. Formal model and CI

| Item | Status | Evidence |
|---|---|---|
| TLA+ model: lifecycle, admission caps, device revocation | PASS(model) | previous TLC run |
| TLA+ model: user-level grant/revocation (`NoUnauthorizedUserAccess`, `NoNewSessionAfterUserRevocation`, `UserRevocationClosesAllUserSessions`, `NoDeviceIdentityConfusion`) | PASS(model) | TLC 2.19: 2,201,137 generated / 212,976 distinct / depth 23 / no error / exit 0 (`formal/TLC-OutboundAllV2.log`) |
| CI: gofmt, vet, test (ubuntu+windows), race, govulncheck, fuzz smoke, named v2 suites, TLC, build matrix (6 targets) | PASS | run 48526141196 all jobs success; govulncheck added this phase |
| Coverage boundary of the model | documented | `formal/README.md` (3 task-book invariant names are implementation-level; CA/protocol/timing are out of model scope) |

## 8. Real Windows E2E (single Node) — summary

PASS: standard user, no UAC, portable OpenSSH 10.4p1, Headscale enrollment
(short-lived key, env var only), tsnet, bridge, user-level authorization,
SSH User CA, exec, PTY, user revocation (close + deny + audit + persistence),
graceful stop with process-tree cleanup, restart recovery with state reuse,
dry-run purity. Re-run on **Headscale v0.29.8** (2026-12-11): **PASS** — see
`docs/V2_E2E_PHASE10_WINDOWS.md` § "Re-run on Headscale v0.29.8".

Not PASS in this run: one-line installer + enrollment integration
(NOT IMPLEMENTED), OutboundAll controller CLI as the data path (UNVERIFIED;
official Tailscale client used), hybrid WireGuard evidence (UNVERIFIED),
two-distinct-Windows-logon / multi-B / outage scenarios (UNVERIFIED;
two independent Node instances on one host are PASS — see
`docs/V2_E2E_DUAL_NODE_SAME_HOST.md`), denied-reconnect TCP is
not reset promptly (robustness gap; no session, fail closed).

## Production NO-GO list

1. Hosted/signature-verified installer + automatic enrollment — the Go-side
   minimal backend is PASS(unit) (manifest signature/expiry, HTTPS fetch with
   size cap, bootstrap gate ordering, one-time enrollment, env-only key
   confinement; see `docs/V2_INSTALLER_HOSTED_FAILURE_MODES.md`). The
   **local hosted bootstrap chain is PASS (real local E2E)**: an HTTPS
   manifest endpoint, a real ed25519 release key, and `scripts/install.ps1`
   calling `OutboundAll v2 release verify`
   (`installer.VerifyReleaseWithTrustedSigner`) before executing the
   payload; valid execution passed, wrong signer/tampered payload/HTTP
   downgrade were rejected (`docs/V2_HOSTED_BOOTSTRAP_E2E.md`). The
   **102-side Headscale HTTP automation behind `KeyIssuer` is now
   PASS(unit composition) + PASS(live endpoint)**: the new
   `TestEnrollerControlHeadscaleIssuerIntegration` exercises the real
   `HTTPEnroller` → real Control `/enroll` handler → real
   `HeadscaleIssuer` → HTTP(S) Headscale API chain (path/bearer/user/short
   single-use key, replay, header mismatch, malformed response; red by
   changing the issuer path), and the live 102 control endpoint minted a
   real v0.29.8 PreAuthKey (`docs/V2_CONTROL_DEPLOY_102.md`). Release-key
   **distribution/rotation verification is PASS(unit + CLI + bootstrap
   argument propagation)**: a multi-key trust set supports old-only,
   old+new overlap and new-only retirement; malformed/duplicate/empty sets
   and signers outside the set fail closed; the CLI accumulates repeated
   `--trusted-signer` flags and `install.ps1` forwards one flag per key
   (`docs/V2_RELEASE_SIGNER_ROTATION_FAILURE_MODES.md`). The **external
   signer / HSM custody boundary is PASS(unit + CLI)**: `SignReleaseWithSigner`
   delegates signing to a `ReleaseSigner` so the product never reads the
   private key, `ExecSigner` passes only canonical `URL+"\n"+SHA` bytes on
   stdin to an external command and verifies the returned hex signature
   against a pinned public key (nonzero/malformed/wrong-key/timeout/oversize
   fail closed; `--key` and `--signer-command` are mutually exclusive;
   `docs/V2_RELEASE_KEY_CUSTODY_FAILURE_MODES.md`). The **public-endpoint
   preflight verifier is PASS(unit + CLI)**: `VerifyPublicReleaseEndpoint`
   rejects plain HTTP, loopback/RFC1918/CGNAT/tailnet/ULA/link-local
   addresses and any certificate chain that does not verify against the trust
   store in use, and can bind a hosted manifest to the served URL/digest and
   the trusted signer set (`docs/V2_PUBLIC_ENDPOINT_PREFLIGHT_FAILURE_MODES.md`).
   The **local
   public-interface HTTPS endpoint closed loop is PASS (real local E2E)**:
   `v2 release sign` (real PKCS#8 Ed25519), `v2 release verify-manifest`
   before payload fetch, `scripts/release_static_server.py` TLS static host,
   and `scripts/install.ps1`; success prints `MANIFEST VERIFIED` →
   `RELEASE VERIFIED` → payload, URL swap is rejected with no payload
   request, and wrong signer/tampered/expired/HTTP/traversal/POST fail
   closed (`docs/V2_HOSTED_PUBLIC_ENDPOINT_FAILURE_MODES.md`). Still NOT
   IMPLEMENTED: a deployed public-internet HTTPS endpoint (public DNS/CA),
   actual production HSM hardware/custody ceremony (the `ExecSigner` boundary
   is code-side only and its tests use a fake external command), key
   distribution infrastructure/rotation ceremony, and real root execution of
   the system-level 102 install (the automation and its tests exist; the 102
   host has no root for the agent).
2. Durable Control API store and Headscale HTTP automation — the store is
   PASS(unit) (hash-only persistence, state across reload, catalog pins) and
   `HeadscaleIssuer` is PASS(unit)+PASS(live) against real Headscale
   v0.29.7/v0.29.8, and the 102 enrollment HTTP endpoint is PASS(unit) +
   PASS(live endpoint) (`v2 control serve` over TLS → real PreAuthKey,
   replay rejected, store hash-only). The no-root **user-level deployment
   automation** is PASS(unit + local wrapper harness): `v2 control
   install-user` / `scripts/install-control-102.sh` validate listen/HTTPS,
   copy the binary 0755, write a 0600 env from protected files, install the
   hardened user unit 0644 and run daemon-reload/enable/restart
   (`docs/V2_CONTROL_DEPLOY_AUTOMATION_FAILURE_MODES.md`). The **root
   system-level deployment automation** is PASS(unit + local root-path
   harness): `v2 control install-system` /
   `scripts/install-control-102-system.sh` refuse non-Linux and non-root
   before any write, create the service group/user when missing, install the
   binary 0755, a 0600 root-only env, TLS material 0644/0640 (chowned before
   the rename), a hardened system unit and then run
   daemon-reload/enable/restart; the harness ran the real install as root
   inside an unprivileged user namespace and the non-root run wrote nothing
   (`docs/V2_CONTROL_SYSTEM_DEPLOY_AUTOMATION_FAILURE_MODES.md`). Still NOT
   IMPLEMENTED: executing the **system-level/root** deployment on the real
   102 host (no root there), and the new script has not yet been executed
   against the real 102 systemd instance (the manual user-level install
   remains the live 102 evidence).
   The admin
   invite-creation surface is now PASS(unit)+PASS(live surface): bearer
   authentication (constant-time), 401 on missing/wrong, 503 when
   disabled, token never persisted; the local CLI stays available behind
   OS-level access to the control dir. The unit generator, its golden
   artifact, the tailnet-only listen constraint and `systemd-analyze`
   parsing are PASS(unit); manual install steps live in
   `docs/V2_CONTROL_DEPLOY_102.md`.
3. Two-distinct-Windows-logon isolation E2E — **BLOCKED** (two independent
   Node instances on one host: PASS in `docs/V2_E2E_DUAL_NODE_SAME_HOST.md`).
   Assessment 2026-12-11: `tkmta` is enabled but has **no active
   console/RDP logon** (`quser` = `takomi` only; interactive
   `Win32_LogonSession` only for `takomi`), is a MicrosoftAccount with no
   known password, and is an Administrator; the current `takomi` account is
   not an Administrator, so a second local account cannot be created
   either. No password guessing was attempted. Fail-closed preflight
   `.tmp/e2e-windows-users/accept-two-logon.ps1` exits **2 (BLOCKED)** at
   WL1; failure modes are in
   `docs/V2_WINDOWS_LOGON_ISOLATION_FAILURE_MODES.md`. The same-user
   two-Node run is explicitly not counted as this criterion. On 2026-12-11
   the user explicitly chose **暂不安排** (defer) for a second interactive
   logon; NO-GO #3 therefore remains deliberately BLOCKED, not silently
   dropped.
4. Multi-B device E2E — **CLOSED (PASS)**. The three-device scenario is
   PASS(server-side) (`docs/V2_E2E_MULTI_B.md`), automatic admission of a
   new device of an already-granted user is PASS(unit) + PASS (real E2E)
   (`docs/V2_POLICY_PUSH.md`; failure modes in
   `docs/V2_POLICY_PUSH_FAILURE_MODES.md`). Control-side automatic device
   discovery from Headscale is PASS(unit) + PASS(live) as well (`GET
   /api/v1/node` → `policy_devices`, see `docs/V2_POLICY_PUSH.md`), and
   B1 re-login on a new computer is PASS (real E2E) (`docs/V2_E2E_B1_RELOGIN.md`). Prompt client
   teardown with a production TUN client is now **PASS (real E2E)**: a TUN
   client in a network namespace (`td0`, `tailscale0`) was closed remotely
   after `revoke-user` in 57 ms, exit 255, with `closed_sessions=1` and
   `active=0`; new connections were denied
   (`docs/V2_E2E_TUN_TEARDOWN.md`). The userspace-SOCKS controller path
   remains a documented limitation (no local EOF), not the production
   client path.
5. Headscale/DERP outage and recovery E2E — **CLOSED (PASS)**. The
   control/DERP outage is PASS (`docs/V2_E2E_OUTAGE.md`), the direct-path
   outage is PASS (`docs/V2_E2E_DIRECT_OUTAGE.md`: `10.200.0.11/32`
   blackhole, control `/health` 200, frozen `53→53`, new SSH rc 124;
   recovery resumes `53→106` after 21 s), and the **remote 102** service
   outage + **real network partition** are PASS
   (`docs/V2_E2E_REMOTE_102_OUTAGE.md`: service stop freezes `19→19` with
   client health 000 and 102 host alive; `tc` drop to `192.168.1.102`
   freezes `45→45` with 102 loopback 200 via Windows SSH; both recover
   with a new session and pre-outage session resumption).
6. PQ acceptance evidence — **CLOSED (PASS)**. `docs/V2_PQ_ACCEPTANCE.md`
   collects the DERP path with userspace-networking clients, the TUN-mode
   client (`tailscale0`, `TUN_PQ_OK`), and the two-namespace direct path
   (`DIRECT_PQ_OK`, `NO_CERT_DENIED`). The **102** control-plane PQ run is
   now included: Headscale v0.29.8 on `debian-h61` (TLS
   `CN=outboundall-102e2e`, DERP region 995 `hs102`), Windows Node
   `e2e-node-102` + WSL TUN controller `c102-client`, path
   `via DERP(hs102)`, netmap self/Node `Cap 152` (controller 1.106.4,
   Node 1.106.3-dev), controller log hybrid handshake in both directions
   (`Sending/Received` and `Received/Sending`), `ssh -vvv`
   `kex: mlkem768x25519-sha256` + `PQ102_OK`, Node `sshd -T` PQ-only,
   classical KEX rejected, and red `FORCE_CLASSICAL=1` failing the PQ KEX
   check. Failure modes: `docs/V2_PQ_102_FAILURE_MODES.md`.
7. Headscale version floor v0.29.8+ — **CLOSED (PASS)**: the PreAuthKey API
   path is verified against real v0.29.8, and the full single-Node E2E was
   re-run on **Headscale v0.29.8** (commit `5aeae67c551d`) on 2026-12-11:
   enrollment, DERP, SSH User CA/PQ KEX, exec/PTY, revocation + persistence,
   graceful stop and restart recovery all passed
   (`docs/V2_E2E_PHASE10_WINDOWS.md` § "Re-run on Headscale v0.29.8").
8. Phase 11 documentation sync — PASS(unit): all ten listed documents now
   carry a dated `Current status (2026-12-10)` banner with the real v2
   commands and links, the three new documents
   (`V2_USER_AUTHORIZATION.md`, `V2_SSH_CA.md`, `V2_CONTROL_API.md`) give the
   operation paths, and `scripts/check_phase11_docs.py` is a CI gate that
   fails on missing banners/new docs, broken doc links, or stale
   "not implemented" claims. Legacy v1 manual bodies are retained with the
   banner marking them as the v1 flow; a full prose rewrite of those manuals
   is not claimed.

Until these close, the status stays **Production NO-GO**.
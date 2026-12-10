# V2 Production Gap Audit — 2026-12-10

Branch: `v2`. Audit base: local HEAD `1f4a75c`; `git fetch --all --prune`
completed. Local v2 is ahead `origin/v2` by 13 commits and behind 0. The
remote-only branch `feat/windows-one-line-enrollment` is a **v1/main-style**
one-command onboarding (invite token via relay helper, `install.ps1`, HTTP
gate). It is not the v2 Headscale/tsnet production path; reusable ideas are
installer signing/stamping/one-line bootstrap, not its protocol.

This is a living gap table. PASS(unit) is not PASS. Old reports are preserved.

| Requirement (task doc) | Actual code/status | Gap / action |
|---|---|---|
| 01 architecture / 02 plan | Both docs exist; 02 is the coding contract; 01 was edited for Tier 2 retirement | Re-sync docs after each phase; do not treat retired Tier 2 evidence as current |
| Bridge.MarkRevoked closes active sessions | `internal/bridge/v2/bridge.go` `MarkRevoked` + `RevokeAll`, tests present | Reuse; wire into runtime/IPC/CLI, no rewrite |
| Registry.RevokeAndSave persists revoke | `internal/enroll/v2/registry.go` present | Extend with user/device/node/headscale-node semantics; preserve legacy peer-only migration |
| PeerRule fields (StableID, NodeKey, Hostname, Tags, LoginName) | Defined in `configv2` and adapter; execution path mainly StableID via `registryAuth` | Add Headscale User ID as primary authorization key; keep device fields for identity/audit only |
| TailnetPeerIdentity | `StableID`, `NodeKey`, `Login`, `CapVersion` available from WhoIs | Add `UserID` resolution from authenticated control-plane, not client claim; keep Login as display only |
| `canonicalTo()` / `config/v2` adapter | Field mapping exists; must audit UserID/Tags/LoginName propagation | Extend with schema v3 mapping; add round-trip tests |
| `v2 node run` | Full Node runtime exists | Add install/status/logs/start/stop/uninstall and protected IPC |
| `machines-v2.json` | Manual cache | Controller auto-discovery from Control API; keep cache with strict host-key pin |
| V2_ENROLLMENT_CLOSURE | Manual PreAuthKey | Headscale API automation via 102 Control service; short-lived single-use tokens |
| Controller E2E used SOCKS5/WSL forwarder | Not production direct evidence | Must test official Tailscale or embedded tsnet with real Headscale/DERP |
| Node status CLI + IPC | Not implemented | Add Named Pipe (current-user SID ACL) / UDS (0600) with status, grant/revoke, stop, policy reload |
| Hot revoke device/user | `bridge.RevokePeer/RevokeAll` exist; CLI/runtime wiring missing | Add four distinct revoke operations (app device, app user, Headscale A node, Node uninstall) |
| User-level authorization | Absent; StableID-only | Registry v3 with users/devices/nodes, user primary key, legacy device-only migration preview |
| SSH User CA | Absent | Control service CA, Win32-OpenSSH `TrustedUserCAKeys`/principals validation, short-life certs, renewal, KRL optional |
| Control API on 102 | Absent (only manual Headscale/DERP PoC) | Implement enrollment, catalog, grants, CA sign, policy sync; management credential stays server-side |
| One-line Windows install | Remote branch does v1-style only | v2 signed HTTPS installer, no admin, auto port allocation/reservation, user-level autostart |
| Controller auto-login/discovery | Manual `machines-v2.json` + pin | Implement `controller login/list/status/shell/exec` using Control API, official or embedded tsnet |
| TLA+ model | Lifecycle/authorization model exists | Extend with users/devices/Node grants/CA/revocation invariants listed in Phase 10 |
| CI / PQ / E2E | Existing unit and archived E2E; old Tier 2 evidence no longer current | Re-run production-shaped E2E; keep results in new acceptance report; mark BLOCKED honestly |

## Execution order (aligned with task Phase 12)

1. **Foundation first (in progress):** user-level identity and authorization
   schema v3 with explicit legacy migration; no silent expansion of grants.
2. **Node control plane:** status IPC + revoke/grant/stop/reload wiring into
   existing `node/v2` runtime and `bridge/v2` registries.
3. **Control API + enrollment automation** on 102; Headscale API audited
   before implementation; management token confined to server.
4. **SSH User CA** after user identity/authorization is stable; Windows
   OpenSSH CA support verified with the pinned portable package before use.
5. **Node one-line installer and autostart**; reuse v1 installer hygiene
   (signed/stamped HTTPS bootstrap), not v1 relay protocol.
6. **Controller login/discovery**, official client and optional embedded
   tsnet proxy.
7. **Failure recovery matrix, TLA+, CI, real Windows/102 E2E**, then final
   acceptance report with PASS / PASS(unit) / PASS(model) / UNVERIFIED /
   BLOCKED / NOT IMPLEMENTED.

## Immediate next commit

Implement `internal/authorize/v3` (or equivalent) with typed Headscale user
identity, device identity, node grant, schema v3 registry, migration preview,
and fail-closed checks. Wire it into `bridge/v2` authorization through a small
adapter without deleting v1/main or old evidence.

## Progress log — 2026-12-10 (Phase 0 + Phase 2 + Phase 1.2 foundation)

Completed in this run:

- Phase 0 gap audit (this file) and publication of the full task book as
  `docs/V2_PRODUCTION_TASK.md` on branch `v2` (commit `f0096b2`, pushed).
- Phase 2 foundation: `internal/authorize/v3` with stable Headscale User ID
  (`WhoIsResponse.UserProfile.ID`) added to `TailnetPeerIdentity`; user-level
  authorization, device revocation independence, one-user-many-devices,
  legacy peer-only migration preview, and `UsersForDevices`.
- Phase 1.2 foundation: `internal/node/v2/ipc` with protected dispatch
  (status/grant/revoke-device/revoke-user/stop/policy-reload), Linux UDS
  peer-UID check, Windows named pipe with SDDL DACL granting only the current
  user SID, `v2 node status/logs/stop` CLI through the IPC, and
  `v2 node run` starting the IPC transport. `v2 node start/uninstall` are
  explicitly NOT IMPLEMENTED until the installer phase.

Test evidence:

- `go test ./... -count=1` PASS.
- `GOOS=windows go build ./...` PASS; `GOOS=linux go build ./...` PASS.
- Red-green calibration (behavior disabled, symbols preserved): IPC authz
  test `TestOtherUserCannotMutate` failed with `--- FAIL` when the ACL check
  was disabled; `TestUsersForDevicesDistinct` failed with `--- FAIL` when the
  device→user mapping was disabled; `TestFormatNodeStatusContainsRequiredFields`
  failed when the SESSIONS field was removed. All restored tests are green.
- `go test -race` is **BLOCKED (environment)**: `runtime/cgo: C compiler "gcc"
  not found` in this shell. This is not a code failure and is not counted as a
  race pass.

Remaining Phase 1.2/1.3 work: full background Node lifecycle (start/uninstall),
Control API grant persistence (local IPC grant currently records a policy-sync
intent only), and CLI revoke commands wired through the IPC to runtime and
audit log.

## Progress log — Phase 1.3 (four distinct revocations)

Implemented `internal/revoke`: `RevokeDevice`, `RevokeUser`,
`RevokeHeadscaleNode` (expire/remove), and `UninstallNode`, each audited and
kept distinct. User/device revoke persists through `authorize/v3`
`Revoke*AndSave`; active Bridge sessions are closed through
`revoke.SessionCloser` before the registry is marked revoked. Audit events are
appended to `<data>/logs/audit.jsonl` by `FileAuditor` (0600, one JSON object
per line). IPC gained `revoke-node` and `uninstall-node` ops; CLI added
`OutboundAll v2 access revoke-device|revoke-user|revoke-node|uninstall`.

Testing (writing-tests discipline):
- Failure modes covered: sibling device survives device revoke; user revoke
  closes all devices and persists; Headscale node revoke does not change app
  authorization; uninstall does not change app authorization; audit failure
  fails the operation; missing targets rejected; audit file contains complete
  JSON lines.
- Red-green evidence (behavior disabled, symbols preserved):
  `TestRevokeUserClosesAllDevicesAndPersists` failed with
  `closed=0 want 2` when the device-loop was disabled;
  `TestFileAuditorAppendsProtectedJSONL` failed with `incomplete audit event`
  when the event fields were disabled;
  `TestV2RevokeNodeModeValidation` failed with a clear assertion when mode
  validation was disabled. Restored tests are green.
- `go test ./... -count=1`, `GOOS=windows go build ./...`, and
  `GOOS=linux go build ./...` all pass.

Remaining: Headscale client and local uninstaller are still injected as nil
in `v2 node run`, so `revoke-node` and `uninstall` correctly fail with
`NOT IMPLEMENTED` until the Control API/installer phases supply them. This is
not counted as production acceptance.

## Phase 3 status

`internal/sshca`, CA-aware sshd config generation, CA file ACL hardening, and
a clean-harness Win32-OpenSSH certificate-login E2E are implemented and
verified (see `docs/V2_SSH_CA_FAILURE_MODES.md`). Both `cert-authority` and
`TrustedUserCAKeys` + `AuthorizedPrincipalsFile` paths succeeded with
`mlkem768x25519-sha256` KEX. The earlier failure was caused by inherited
`BUILTIN\Users` write ACL on authorized_keys/principals; `HardenCAFiles` now
tightens these files before sshd starts.

## Progress log — Phase 4–6 foundation (2026-12-10)

Added `internal/control/v2`: in-memory Control API backend with one-time,
user-bound, expiring, revocable invites; raw tokens are never stored (only
SHA-256 hashes); Node Catalog is separate from Headscale device data and has
no management-secret fields. `AnchorFromCatalog` converts verified catalog
records to Controller anchors with a mandatory strict host-key pin and the
PQ-only KEX allowlist. CLI added `OutboundAll v2 admin invite create --user`
with a one-line installer URL; Headscale HTTP enrollment remains an injected
server-side dependency and no admin token is sent to A/B.

Failure-mode register: `docs/V2_CONTROL_FAILURE_MODES.md`. Red-green evidence:
- stale/one-time invite tests were seen red against the initial stub
  (`control: not implemented`);
- `TestInviteIsSingleUseAndUserBound` failed with `one-time token was reusable`
  when both single-use defenses were disabled;
- `TestAnchorFromCatalogRequiresPinAndCopiesPQPolicy` failed with
  `catalog entry without pin accepted` when the pin check was disabled;
- `TestV2AdminInviteRequiresArgs` failed with a usage-error assertion when the
  CLI validation was disabled.

All restored tests pass.

Remaining (not claimed): Headscale HTTP API wiring, persistent Control store,
Node auto-report/update of catalog, Controller list/status consuming the
catalog, installer, and production 102 E2E.

### Phase 4–6: Controller discovery foundation (2026-12-10)

`v2 controller list --discover --user <verified-user-id>` now builds its view
from the Control API Node Catalog through `DiscoveryRegistry`, filters by the
verified Headscale User ID, and keeps strict host-key fingerprints plus the
PQ-only KEX allowlist in each generated Anchor. It does not modify the local
`machines-v2.json` cache in this minimal implementation and does not bypass
strict pin verification.

Red-green evidence: `TestDiscoveryRegistryFiltersUserAndKeepsPins` failed with
`missing strict pin` when the user filter was pointed at the wrong account, and
`TestV2ControllerDiscoverRequiresUser` failed with a usage-error assertion when
the CLI validation was disabled. Restored tests pass.

Still NOT IMPLEMENTED: Headscale HTTP enrollment automation, persistent Control
store, Node auto-report/update of the catalog, and `--discover` writing/refeshing
the machine cache.

## Progress log — Phase 5/8 installer and autostart foundation (2026-12-10)

Added `internal/installer/v2`: bootstrap SHA-256 gate, port allocation with
per-user reservation files, idempotent plan that hashes the enrollment token
and reuses existing tsnet state, `ApplyWithOptions` with an injected runtime
verification hook (READY is never returned without it), scoped rollback, and
user-level autostart command generation/validation. CLI now has
`v2 node install --token ... [--dry-run]`, detached `v2 node start`, and
`v2 node uninstall [--reset]` that keeps tsnet state and host keys by default.

Failure-mode register: `docs/V2_INSTALLER_FAILURE_MODES.md`. Red-green evidence:
- all installer tests were red against the stub (`installer: not implemented`);
- bootstrap hash test failed with `tampered bootstrap accepted` when the hash
  gate was disabled;
- `TestAutostartRejectsLegacyCommand` failed with `legacy autostart accepted`
  when command validation was disabled;
- `TestApplyWithVerifierFailureNeverReportsReady` enforces that a missing/failed
  verifier never yields READY.

`go test ./... -count=1`, `GOOS=windows go build ./...`, and
`GOOS=linux go build ./...` pass.

Still NOT IMPLEMENTED: real HTTPS installer hosting and signature
verification, Control API-driven enrollment during install, persisted Control
store, and real one-line install/autostart E2E on Windows and 102.

## Progress log — Phase 7/9 security-baseline recovery (2026-12-10)

Fixed the highest-risk recovery gap: the bridge now authorizes through the
same user-level v3 registry that IPC/CLI revocation mutates. Previously
`revoke-user` marked the v3 registry revoked but the bridge still consulted
the v1 StableID-only registry, so revoked users could keep opening sessions.

- `internal/authorize/v3.AuthorizeFor`: bridge authorization with
  fail-closed identity requirements, user-first revocation checks (legacy
  devices cannot bypass), device key matching, node grants, and PQ capability
  floor.
- `internal/node/v2`: `registryAuthorizer` prefers `AuthorizeV3` and falls
  back to the v1 registry only when no user-level registry is configured.
- Failure-mode register: `docs/V2_RECOVERY_FAILURE_MODES.md` (S1–S10).
  S1/S7 covered by `internal/authorize/v3` bridge tests; S8 double-revoke
  idempotency test added. S2 revoke-vs-reconnect race is covered by existing
  bridge race tests (`hardening_test.go`); S3/S6 fail-closed admission is
  covered by transport Manager tests (`transport_test.go`). S4/S5/S10 remain
  covered by existing bridge/runtime tests; real 102/Headscale outage E2E is
  still open and not counted as PASS.

Red-green evidence: `TestBridgeAuthorizeUsesUserLevelRevocation` failed with
`revoked user still authorized over bridge: ok=true` when the user-revocation
check was disabled. Restored tests pass.

`go test ./... -count=1`, `GOOS=windows go build ./...`, and
`GOOS=linux go build ./...` pass.

## Progress log — Phase 10 TLA+ user-level authorization model (2026-12-10)

Extended `formal/OutboundAllV2.tla` with user-level authorization and
revocation:

- New constants `UserIds`, `NodeIds`, `LocalNode`; new variables
  `userRegistry` (user → node grants), `userRevoked`, `deviceOwner`
  (verified device→user records; no record = fail closed).
- New actions: `BindDevice` (verified ownership binding), `GrantUser`
  (explicit grant for `LocalNode`, idempotent), `RevokeUser` (user
  revocation linearization point — atomically marks the user revoked and
  closes every pending lease and active session whose device belongs to
  that user).
- `Authorize` now includes the user-level check (`PeerUserGranted`) in the
  same atomic step as device checks; ownership records are retained across
  revocation and admission fails closed, matching the v3 registry
  implementation.
- New invariants: `NoUnauthorizedUserAccess`,
  `NoNewSessionAfterUserRevocation`, `UserRevocationClosesAllUserSessions`,
  `NoDeviceIdentityConfusion`.

TLC PASS(model) evidence (real run, `formal/TLC-OutboundAllV2.log`):

```text
TLC2 Version 2.19 of 08 August 2024 (rev: 5a47802)
Model checking completed. No error has been found.
2201137 states generated, 212976 distinct states found, 0 states left on queue.
The depth of the complete state graph search is 23.
exit=0
```

State space grew from 28K (device-only model, 2026-12-05) to ~2.1M
generated / 213K distinct states; fingerprint collision estimate 3.1E-9.
Coverage boundary documented in `formal/README.md`: three task-book
invariant names are covered at the implementation level, not modeled
(`OneUserMayHaveMultipleDevices` is a transition property — covered by
`TestOneUserMultipleDevices` / `TestDeviceRevokeDoesNotAffectSibling`;
`OneDeviceCannotImpersonateAnotherUser` is subsumed by
`NoDeviceIdentityConfusion` + `TestNoCrossUserAccess`;
`NoCertificateForUnauthorizedPrincipal` is SSH CA scope — covered by
`internal/sshca` tests).

Still open in Phase 10: real Windows/102 E2E, and the Production
Acceptance Report. (CI gate wiring resolved: gofmt/vet/race/govulncheck
are in ci.yml; the new v3/IPC/installer/control/revoke/sshca suites are
covered by the whole-repo `go test ./...` and `go test -race ./...`
gates, so no per-suite named step is required.)

## Progress log — Phase 10 CI gate repair (2026-12-10)

The task-book push (run 48492563324) had already failed `go test -race`
in `v2 hardening gates`: `TestRuntimePathGateFailsClosedOnChannelError`
wrote `stubChannel.failAll` after `startPathRunner` spawned the runner
goroutine, racing with the runner's concurrent `Submit`. Reproduced
locally with `-race` (WSL, go1.27), fixed by setting `failAll` before the
runner starts (same fail-closed intent, strictly stronger: the first
cycle fails). Full `go test -race ./...` green locally.

CI gates now: gofmt + vet + test (ubuntu/windows) → race + govulncheck
(newly added, @latest) + fuzz smoke + named v2 suites + TLC model check
(download of pinned tla2tools v1.8.0). Workflow prechecked with
`scripts/precheck_workflows.py` (21 run blocks PASS).

## Progress log — Phase 10.2 real Windows E2E (2026-12-10)

First real end-to-end single-Node run (full record:
`docs/V2_E2E_PHASE10_WINDOWS.md`): standard Windows user, portable
Win32-OpenSSH 10.4p1, Headscale v0.29.7 in WSL with embedded DERP over
TLS (self-signed cert trusted at user level), tsnet node 100.64.0.5,
official tailscale 1.106.4 client in userspace/SOCKS5 mode as the
controller, SSH User CA certificates, ML-KEM KEX.

PASS: V2 NODE READY; DERP path (`pong via DERP(local) 2ms`); exec+PTY;
CA cert auth (`Accepted publickey ... ED25519-CERT`); user revocation
(closed=1, active=0, audit, persisted, denied reconnect, survives
restart); graceful stop exits the process and frees the port without
sshd orphans; restart recovery reuses tsnet state (same IP);
installer dry-run purity.

The run found and the same commit (`4463d54`) fixed six defects that
made `v2 node run` unusable on Windows: dropped Transport in
canonicalTo, single-backslash pipe prefix, net.FileListener on pipe
handles, per-user-only pipe names (stale node answered stop for a new
one), IPC stop not exiting the process, and backslash paths in
generated sshd_config (AuthorizedPrincipalsFile unreadable).
Red-first tests added where testable; Windows-only pipe round-trip test
runs in the windows-latest CI leg.

Known gaps (documented in the E2E doc and acceptance report): denied
reconnect TCP stays open until client timeout (fail closed, no session;
robustness gap), installer auto-enrollment NOT IMPLEMENTED, controller
CLI not used as the data path, hybrid WireGuard evidence not captured,
multi-user/multi-B/outage scenarios not run, Headscale v0.29.7 vs the
required v0.29.8+.

`docs/V2_FINAL_ACCEPTANCE.md` now carries the Phase 10.4 acceptance
report: status stays Production NO-GO with an explicit list of the eight
open NO-GO items.

## Progress log — two independent Nodes on one host (2026-12-10)

Ran the same-host isolation E2E (full record:
`docs/V2_E2E_DUAL_NODE_SAME_HOST.md`). Two Nodes with independent data
dirs / sshd ports (19022/19023) / tailnet listens (:2222/:2223) / IPC
pipe names (data-dir hash suffix) / Headscale users (e2e-alice, bob) /
v3 grants were READY simultaneously on one Windows host.

PASS: four-case authorization matrix (alice→A and bob→B granted;
both cross-user attempts denied with zero sessions); A stop leaves B
ready and usable (`B_SURVIVES`); `revoke-user 1` on A denies alice and
leaves B's registry active and bob's shell working
(`B_OK_AFTER_A_REVOKE`).

Limitation: the two-distinct-Windows-logon variant was not run — `tkmta`
is an administrator, has never logged on, and its password is unknown;
no password guessing was attempted. Acceptance report updated: the
NO-GO item is now specifically the two-logon variant.

Operational notes: WSL /tmp was cleared between sessions (Headscale TLS
cert/client keys regenerated); a fresh Headscale needs an ACL policy or
the tailnet itself blocks traffic (allow-all ACL installed so the
application-layer isolation is what is tested); batch-style restarts
can leave duplicate Node processes, cleared with `taskkill /T /F`
before the clean final run.

## Progress log — hosted installer + automatic enrollment backend (2026-12-10)

NO-GO #1 moved from "not implemented" to a PASS(unit) Go-side minimal
backend, with the remaining infrastructure gaps named explicitly.

Failure modes: `docs/V2_INSTALLER_HOSTED_FAILURE_MODES.md` (H1–H12).
Implemented (all with red-first tests and revert red checks):

- `installer.ReleaseManifest` + `ValidateRelease`/`VerifyRelease`: HTTPS
  URL required, full SHA-256, ed25519 signer+signature, expiry; the
  signature covers URL+digest so a URL swap fails.
- `runBootstrapInstall`: validate → fetch → verify → apply ordering; no
  download for an invalid manifest, no apply on tamper.
- `HTTPSFetcher`: HTTPS-only, 1 MiB cap, timeout, non-200 fails closed.
- `control.EnrollNode` + `KeyIssuer`: one-time invite redeem, user-bound,
  expiry, single-use; key returned in memory only.
- `installer.PrepareEnrollment` + `launchDetachedNode`: the plan carries
  only the env var NAME; the detached Node receives the key solely via
  `cmd.Env`; keys are deleted from the in-memory map after the run.
- CLI: `v2 node install --enroll --control-url ...` performs enrollment
  before apply and aborts on failure; `HTTPEnroller` is HTTPS-only.

Still NOT IMPLEMENTED: hosted HTTPS endpoint, published release signing
key, the PowerShell bootstrap that calls this verifier, and the 102-side
Headscale HTTP automation behind `KeyIssuer`.

## Progress log — durable control store + Headscale HTTP issuer (2026-12-10)

Continued NO-GO #2 with red-first tests:

- `control.Save` / `control.LoadService`: atomic JSON store with
  restrictive permissions; invites persist **hash only** (test fails if
  the raw token appears in the file), used/revoked state survives reload
  (combined revert needed both defenses disabled to go red), catalog
  entries keep the strict host-key pin.
- `control.HeadscaleIssuer`: POST /api/v1/preauthkey with Bearer API key;
  requests are `reusable=false`, `ephemeral=false`, user-bound and carry a
  short expiry; 401/malformed/missing-key/500 all fail closed without
  echoing secrets; plain HTTP rejected by policy.
- Live integration: env-gated `TestHeadscaleIssuerLive` created a real
  PreAuthKey on Headscale v0.29.7 (`--- PASS (0.33s)`), not just httptest.

Still NOT IMPLEMENTED: the 102-side HTTP endpoint that serves enrollment
(combining the store, the issuer and the invite flow) and its deployment.

## Progress log — Headscale v0.29.8 version-floor check (2026-12-10)

Downloaded the real v0.29.8 release binary (`headscale_0.29.8_linux_amd64`,
`.e2e-deps/` — gitignored) and ran a second Headscale instance (port
18082, own DB/TLS/DERP region) in WSL. The env-gated live issuer test
created a real PreAuthKey through `POST /api/v1/preauthkey` on **v0.29.8**
(`--- PASS, 0.50s`), closing the "used v0.29.7" deviation for the
enrollment API path. The full single-Node E2E was not re-run on 0.29.8;
its evidence remains v0.29.7 and is labelled as such.

## Progress log — 102 enrollment endpoint (2026-12-10)

Implemented the 102-side enrollment HTTP endpoint with red-first tests:

- `control.UserForToken` derives the invite's bound user server-side; the
  `X-Verified-User` header is only a consistency check (403 on mismatch).
- `control.NewEnrollHandler`: GET-only, token required, 401 for unknown/
  expired/used/revoked, 502 when issuance fails, JSON reply
  `{node_id, pre_auth_key, expires_at}`, no-store cache header, no secret
  echo. Expiry needed both the lookup and Redeem checks disabled for a
  revert red (dual defense recorded honestly).
- `control.EnrollNodePersisted`: redeem → save used state → mint key; a
  store failure aborts before any credential is issued, so a restart
  cannot replay an invite whose used state wasn't saved.
- CLI: `v2 admin invite create` now persists the invite (hash only) to the
  control store; `v2 control serve --listen --store --headscale-url
  --api-key-env --tls-cert --tls-key` validates config (TLS, HTTPS
  Headscale, env-only API key) before binding and serves the handler.
- Installer chain: `HTTPEnroller` ↔ handler wire test (200 + replay 401);
  the route-rename revert produced `enrollment rejected with status 404`.

Live run: TLS `v2 control serve` against real Headscale v0.29.8 returned a
real `hskey-auth-...` for a persisted invite, replay 401, and the store
contained used state with no key material.

Still NOT IMPLEMENTED: 102 systemd deployment, tailnet-only exposure, and
admin-surface authentication.

## Progress log — 102 deployment unit and tailnet-only listen (2026-12-10)

Red-first additions for the control-plane deployment:

- `ValidateListenAddress`: loopback or tailnet prefixes only; rejects
  `0.0.0.0`, `[::]`, public IPs and bad host:port before binding. The
  first revert was masked by the CIDR fallback; the test was strengthened
  to require the "all interfaces" rule specifically, then produced the
  assertion red.
- `BuildSystemdUnit`: hardened unit (NoNewPrivileges, ProtectSystem=strict,
  ProtectHome, PrivateTmp, ProtectKernel*, RestrictAddressFamilies,
  RestrictNamespaces, LockPersonality, MemoryDenyWriteExecute, UMask=0077,
  Restart=on-failure, ReadWritePaths=store dir), EnvFile + env NAME only,
  no key material; golden-tested against
  `internal/control/v2/testdata/outboundall-control.service` (909 bytes);
  `systemd-analyze verify` parses it.
- `v2 control serve` now enforces the same tailnet-only listen policy in
  its config validation (public-listen case added to the CLI tests).
- `docs/V2_CONTROL_DEPLOY_102.md`: manual install steps for 102 (user,
  dirs, TLS, env file 0600, unit install, verify from tailnet, invite).

Still UNVERIFIED: actually installing the unit on the 102 host; admin
invite creation remains a local CLI (no network authn).

Cross-platform catch: the unit generator used `filepath.Dir`, so on
windows-latest the ReadWritePaths value used backslashes and both the
hardening assertion and the golden comparison failed (CI run 48573442060,
assertion red). Systemd units are POSIX artifacts: switched to `path.Dir`.

## Progress log — Phase 11 documentation sync (2026-12-10)

Added a dated `Current status (2026-12-10)` banner to all ten Phase 11
documents (v2 commands, evidence and acceptance links; legacy v1 bodies
retained and marked as v1). New operation-path documents:
`V2_USER_AUTHORIZATION.md`, `V2_SSH_CA.md`, `V2_CONTROL_API.md`.
Two stale lines in the historical enrollment/hardening docs were annotated
as historical corrections instead of being rewritten.

The requirements are executable: `scripts/check_phase11_docs.py` fails on
missing documents, missing banners, missing command paths, broken
repo-relative doc links, and unmarked "v2 node status/revoke NOT
IMPLEMENTED" claims. It started red on the actual tree (missing banners,
missing new docs), then passed after the edits; it now runs as a CI step
in the ubuntu test job (workflow prechecked: 22 run blocks PASS).

## Progress log — admin invite surface authentication (2026-12-10)

Red-first: `NewControlMux` adds `POST /admin/invite` with a bearer token
from `--admin-token-env`:
- constant-time bearer compare; missing/wrong/prefix → 401; method → 405;
  bad body/user → 400; disabled (no env) → 503 for every request.
- invite creation persists hash-only and returns the one-time token plus
  the one-line command; a configured-but-empty admin env refuses startup.
- revert checks: auth off → 200 with full invite (assertion red);
  persistence off → store not written (assertion red). One test first
  passed for the wrong reason (unknown-flag error contained "admin"), so
  it was strengthened to require an admin-specific error and re-run red.
- live TLS run: 200 with bearer, 401 without, 503 when disabled, store
  token_hash=1 / raw token=0; admin token never echoed.

Remaining: installing the unit on the actual 102 host.

## Progress log — real 102 deployment (user-level) (2026-12-10)

`docs/V2_CONTROL_DEPLOY_102.md` was executed on the actual host. 102 has
no sudo and no tailnet interface, so the system unit could not be used;
`BuildUserSystemdUnit` (new, red-first) provides the user-level variant
(no User=/Group=, no ProtectSystem, WantedBy=default.target, same
ExecStart contract). Verified live: unit active, `/admin/invite` 200 with
bearer / 401 without, `/enroll` 200 with a real Headscale v0.29.8
`hskey-auth-…`, replay 401, store token_hash only, `0.0.0.0` refused by
policy. Port 18443 was occupied by an unrelated service → 18444.
Self-signed Headscale required `SSL_CERT_FILE` in the EnvironmentFile
(H30); a failed issuance consumes the invite (H29/H30 documented). The
test deployment was stopped, disabled and removed afterwards; the host
was left clean.

## Progress log — multi-B device E2E (2026-12-10)

`docs/V2_E2E_MULTI_B.md`: one Alice with three devices and Bob as control,
all as separate userspace tailscaled/SOCKS controllers against one Node
(Headscale v0.29.8). Baseline 4/4 connect; `active=4 users=2`; revoke
Alice → `closed_sessions=3`, `active=1 users=1`, alice output streams
frozen while Bob's keeps growing, B1/B2/B3 new connections denied, Bob's
new connection succeeds, audit `closed=3 devices=3`.

Diagnostic note: an earlier liveness run used `kill -0`, which also
succeeds for zombies, producing a false "sessions stayed alive" signal;
re-checking `/proc/<pid>/stat` and output-line growth showed the sessions
were genuinely closed server-side (no data flow). The client SSH process
still lingers because userspace-SOCKS tailscaled does not deliver EOF
(`close write: ... endpoint not connected`), same family as the
denied-connect hang; TUN-mode clients were not available (WSL has no TUN
privileges) and remain UNVERIFIED.

Still NOT IMPLEMENTED: signed Control→Node policy push for automatic
admission of new devices; B1 re-login UNVERIFIED.

## Progress log — PQ acceptance §10.3 evidence (2026-12-11)

Collected and archived in `docs/V2_PQ_ACCEPTANCE.md`:

- Endpoint versions: Node tsnet 1.106.3 (repo build), controller 1.106.4
  (cap 152), below-floor client 1.104.7 (cap 148), Headscale v0.29.7 for
  this run (v0.29.8 separately verified for the enrollment API), OpenSSH
  10.4p1.
- CapabilityVersion: controller self 152, Node peer Cap 152; floor 152.
- WireGuard hybrid logs on both ends at the same timestamp
  (`Received handshake initiation (hybrid)` / `Sending handshake response
  (hybrid)` on the Node; mirror lines on the controller), captured with
  tsnet verbose logs and `tailscaled -verbose=2`.
- SSH: `ssh -vvv` negotiated `mlkem768x25519-sha256`; `sshd -T` effective
  KEX is exactly the PQ pair; `ssh -G` with the pinned flags shows the
  same pair.
- Negative: the 1.104.7 client (device registered, so only the floor
  applies) only sends classical initiations (`Handshake did not complete`,
  `tx 1248 rx 0`); SSH through its SOCKS fails, no session is created. The
  cap-152 client with the same certificate succeeds.

Limits recorded: DERP path only, userspace-networking clients, no 102 in
this run.

## Progress log — Headscale/DERP outage + recovery E2E (2026-12-11)

`docs/V2_E2E_OUTAGE.md`: baseline SSH + a long session; `SIGKILL` on
Headscale (control + embedded DERP) → health 000, session output frozen
for 10 s, a new SSH attempt runs no command and creates no session (fail
closed), Node stays `RUNTIME=ready` with cached netmap; restart → health
200 in 2 s, a new SSH succeeds in 2 s, reconnect logs appear on both ends
(`mapRoutine: netmap received`, `successful lite map update`, `new
contact ... via=derp`), and the pre-outage session resumes (11 → 38
lines). Limits: same host, DERP-only path; remote 102 outage/
partition UNVERIFIED.

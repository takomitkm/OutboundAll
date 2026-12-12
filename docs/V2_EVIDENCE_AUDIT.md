# OutboundAll v2 — Independent Evidence Audit

Audit date: **2026-12-12**
Branch: **`v2`**
Audited HEAD: **`25d4634dccb539742ed4e121b019c7f710c20993`**
Repository: `takomitkm/OutboundAll` (local clone `S:\apps\llm\agentwork\dialhome`)
CI at HEAD: [`48785040992`](https://github.com/takomitkm/OutboundAll/actions/runs/48785040992) — 5/5 jobs success (2026-12-11T12:43Z).
Local tracked working tree at audit start: clean. Fifteen pre-existing untracked build artifacts were left untouched.

## Executive conclusion

1. **Regression found.** The bridge idle-timeout implementation in `internal/bridge/v2/bridge.go:335-386` closes a quiet session at `idle/4`, not at the configured idle time, because `activityConn.last()` returns the Unix epoch before any successful I/O (`bridge.go:396-401`). Reproduced with `scripts/audit_idle_timeout_probe.sh`: configured 400 ms → observed ~100 ms; configured 2000 ms → observed ~500 ms; configured 0 ms → stays open. The existing bridge tests all set `IdleTimeoutMs=0` (`internal/bridge/v2/hardening_test.go:50`), so CI never exercises this path. This is a **REGRESSION** of the "idle timeout" claim introduced by `beb7646`.
2. **Existing PASS claims are partly supported, partly stale.** Unit/integration suites and CI at HEAD genuinely cover large parts of authorization, Control API, installer, SSH argv/PQ policy and revocation. However, many **real E2E claims** rest on 2026-12-10/11 documents whose raw logs live in gitignored `.tmp/` directories, not in tracked `docs/v2-evidence/`. They correspond to ancestor commits, not to freshly reproduced evidence at HEAD.
3. **Evidence metadata is stale.** `docs/V2_FINAL_ACCEPTANCE.md:15-20` cites CI run `48640250035` (head `b5beb8e`, 2026-12-10) while CI at the audited HEAD is `48785040992`. `docs/V2_RESUME_HANDOFF.md:12-13` is based on HEAD `79677b8` and run `48777899088`. `docs/v2-evidence/manifest.md` (2026-12-05) records an old TLC result (TLC 2.16, 28,450 states) while `formal/TLC-OutboundAllV2.log` and the acceptance report record TLC 2.19 / 2,201,137 states. All cited CI run IDs were verified to exist; two failing runs (`48492563324`, `48573442060`) are not cited as current evidence.
4. **TLA+ scope is explicitly bounded.** `formal/README.md` states the model is a state-machine model, not a refinement proof of the Go implementation; CA, wire protocol and timing are out of scope; revocation is atomic in the model while raw TCP teardown latency is left to tests. That boundary must be preserved in reporting.
5. **Production release remains NO-GO.** Real Windows reboot logon, two distinct Windows logons, public DNS/CA deployment, production HSM ceremony and root-level 102 deployment remain BLOCKED/NOT IMPLEMENTED for environmental or authorization reasons. No criterion was lowered and no BLOCKED item is relabeled PASS. See `docs/V2_ACCEPTANCE_EXCEPTIONS.md`.

## Audit method and evidence tiering

- Verified branch/HEAD/status with `git branch --show-current`, `git rev-parse HEAD`, `git status --porcelain`, `git fetch --all --prune`, `git rev-list --left-right --count HEAD...@{upstream}`.
- Verified CI runs and job conclusions via GitHub REST (`gh api`) and the current workflow source `.github/workflows/ci.yml`.
- Ran `go test ./... -count=1` in WSL (Go 1.27.4) at HEAD: PASS, exit 0.
- Generated a machine-readable manifest with `scripts/collect_v2_evidence.py`: `docs/v2-evidence/audit/manifest.json`, including HEAD, OS/toolchain versions, test commands, exit statuses, durations and artifact paths.
- Used `git log`/`git merge-base --is-ancestor` to bind evidence documents to commits and check they are ancestors of HEAD.
- Audited test source directly rather than relying on green CI; CI runs unit/race/fuzz/vet/govulncheck/TLC and named tests but does **not** run real Windows E2E, 102 host, HSM or public HTTPS scenarios.

Tier definitions: **Code Verified** = reproducible unit/integration/static checks; **Environment Verified** = real target OS/network/deployment, with VM/namespace/local-host subclasses recorded; **Production Verified** = real production credentials, HSM, public DNS/CA and target hosts. A lower tier never implies a higher one.

## Baseline evidence table

| Acceptance area | Current status in report | Representative test/evidence | Original evidence | HEAD match | Audit conclusion |
|---|---|---|---|---|---|
| Identity / authorization v3 | PASS(unit) | `internal/authorize/v3` 16 tests; `TestOneUserMultipleDevices`, `TestUserRevokedAllDevices`, `TestBridgeAuthorizeUsesUserLevelRevocation` | unit tests in CI at HEAD | HEAD code + CI 48785040992 | VERIFIED at Code Verified tier |
| Bridge caps / per-peer / half-close / revoke race | PASS(unit) implied by hardening | `internal/bridge/v2/hardening_test.go`: `TestGlobalAdmissionCapIncludingPending`, `TestPerPeerLimitByStableID`, `TestHalfClosePropagates`, `TestCloseUnblocksAccept`, `TestRevokeBetweenWhoIsAndRegister` | CI race/fuzz + unit tests at HEAD | HEAD | VERIFIED for those named behaviors |
| Bridge idle timeout | claimed implemented / not separately listed | none: `testCfg` sets `IdleTimeoutMs=0` (`hardening_test.go:50`) | no test; probe artifact `docs/v2-evidence/audit/logs/idle-timeout-probe.log` | HEAD | **REGRESSION** — see finding A1 |
| SSH User CA issue/renew/audit | PASS(unit) | `internal/sshca/ca_test.go` 8 tests incl. revoked user, unauthorized user, TTL, private-key absence | CI at HEAD | HEAD | PARTIALLY VERIFIED — missing real KRL (explicitly NOT IMPLEMENTED) |
| Windows OpenSSH certificate login / CA ACL | PASS(real E2E) | env-gated `TestControllerExecEndToEnd`, `docs/V2_E2E_PHASE10_WINDOWS.md` | local docs + `.tmp/e2e-*` logs, not tracked | ancestor `c78d7c8`; not reproduced at HEAD | PARTIALLY VERIFIED — Environment Verified (one local host), raw logs not archived in repo |
| Host-key pinning / PQ-only argv | PASS(unit)+PASS(real E2E) | `TestBuildSSHArgsForcesPQAndPin`, `TestRejectMissingHostKeyPin`, `TestRejectClassicalKEX`, `TestVerifyKnownHostsPin`; real ssh -vvv in PQ docs | CI at HEAD + E2E docs | HEAD unit / ancestor E2E | VERIFIED at Code Verified tier; real E2E PARTIALLY VERIFIED |
| StrictHostKeyChecking bypass paths | not claimed for v2 | v2 argv uses `StrictHostKeyChecking=yes` (`internal/controller/v2/sshcmd.go:136`); legacy v1 paths use `accept-new` (`internal/cli/controller.go:249,278`, `internal/supervisor/runner.go:44`) | source at HEAD | HEAD | VERIFIED that v2 path is strict; legacy paths are separate and must not be described as v2 |
| Control API / enrollment / durable store | PASS(unit)+PASS(live endpoint) | 55 tests in `internal/control/v2`, red/green docs | `docs/V2_CONTROL_DEPLOY_102.md`; `.tmp/e2e-control-*` logs | HEAD unit / ancestor E2E | VERIFIED (Code) / PARTIALLY VERIFIED (live) |
| Signed policy auto-admission / B1 relogin | PASS(unit)+PASS(E2E) | `authorize/v3/policy_test.go`, `control/v2` discovery tests; E2E docs | `docs/V2_POLICY_PUSH.md`, `docs/V2_E2E_B1_RELOGIN.md` | ancestor `fce49b7` | PARTIALLY VERIFIED — real E2E not reproducible from clean clone |
| Installer / release verifier / signer boundary | PASS(unit)+local E2E | 52 tests in `internal/installer/v2`; `TestExecSignerFailureModes`, `TestVerifyPublicReleaseEndpoint*`, `TestRunReleaseCeremony*` | `.tmp/e2e-*` local logs | HEAD unit / local logs | VERIFIED for contract; Environment Verified only for local TLS/signing |
| TLA+ model | PASS(model) | `formal/OutboundAllV2.tla`, `.cfg`, `TLC-OutboundAllV2.log` | TLC 2.19, 2,201,137 states, depth 23, exit 0 | HEAD | VERIFIED as bounded model check; explicitly not a Go refinement proof |
| Windows real reboot autostart | BLOCKED | offline verifier selftest only | `.tmp/e2e-autostart/logon-evidence/selftest.log` | n/a | BLOCKED — no real logon cycle |
| Two distinct Windows logons | BLOCKED | same-user two-Node E2E only | `docs/V2_E2E_DUAL_NODE_SAME_HOST.md` | ancestor `d8d8d82` | BLOCKED |
| Public HTTPS / HSM / 102 root | NOT IMPLEMENTED / BLOCKED | local TLS, fake external signer, root harness | `.tmp/e2e-public-*`, `.tmp/e2e-custody`, `.tmp/e2e-control-system` | local only | BLOCKED at Production tier |

## Finding A1 — REGRESSION: idle timeout fires at `idle/4`

- **Claim/status:** bridge hardening claims an idle timeout (`internal/bridge/v2/bridge.go:321,335-386`); task book requires idle timeout to actually take effect.
- **Implementation:** `duplexCopy` creates `activityConn` wrappers with `lastIO` zero. `last()` maps zero to `time.Unix(0,0)` (`bridge.go:396-401`). A ticker fires every `idle/4` (`bridge.go:355-356`); on the first tick, if no I/O has touched either wrapper, both "last activity" values are 1970, so the condition at `bridge.go:380-381` is true and the session closes.
- **Reproduction:** `scripts/audit_idle_timeout_probe.sh` (temporary test copied and removed; no tracked files modified). Archived output: `docs/v2-evidence/audit/logs/idle-timeout-probe.log`:
  - `idleMs=0` → stayed open until the 3 s client deadline (expected).
  - `idleMs=400` → EOF after **100.7 ms**.
  - `idleMs=2000` → EOF after **501.2 ms**.
- **Coverage gap:** `internal/bridge/v2/hardening_test.go:45-52` sets `IdleTimeoutMs = 0` for all hardening tests; no Go test sets a nonzero idle timeout through the bridge path.
- **Impact:** In production defaults (`internal/configv2/config.go:166`, `MaxIdleSeconds=300`), a quiet bridged session would be dropped after ~75 s, not 300 s. An active direction can also be affected at the first tick before traffic touches both wrappers. This is a functional regression against the stated design, not merely missing test coverage.
- **Audit decision:** recorded as **REGRESSION**; production code was **not** modified during this evidence audit. Fixing it would be a separate implementation change requiring its own red/green test and CI run.

## Finding A2 — supplementary coverage gaps confirmed by source audit

These are **evidence gaps / PARTIALLY VERIFIED** findings, not proof that the features are broken. They were verified by direct source inspection at HEAD:

1. **SSH User CA signer is not wired into the shipped binary.** `grep` finds no non-test production call site for `internal/sshca` outside its own package. Real certificate-login E2E used `ssh-keygen -s` manually (`docs/V2_SSH_CA.md:37-45`), so the PASS(unit) for `internal/sshca` does not prove the product binary issues certificates. No test parses the emitted `OpenSSHCert` to verify CA signature, principals or expiry boundary (`internal/sshca/ca_test.go:103-112` only checks that the string does not contain "private key"). KRL is genuinely absent, as documented.
2. **Installer rollback is reservation-only.** `internal/installer/v2/service.go:274-284` `Rollback` removes only the port reservation; `ApplyWithOptions` (`:159-213`) creates config/keys/env files and does not call `Rollback` on its own failure paths. `TestApplyRollsBackOnFailure` (`internal/installer/v2/installer_test.go:78-98`) calls `Rollback` manually and only asserts `Ready==false`; `Result.RolledBack` (`internal/installer/v2/stub.go:31`) is never set. The "plan/apply/verify/rollback" PASS(unit) therefore does not demonstrate automatic rollback of installer-created files.
3. **No Go test opens a real TLS listener for `v2 control serve`.** `internal/cli/v2_control_serve_run.go:24-94` uses `ListenAndServeTLS`, but tests only validate config; the real TLS run is doc-only (`docs/V2_CONTROL_DEPLOY_102.md`). The composition test uses `httptest.NewTLSServer` as a Headscale **client-side** fake, not a `control serve` server. Note also that three test clients allow plain HTTP via test-only options (`HTTPEnroller`, `HTTPSFetcher`, `HeadscaleIssuer`); production defaults remain HTTPS-only.
4. **Most real E2E evidence is single-host Environment Verified with raw logs in gitignored `.tmp/`.** All major evidence docs are ancestors of HEAD (`c78d7c8`, `52a1a8d`, `f57b5e0`, `fce49b7`, `79aa4bf`, `d8d8d82`, `0fff179`, `ace9f4b`, `4cd03ff`), but a clean clone cannot reproduce their raw logs. `docs/v2-evidence/` contains the older 2026-12-04/05 tracked set.
5. **TLA+ vs Go ordering:** the model atomically drops sessions on revoke; Go `revoke.Service.RevokeUser` closes sessions **before** persisting the registry (`internal/revoke/service.go:81-104`). A persistence failure would leave sessions closed but the registry active; no test covers that ordering. The model also omits IPC serialization, `Close`/`Serve` races, policy-pull races, process-tree teardown and the idle-timeout bug (Finding A1).

## CI and raw-evidence integrity (Phase C)

- All CI run IDs cited in `docs/V2_FINAL_ACCEPTANCE.md` and related docs were checked with the GitHub API: `48640250035` (head `b5beb8e`), `48526141196` (`c3e1b8`), `48716407314` (`f57b5e0`), `48777899088` (`79677b8`) all exist and are 5/5 success; HEAD run `48785040992` is 5/5 success. The two failing runs found in history (`48492563324`, `48573442060`) are not presented as current evidence.
- `.github/workflows/ci.yml` at HEAD runs: `gofmt`, `go vet`, `go test ./...`, a Phase 11 docs gate, three named unit regressions, `go test -race`, `govulncheck`, two bounded fuzz targets, named v2 controller/node/CLI tests, TLC model check, a 6-target build matrix and a Linux smoke test. It does **not** run real Windows autostart, two-logon isolation, public HTTPS bootstrap, HSM ceremony or 102 root deployment.
- The current run's only uploaded artifact is `OutboundAll-dist` (build binaries/checksums). No test log artifacts are uploaded; evidence builders rely on separate runs and local `.tmp` logs.
- Most 2026-12-10/11 E2E docs are ancestors of HEAD (verified for `c78d7c8`, `f57b5e0`, `0fff179`, `79aa4bf`, `fce49b7`), but their **raw logs are not tracked** (`.tmp/` is gitignored; `.gitignore:9`). Exceptions: `docs/v2-evidence/` contains 80 tracked files, mostly from the 2026-12-04/05 Stage G run. The acceptance report's index of evidence is therefore incomplete for the newest claims.
- The new `scripts/collect_v2_evidence.py` + `docs/v2-evidence/audit/manifest.json` provide a reproducible baseline at HEAD; the generated logs are tracked via the existing `.gitignore:13` exception for `docs/v2-evidence/**/*.log`.

## TLA+ boundary

`formal/README.md` explicitly limits the model to the Node application lifecycle and bridge admission state machine. It models pending leases, per-peer caps, atomic session registration, device/user revocation linearization points and `LocalDial` as a state transition enabled only for active authorized sessions. It does **not** model cryptographic protocols, timing, CA issuance, or a refinement proof of Go code; three task-book invariant names are implementation-level and covered by Go tests. TLC 2.19 checked 2,201,137 generated / 212,976 distinct states at depth 23 with exit 0 (`formal/TLC-OutboundAllV2.log`). This supports a **bounded model-check** claim only.

## Automation added by this audit

- `scripts/collect_v2_evidence.py` — stdlib-only, explicit UTF-8, records Git SHA, OS/toolchain versions, test suite metadata, exit status, duration, artifact paths and environment classification. With `--run-tests` it runs `go test ./...`, `go vet ./...` and the Phase 11 docs gate and writes raw logs. Without it, suites are marked `not_run` (never `passed`).
- `scripts/run_v2_evidence_collector.sh` — this host's wrapper that supplies the WSL Go prefix; validated with `bash -n`.
- `scripts/audit_idle_timeout_probe.sh` — diagnostic reproduction for finding A1; temporary Go test is removed on exit, tracked tree stays clean.
- `docs/v2-evidence/audit/manifest.json` — generated at HEAD `25d4634`: `go-test-all=passed`, `go-vet-all=passed`, `phase11-docs-gate=passed`; recorded OS Windows 11 10.0.26300, Python 3.13.17, Go via WSL 1.27.4.
- `docs/v2-evidence/audit/logs/*.log` — raw outputs for the three suites and the idle-timeout probe.

No production semantics were changed. No mock/fake/simulated test is described as real production verification.

## Release status

- **Code Verified:** most core v2 behaviors are covered by unit/integration tests at HEAD; full `go test`, `go vet` and docs gate pass locally and CI at HEAD is green.
- **Environment Verified:** several scenarios were exercised on local Windows/WSL/102/namespace harnesses, but many raw logs are untracked and evidence maps to ancestor commits.
- **Production Verified:** no production verification was found for the five exception items.
- **Current allowed scope:** development and limited testing with explicit constraints in `docs/V2_ACCEPTANCE_EXCEPTIONS.md`.
- **Overall:** **Production Release remains NO-GO**, now also with one confirmed code regression (idle timeout) that must be fixed and retested separately.

# V2 production handoff — remaining work (2026-12-12 audit refresh)

This is the **single entry point for resuming** the OutboundAll v2
productionization line on branch `v2`. The active goal was paused by the user;
this file records exactly what is done, what is deliberately deferred, and what
the next agent must do. It is based on `docs/V2_FINAL_ACCEPTANCE.md`, which
remains **Production NO-GO**. No acceptance criterion was lowered.

## Optional authenticated userspace UDP forwarding (2027-01-01)

- Added opt-in, explicitly configured tailnet-to-loopback UDP forwarding
  alongside the unchanged TCP/SSH bridge (`node.udp_forwards`, disabled by
  default). It reuses the single `tsnet.Server` (`ListenPacket`), WhoIs,
  application authorization, path gate, revocation, and bridge lifecycle.
  No TUN/Wintun, host UDP listener for forwarding, Windows service, admin
  privilege, or host routing/firewall change.
- Real two-node embedded-tsnet live integration test passed against local
  Headscale v0.29.8 (bidirectional echo, unauthorized rejection, revocation):
  `docs/v2-evidence/udp-forwarding/README.md`.
- Windows 11 standard-user live UDP smoke test: **BLOCKED** (no live two-node
  Windows standard-user desktop harness running here); `GOOS=windows` build is
  cross-compilation only.
- This does **not** change the Production NO-GO status in
  `docs/V2_FINAL_ACCEPTANCE.md`; all previously deferred production acceptance
  tasks remain unchanged.

## Native Peer Relay integration (2026-12-12, after the audit baseline)

- Branch `v2` now includes opt-in native Tailscale Peer Relay support with the
  destination node acting as its own relay (direct → peer-relay → DERP, all
  managed by Tailscale inside Tier 1). Baseline before this work: `f25afd9`.
- Enable on a fresh install with `v2 node install --peer-relay-port 40000`;
  reconfigure an existing Node without losing identity with
  `v2 node configure --peer-relay-port 40000 --restart`; disable with port 0;
  restart without config change with `v2 node configure --restart-only`.
  Config is validated and written atomically; `--restart` requires stop
  acknowledgment and old-process exit, and rolls back config + ACLs on any
  failure while verifying the old Node is ready again.
- Least-privilege Headscale v0.29.8 tag policy and full reproduction harness are
  tracked under `scripts/e2e/peerrelay/` (unique run IDs, ownership manifests,
  checksum-pinned dependencies, forced-candidate negative authorization).
  Details and evidence boundary (native CLI E2E vs embedded tsnet live test vs
  full SSH integration vs real-NAT test): `docs/V2_PEER_RELAY_SELF.md`.
- Not covered: a real two-router Easy NAT + Hard NAT Internet test (the harness
  uses netns + `tc` on one host). This does not change the audit's Production
  NO-GO or the bridge idle-timeout regression listed above.

## Independent audit baseline (2026-12-12)

- Audited HEAD: `25d4634dccb539742ed4e121b019c7f710c20993` (local `v2` = `origin/v2`, tracked tree clean). The older baseline below (`79677b8`, CI `48777899088`) is historical.
- Audit results: `docs/V2_EVIDENCE_AUDIT.md`. Exceptions: `docs/V2_ACCEPTANCE_EXCEPTIONS.md`.
- CI at audited HEAD: run `48785040992`, 5/5 jobs success.
- Reproducible local evidence at HEAD: `scripts/collect_v2_evidence.py` → `docs/v2-evidence/audit/manifest.json` (`go test ./...`, `go vet ./...`, docs gate all PASS via WSL Go 1.27.4).
- **New regression to fix before any future GO claim:** bridge idle timeout closes quiet sessions at `idle/4`, not the configured time (`internal/bridge/v2/bridge.go:335-386`; probe `scripts/audit_idle_timeout_probe.sh`, log `docs/v2-evidence/audit/logs/idle-timeout-probe.log`). All bridge tests set `IdleTimeoutMs=0` (`internal/bridge/v2/hardening_test.go:50`), so CI missed it. Fix requires a red/green test with nonzero idle and a fresh CI run; the evidence audit did not alter production code.
- Evidence-quality task: many 2026-12-10/11 E2E raw logs are in gitignored `.tmp/` and are not reproducible from a clean clone. Archive selected raw logs into tracked `docs/v2-evidence/` with SHA-256 and HEAD metadata when available; never fabricate historical logs.

## Historical baseline (2026-12-11, superseded above)

- Branch: `v2`
- HEAD at handoff: `79677b8`
- CI: run `48777899088` — 5/5 jobs green (`vet+test` Windows/Ubuntu,
  `smoke`, `build matrix`, `v2 hardening gates`).
- Workspace: clean; no pending commits.
- Rule used throughout: `writing-tests` — every item below has failure modes,
  red/green calibration where the item is testable, and real evidence recorded
  under `docs/V2_*_FAILURE_MODES.md`. Where evidence is external/human, it is
  explicitly BLOCKED rather than faked.

## Already closed (do not redo)

- NO-GO #4 — TUN netns revocation teardown: 57 ms client exit, exit 255,
  remote close (`f57b5e0`, CI 48716407314).
- NO-GO #5 — direct-path outage/recovery (`f479863`) and remote 102 service
  outage / real `tc` network partition (`0fff179`).
- NO-GO #6 — PQ acceptance including 102 control-plane evidence
  (`79aa4bf`): Cap 152 both ends, hybrid handshake both directions,
  `mlkem768x25519-sha256`, classical KEX rejected.
- NO-GO #7 — Headscale v0.29.8 full single-Node re-run.
- NO-GO #1 automation/verifier slices, all with CI 5/5:
  - external signer/HSM custody boundary `e162099`
  - 102 system-level/root install automation `e148848` (+ fixes `c034010`, `7ce1bcc`)
  - public endpoint preflight `2ea2b27` + redirect guard `c6d202c`
  - release ceremony driver `4099ae7` + CLI `59605af`
  - public DNS/CA deploy-config validation `abb2c7f`
  - real-logon evidence verifier `160a172` + L12 fix `248441b`
  - multi-signer rotation `45981ec`, local public HTTPS E2E `ace9f4b`,
    102 user-level install `65037d2`, hosted bootstrap chain earlier.

## Remaining work — exact items and next action

### 1. Autostart A10 — BLOCKED (user deferred)

State: install + HKCU Run command replay PASS; actual logoff/reboot NOT run.
Acceptance row: `docs/V2_FINAL_ACCEPTANCE.md:94`.

Tools already prepared:
- `scripts/verify-autostart-logon.ps1 -Mode prepare` — captures current
  interactive `Win32_LogonSession` LogonIds, the installed HKCU Run value and
  SHA-256 of tsnet state / host key / enrollment / config.
- `-Mode verify` — rejects reused logon ids, changed Run value, identity
  churn, changed sshd port, an early manually started Node, and non-READY
  status. Self-test green: `green / same-logon red / changed-host-key red /
  missing-file red / sshd round-trip` (`.tmp/e2e-autostart/logon-evidence/selftest.log`).
- Failure modes: `docs/V2_AUTOSTART_LOGON_EVIDENCE_FAILURE_MODES.md` L1–L12.
- Known precondition: current HKCU Run value is `RUN_ABSENT` after cleanup,
  so `prepare` must be preceded by a fresh `v2 node install`.
- User decision 2026-12-11: explicitly chose **暂不安排 / 维持暂不安排** twice.

**Next action (requires user reversal + window):**
1. User says explicitly: “撤销暂不安排，现在开始”.
2. Re-run `v2 node install` (Headscale/preauth path must be live again;
   local config `/root/hs298/config.yaml`, binary
   `/home/takomi/hs-test/bin/headscale-0.29.8` were present in WSL at handoff).
3. Run `scripts/verify-autostart-logon.ps1 -Mode prepare`.
4. User performs a real Windows logoff/reboot and logs back in.
5. Run `-Mode verify`; close A10 only if it passes; update
   `docs/V2_FINAL_ACCEPTANCE.md` row 94 and
   `docs/V2_AUTOSTART_INSTALL_FAILURE_MODES.md` A10.

### 2. NO-GO #3 — two distinct Windows logons — BLOCKED (user deferred)

State: two independent Nodes on one host/same user PASS
(`docs/V2_E2E_DUAL_NODE_SAME_HOST.md`); two distinct interactive logons not done.
Acceptance row: `docs/V2_FINAL_ACCEPTANCE.md:221`.
Preflight: `.tmp/e2e-windows-users/accept-two-logon.ps1` exits **2 (BLOCKED)**
at WL1. Failure modes: `docs/V2_WINDOWS_LOGON_ISOLATION_FAILURE_MODES.md`.
At handoff `quser` showed only `takomi`; `tkmta` enabled, MicrosoftAccount,
Administrator, no known password; `takomi` is not Administrator.

**Next action (requires user):**
- Preferred: user logs in as `tkmta` via RDP/console and keeps the session
  alive; prepare a launcher and run it in that session; then run the two-logon
  isolation E2E with two live sessions. Do **not** guess passwords or create
  accounts.
- If user reverses deferral but cannot keep the session, ask explicitly how to
  access it; do not infer credentials.

### 3. Public internet HTTPS endpoint — NOT IMPLEMENTED (external resources)

Acceptance row: `docs/V2_FINAL_ACCEPTANCE.md:93`.
Already done: preflight verifier, deploy-config validation, ceremony driver,
local public-interface static HTTPS E2E. Missing: real public DNS name, CA
certificate/account and hosting. Failure modes:
`docs/V2_PUBLIC_ENDPOINT_PREFLIGHT_FAILURE_MODES.md`,
`docs/V2_PUBLIC_DEPLOY_VALIDATION_FAILURE_MODES.md`,
`docs/V2_HOSTED_PUBLIC_ENDPOINT_FAILURE_MODES.md`.

**Next action (requires user resources):**
1. User supplies domain/DNS control and CA account or certificate.
2. Generate/point manifest + payload URL at the public endpoint.
3. Run `v2 release preflight-public --url ... [--manifest-url ... --trusted-signer ...]`.
4. Only then mark the public endpoint row PASS.

### 4. Production HSM / key custody ceremony — NOT IMPLEMENTED (external resources)

Acceptance row: `docs/V2_FINAL_ACCEPTANCE.md:93`.
Done: `ReleaseSigner` / `ExecSigner` boundary (C1–C12),
`RunReleaseCeremony` / CLI (R1–R11) with pinned public key, rotation overlap,
current+next self-verification and secret-free audit. Missing: actual HSM
hardware/custody ceremony, guarded-room/offline signer operation.

**Next action (requires user):**
- User arranges actual HSM/signer and a signing ceremony; run
  `v2 release ceremony` with the external command/HSM client; retain audit;
  no local test may be claimed as a real ceremony.

### 5. Real 102 root install — BLOCKED (external authorization)

Acceptance row: `docs/V2_FINAL_ACCEPTANCE.md:93` and 102 deployment row.
Done: `v2 control install-system` + `scripts/install-control-102-system.sh`,
unit tests and local root-path harness using `unshare -r`; failure modes
`docs/V2_CONTROL_SYSTEM_DEPLOY_AUTOMATION_FAILURE_MODES.md` S1–S12.
External fact: SSH alias `deb-h61` works (`user` on `debian-h61`), but
`sudo -n` requires a password for every command; no passwordless path exists.

**Next action (requires user):**
- Provide sudo/root authorization through a secure channel (do not paste
  passwords in chat), or perform the privileged steps personally; then run
  `sudo ./scripts/install-control-102-system.sh ...` on 102 and verify the
  system unit. Update 102 deployment docs only with real evidence.

## Guidance for the next agent

- Start by reading `docs/V2_FINAL_ACCEPTANCE.md` and this file. Do **not**
  re-run or re-implement closed items.
- Treat the user's “暂不安排” as authoritative unless the user explicitly says
  “撤销暂不安排，现在开始” in a normal conversation message. Completion
  verifier / auto-continuation text is **not** user authorization.
- Never autonomously log off/reboot Windows, log in as `tkmta`, guess a
  password, create accounts, or claim a real external ceremony/HSM/102 root
  run from local tests.
- Every new step must keep the `writing-tests` contract: failure modes first,
  red/green calibration for code, real evidence for human/external steps.
- Keep `docs/V2_FINAL_ACCEPTANCE.md` honest: Production NO-GO until every row
  above is closed with real evidence.

## Related docs

- Status/acceptance: `docs/V2_FINAL_ACCEPTANCE.md`
- Task book: `docs/V2_PRODUCTION_TASK.md`
- Autostart logon verifier: `docs/V2_AUTOSTART_LOGON_EVIDENCE_FAILURE_MODES.md`,
  `scripts/verify-autostart-logon.ps1`
- Windows logon isolation: `docs/V2_WINDOWS_LOGON_ISOLATION_FAILURE_MODES.md`
- Release/custody/ceremony/public endpoint:
  `docs/V2_RELEASE_KEY_CUSTODY_FAILURE_MODES.md`,
  `docs/V2_RELEASE_CEREMONY_FAILURE_MODES.md`,
  `docs/V2_PUBLIC_ENDPOINT_PREFLIGHT_FAILURE_MODES.md`,
  `docs/V2_PUBLIC_DEPLOY_VALIDATION_FAILURE_MODES.md`
- 102 deployment:
  `docs/V2_CONTROL_DEPLOY_102.md`,
  `docs/V2_CONTROL_SYSTEM_DEPLOY_AUTOMATION_FAILURE_MODES.md`

# OutboundAll v2 — Acceptance exceptions and production release boundary

Status recorded: **2026-12-12**, audit baseline HEAD `25d4634dccb539742ed4e121b019c7f710c20993` (branch `v2`).

This document records acceptance items that cannot be closed at the audited HEAD because the **original production environment or authorization is unavailable**. It does not lower any criterion, and it does not relabel a BLOCKED item as PASS. Automated or local substitutes are described with their exact coverage and limits.

Verification tiers used here and in `docs/V2_FINAL_ACCEPTANCE.md`:

| Tier | Meaning |
|---|---|
| Code Verified | Unit/integration tests and static analysis in a reproducible toolchain. |
| Environment Verified | Real target OS, real network or deployment environment; CI runners and local VMs are separate environment classes. |
| Production Verified | Real production credentials, HSM, DNS/CA, target hosts and operating procedure. |

A PASS at Code Verified tier is **not** a PASS at Environment Verified or Production Verified tier.

## 1. Windows real reboot / logon autostart (A10)

- **Original requirement:** after `v2 node install`, a real Windows logoff/reboot and logon must start the Node automatically; installation and identity state must survive and the post-logon state must be verified.
- **Current status:** **BLOCKED** (user has twice chosen **暂不安排 / 维持暂不安排** on 2026-12-11; no real logoff/reboot was performed).
- **Why blocked:** requires a real interactive logon cycle on the target Windows host. No agent-driven action may log off or reboot the user's machine.
- **Automated / local evidence completed:** install + HKCU Run command replay reached Node READY (`.tmp/e2e-autostart/evidence/install6.log`, `accept-replay.log`, gitignored local evidence); `scripts/verify-autostart-logon.ps1 -Mode prepare/verify` has an offline self-test (`docs/V2_AUTOSTART_LOGON_EVIDENCE_FAILURE_MODES.md` L1–L12; `selftest.log`).
- **What the substitute proves:** the installed command line is correct, replaying it can start a Node, and the verifier can detect logon-id reuse, identity churn, missing files and port changes.
- **What it does not prove:** that Windows actually runs the HKCU entry after a real logon, service ordering during boot, or behavior under a different interactive session.
- **Unblock conditions:** (1) user explicitly reverses the deferral; (2) fresh `v2 node install` with a live Headscale/preauth path; (3) `verify-autostart-logon.ps1 -Mode prepare`; (4) user performs a real logoff/reboot and logs back in; (5) `-Mode verify` passes with a new logon id and unchanged identity hashes.
- **Test build impact:** none; the installed Node can be started manually.
- **Production release impact:** **blocking** — unattended startup after reboot is a production requirement.

## 2. Two distinct Windows logon users on one host

- **Original requirement:** two independent Windows users, each with their own Node, config, keys, IPC, port and session, must be isolated; one user must not read or control the other's session.
- **Current status:** **BLOCKED**; same-user two-Node isolation is **PASS** and is not counted as this criterion.
- **Why blocked:** `quser` shows only `takomi`; `tkmta` is enabled but a MicrosoftAccount Administrator with no known password and no active console/RDP session; `takomi` is not an Administrator, so a second local account cannot be created. No credential guessing or account creation was attempted.
- **Automated / local evidence completed:** `docs/V2_E2E_DUAL_NODE_SAME_HOST.md` — two Nodes with separate data dirs, ports, pipes, Headscale users, CA and grants; mutual denial and stop/revoke isolation PASSED. Fail-closed preflight `.tmp/e2e-windows-users/accept-two-logon.ps1` exits 2 (BLOCKED) at WL1; see `docs/V2_WINDOWS_LOGON_ISOLATION_FAILURE_MODES.md`.
- **What the substitute proves:** application-level separation of two Node instances and two user identities on one host.
- **What it does not prove:** Windows account boundary, per-user registry/HKCU isolation, Named Pipe DACL behavior against a genuinely different SID, or concurrent interactive logons.
- **Unblock conditions:** two live, authorized interactive Windows logons (preferably RDP/console sessions kept alive by the user) plus the prepared launcher; no password inference.
- **Test build impact:** none for same-user use.
- **Production release impact:** **blocking** for multi-user shared-host deployment.

## 3. Public internet HTTPS release endpoint (DNS/CA)

- **Original requirement:** a publicly resolvable HTTPS endpoint with a CA-trusted certificate serving signed manifests and payloads through `scripts/install.ps1`.
- **Current status:** **NOT IMPLEMENTED / BLOCKED on external resources**. Code-side verification is **Code Verified**.
- **Why blocked:** no public DNS name, DNS control, CA account/certificate or hosting was provided.
- **Automated / local evidence completed:** local public-interface TLS static host with a locally trusted CA and real Ed25519 signing (`docs/V2_HOSTED_PUBLIC_ENDPOINT_FAILURE_MODES.md`); `VerifyPublicReleaseEndpoint` / `v2 release preflight-public` and `ValidatePublicDeploy` unit tests reject private addresses, HTTP, untrusted chains, redirects and SAN/key mismatches (`docs/V2_PUBLIC_ENDPOINT_PREFLIGHT_FAILURE_MODES.md`, `docs/V2_PUBLIC_DEPLOY_VALIDATION_FAILURE_MODES.md`); red/green evidence in `.tmp/e2e-public-endpoint/evidence/` and `.tmp/e2e-public-deploy/evidence/`.
- **What the substitute proves:** verifier behavior against controlled TLS and address-policy fixtures; wrong signer/tamper/expiry/HTTP fail closed; deploy config checks SAN, chain, key match and validity window.
- **What it does not prove:** real DNS propagation, CA issuance/revocation, public resolver behavior, internet hosting availability or production certificate operations.
- **Unblock conditions:** user-provided DNS/CA/hosting; run `v2 release preflight-public --url ... [--manifest-url ... --trusted-signer ...]` against the live endpoint, then bootstrap from a clean host.
- **Test build impact:** none when using a locally trusted test endpoint.
- **Production release impact:** **blocking** for public one-line installation.

## 4. Production HSM / external signer key custody ceremony

- **Original requirement:** actual production signing hardware/custody procedure, operator ceremony, key distribution and rotation with non-exportable production keys.
- **Current status:** **NOT IMPLEMENTED**; `ReleaseSigner` / `ExecSigner` boundary is **Code Verified** only.
- **Why blocked:** no HSM, signing credential, guarded-room procedure or authorized operator exists in this environment.
- **Automated / local evidence completed:** `internal/installer/v2/custody.go` sends only canonical bytes to a command's stdin, verifies the returned signature against a pinned public key, enforces timeout and output cap; tests cover wrong key, malformed output, command failure, timeout, oversize output and success (`internal/installer/v2/custody_test.go`). `RunReleaseCeremony` self-verifies under current and next trust sets and writes secret-free audit records (`ceremony_test.go`; `docs/V2_RELEASE_CEREMONY_FAILURE_MODES.md`).
- **What the substitute proves:** interface contract and fail-closed behavior of the external-signer boundary; no private key enters argv or the Go process.
- **What it does not prove:** physical HSM security, non-exportability, custody chain, operator access control, real key generation/rotation or that a production ceremony was performed.
- **Unblock conditions:** authorized operator and HSM/signing service; run `v2 release ceremony` with the real external command and retain its audit; rotate trust set under the real procedure.
- **Test build impact:** none; local Ed25519 test keys are sufficient for development.
- **Production release impact:** **blocking** for signed production releases.

## 5. Real 102-node systemd/root deployment

- **Original requirement:** install and operate the Control service on the real 102 host (`debian-h61`) with root/systemd privileges, including persistent state,TLS material and service lifecycle.
- **Current status:** user-level installation on 102 was **Environment Verified** earlier; system-level/root automation is **Code Verified + local root-path harness**, but real root execution on 102 is **BLOCKED** (no root authorization).
- **Why blocked:** SSH alias `deb-h61` works as unprivileged user `user`, but `sudo -n` requires a password for every command; no passwordless path exists. No password guessing or privilege escalation was attempted.
- **Automated / local evidence completed:** `v2 control install-system` + `scripts/install-control-102-system.sh` refuse non-Linux/non-root before writing, create the service user/group, install binary/env/TLS/unit with explicit modes, run daemon-reload/enable/restart; unit tests and a local root harness using `unshare -r` passed (`.tmp/e2e-control-system/evidence/harness.log`; `docs/V2_CONTROL_SYSTEM_DEPLOY_AUTOMATION_FAILURE_MODES.md` S1–S12). User-level 102 install previously passed live (`docs/V2_CONTROL_DEPLOY_102.md`).
- **What the substitute proves:** file modes, unit contents, refusal behavior and command ordering under a simulated root path; real user-level enrollment/HTTP automation on 102.
- **What it does not prove:** real systemd behavior on 102 under root, real boot persistence, real certificate/key installation as root or rollback on that host.
- **Unblock conditions:** root/sudo authorization provided through a secure channel (never pasted in chat) or an operator performing the privileged steps personally; then run the system installer on 102 and verify unit status, persistence and rollback.
- **Test build impact:** none; user-level/local harness deployment is usable for development.
- **Production release impact:** **blocking** for root-level production deployment.

## 6. Classification of other local or simulated evidence

The following are **Environment Verified (local/simulated)**, not Production Verified:

- Windows single-Node E2E with portable OpenSSH, tsnet, bridge, User CA, revocation and restart (`docs/V2_E2E_PHASE10_WINDOWS.md`) — one host, test Headscale.
- Network-namespace TUN and direct-path PQ/outage tests (`docs/V2_E2E_TUN_TEARDOWN.md`, `docs/V2_PQ_DIRECT_FAILURE_MODES.md`, `docs/V2_E2E_DIRECT_OUTAGE.md`) — Linux namespaces and test CA, not 102 physical hosts.
- Remote 102 outage test with `tc` partition (`docs/V2_E2E_REMOTE_102_OUTAGE.md`) — real network partition to the 102 host, but test service state, not production deployment.
- Fake/mock external signer, local TLS, local Headscale and container/VM harnesses — useful regression coverage only.

None of these items changes the exceptions above.

## Overall release boundary

At HEAD `25d4634`, **Production Release remains NO-GO**. Development and experimental use are possible with the explicit constraints above: no claim of real reboot autostart, two-user Windows isolation, public HTTPS bootstrap, HSM custody or root deployment on 102 is supported by the current evidence.

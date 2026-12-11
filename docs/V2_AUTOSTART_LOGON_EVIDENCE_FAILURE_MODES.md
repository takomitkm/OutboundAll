# V2 real-logon autostart evidence failure modes (2026-12-11)

Scope: autostart A10. The existing `.tmp/e2e-autostart/accept-autostart.ps1`
proves the HKCU Run **command** can be replayed while the session is alive
(A9). A10 needs evidence that a *real* logoff/reboot happened and the Node was
started by Run afterwards, without a manual launch.

Deliverable: `scripts/verify-autostart-logon.ps1` with `prepare` (before
logoff), `verify` (after logon) and `selftest` (offline red/green calibration)
modes. `selftest` injects synthetic current state, so the verifier can be
red-green calibrated without rebooting the machine.

| ID | Failure mode | Result class | Observation |
|---|---|---|---|
| L1 | No pre-logoff evidence file | blocked | `verify` exits 2 (BLOCKED), never claims PASS |
| L2 | "Real logon" faked by replaying the Run command in the same session | false PASS | the interactive `Win32_LogonSession` LogonId set must be disjoint from the captured one; red in selftest (`same-logon` case) |
| L3 | HKCU Run value changed or disappeared | autostart regression | byte-exact string comparison against the captured value |
| L4 | Node re-created its tsnet state (new Tailnet device) | identity churn | SHA-256 of `v2/tsnet-state/tailscaled.state` must match |
| L5 | Node regenerated its SSH host key | identity churn | SHA-256 of `keys/host_ed25519` must match |
| L6 | Registry/config/enrollment rewritten | re-enrollment | SHA-256 of `enroll-v2.json` and `config-v2.json` must match |
| L7 | SSHD port reallocated | behavior change | `node.sshd.listen` from the live config must match the captured value |
| L8 | Node was started manually after logon | false PASS | the Node process start time must not precede the current logon session start; the verifier itself never starts a Node |
| L9 | Node not READY after logon | autostart failure | `v2 node status` must show `RUNTIME = ready` |
| L10 | Verifier passes on missing/empty artifacts | vacuous green | all four hashed files must exist and be non-empty; red in selftest (`missing-file` case) |
| L11 | Real logoff/reboot is claimed by this script | false claim | it only records/compares evidence; the human performs the logon |
| L12 | `prepare` derives the expected HKCU Run value from the Node binary instead of the installed `--sshd` path | false L3 failure after a real logon | `prepare` reads the installed Run value first, extracts its final `--sshd "..."` argument and captures that as `sshd`; `--Sshd` is optional and cross-checked when supplied. Red calibration: the previous code recorded `exe` as `sshd`, so the captured expected Run value would never match the real one |

Pass criteria: L1–L11 demonstrated or explicitly scoped. `selftest` output is
the regression evidence; real A10 closure still requires a human logon.

Evidence:
- `.tmp/e2e-autostart/logon-evidence/selftest.log` — red/green calibration
  (green, same-logon red, changed-host-key red, missing-file red, sshd
  round-trip green).
- Current machine state at the time of this write-up: HKCU Run value
  `OutboundAll-v2-node` was **absent** (cleanup from the earlier E2E), so a
  real `prepare` must first be preceded by `v2 node install`; it will refuse
  to prepare when the Run value is missing (fail closed, no fake evidence).

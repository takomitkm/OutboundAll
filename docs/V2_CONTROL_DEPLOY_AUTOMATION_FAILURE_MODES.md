# V2 102 control deployment automation — failure modes (2026-12-11)

Scope: NO-GO #1's "102 control deployment automation" slice. The installer
is `v2 control install-user` (Go) wrapped by
`scripts/install-control-102.sh`; it targets the no-root user-level unit on
102, matching the existing manual deployment in
`docs/V2_CONTROL_DEPLOY_102.md`.

| ID | Failure mode | Result class | Observation |
|---|---|---|---|
| CI1 | Control listens on all interfaces/public IP | exposure | `ValidateListenAddress` rejects `0.0.0.0`, `[::]`, public IPs before any file/systemctl work |
| CI2 | Plain-HTTP Headscale URL | MITM | unit config validation rejects non-HTTPS before writing |
| CI3 | Secret appears in unit or argv | credential leak | unit contains only `EnvironmentFile=` and env var **names**; test greps API/admin/policy values out of unit and fake systemctl argv |
| CI4 | Env file is world/group readable | credential leak | env file is written 0600; unit 0644; test asserts POSIX modes |
| CI5 | Secret input file is too open | credential leak | CLI rejects a secret file with mode `& 0077 != 0` (POSIX) before install |
| CI6 | Missing TLS/CA files are installed as broken unit | fail-open | cert/key/CA existence is checked before writing; test covers missing cert |
| CI7 | systemctl failure is ignored | false success | daemon-reload/enable/restart failures abort with the command error; test injects a systemctl error |
| CI8 | Reinstall leaves a half-written binary/env/unit | corruption | binary/env/unit are written via temp-file + rename; install is idempotent |
| CI9 | Installed binary is not executable | availability | copied binary is chmod 0755; test reads it back |
| CI10 | Service runs without the expected unit contract | misconfiguration | unit has `EnvironmentFile`, `ExecStart=<base>/bin/outboundall v2 control serve`, `WantedBy=default.target`, `NoNewPrivileges=true` |
| CI11 | Dry install accidentally starts systemd | side effect | `--no-start` writes files but performs zero systemctl calls; test asserts no calls |
| CI12 | Wrapper passes secrets or drops args | leak/failure | `scripts/install-control-102.sh` execs the binary with the original argv, only using `OUTBOUNDALL_BIN` from the environment |
| CI13 | Real 102 systemd execution is claimed without evidence | false claim | this slice is PASS(unit + local harness); real 102 execution of the new script is not claimed |
| CI14 | Red calibration is vacuous | test not proven | placeholder `InstallUserControl` (validate + return) made file/unit/systemctl assertions red; restored implementation green |

Pass criteria: CI1–CI14 demonstrated or explicitly scoped. Secret values are
accepted only from protected files, written only to the 0600 env file, and
never printed. The actual system-level/root deployment and a real 102 run of
the new script remain out of scope.

Evidence:
- `.tmp/e2e-control-install/evidence/red.log` — four installer/CLI tests
  assertion-red with the placeholder (no files, no systemctl).
- `.tmp/e2e-control-install/evidence/green.log` — installer/CLI tests PASS.
- `.tmp/e2e-control-install/evidence/wrapper-no-start.log` — local Linux
  wrapper install (`--no-start`): binary copied 0755, env 0600 with only the
  API key line, unit 0644 with the expected ExecStart; no systemctl call.
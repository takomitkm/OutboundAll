# V2 control system-level deployment automation failure modes (2026-12-11)

Scope: NO-GO #1's "102 system-level deployment" slice. The existing
`v2 control install-user` path installs a `systemd --user` unit without root.
This slice adds `v2 control install-system` / `scripts/install-control-102-system.sh`
for a root-owned `/etc/systemd/system` unit with a dedicated service user.

Tests: `InstallSystemControl` in
`internal/control/v2/install_system_test.go`; CLI path
`v2 control install-system` in
`internal/cli/v2_control_install_system_test.go`; local root-path harness
`.tmp/e2e-control-system/harness.sh` (runs the real install as root inside an
unprivileged user namespace).

| ID | Failure mode | Result class | Observation |
|---|---|---|---|
| S1 | Non-root operator runs the system install | privilege fail-open | refused before any file write; caller must use install-user instead |
| S2 | Service user/group was never created | unit cannot start | lookup first; `groupadd --system` / `useradd --system --gid ... -M` only when missing. The group is also ensured when the user already exists (the unit sets `Group=` and the state dir is chowned to that gid) |
| S3 | `useradd`/`groupadd` succeeds but lookup still fails | silent misdeploy | install aborts before writing the unit |
| S4 | Headscale API key or admin token in unit/argv/log | credential leak | secrets only in the 0600 root-owned env file; unit and argv contain env NAMES |
| S5 | TLS private key world-readable | credential leak | installed 0640 root:service-group; certificate 0644 |
| S6 | Store dir not writable by the service user | runtime failure | state dir created and chowned to the service user; unit `ReadWritePaths=` points at the store dir |
| S7 | Unit listens on 0.0.0.0 or a non-tailnet address | exposure | `ValidateListenAddress` rejects unspecified/public binds |
| S8 | Headscale URL is HTTP | downgrade | `validateDeployCommon` requires HTTPS |
| S9 | Unit written but not enabled/started | silent no-op | `systemctl daemon-reload` → `enable` → `restart`; `--no-start` explicitly skips and says so |
| S10 | Reinstall truncates a running service's binary/unit | availability | binary/env/unit/TLS writes are temp-file + rename (atomic) |
| S11 | Non-Linux host claims a systemd system install | false claim | refused (`systemd` system units are Linux-only); tests skip positive paths off Linux |
| S12 | Real 102 execution is claimed without root | false claim | this slice is PASS(unit + local root-path harness); the 102 host has no root for the agent, so real system-level execution remains BLOCKED |

Pass criteria: S1–S12 demonstrated or explicitly scoped. A real system-level
install on 102 still requires root on that host.

Evidence:
- `.tmp/e2e-control-system/evidence/red.log` — placeholder
  `InstallSystemControl` (validate + "not implemented"): the write, user
  creation, root-refusal and input-validation tests were assertion-red.
- `.tmp/e2e-control-system/evidence/green.log` — the same suite green after
  the implementation (user-level install tests still green after the shared
  env/secret-validation refactor).
- `.tmp/e2e-control-system/evidence/red-group.log` — the "existing user, missing
  group" test run against the previous implementation (which returned early
  for an existing user) is red; the fix ensures/verifies the group and the
  state dir is chowned to that group gid.
- `.tmp/e2e-control-system/evidence/harness.log` — local root-path harness:
  the real `v2 control install-system` ran as root inside an unprivileged user
  namespace (`unshare -r`), writing binary 0755, unit 0644, env 0600, TLS cert
  0644 and TLS key 0640 with the expected unit contract and no secret in the
  unit; the non-root run refused with "root is required" and wrote nothing.
- `.tmp/e2e-control-system/harness.sh` — the harness script (temporary
  directory only, no host path touched).
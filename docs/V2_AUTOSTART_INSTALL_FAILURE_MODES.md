# V2 autostart install / restart-on-logon failure modes (2026-12-11)

Scope: the NO-GO #1 "Real autostart install/restart-on-logon" item. The
installer is `v2 node install`; it writes `HKCU\...\Run\OutboundAll-v2-node`
with the full `v2 node run --config ... --registry ... --sshd ...` command.
The acceptance script is `.tmp/e2e-autostart/accept-autostart.ps1`; it fails
closed on missing artifacts and reports the real-logon phase as BLOCKED when
no post-logon evidence exists.

| ID | Failure mode | Result class | Observation |
|---|---|---|---|
| A1 | Installed config is incomplete (empty mode/control URL) | install failure / no READY | first real install failed: `mode must be persistent or temporary, got ""` (`install.log`) |
| A2 | Host key / authorized_keys missing | install failure | second install: `authorized_keys ... cannot find the file` (`install2.log`); `ensureSSHArtifacts` now creates OpenSSH host key + empty authorized_keys, preserving existing |
| A3 | System sshd lacks PQ KEX | install failure | `sshd -t` rejected `mlkem768x25519-sha256` (`install3.log`); `--sshd` must point to portable OpenSSH 10.4p1 |
| A4 | Autostart command drops the portable sshd path | post-logon failure | `BuildAutostartCommandWithSSHD` adds `--sshd`; test asserts exact path |
| A5 | Run value points to the wrong exe/config/registry | execution failure | acceptance compares the registry value to the installed exe, config and enroll-v2 paths |
| A6 | Re-logon has no PreAuthKey in environment | no READY | autostart relies on persisted tsnet state (`v2/tsnet-state/tailscaled.state`); acceptance requires nonempty state |
| A7 | An old Node is still running | duplicate/port/pipe conflict | stop old Node before install/replay; acceptance checks ports/IPC |
| A8 | Binary runs at Low integrity in the agent sandbox and HKCU Run write is denied | environment artifact | low-integrity `.tmp` build got `reg add: Access is denied` (`install4.log`); the same binary copied to `%LOCALAPPDATA%` by PowerShell runs Medium and install succeeds (`install6.log`) |
| A9 | Replay is judged after the tool job cleanup kills the process | invalid replay evidence | an ad-hoc replay reached READY but was cleaned up; the final acceptance checks READY while the script is alive, then stops the Node itself |
| A10 | Actual logoff/reboot is not performed | BLOCKED | no logoff/reboot in this session; acceptance reports `BLOCKED A10_REAL_LOGON` instead of claiming a login restart |
| A11 | Autostart passes the v3 authorization registry to `node run` | post-logon crash | `node run --registry authorize-v3.json` fails with `enrollv2: config_version must be 2` (`replay.err`); install now writes `enroll-v2.json` and both install/autostart use it |
| A12 | Red calibration is vacuous | test not proven | the real install attempts above are the red evidence: invalid config, missing authorized_keys, system-sshd PQ KEX, low-integrity registry write, and wrong registry file; each was fixed before the successful install |

Pass criteria: install READY; exact HKCU Run value; config/keys/state exist;
Run command replay reaches READY with the same tailnet state; actual
logoff/reboot is BLOCKED and not claimed.

Evidence:
- `.tmp/e2e-autostart/evidence/install.log` — invalid config red.
- `.tmp/e2e-autostart/evidence/install2.log` — missing authorized_keys red.
- `.tmp/e2e-autostart/evidence/install3.log` — system sshd PQ KEX red.
- `.tmp/e2e-autostart/evidence/install4.log` — low-integrity reg add red.
- `.tmp/e2e-autostart/evidence/install6.log` — successful install READY
  after all five fixes.
- `.tmp/e2e-autostart/evidence/replay.err` — v3-registry autostart red.
- `.tmp/e2e-autostart/evidence/run-value.txt` — exact HKCU Run command
  (includes `--sshd`).
- `.tmp/e2e-autostart/node-run6/logs/node.log` — initial install READY.
- `.tmp/e2e-autostart/evidence/accept-replay.log` — acceptance A1–A5 and
  replay A9 PASS; `BLOCKED A10_REAL_LOGON` with exit 2.
- Unit tests: `TestApplyWritesValidConfigForInstall`,
  `TestApplyCreatesSSHArtifacts`,
  `TestApplyWritesEnrollRegistryAndAutostartUsesIt`,
  `TestBuildAutostartCommandCarriesPortableSSHD`.
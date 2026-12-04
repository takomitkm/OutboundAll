# v2 evidence — environment/version record

Recorded 2026-12-05 from the acceptance host and the 2026-12-04 evidence run.
Paths are local to the test host; nothing here contains a private key or token.

## Controller / build host (Windows)

| Item | Value |
|---|---|
| OS | Windows 11 10.0.26300 x64 |
| Go toolchain | go1.27.4 windows/amd64 (`S:/tools/go/bin/go.exe`) |
| Java (TLC) | Oracle JRE 1.8.0_513 (x86); tla2tools v1.7.1 / TLC 2.16 |
| System ssh | `C:\Windows\System32\OpenSSH\ssh.exe` — OpenSSH_for_Windows_9.5p2, LibreSSL 3.8.2 — **no PQ KEX** |
| Git ssh | `C:\Users\takomi\AppData\Local\Programs\Git\usr\bin\ssh.exe` — OpenSSH_10.3p1, OpenSSL 3.5.7 — PQ KEX present |
| tailscale.com module | v1.106.3 (go.mod pin) |

## Node host used for 2026-12-04 acceptance (Linux 102)

| Item | Value |
|---|---|
| OS | Debian 13 |
| Go | 1.24.4 with GOTOOLCHAIN=auto |
| sshd | OpenSSH 10.0p2 (system `/usr/sbin/sshd`) |
| Tailnet address | 100.64.0.12 (tsnet state `/root/tspoc/v2-state`) |
| Test sshd config | `.run-v2/setup-v2sshd-102.sh` — loopback-only, PQ-only KEX, **`PermitRootLogin prohibit-password`** (manual acceptance config, not the product generator; see manifest A08 note) |

## Control plane

| Item | Value |
|---|---|
| Headscale | v0.29.8 (upgraded from v0.29.7; capability-version fix) |
| DERP | self-hosted derper built from Tailscale v1.106.3 source, region 900 |

## Windows OpenSSH package pin

| Item | Value |
|---|---|
| Package | Win32-OpenSSH 10.4.0.0p1-Preview (OpenSSH-Win64.zip) |
| Package SHA-256 | `b67ff8becd203502190ec42ac7787c24c2cd3325ed7700485fe7a1c83d2a7957` (pinned in `internal/openssh/openssh.go`) |
| Local extracted `sshd.exe` | `S:\apps\llm\agentwork\.tmp\win32-ssh-check\OpenSSH-Win64\sshd.exe`, SHA-256 `00d61610a0965b42cc9a9cd401dae8983fe77d5394697f074d776bb68ce6ff0a` (local fixture; the package hash is the authoritative pin) |
| Local extracted `ssh.exe` | SHA-256 `ee115a1b833261034dcb2e5b862e6571f6dcedc084c555ea0df45ae7fd42c5e0` |

## Notes

- The local system `ssh.exe` 9.5p2 intentionally fails the v2 preflight; the
  CLI must be pointed at a PQ-capable client (Git 10.3p1) via `--ssh`.
- The 10.4 package's `ssh-keygen.exe` is blocked by local policy on this host;
  tests use the system `C:\Windows\System32\OpenSSH\ssh-keygen.exe` to generate
  test keys while using the 10.4 `sshd.exe` as the server.
- **Windows portable sshd works under a standard user** (2026-12-05): the
  complete OpenSSH-Win64 package (including `sshd-session.exe`) launched
  **without `-D`** binds `127.0.0.1` and accepts SSH exec/PTY. Earlier
  `Bind to port ...: Permission denied` was caused by the v2 test/launcher
  passing `-D` plus a partial package in a Low-integrity `.tmp` directory —
  not by Win32-OpenSSH itself. Evidence: `tests/v2-controller-e2e-windows-20261205.log`.

# V2 revocation — TUN client session teardown failure modes (2026-12-11)

Scope: NO-GO #4's remaining "prompt client teardown with TUN clients". The
existing multi-B E2E measured the **server-side** session count and accepted
the userspace-SOCKS client-exit gap. This test uses the real TUN client from
the TUN-mode harness and measures the **client SSH process** exit time after
`v2 access revoke-user`.

Acceptance script: `.tmp/e2e-teardown/accept-teardown.sh` (fail-closed).

| ID | Failure mode | Result class | Injection / observation |
|---|---|---|---|
| TE1 | Session is not active before revocation | invalid evidence | script requires Node `SESSIONS active>=1` before revoke |
| TE2 | Revocation does not close the active session server-side | security failure | `closed_sessions` must be >=1 and Node `SESSIONS active=0` after revoke |
| TE3 | TUN client SSH process stays alive after the server closes the session | prompt-teardown failure | script waits without killing; fails if the process is still alive after 5 s |
| TE4 | Client exits only because the script killed/timeout it | invalid evidence | script records the SSH process exit code and never uses a timeout kill for the positive path |
| TE5 | New connection after revocation is still admitted | security failure | a new TUN SSH attempt must produce no command output and no session |
| TE6 | Session was torn down by a local transport error, not revocation | invalid evidence | script runs the revocation directly and records the revoke output/audit line |
| TE7 | Registry not persisted / audit missing | audit failure | `authorize-v3.json` must show user revoked and both the registry audit and `logs/audit.jsonl` must contain `revoke-user` |
| TE8 | Wrong user/device was revoked | correctness failure | revoke target is explicitly user 1; registry user 1 flips to revoked while the TUN device record remains addressable |
| TE9 | Windows sshd session child remains after session closes | process leak | after revoke, Node status active=0 and the `sshd-session.exe` child for the Node's `sshd_config` is gone (the listener baseline remains) |
| TE10 | TUN interface is not the actual client path | invalid evidence | `ip route get <node-ip>` must use `dev tailscale0`; no SOCKS is used |

Pass criteria: TE1–TE10 all PASS, with a measured client teardown time of
<=5 s and a normal SSH exit (not `timeout`/`kill`). TE6 additionally
requires the client log to show `closed by remote host`, proving the close
came from the Node rather than a local transport error.

Live result: see `docs/V2_E2E_TUN_TEARDOWN.md` (netns TUN client final run:
57 ms, exit 255, remote close, all checks PASS; root-namespace
reproduction 8 ms).

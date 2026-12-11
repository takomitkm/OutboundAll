# V2 E2E — revocation teardown for a real TUN client (2026-12-11)

Scope: the last open sub-item of NO-GO #4 — **prompt client teardown with
TUN clients**. The existing multi-B E2E used userspace-SOCKS controllers and
measured only the server-side close; this run uses a real TUN client inside a
network namespace and measures the client SSH process itself.

Acceptance script: `.tmp/e2e-teardown/accept-teardown.sh` (fail-closed).
Netns harness scripts: `.tmp/e2e-teardown/open-session-netns.sh`,
`.tmp/e2e-teardown/nsproxy.py`, `.tmp/e2e-teardown/run-long-ssh.sh`.
Failure modes: `docs/V2_TUN_TEARDOWN_FAILURE_MODES.md` (TE1–TE10).

## Harness

Primary run — TUN client in a **network namespace**:

- Headscale v0.29.8 at `https://127.0.0.1:18083`, state `/root/hs298`.
- Node: Windows `OutboundAll-windows-amd64.exe` from CI artifact
  `48687256311` (built from `03f2e30`), data dir
  `.tmp/e2e-pq-tun/node`, v3 registry with user `1` active and devices
  `1`/`3` active.
- `td0` netns: veth `10.202.0.10/24` (root side `10.202.0.254/24`),
  default route via the root namespace. Root Headscale listens on
  `0.0.0.0:18083`; inside `td0` a small TCP proxy listens on
  `127.0.0.1:18083` and forwards to `10.202.0.254:18083`. This keeps the
  Tailscale control/DERP URL at `127.0.0.1` (matching the Headscale
  certificate) while the TUN client lives in its own network namespace.
- TUN client: `tailscaled 1.106.4` with `--tun=tailscale0`, state
  `/root/td0/state`, socket `/root/td0/tailscaled.sock`, tailnet IP
  `100.64.0.3` (Headscale device 3, NodeKey `nodekey:93512819…`).
  `tailscale status --json` reports `TUN=true`,
  `BackendState=Running`; `tailscale status --verbose` reports
  `hybrid-pq`; `ip route get 100.64.0.2` inside `td0` reports
  `dev tailscale0`.
- SSH: CA-signed client certificate, Node sshd restricted to
  `mlkem768x25519-sha256,sntrup761x25519-sha512`, one long-running remote
  command (`Start-Sleep -Seconds 300`) over the TUN interface.
- The same-host TUN path uses DERP (`relay "hs298"`); this does not affect
  the teardown claim. Direct (non-DERP) path evidence is the separate
  two-namespace run in `docs/V2_PQ_DIRECT_FAILURE_MODES.md`.

An independent root-namespace TUN run was also made; it uses the same
script and produced the same result (final run 8 ms). The netns run is the
primary evidence here.

Harness note: the Windows root store currently contains several
`CN=127.0.0.1` self-signed roots installed by a third-party remote-desktop
tool. The test Headscale certificate was therefore issued with a unique
subject `CN=outboundall-e2e-local` (SAN still `IP:127.0.0.1,DNS:localhost`)
so Go's root selection does not mix the Headscale CA with those unrelated
roots. Product code is unchanged; this is test-environment plumbing.

## Red run (no live session)

The acceptance script refuses to mutate the registry unless a live session
is present. With no session it stops before `revoke-user`. The netns red run
(`.tmp/e2e-teardown-netns/evidence/red-netns.log`):

```
PASS TE10_TUN_ROUTE
FAIL TE1_SESSION_ACTIVE: Node reports no active session
FAIL TE1_SESSION_PROCESS: long SSH process not running
acceptance_exit=1
```

An equivalent red run was made in the root harness before any session
(`.tmp/e2e-teardown/evidence/red-run.log`).

## Green run (netns TUN client, primary)

`.tmp/e2e-teardown-netns/evidence/green-netns.log`:

```
PASS TE10_TUN_ROUTE
PASS TE1_SESSION_ACTIVE
PASS TE1_SESSION_PROCESS
PASS TE2_REVOKE_CLOSED
PASS TE2_STATUS_ZERO
PASS TE3_CLIENT_EXIT
PASS TE3_WITHIN_5S
PASS TE4_NORMAL_EXIT
PASS TE6_REMOTE_CLOSE
PASS TE5_NEW_CONNECTION_DENIED
PASS TE7_REGISTRY_REVOKED
PASS TE7_REGISTRY_AUDIT
PASS TE7_FILE_AUDIT
PASS TE8_DEVICE_STILL_PRESENT
PASS TE9_NO_SSHD_CHILD
acceptance_exit=0
```

Measured facts:

- Before revoke, Node status was `SESSIONS = active=1 users=1`.
- `v2 access revoke-user --data-dir … 1` returned
  `USER REVOKED user_id=1 closed_sessions=1`.
- Node status immediately became `SESSIONS = active=0 users=0`.
- The TUN client SSH process in `td0` exited in **57 ms** with exit code
  **255** and log line
  `Connection to 100.64.0.2 closed by remote host.` The process was not
  killed or timed out by the harness.
- A new TUN SSH attempt after revoke returned
  `Connection closed by 100.64.0.2 port 2222`, exit 255, and did not run
  the command marker.
- `authorize-v3.json`: user `1` `revoked`; devices `1` and `3` still
  `active` (the user-level revoke is independent of device records);
  registry audit and `logs/audit.jsonl` both contain `revoke-user`.
- No `sshd-session.exe` child for the Node's sshd config remained; only
  the listener (baseline) was left (TE9).

Raw evidence (ignored working files):

- `.tmp/e2e-teardown-netns/evidence/green-netns.log` — all checks PASS
- `.tmp/e2e-teardown-netns/evidence/red-netns.log` — fail-closed red run
- `.tmp/e2e-teardown-netns/evidence/teardown-time.txt` — `teardown_ms=57`
- `.tmp/e2e-teardown-netns/evidence/ssh-exit-code.txt` — `255`
- `.tmp/e2e-teardown-netns/evidence/ssh-long.log` — remote-close line
- `.tmp/e2e-teardown-netns/evidence/revoke.log` — `closed_sessions=1`
- `.tmp/e2e-teardown-netns/evidence/post-revoke.log` — reconnect denied
- `.tmp/e2e-teardown-netns/evidence/registry-check.txt` — registry/audit states
- `.tmp/e2e-teardown-netns/evidence/tailscale-status.json` / `route-netns.txt` —
  `TUN=true`, `hybrid-pq`, `dev tailscale0` inside `td0`

## Root-namespace reproduction

The earlier root-WSL TUN runs used the same acceptance script and the real
`tailscale0` interface. The final root run passed all TE checks with
`teardown_ms=8`, exit 255 and the same remote-close line
(`.tmp/e2e-teardown/evidence/green-run3.log`). Earlier root runs were 85 ms
and 78 ms. This shows the result is not specific to one namespace layout.

## Conclusion

Prompt client teardown with a real TUN client — including a netns TUN
client — is **PASS (real E2E)**. The userspace-SOCKS controller path in the
earlier multi-B run remains a separate documented limitation (no EOF signal
to the local stream); it is not the production TUN path. NO-GO #4's
TUN-client sub-item is closed.
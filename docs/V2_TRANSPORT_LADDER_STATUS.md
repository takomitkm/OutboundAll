# V2_TRANSPORT_LADDER_STATUS.md

Status of the three-tier transport ladder added on branch `v2`.

## Implemented (commit e1b6a6a)

- `internal/transport/v2`: typed tiers, reachability, structured PQ verdicts,
  signed Node path reports, signed delay-machine path decisions, deterministic
  lowest-eligible-tier selector, delay registry, and Node-side admission gate.
- Fail-closed rules enforced in code:
  - `PQPass` requires concrete evidence.
  - a tier with `PQFail` or `PQUnverified` is never selected;
  - decisions embed PQ verdict + source report sequence and must be signed;
  - node binding, expiry, and monotonic sequence are checked on every admission;
  - `NO_TRANSPORT` when no valid decision exists.
- `internal/bridge/v2`: optional `PathAdmitter` gate inserted after WhoIs /
  application authorization and before the local `127.0.0.1` sshd dial.
  Test proves a denied gate produces zero local dials.
- `internal/configv2` and `internal/config/v2`: configured delay machine
  fields (`delay_addr`, `delay_identity`, `node_identity`, TTLs,
  `require_path_decision`). Delay identity is not hardcoded; the current
  deployment may use Linux `102`, but another host is config + credentials.
- `internal/openssh`: `CheckClientPQKEX` verifies that the actual selected
  `ssh.exe` supports an approved PQ KEX (`ssh -Q kex`). The pinned portable
  package is already 10.4.0.0p1-Preview with SHA-256 in v1 `internal/openssh`.

## Free switching (implemented in `internal/transport/v2/arbiter.go`)

The three tiers are not a strict unconditional ladder: `Arbiter` lets any tier
be the active candidate, with hysteresis so a slow or flapping tier cannot
steal the path.

Mapping from Tailscale `wgengine/magicsock`:

| Tailscale | OutboundAll |
|---|---|
| `bestAddr` = best non-DERP path | active tier selected by `Arbiter` |
| `derpAddr` = fallback/bootstrap path | next eligible tier |
| `betterAddr(a,b)` direct-first | `score`: lower Tier wins; latency is tie-breaker |
| 1% latency hysteresis (`aPoints <= 1 && bPoints == 0` -> keep) | `Hysteresis` margin (default 50 score points) |
| failover immediately when direct fails | `failover`: active ineligible -> best eligible, reason `failover` |
| recovery after stable probes | `MinStableProbes` consecutive wins before switching back, reason `switch` |

Rules:

- All tiers must pass `PQPass` with non-empty evidence and reachability `up`;
  a classical-only tier is never selected.
- `Tier1` preference is a score band (0), `Tier2` 1000, `Tier3` 2000, plus
  latency in ms; the challenge must beat the incumbent by `Hysteresis`.
- Failover is immediate; recovery is sticky: the challenger needs
  `MinStableProbes` consecutive wins.
- `MaxAge` freshness is optional in the arbiter; report-level
  `CheckFreshness` remains mandatory.

## Runtime and control channel (implemented)

- `internal/transport/v2/control`: PQ-only SSH control channel. `SshChannel`
  forces `StrictHostKeyChecking=yes`, a dedicated `known_hosts`, `BatchMode`,
  and PQ-only `KexAlgorithms` (no `accept-new`, no classical KEX). `Handler`
  reads newline-framed signed reports, verifies/registers/decides, and returns
  signed decisions. Tests cover forged reports, unregistered nodes, framing,
  and decision signature verification.
- `internal/transport/v2/runner.go`: `Runner` drives the Node control loop:
  probe every tier → sign a `PathReport` → submit → apply the signed decision.
  Failures are recorded but an already valid decision stays until it expires;
  `NO_TRANSPORT` is enforced by the Manager when no decision is valid.
- `internal/transport/v2/probes`: `HybridEvidenceSink` captures real tsnet log
  lines (`handshake ... (hybrid)`) and `TailnetProber` declares Tier 1 PQPass
  only after **both** initiation and response hybrid lines are observed.
- `internal/delay`: delay-machine store (decision signing key + registered Node
  report public keys), atomic hardened save, and `BuildMachine`.
- `internal/cli`: `OutboundAll v2 delay init|register|show|path-control`.
  `path-control` is designed as an SSH forced command over stdin/stdout.
  CLI lifecycle test covers init → register → signed decision.
- `internal/nodebuild`: builds the Node `Runner` from config + protected env
  inputs (`OUTBOUNDALL_PATH_REPORT_KEY`, `OUTBOUNDALL_PQ_SSH`,
  `OUTBOUNDALL_PATH_SSH_KEY`, `OUTBOUNDALL_PATH_KNOWN_HOSTS`); it rejects a
  `ssh.exe` without PQ KEX before any connection.
- `internal/node/v2`: production startup installs the `PathRunner` as the
  bridge `PathAdmitter` and supervises its control loop; stop cancels/joins the
  loop. Tests prove a decision appears and that a broken channel yields
  `NO_TRANSPORT`.
- `internal/cli/v2.go`: `v2 node run` in `persistent` mode now requires and
  wires the transport control loop (legacy acceptance runs can keep temporary
  mode without it).

## Tier 2 / Tier 3 data plane (implemented)

- `internal/transport/v2/tier2`: the Tier 2 reverse tunnel. Its argument
  builder forces PQ-only KEX, strict host-key checking, `ExitOnForwardFailure`,
  and loopback-only forward endpoints. `Tunnel.Start` parses `ssh -v` output
  and refuses a classical KEX with `ErrNoPQKEX` before admitting the tunnel;
  `Tunnel.Probe` is the Tier 2 health/PQ prober. Windows test coverage uses a
  compiled fake SSH binary, not a POSIX shell stub.
- `internal/delay/relay.go`: the Tier 3 delay-machine application relay. It
  accepts a TCP connection and re-originates to the Node's published loopback
  port; it is explicitly a TCP middlebox (it does not parse SSH).
- `internal/transport/v2/probes/relay.go`: Tier 3 prober. A relay is eligible
  only when the TCP dial succeeds **and** the outer Tier 2 tunnel has a PQPass
  verdict, so Tier 3 never claims PQ from the relay itself.
- `v2 node run` starts the optional Tier 2 tunnel from
  `OUTBOUNDALL_TIER2_TARGET` / `_REMOTE_BIND` / `_LOCAL_TARGET` / `_PORT` and
  starts the optional Tier 3 prober from `OUTBOUNDALL_TIER3_RELAY_ADDR`. All
  three probers feed the same signed report and the same arbiter.

## Cross-machine E2E evidence (2026-12-09)

Environment: the local machine is the Node/report signer; the school Windows
machine (standard user, reachable over the existing reverse tunnel) hosts the
**delay role** with `OutboundAll.exe`, a fresh `delay-store.json`, and the
registered Node report public key. Linux `102` was unreachable from this
network at test time (LAN and campus paths both closed), so it was **not** used
as the delay host; the delay role is host-agnostic by design.

Commands/artifacts are under `.tmp/e2e-a21/` (not committed): `roundtrip.go`,
`ladder.go`, `a22.go`, `a23.go`, `a25.go`, key material, and the remote helper
scripts. The delay-side binary SHA-256 is recorded from
`Get-FileHash ... OutboundAll.exe`.

- **A21 — three-tier selection, PASS (4/4).** Real signed reports were sent
  over the PQ-only SSH control channel to the remote `delay path-control`
  forced command. Observed decisions:
  - `tier1-preferred` → `selected=tailnet`, label `l4-mapper`
  - `tier1-down-failover-t2` → `selected=ssh-reverse`, label `l4-mapper`
  - `tier2-down-failover-t3` → `selected=delay-relay`, label `application-middlebox`
  - `all-classical-no-transport` → rejected with `no eligible switch path`
  All decisions were applied by a Node Manager and `Current()` returned the
  matching active tier/label. This found and fixed a real defect: the delay
  forced command is short-lived, so per-node seq/arbiter state is now persisted
  in the delay store (`PathState`) and restored on each invocation.
- **A22 — distributed path control negatives, PASS (3/3).** Expired report,
  report signed by a different key, and decision signed by an untrusted delay
  key were all rejected over the real control channel.
- **A23 — Tier 2 PQ SSH, PASS (within this environment).** The reverse-tunnel
  argv forces `KexAlgorithms=mlkem768x25519-sha256,sntrup761x25519-sha512` and
  strict host-key checking (no `accept-new`); `Tunnel.Start` rejects a classical
  KEX with `ErrNoPQKEX` (compiled fake-ssh process test on Windows). The
  earlier full-chain evidence in `docs/v2-evidence/local-headscale-e2e/`
  records the inner Controller→Node Shell SSH negotiating
  `mlkem768x25519-sha256`. A real cross-machine Tier 2 `-R` to the school host
  was not established in this run because its outer SSH endpoint is the
  existing tunnel, which uses System32 9.5p2 without PQ KEX.
- **A24 — Tier 3 relay labelling, PASS.** The A21 Tier 3 decision reported
  `selected=delay-relay`, label `application-middlebox`; the delay CLI also
  prints `application middlebox` when starting `delay relay`. The relay's TCP
  forwarding is covered by `internal/delay/relay_test.go`.
- **A25 — pinned PQ-capable OpenSSH, PASS.** `openssh.CheckClientPQKEX` rejects
  `C:\Windows\System32\OpenSSH\ssh.exe` (9.5p2, no PQ KEX) and accepts the Git
  OpenSSH 10.3p1 path (`[mlkem768x25519-sha256, sntrup761x25519-sha512]`)
  actually used by the E2E control channel. The school portable OpenSSH 10.0p2
  also lists both PQ KEX algorithms.

## Real Tier2 `-R` and active-PTY switching (2026-12-09, second pass)

This pass closes the two limits left by the first E2E run.

Setup (all real processes; no mocks for the SSH layers):
- Local machine: temporary rootless portable `sshd` on `127.0.0.1:19443`
  (PQ-only `KexAlgorithms`, dedicated host key and authorized_keys with
  tightened ACL), plus a temporary echo on `127.0.0.1:23402`.
- Delay role: the school Windows machine, using its portable OpenSSH 10.0p2
  `sshd`/`ssh`; reached from the local machine over a PQ local forward
  (`ssh -L 127.0.0.1:19022:127.0.0.1:19022`, KEX `mlkem768x25519-sha256`).
- Tier2 tunnel: local Git OpenSSH 10.3p1 `ssh -N -R
  127.0.0.1:23401:127.0.0.1:<local target>` to the school sshd, with
  `KexAlgorithms=mlkem768x25519-sha256,sntrup761x25519-sha512`,
  `StrictHostKeyChecking=yes`, dedicated pinned `known_hosts`, and
  `ExitOnForwardFailure=yes`.

Evidence:

- **Tier2 outer KEX, PASS.** `tier2-reverse.log`:
  `debug1: kex: algorithm: mlkem768x25519-sha256`. The school sshd reported
  `127.0.0.1:23401` in `Listen` state.
- **Tier2 L4 forwarding, PASS.** With `-R ...:127.0.0.1:23402`, a TCP client on
  the school machine read `TIER2_ECHO_OK` from its own `127.0.0.1:23401`.
- **Tier2 end-to-end Shell + PTY, PASS.** With `-R ...:127.0.0.1:19443`, a
  school-side portable `ssh -p 23401 takomi@127.0.0.1` reached the local
  sshd: `LIVE_PTY_OK`, and an interactive `-tt` session obtained a real
  Windows shell prompt.
- **Inner Shell KEX, PASS.** `inner-kex.log` from that same path:
  `debug1: kex: algorithm: mlkem768x25519-sha256` followed by
  `INNER_PTY_OK`. Thus both the Tier2 outer tunnel and the end-to-end Shell
  session negotiated an approved PQ hybrid KEX.
- **Active-PTY three-tier switching, PASS (3/3 plus switchback).**
  `active-switch.go` established a long-lived `-tt` Shell through the Tier2
  `-R`, then drove the remote delay machine through signed reports while the
  PTY stayed open. Observed: `SWITCH_OK Tier1 -> tailnet`, `ACTIVE_PTY_OK`;
  `SWITCH_OK Tier3 -> delay-relay`, `ACTIVE_PTY_OK`; `SWITCH_OK Tier2 ->
  delay-relay` (sticky within hysteresis), `ACTIVE_PTY_OK`; summary
  `ACTIVE_PTY_SWITCH_SUMMARY passed=3/3`. A dedicated stable-probe run
  (`switchback.go`) then showed the arbiter's hysteresis/stability behaviour:
  cycle 0 remained `delay-relay`, cycles 1–3 selected `ssh-reverse`, ending
  `SWITCHBACK_OK active=ssh-reverse label=l4-mapper`.

Limitations that remain (explicit, not claimed as covered):
- The delay host in this run is the school Windows machine, not Linux `102`
  (which was unreachable from this network). The delay role is host-agnostic.
- The active-PTY check verified the established Shell survives decisions
  changing to other tiers; the PTY itself remained on its original Tier2
  path. It did not migrate an established TCP connection from one tier to
  another (no implementation claims to do so).
- Temporary keys/configs/binaries live under `.tmp/e2e-a21/` and on the
  school machine under `AppData\Local\Temp\oa-e2e\`; they are test-only
  material and are not committed.

## Why this split

The state machine and its security invariants are independent of the process
that happens to carry the signed JSON. Landing them first keeps the security
contract testable without touching the user's existing tunnel/VPS state and
without risking a half-wired transport that silently admits sessions.

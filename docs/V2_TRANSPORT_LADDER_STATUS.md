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

## Not yet implemented

- Tier 2 runtime: starting/supervising the outbound PQ-only SSH reverse tunnel
  process and its local admission listener.
- Tier 3 runtime: delay-machine application relay listener and per-leg KEX
  evidence collection.
- Probes for Tiers 2/3: currently only Tier 1 has a real evidence prober;
  the Runner accepts additional `Prober` implementations, but Tier 2/3
  reporters are not wired.
- End-to-end multi-machine switching test (local ↔ `102` ↔ delay role) and
  A21–A25 in `02-V2-AGENT-EXECUTION-PLAN.md`; unit/CLI tests are green but E2E
  evidence is required before claiming the data plane switches.

## Why this split

The state machine and its security invariants are independent of the process
that happens to carry the signed JSON. Landing them first keeps the security
contract testable without touching the user's existing tunnel/VPS state and
without risking a half-wired transport that silently admits sessions.

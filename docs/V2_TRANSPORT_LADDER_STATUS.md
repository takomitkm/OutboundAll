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

## Not yet implemented

- The actual network control channel that carries signed reports/decisions
  between Node and delay machine.
- Tier 2 runtime: starting/supervising the outbound PQ-only SSH reverse tunnel
  process and its local admission bridge.
- Tier 3 runtime: delay-machine application relay listener and per-leg KEX
  evidence collection.
- Tier 1 runtime integration: feeding the `PathAdmitter` into `cmd/v2node`
  / `node/v2/runtime` production startup. The gate is available and tested,
  but the current acceptance binary does not set it.
- E2E acceptance items A21–A25 in `02-V2-AGENT-EXECUTION-PLAN.md` require the
  runtime/control-channel work above.

## Why this split

The state machine and its security invariants are independent of the process
that happens to carry the signed JSON. Landing them first keeps the security
contract testable without touching the user's existing tunnel/VPS state and
without risking a half-wired transport that silently admits sessions.

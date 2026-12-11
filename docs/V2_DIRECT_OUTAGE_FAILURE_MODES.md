# V2 direct-path outage/recovery failure modes (2026-12-11)

Scope: the remaining NO-GO #5 sub-item "direct-path (non-DERP) outage".
The harness is the existing two-namespace direct path (`directA` ↔ `directB`,
bridge `10.200.0.0/24`, Headscale v0.29.8 at `10.200.0.254:18083`). The
acceptance script is `.tmp/e2e-direct/accept-direct-outage.sh`; it fails
closed and rejects any DERP/relay path during the outage.

To make the outage a **direct-only** outage, Headscale serves a custom DERP
map with one deliberately dead region (`hostname: 127.0.0.1`, no listener on
443). Both peers must receive that map; the script breaks any stale DERP
connection before the outage. The control plane stays reachable throughout,
so a frozen data plane cannot be attributed to a Headscale outage.

| ID | Failure mode | Result class | Injection / observation |
|---|---|---|---|
| DPO1 | Baseline is not the direct path | invalid evidence | baseline `tailscale ping` must show `pong ... via 10.200.0.11:<port>` and no DERP/relay |
| DPO2 | DERP fallback is still available during the outage | false pass (path remains) | both peers' `debug derp-map` must show the dead region (`dead-direct`, `127.0.0.1`) and not `10.200.0.254`; outage ping must have no DERP/relay line |
| DPO3 | Outage injection did not take effect | invalid evidence | route table must contain `blackhole 10.200.0.11` after injection |
| DPO4 | Direct path still works during the outage | fail-open | `tailscale ping 100.64.0.4` must not return a direct pong |
| DPO5 | Control plane is down, so this is not a direct-path-only outage | invalid attribution | `https://10.200.0.254:18083/health` from `directA` must stay 200 during the outage |
| DPO6 | Existing session is killed by the harness | invalid evidence | the long SSH PID must still be alive during and after the outage |
| DPO7 | Existing session keeps making progress during the outage | fail-open / path still present | output line count must be frozen for 12 s |
| DPO8 | New session is admitted during the outage | fail-open | new SSH must not run `OUTAGE_SHOULD_NOT_RUN`; timeout/refusal is expected |
| DPO9 | DERP/relay is used during the outage | false evidence | outage ping output must not contain `derp`/`relay` |
| DPO10 | Route removal does not restore the direct path | recovery failure | after `ip route del blackhole`, direct ping must return via `10.200.0.11` within 20 s |
| DPO11 | Existing session does not resume after recovery | recovery failure | output line count must grow past the frozen value within 60 s (TCP retransmission backoff after a 12 s blackhole can be tens of seconds; measured wait is recorded) |
| DPO12 | New session still fails after recovery | recovery failure | new SSH must run `OUTAGE_RECOVERED_OK` and exit 0 |
| DPO13 | Harness leaks the outage state | harness leak | trap must delete the blackhole route even on failure |

Pass criteria: DPO1–DPO13 all PASS in a single run. A red calibration run
with `INJECT=0` (no blackhole) must fail DPO3/DPO4/DPO7/DPO8, proving the
script actually detects a live path. The default `INJECT=1` run must be green.
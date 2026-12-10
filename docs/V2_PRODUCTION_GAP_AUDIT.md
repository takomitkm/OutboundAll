# V2 Production Gap Audit — 2026-12-10

Branch: `v2`. Audit base: local HEAD `1f4a75c`; `git fetch --all --prune`
completed. Local v2 is ahead `origin/v2` by 13 commits and behind 0. The
remote-only branch `feat/windows-one-line-enrollment` is a **v1/main-style**
one-command onboarding (invite token via relay helper, `install.ps1`, HTTP
gate). It is not the v2 Headscale/tsnet production path; reusable ideas are
installer signing/stamping/one-line bootstrap, not its protocol.

This is a living gap table. PASS(unit) is not PASS. Old reports are preserved.

| Requirement (task doc) | Actual code/status | Gap / action |
|---|---|---|
| 01 architecture / 02 plan | Both docs exist; 02 is the coding contract; 01 was edited for Tier 2 retirement | Re-sync docs after each phase; do not treat retired Tier 2 evidence as current |
| Bridge.MarkRevoked closes active sessions | `internal/bridge/v2/bridge.go` `MarkRevoked` + `RevokeAll`, tests present | Reuse; wire into runtime/IPC/CLI, no rewrite |
| Registry.RevokeAndSave persists revoke | `internal/enroll/v2/registry.go` present | Extend with user/device/node/headscale-node semantics; preserve legacy peer-only migration |
| PeerRule fields (StableID, NodeKey, Hostname, Tags, LoginName) | Defined in `configv2` and adapter; execution path mainly StableID via `registryAuth` | Add Headscale User ID as primary authorization key; keep device fields for identity/audit only |
| TailnetPeerIdentity | `StableID`, `NodeKey`, `Login`, `CapVersion` available from WhoIs | Add `UserID` resolution from authenticated control-plane, not client claim; keep Login as display only |
| `canonicalTo()` / `config/v2` adapter | Field mapping exists; must audit UserID/Tags/LoginName propagation | Extend with schema v3 mapping; add round-trip tests |
| `v2 node run` | Full Node runtime exists | Add install/status/logs/start/stop/uninstall and protected IPC |
| `machines-v2.json` | Manual cache | Controller auto-discovery from Control API; keep cache with strict host-key pin |
| V2_ENROLLMENT_CLOSURE | Manual PreAuthKey | Headscale API automation via 102 Control service; short-lived single-use tokens |
| Controller E2E used SOCKS5/WSL forwarder | Not production direct evidence | Must test official Tailscale or embedded tsnet with real Headscale/DERP |
| Node status CLI + IPC | Not implemented | Add Named Pipe (current-user SID ACL) / UDS (0600) with status, grant/revoke, stop, policy reload |
| Hot revoke device/user | `bridge.RevokePeer/RevokeAll` exist; CLI/runtime wiring missing | Add four distinct revoke operations (app device, app user, Headscale A node, Node uninstall) |
| User-level authorization | Absent; StableID-only | Registry v3 with users/devices/nodes, user primary key, legacy device-only migration preview |
| SSH User CA | Absent | Control service CA, Win32-OpenSSH `TrustedUserCAKeys`/principals validation, short-life certs, renewal, KRL optional |
| Control API on 102 | Absent (only manual Headscale/DERP PoC) | Implement enrollment, catalog, grants, CA sign, policy sync; management credential stays server-side |
| One-line Windows install | Remote branch does v1-style only | v2 signed HTTPS installer, no admin, auto port allocation/reservation, user-level autostart |
| Controller auto-login/discovery | Manual `machines-v2.json` + pin | Implement `controller login/list/status/shell/exec` using Control API, official or embedded tsnet |
| TLA+ model | Lifecycle/authorization model exists | Extend with users/devices/Node grants/CA/revocation invariants listed in Phase 10 |
| CI / PQ / E2E | Existing unit and archived E2E; old Tier 2 evidence no longer current | Re-run production-shaped E2E; keep results in new acceptance report; mark BLOCKED honestly |

## Execution order (aligned with task Phase 12)

1. **Foundation first (in progress):** user-level identity and authorization
   schema v3 with explicit legacy migration; no silent expansion of grants.
2. **Node control plane:** status IPC + revoke/grant/stop/reload wiring into
   existing `node/v2` runtime and `bridge/v2` registries.
3. **Control API + enrollment automation** on 102; Headscale API audited
   before implementation; management token confined to server.
4. **SSH User CA** after user identity/authorization is stable; Windows
   OpenSSH CA support verified with the pinned portable package before use.
5. **Node one-line installer and autostart**; reuse v1 installer hygiene
   (signed/stamped HTTPS bootstrap), not v1 relay protocol.
6. **Controller login/discovery**, official client and optional embedded
   tsnet proxy.
7. **Failure recovery matrix, TLA+, CI, real Windows/102 E2E**, then final
   acceptance report with PASS / PASS(unit) / PASS(model) / UNVERIFIED /
   BLOCKED / NOT IMPLEMENTED.

## Immediate next commit

Implement `internal/authorize/v3` (or equivalent) with typed Headscale user
identity, device identity, node grant, schema v3 registry, migration preview,
and fail-closed checks. Wire it into `bridge/v2` authorization through a small
adapter without deleting v1/main or old evidence.

# A12 降级负测 — 部分证据

- 构造了 pre-v1.106 peer：tailscale.com v1.104.7 tsnet，节点 `outboundall-oldpeer` = 100.64.0.14，online。
- 该 peer 拨 v2node(100.64.0.12:2222) 超时（`OLDPEER_DIAL_FAIL: context deadline exceeded`），未获得 Shell。
- 但拒绝原因是应用 allowlist（registry 仅含 stable_id=1）而非 capability-version 检测；日志未见明确 CapVer 拒绝信息。
- 因此 A12（WireGuard 降级检测/拒绝的**直接**证据）仍标 UNVERIFIED；本目录仅作 peer 构造与访问控制旁证。

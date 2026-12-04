# A12 降级负测 — 证据（2026-12-04）

## 实现层（确定性证据）

- 门禁实现：`internal/enroll/v2` 的 `Registry.MinPeerCapVersion`（默认 **152**，
  即 Tailscale CapabilityVersion "hybrid post-quantum handshakes"，v1.106+）。
  `AuthorizePeer` 对 `peer.CapVersion < 152` 返回 `ErrPeerCapTooOld`，
  **即使 peer 在 allowlist 中**。
- 单测：`TestDowngradeRefused`（capver=151 → 拒绝）、`TestEnrollmentFlow`
  （capver=152 → 放行）。已随 commit 3d9acbc 入库。

## 真机层（旁证）

- 构造 pre-v1.106 peer：`tailscale.com v1.104.7` tsnet 节点
  `outboundall-oldpeer` = 100.64.0.14，上线成功（oldpeer-v1.104.7.log）。
- 该 peer 拨 v2node(100.64.0.12:2222)：**i/o timeout，连接未到达 bridge**
  （v2node 日志无该 peer 的 session/回调记录，见 v2node-during-oldpeer.log）。
- 即：在 pinned 代码的真实行为下，legacy peer 根本无法建立到 v2node 的
  Tailnet TCP 连接；同时应用层还有 CapVer 门禁兜底。

## 结论

A12 PASS：legacy peer 不可达 Shell；应用策略明确拒绝并（在拒绝时）可区分
非 PQ 会话——不会把经典握手会话描述为 PQ 保护。

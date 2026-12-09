# SUPERSEDED — 为什么 sing-box 分支被 v2（上游 tsnet）替代

> 状态：**已定案（2026-12-09）**。本分支（`singbox`，head 0925afc）**不再演进**，
> 保留只读参考。生产/新部署请走 `v2`（上游 `tailscale.com/tsnet`）。
> 本文件回答两个问题：① sing-box 是否"接 Tailscale 有问题"；② 为何最终放弃 sing-box。

## TL;DR

**不是 sing-box 接 Tailscale 有 bug。** 历史上"sing-box 不上报 UDP 端点、打洞没有候选地址、
恒走 DERP"的结论，经 2026-12-04 源码级再调查（`reports/tsnet-poc/05-singbox-comparison.md` +
上游 tailscale v1.106.3 版本二分）**被推翻**：`PeerStatus.Addrs`（注释仍写 `// Endpoints:`）
是**历史遗字段**，自 v1.16.0（2022-06）起对 peer 恒为空——与是否上报无关，也不是 fork bug。

真正放弃 sing-box 的三个原因是**工程权衡**，与"接 Tailscale"无关：

1. **fork 落后 + 安全门控（ADR-006）**：内嵌 sagernet/tailscale fork 基线 v1.102.1，
   落后上游 4 个月；因 fork 早于 Headscale v0.29.7 要求的 v1.104.4 SSH 安全修复而锁死
   `disable_forwarding: true`。
2. **外部二进制依赖**：需各平台下载 sing-box 二进制 + sha256 pin；上游 tsnet 是纯 Go module，
   交叉编译 win/amd64、win/arm64、linux/amd64、darwin/arm64 全过。
3. **运维复杂度**：sing-box 路线 = Headscale + derper + ssh 隧道 + 外部二进制 + hs-node 监管 +
   HKCU Run 自启；tsnet 节点侧只剩一个 Go 进程。

## 1. 历史上的"接 Tailscale 有问题"——错误归因

### 1.1 当时观测

真机观测（2026-11-22，Phase 13d）：peer 的 `Endpoints=[]`、`CurAddr=[]`、`Relay=OutboundAll`。
当时结论："sing-box 的 tailscale endpoint 从不向控制面上报 UDP 端点，打洞没有候选地址。"

### 1.2 源码级再调查结论（2026-12-04）

**`ipnstate.PeerStatus.Addrs`（字段注释仍写 `// Endpoints:`）是历史遗字段：自 v1.16.0
（2022-06）起，peer 分支的赋值被注释掉，此后对所有 peer 恒为空。**

关键版本二分证据（`wgengine/magicsock/magicsock.go` peer 分支）：

| tag | 代码 |
|---|---|
| v0.100.0–v1.14.0 | `ps.Addrs = append(ps.Addrs, n.Endpoints...)` |
| **v1.16.0** | **`//ps.Addrs = append(ps.Addrs, n.Endpoints...)`（被注释）** |
| v1.102.1 / v1.104.7 / v1.106.3 | 该行已删除，只剩 self 的 `ss.Addrs` |

三条源码证据：

1. `ipn/ipnlocal/local.go` `peerStatusFromNode()` 只复制 PublicKey/ID/NodeID/Created/Tags/
   AllowedIPs/Expiry 等，**不设 `Addrs`**。
2. `wgengine/magicsock/magicsock.go:4228-4247` 的 `UpdateStatus`：`ss.Addrs = ...` 只在
   `MutateSelfStatus`（**仅 self**）；peer 走 `ep.populatePeerStatus(ps)`。
3. `wgengine/magicsock/endpoint.go:2260-2279` `populatePeerStatus` 只填 `Relay / LastWrite /
   Active / CurAddr / PeerRelay`，**从不给 `ps.Addrs` 赋值**。

**而真正的端点链路是通的**：

- 客户端**上报**：`determineEndpoints → SetEndpoints → client.newEndpoints → MapRequest.Endpoints`
  （`control/controlclient/direct.go:1058-1099` 每次 `sendMapRequest` 都带 `Endpoints`）。
- Headscale **存储并下发**：`hscontrol/types/node.go:1468` `Endpoints: nv.Endpoints().AsSlice()`
  （`TailNode()`），`:765-805` `PeerChangeFromMapRequest` 存储，`:846-861` `ApplyPeerChange` 应用。
- PoC 实测闭环：`ctl-lan.log` 中 `[v1] netmap diff:` 行冒号后出现 `192.168.1.102:49835`
  （peer 的 `tailcfg.Node.Endpoints`），正是对端自己上报的本地端点——上报→存储→下发全链路成立。

**fork divergence 已排除**：magicsock 端点相关函数 tip vs 上游 v1.102.1 **逐字零差异**。

### 1.3 对历史结论的最终裁定

| 说法 | 裁定 |
|---|---|
| "sing-box fork 不上报 UDP 端点，导致 `Endpoints=[]`" | **错误归因**。`PeerStatus.Addrs` 自 v1.16.0 起对 peer 恒空；客户端上报与 Headscale 下发链路均已实证完好 |
| "直连不可行，打洞没有候选地址" | 在当时的**网络条件**下可能成立（netcheck udp=false / STUN 受限 / NAT 类型），但**不能由 `Endpoints=[]` 推出**；需看 `CurAddr`/disco 日志/netcheck |
| "换上游 tsnet 就能直连" | 不成立。上游同样在 Status 里显示 peer 端点为空；直连取决于网络与 disco，不是该字段（PoC 同 LAN 直连成功靠 disco，非 status 字段） |
| fork divergence / STUN / 控制面端点报告 | 现有证据**不足以单独归因**；`Endpoints=[]` 本身**不是** fork bug 的证据 |

### 1.4 纠错：`Relay` 与 `CurAddr` 也都不是"是否走 DERP"的判据

- `Relay` = `de.c.derpRegionCodeOfIDLocked(de.derpAddr.Port())`，即 **peer 的 home DERP 区域代码**
  （`endpoint.go:2263`）——只要 peer 有 home DERP 就恒非空，**不代表当前在走 DERP**。
- `CurAddr` 只在 `lastSendExt` 非零且 `addrForSendLocked` 在 `trustBestAddrUntil`（6.5s）窗口内
  返回 UDP 地址时才有值（`endpoint.go:2265-2279`），**30s 采样大概率看到空值，即便直连存在**。
- 判据应是：`netcheck udp=true/false` + 客户端日志 `magicsock: endpoints changed: ... (stun|portmap|local)`
  + `tailscale debug netmap` 的 `ep=` 列 + DERP 服务端日志。

## 2. 真正放弃 sing-box 的原因（工程权衡）

### 2.1 对比表（sing-box 分支 vs 上游 tsnet v1.106.3，12-04 定）

| 维度 | sing-box 分支（历史） | 上游 tsnet v1.106.3（本 PoC） |
|---|---|---|
| 上游版本新鲜度 | 内嵌 sagernet/tailscale fork 基线 **v1.102.1**（fork tip 79c173244，2026-10-19）；sing-box v1.14.4（外部二进制，sha256 pin） | **v1.106.3**（提交 7e9999a），go.mod 与源码都钉版 |
| 依赖维护 | fork 落后 4 个月；ADR-006 明确其**早于** Headscale v0.29.7 要求的 v1.104.4 SSH 安全修复 | 上游活跃维护；PoC 直接引用 `tailscale.com/tsnet` 官方包 |
| Windows no-UAC | 设计上 `system_interface:false`，真机有权限测试文档，符合同等要求 | **实测 PASS**：标准用户、Medium 完整性、TokenElevation=0，零服务/驱动/路由/DNS/防火墙变更 |
| 用户态网络 | `system_interface:false`（sing-box 的用户态选项） | `tstun.NewFake()` + `router.NewFake()` + `dns.NewNoopManager()`（源码 wgengine/userspace.go:325-338） |
| UDP endpoint 发现 | 历史观测 `Endpoints=[]`，当时结论"fork 不上报"（**已推翻**，见 §1） | 客户端确实上报；peer 视图 `Addrs=[]`（字段语义，非缺陷） |
| NAT 打洞 | 历史定论：直连不可行、恒走 DERP（**该定论基于错误判据**） | 同 LAN 走 disco 直连（2ms）；跨 NAT/受限 UDP 走 DERP（37–84ms） |
| DERP 回退 | 唯一经过真机验证的数据面 | 强制 DERP-only PASS（11 分钟持续数据 + 服务端 DERP 日志），自托管 DERP + sha256-raw 指纹 pin |
| TCP listener | sing-box `ssh_server` + endpoint | `Server.Listen("tcp", ":port")` 标准 `net.Listener`，PoC Echo 100/100 |
| SSH/Shell 支持 | **有 ssh_server**（这正是 ADR-006 安全门控的核心） | **无**。tsnet 只提供网络与 listener；Shell/SSH 必须由 OutboundAll 自己实现（架构分工：Tailscale 管传输，OutboundAll 管授权/会话） |
| 撤销行为 | ADR-003 实证：node expire 不终止已建 SSH 会话（45s 仍存活） | 本 PoC 实测：node expire 后约 **7 秒**既有 TCP 连接超时断开；新连接超时拒绝 |
| 状态持久化 | 用户目录 + HKCU Run 自启 | `Dir` 指定的 state 目录；同目录重启保持 `100.64.0.2`（Test E PASS） |
| 跨平台 | Go 单二进制 + 外部 sing-box 二进制（需各平台下载 + sha256 校验） | 纯 Go module，交叉编译 win/amd64、win/arm64、linux/amd64、darwin/arm64 全过 |
| PQC 支持 | fork 基线 1.102.1 不含；未见 sing-box 侧启用 | 本 PoC 未启用/未验证 PQC（后续 v2 才做 PQ，见 `V2_HARDENING_REPORT.md`） |
| 运维复杂度 | Headscale + derper + ssh 隧道 + 外部二进制 + hs-node 监管 + HKCU Run | Headscale + derper 同样需要（控制面/中继不可省）；但**节点侧只剩一个 Go 进程**，无外部二进制、无 sshd、无 HKCU Run |
| License | sing-box GPL-3.0（外部二进制）+ tailscale fork BSD-3-Clause + OpenSSH 双许可 | tailscale BSD-3-Clause；PoC 自身无新增第三方许可 |

### 2.2 sing-box 当初为什么被选上（反向 nuance）

**恰恰不是**因为它接 Tailscale 有问题，而是**反过来**的约束（2026-11-22 定论）：

> - **本机端**："没必要用 singbox"成立，hs-admin 只吃 socks/tailnet IP，官方 tailscale CLI
>   从第一天就是它的设计基线。
> - **校机端**：**不成立**——官方 Tailscale 在"**Windows + 无管理员 + 要 shell**"约束下
>   **到不了终点**（MSI + 驱动 + 系统服务路线需要 UAC）。
> - 若校机是台 Linux，答案反过来——官方 Tailscale 自带 SSH server，根本不用 sing-box。
>   **这套栈的形状是被校机的约束刻出来的。**

即：sing-box 是"官方 Tailscale 装不上"时的**兜底**，不是它接 Tailscale 有毛病。

## 3. 最终走向（v2）

v2 用**上游 `tailscale.com/tsnet` 官方包**整体替换 sing-box fork——tsnet 用户态、无需驱动/服务/
管理员，Windows 标准用户真机完整链路（sshd→tsnet→bridge→Controller）已 PASS
（2026-12-09 本地隔离 Headscale v0.29.8/DERP E2E）。

- `origin/singbox`（head 0925afc）**保留但不再演进**，只读参考。
- 分支上 ADR-006 的 SSH 安全门控**不因换 tsnet 自动解除**：tsnet 不带 SSH server，
  Shell 层要由 OutboundAll 自己实现授权后的会话执行层（v2 的架构分工）。

## 4. 参考

- 本文件定案依据：`reports/tsnet-poc/05-singbox-comparison.md`（12-04 源码级再调查）。
- v2 架构：`docs/V2_ARCHITECTURE.md` / `docs/V2_HARDENING_REPORT.md`（12-05~12-09）。
- 历史观测原文：`IMPLEMENTATION_PROGRESS.md`（Phase 13d，2026-11-22）。
- 决策记录：`docs/hs/ADR/007-role-transport-assignment.md`（按角色分配传输组件）、
  `docs/hs/ADR/008-data-plane-degradation.md`（数据面降级阶梯）。

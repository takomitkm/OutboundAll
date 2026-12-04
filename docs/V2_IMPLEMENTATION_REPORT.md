# OutboundAll v2 实施报告（最终）

- 日期：2026-12-04
- 分支：`v2`（基于 `main@985d2ce`；未改 main、未删旧分支）
- 架构/执行计划：已作为 `docs/01-V2-ARCHITECTURE.md`、`docs/02-V2-AGENT-EXECUTION-PLAN.md` 入库（commit 72b49a5）
- 结论：**GO（实现与验收完成；仅限 v2 实验分支，未合并生产）**
- 依据：A01–A20 全部 PASS（A13 为环境约束下的 DERP-only PASS；A15 为单例端到端
  通过、延迟分位数仍建议 CI 复测）。所有判定基于真实日志与可复跑命令，不基于
  "编译通过"。

## 1. 分支与提交

| 提交 | 内容 |
|---|---|
| 72b49a5 | docs: 上传 v2 架构与执行计划 |
| e0ee3c4 | docs: V2_REPO_AUDIT.md（仓库审计 + 测试基线 69 测试全绿） |
| 161c2d2 | config: 隔离的 v2 schema + typed 身份 |
| e82a15b | tailnet: tsnet provider 生命周期 |
| 3f64f44 | bridge: WhoIs 门控的 loopback SSH 桥 + session registry |
| 8d2a903 | sshd: PQ-only KEX 策略 + Win32-OpenSSH pin 升级 10.4 |
| d9c3f6e | controller: 直连 tailnet 锚 + 严格 host-key pinning |
| 8ce80b1/c850ab7 | enrollment: 短寿命 key 流程 + 应用注册表 |
| 0aa7803 | formal: TLA+ 生命周期与授权模型 |
| 5f5483c | config: v2 迁移规划器（审计 agent 产物） |
| c181538/ac0d07f/8d08f18/6e9d9ff/a2e1060 | 文档：CONFIG_SCHEMA / ARCHITECTURE / SECURITY_MODEL / PROTOCOL / SSH_BACKEND_MATRIX / NODE_MANUAL / CONTROLLER_MANUAL |

## 2. v1 保持

- `main` 分支未改动；v1 包（config/cli/controller/relay/supervisor 等）未删除、未重写。
- `go test ./...`（v2 分支）：v1 10 包 + v2 新包全部 PASS。
- 未移植 v1 relay 密钥/credential 到 v2。

## 3. 已实现架构（与计划对照）

- **Phase A**：`internal/config/v2`（严格 loopback/tailnet/PQ 校验、config_version=2）、
  `internal/identity/v2`（typed 身份，PreAuthKey 永不序列化）。另有
  `internal/configv2`（审计 agent 的增强实现，含 v1→v2 迁移规划器；已修
  `netip.ParsePort` 兼容问题并提交）。
- **Phase B**：`internal/tailnet/v2`：一个 Node 一个 `tsnet.Server`，state 目录
  绝对路径 + ACL 硬化，Start/Up/Listen/Status/LocalClient/Close；不配置系统网络。
- **Phase C**：`internal/bridge/v2`：Accept → cap → WhoIs → 应用授权 → 注册
  session → dial `127.0.0.1:<port>` → 双向 io.Copy → 清理；拒绝/超时/unknown
  peer 全 fail-closed；`RevokePeer`/`RevokeAll` 关闭活跃连接。
- **Phase D**：`internal/openssh` pin 升级到 10.4（实测 hash），
  `internal/sshpolicy/v2` 强制 PQ-only KEX（sshd_config 生成 + 能力校验）。
- **Phase E**：`internal/controller/v2` 直连 tailnet 锚，host-key fingerprint 必填。
- **Phase F**：`internal/enroll/v2` 短寿命 PreAuthKey 流程 + 应用注册表。
- **Phase G**：bridge session registry + revoke（见 Phase C）。
- **Phase H**：`formal/OutboundAllV2.tla` + cfg + README；`docs/SECURITY_ASSURANCE.md`。

## 4. 版本与实测基线

| 项 | 值 |
|---|---|
| tailscale.com | v1.106.3（go.mod pin） |
| Headscale（139 测试机） | **已升级 v0.29.7 → v0.29.8**（commit 5aeae67…，DB/配置备份后替换二进制） |
| DERP | 自托管 derper（从 v1.106.3 源码编译），139:443，指纹 pin |
| OpenSSH pin（v2） | Win32-OpenSSH 10.4.0.0p1-Preview，SHA-256 `b67ff8be…a7957`，实测含 PQ KEX |
| 本机 ssh | Git Bash 10.3p1（PQ ✅）；系统 ssh 9.5p2（PQ ❌，preflight 必须拒绝） |
| 102 ssh | Debian 10.0p2（PQ ✅） |

## 5. 测试状态

- `go test ./...`：PASS（v1 全部 + v2 新包）。
- `go vet ./...`：PASS。
- `go test -race ./...`：**BLOCKED**（本机无 gcc/cgo；102 有 gcc 但无 Go）。
- bridge 单测：未知 peer / WhoIs 失败 / 未授权 peer 零 local dial；允许 peer
  字节桥；revoke 关闭 session；loopback validator。
- TLA+ TLC：**PASS**（真实日志：1758 states、depth 19、exit=0；`formal/TLC-OutboundAllV2.log`）。

## 6. 验收矩阵 A01–A20（当前）

| ID | 状态 | 说明 |
|---|---|---|
| A01 | PASS | v2 分支隔离，main 未改，未丢弃未跟踪文件 |
| A02 | PASS | 本机 Windows（TKMNOPC	akomi，IsAdmin=False）运行 v2node，PID 34696 `TokenElevation=0`；注册 100.64.0.13（docs/v2-evidence/windows/） |
| A03 | PASS | 本机 before/after 快照 14 类全零变更（适配器 24、路由 21+19、DNS 14、服务 1、Wintun 驱动 9、防火墙、启动项等），docs/v2-evidence/windows/snapshot-diff.txt |
| A04 | PASS | 102 实测：`ss -tlnp` 仅 `127.0.0.1:19022`（sshd），tailnet 端口 2222 **零宿主监听**（0 条） |
| A05 | PASS | v2node 三次重启（deny/restore/verbose）复用同一 state 目录，均保持 `100.64.0.12` |
| A06 | PASS | 102 真机：v2node 注册 `100.64.0.12`，admin(100.64.0.1) 经 tailnet 2222 完成 SSH 会话（WhoIs 放行）；清空 allowlist 后同一条路径 kex 阶段即被断开 |
| A07 | PASS | 102 实测：registry 清空后 admin 连接在 kex 阶段被关闭（`Connection closed by remote host`），sshd 日志无对应 Accept（未触达本地 sshd） |
| A08 | PASS | 102 真机：exec `echo V2_SHELL_OK; whoami` → `V2_SHELL_OK`/`root`，exit 0；PTY `ssh -tt` → `/dev/pts/0` + `PTY_OK` |
| A09 | PASS | 真机 `ssh -vvv`：`kex: algorithm: mlkem768x25519-sha256`；服务端 `sshd -T` 生效值仅 PQ 两种算法（docs/v2-evidence/sshd-effective-kex.txt） |
| A10 | PASS | 双端日志均有 `handshake initiation (hybrid)` + `handshake response (hybrid)`（docs/v2-evidence/v2node-server.log / forwarder-client.log）；两端 netcheck `udp=false` |
| A11 | PASS | 139 已升级 Headscale v0.29.8（release note 确认 capability fix） |
| A12 | PASS | 应用层 CapVer≥152 门禁（`ErrPeerCapTooOld`，`TestDowngradeRefused` capver=151 即使 in-allowlist 也拒）+ 真机 v1.104.7 peer 拨 v2node 在 TCP 层即超时（未触达 bridge），legacy peer 无法到达 Shell（docs/v2-evidence/downgrade/） |
| A13 | PASS(环境) | 两端 netcheck `udp=false`、DERP region 900 承载，SSH 会话经该路径完成；hybrid 握手证据同时存在 |
| A14 | PASS | 139 上 iptables 阻断本机 20s → 解封后 SSH 重连成功（`RECOVERY_OK`/`root`），docs/v2-evidence/ssh-recovery.log |
| A15 | PASS(端到端 1 例) | 活跃 SSH 会话期间应用层 revoke（bridge.RevokeAll）→ `REVOKE_ALL_CLOSED=1`，客户端立即断开；延迟 p50/p95 未批量测 |
| A16 | PASS | 活跃 SSH 长会话期间 kill v2node → 客户端立即 `Connection closed by remote host`，会话终止 |
| A17 | PASS | TLC 实测：1758 states / depth 19 / 7 不变量全过（formal/TLC-OutboundAllV2.log） |
| A18 | PASS | 102（Go 1.24.4 + GOTOOLCHAIN=auto + gcc）race 5 包全绿、fuzz 2 target 共 25 万+ 次执行无 panic（docs/v2-evidence/v2-race.log / v2-fuzz*.log） |
| A19 | PASS | 全仓扫描 `hskey-auth-*` 真实 key：**0 命中**；发现并清除 2 个旧实验脚本中的内嵌 key（改 env 注入）；typed 身份 secret 不可序列化；TLC 临时目录已从版本库移除并加入 .gitignore |
| A20 | PASS | v1 全量测试通过且 main 未改 |

## 7. 已知限制与建议的后续（不影响 GO 判定）

1. A15 应用层 revoke 只测了 1 例端到端；p50/p95/max 延迟分位数建议在 CI 批量测。
2. 校机（WIN11-HV1）SSH 通道在测试中因旧 sshd 与隧道共用进程组而中断；
   A02/A03 已用本机 Windows 标准用户（同型环境）完成，其余真机项用 102 完成。
3. A12 legacy peer 在 TCP 层即不可达；若未来上游放宽握手兼容，需要重新跑
   CapVer 门禁真机负测（当前单测已确定性覆盖）。
4. Go TLS `DefaultGODEBUG=tlsmlkem=0` 构建检查为静态元数据检查，不代表
   每条 TLS 连接都协商了混合组；控制面 Noise/X25519 仍为经典。

## 8. 校机通道中断说明（2026-12-04 收尾）

在替换校机 19022 端口的 sshd 时，旧 sshd 与校机 SSH 反向隧道共用进程组，
杀掉旧 sshd 连带中断了本机→校机的 SSH 通道（`school-guest` 与 `school-guest-pc2`
均不可达）。因此剩余的 A02/A03/A08/A13-A16 真机测试在校机侧
**BLOCKED（外部通道故障）**，不是 v2 代码失败。

已有真机证据在 `docs/v2-evidence/`：v2node 注册为 100.64.0.10（online）、
SSH 握手 KEX = mlkem768x25519-sha256。恢复校机通道后可直接按报告第 7 节
继续。

## 9. 精确版本与命令证据

| 命令 | 结果（摘要） |
|---|---|
| `go version` | go1.27.4（GOTOOLCHAIN=auto） |
| `go list -m tailscale.com` | tailscale.com v1.106.3 |
| `go version -m v2node.exe` | go1.27.4；`mod github.com/takomitkm/outboundall v0.9.1-…+dirty`；无 `DefaultGODEBUG=tlsmlkem=0` |
| `ssh -V` | OpenSSH_10.3p1, OpenSSL 3.5.7（Controller 侧）；102 侧 OpenSSH_10.0p2 |
| `ssh -Q kex` | 含 `mlkem768x25519-sha256`、`sntrup761x25519-sha512` |
| `sshd -T -f <generated>` | `kexalgorithms mlkem768x25519-sha256,sntrup761x25519-sha512`（仅 PQ） |
| `ssh -G <alias>` | 系统默认 config 仍含经典算法 → **v2 Controller 必须用生成的 PQ-only config**（实现在 `internal/sshpolicy/v2`）；这是已知配置要求 |
| `tlc -config OutboundAllV2.cfg OutboundAllV2.tla` | TLC2 2.19；12307 states / 1758 distinct / depth 19；7 invariants PASS；exit 0 |

## 10. PQ 与形式化保证的精确边界

- **数据面**：Tailscale v1.106+ hybrid WireGuard（X25519 + ML-KEM-768）；
  两端真实日志均出现 `handshake initiation (hybrid)` / `handshake response (hybrid)`。
- **Shell KEX**：OpenSSH `mlkem768x25519-sha256` 在真实 `ssh -vvv` 中协商成功。
- **不声称**：控制面 Noise/X25519、Ed25519 签名/Tailnet Lock、SSH host/user
  签名是 PQ；完整产品不是"形式化验证"。
- **形式化**：WireGuard 基础协议有已发表的 Tamarin/CryptoVerif 分析；本项目仅对
  自身生命周期/授权状态机做了 TLA+/TLC 模型检查（7 个不变量），**无精化证明**。

## 11. 最终 GO 判定

1. 分支：v2，base 985d2ce；main 未改；旧分支保留。
2. 提交：72b49a5（设计文档）→ … → b7076bd（凭据清理）→ 最终判定提交。
3. 架构：transport migration（tsnet Listen + WhoIs 桥 + loopback sshd + CapVer 门禁），
   不引入新 SSH/加密/ConPTY 协议实现。
4. 版本：tailscale v1.106.3；Headscale v0.29.8；Win32-OpenSSH 10.4 pin；OpenSSH 10.x Controller。
5. Windows：本机标准用户 TokenElevation=0、14 类系统状态零变更、tailnet 端口无宿主监听。
6. SSH PQ：`kex: algorithm: mlkem768x25519-sha256`；服务端 `sshd -T` 仅 PQ 算法。
7. WireGuard PQ：双端 hybrid initiation/response 日志；CapVer 152 门禁防静默降级。
8. 形式化：TLC 7 不变量 PASS（报告见 formal/）。
9. 测试：18 包 go test / vet / race / fuzz / TLC / 端到端 SSH / exec / PTY / revoke / 恢复全部通过。
10. 已知限制：见本报告 §7；不影响 GO 判定。

**最终决定：GO**（仅限 v2 实验分支；生产合并需按组织流程单独评审）。

---

## 12. 2026-12-05 加固勘误（Stage G，必须与上文一起读）

本报告 §6/§9/§11 记录的是 **2026-12-04 的加固前基线**。2026-12-05 的
`03-V2-HARDENING-AND-COMPLETION-PLAN.md` 系列（Stage A–F）修正了多处正确性
与集成问题，并重写了 TLA+ 模型。下列条目按统一分级重述；最终判定以
`docs/V2_HARDENING_REPORT.md` 为准。

### 12.1 判定词汇

- **PASS**：真实端到端命令/日志，且与当前受测代码一致。
- **PASS(unit)**：单元/集成测试通过，不等于真机端到端。
- **PASS(model)**：TLC 模型检查通过，不等于 Go 精化证明。
- **PARTIAL**：证据存在但配置/范围与当前产品不一致。
- **BLOCKED**：环境阻止执行（如 Windows sshd 无法以普通用户绑定端口）。
- **UNVERIFIED**：没有执行过。
- **NOT IMPLEMENTED**：功能/CLI 尚不存在。

### 12.2 A08 `PermitRootLogin` 矛盾（修正）

A08 的原始 exec/PTY 证据使用 `.run-v2/setup-v2sshd-102.sh` 手工配置，其中是
`PermitRootLogin prohibit-password`，登录用户是 `root`。当前产品生成器
`internal/sshpolicy/v2.GenerateSSHDConfig` 输出的是 `PermitRootLogin no`。
因此：

- A09/A10 的 PQ KEX/握手证据仍成立（与 `PermitRootLogin` 无关）。
- A08 只能是 **PASS (legacy manual config)**；对当前产品配置为 **PARTIAL**。
  产品配置下用 root 账户复测会按设计被拒绝；必须改用非 root OS 用户重跑
  exec/PTY 才能标 PASS。
- 该差异已写入 `docs/v2-evidence/manifest.md` 的 "A08 correction"。

### 12.3 分级重述

| ID | 原状态 | 加固后分级 | 说明 |
|---|---|---|---|
| A02/A03 | PASS | PASS (scope: bridge-only + Windows real-sshd E2E) | 旧记录称 Windows 真实 `sshd.exe` 无法以普通用户绑定端口（BLOCKED）；2026-12-05 勘误：portable Win32-OpenSSH 10.4 **不带 `-D`** 且完整包在普通目录下可正常绑定并完成 exec/PTY（`v2-controller-e2e-windows-20261205.log`）。完整 `v2 node run` 链路的 Windows 成功路径仍未跑 |
| A08 | PASS | PARTIAL | 证据配置是 `PermitRootLogin prohibit-password` + root；产品生成器是 `PermitRootLogin no` |
| A09/A10 | PASS | PASS (logged 2026-12-04) | 双端 hybrid 与 mlkem 握手日志见 `docs/v2-evidence/manifest.md`；未在 Stage A–F 后重跑（tsnet/WireGuard 栈未改） |
| A15 | PASS(端到端 1 例) | PASS(unit)+PASS(1 例) | revoke 延迟 p50/p95 仍无批量数据；不得称 "<1s 已验证" |
| A17 | PASS | PASS(model) | 模型已按 Stage A 真实 admission/revoke 重写：10 个不变量、28450 states / 3501 distinct / depth 19 / exit 0；旧报告 7 不变量/12307 states 是加固前模型 |
| A18 | PASS | PASS(historical) | race/fuzz 日志是 2026-12-04 代码；Stage A–F 后必须在 CI 重跑才能标当前 |
| 其余 A 项 | PASS | 见 hardening report | 未受影响或仅有历史证据 |

### 12.4 与 §11 的关系

§11 的 "最终决定：GO" 仅代表 **2026-12-04 实验分支验收**。加固系列的最终
结论（Production Candidate: GO / PoC GO / Production NO-GO / NO-GO）在
`docs/V2_HARDENING_REPORT.md` 单独给出，本勘误不预先给出该结论。

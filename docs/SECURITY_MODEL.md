# SECURITY_MODEL — OutboundAll Go 重构安全模型（Phase 2 冻结稿 v1）

> **Current status (2026-12-10):** the three-identity model is implemented;
> user-level authorization (Headscale UserID primary key, device StableID
> secondary) and the four revoke operations are live and modeled in
> `formal/OutboundAllV2.tla` (TLC PASS(model)). Details:
> [V2_USER_AUTHORIZATION.md](V2_USER_AUTHORIZATION.md) and
> [V2_FINAL_ACCEPTANCE.md](V2_FINAL_ACCEPTANCE.md).


> 不变式来源：REFACTOR_BASELINE §4 + 规格 §2。任何实现 PR 触碰本文件所列不变式时，
> 必须重跑 §6 的负向测试矩阵并附证据。

## 1. 三类身份

### A. Node Tunnel Key（每节点一把）
- **ed25519 私钥在 Node 本机生成、只落 Node 数据目录 `keys/tunnel.key`（0600/仅本用户）**——
  这是相对旧实现（relay 生成后 b64 嵌安装器）的安全升级：私钥不过网。
- 公钥经 Enrollment Credential 提交 Relay，绑定该节点的端口槽位。
- Relay 侧 AK 行（逐字模板，127.0.0.1 不可替换为 localhost 或 0.0.0.0）：
```
restrict,command="<helper-path> --port <SSH_PORT>",port-forwarding,permitlisten="127.0.0.1:<SSH_PORT>",permitlisten="127.0.0.1:<APP_PORT>",permitopen="127.0.0.1:1" ssh-ed25519 <pub> OutboundAll-node-<name>
```
能力上限：仅 `-R 127.0.0.1:<两个指定回环口>`；无 shell、无文件读、无 -L（permitopen=1）、
不能占他人端口（permitlisten 精确匹配）。`-R` 参数由 Go 代码构造，**地址字面量硬编码**，不接受配置注入。

### B. Controller Management Key
- 私钥只在 Controller（`~/.config/OutboundAll/keys/manager.key`）；公钥写入**每个 Node** 的
  authorized_keys（Node 侧 sshd），可取该 Node 当前用户的 shell。
- 绝不复制到 Node、绝不进入安装包、绝不进入任何 HTTP 响应体。
- Controller 与 Relay 同机时（当前部署）管理私钥可存 Relay——该机即 Controller。

### C. Enrollment Credential（登记凭证，短期）
- 形态：ed25519 专用密钥对，Relay 侧 AK 行 `restrict,command="<helper> enroll",no-port-forwarding,no-pty,no-user-rc`
  + registry 内 `{credential_id, node_name, expires_at, used_at}` 记录。
- 能力：仅 `enroll` 原语——提交 node 公钥，绑定到**凭证预分配的节点槽位**（不接受客户端指定他节点）。
- 生命周期：生成→节点本地安装消费→登记完成即标记 used（一次性）；过期作废；`relay credentials revoke`。
- 与 A/B 完全分离：凭证不能建隧道、不能登任何机器。

## 2. Node 侧安全

- 本机 sshd：仅 `127.0.0.1:<高位>`、`PasswordAuthentication no`、`PermitEmptyPasswords no`、
  `AllowUsers <当前用户>`、HostKey/AK/log/pid 全在数据目录；**不改系统 ssh 配置**。
- Controller 管理公钥写入 Node 数据目录 authorized_keys（shell 能力给 Controller——规格 §2.1 B 允许）。
- 私钥权限：Unix 0700 目录 / 0600 文件；Windows `icacls /inheritance:r /grant:<user>:F`（去继承）。
- 私钥**从不**进临时目录长期遗留、从不进日志（logging 包统一脱敏：`tunnel.key`/`BEGIN`/`sk-`/`Bearer` 等）。

## 3. Relay 侧安全（AK 更新规程）

写 authorized_keys 的唯一入口 = relay helper / relay 子命令，规程：
1. flock（`~/.OutboundAll/ak.lock`）串行化全部写者。
2. 读原文件 → 解析为结构化行（保留非 OutboundAll 行原样）→ 修改目标节点行 → **原子写**（tmp + rename 同目录）→ 保留 `.bak-<ts>`。
3. 单节点撤销绝不触碰其他行；解析失败（意外格式）→ 中止并保留原文件，不整文件清空。
4. 并发登记：端口分配与 AK 写在同一把锁内完成（分配器见 PROTOCOL §4）。
5. 每次写后立即重读校验（行数/目标行存在性），失败回滚备份。

## 4. 威胁模型（明确接受与拒绝）

| 威胁 | 防线 | 状态 |
|---|---|---|
| 校园网扫描发现开口户 | 开放开户是机主拍板的模式；闸门=每IP限速+池上限+无权身份；**可选** token/凭证模式为代码内置（未启用） | 接受（机主决定） |
| 凭证泄露 | 短期+一次性+只绑预分配槽位；泄露者无法登 relay、无法登 node | 防住 |
| Node key 泄露（node 被缴获） | 影响=该节点自己的隧道身份；`relay revoke <name>` 一条命令撤销 | 可控 |
| Controller key 泄露 | 全部节点 shell 沦陷——**最高级秘密**，仅存 Controller；轮换流程 `relay rotate-manager`（Phase 4 实现） | 操作纪律 |
| Relay 被缴获 | 攻击者拿到：各节点公钥（无有用性）、registry、凭证记录；**拿不到任何私钥** | 可控 |
| 中间人（HTTP 开户口） | installer 无私钥（重构后节点本地生成）；注册过程只传公钥与配置——MITM 最多注入自己的公钥到自己名下（registry 绑定槽位），无法冒充他人 | 防住 |

## 5. 日志脱敏（强制）

logging 包对以下模式统一替换 `[REDACTED]`：`-----BEGIN`、`sk-[A-Za-z0-9_-]{8,}`、
`Bearer `、`AAAAC3NzaC1lZDI1NTE5`（公钥体）、32+ hex 连续串。测试覆盖见 §6。

## 6. 负向测试矩阵（全部真实 SSH 验证，Phase 4 验收门）

| # | 断言 | 方法 |
|---|---|---|
| N1 | tunnel key 无法登 relay shell | `ssh -i tunnel.key relay 'id'` → DENY（forced command 输出无 shell） |
| N2 | tunnel key 无法读 relay 文件 | 同上命令树内无文件能力 |
| N3 | tunnel key 无法 -L 进 relay LAN | `ssh -L ...` → permitopen=127.0.0.1:1 拒 |
| N4 | tunnel key 无法执行任意命令 | 同 N1 |
| N5 | tunnel key 不能占他节点端口 | `-R 127.0.0.1:<他人端口>` → 拒 |
| N6 | 不能绑 0.0.0.0 | `-R 0.0.0.0:...` → 拒 |
| N7 | 只能绑自己的两个口 | permitlisten 白名单外端口 → 拒 |
| N8 | manager key 不能用于隧道 | manager 公钥不在 relay AK（仅 Node AK） |
| N9 | 过期/已用凭证不能再登记 | helper 拒绝 |
| N10 | 撤销节点后旧 key 失效 | revoke 后重连 → Permission denied |
| N11 | 撤销后未消费的登记凭证不能复活节点 | `relay revoke` 同时清除该节点全部凭证记录+AK 行；`EnrollCommand` 再校验 node.State!=revoked 且凭证 ID 等于节点当前 CredentialID；**真实 SSH 负向测试**（临时 rootless sshd + 旧凭证私钥 + replay 的 AK 行）两道防线均 DENY，节点保持 revoked |

继承自旧实现的已实测证据：B1（127.0.0.1 精确匹配）、permitopen=1 拒 -L、
错 key/密码通道拒绝（REFACTOR_BASELINE §3.2、SSH_BACKEND_MATRIX §1）。

---

## v2 补充：peer 身份与桥接信任边界

v2 在 v1 的三重身份之外引入 **Tailnet peer 身份**，并新增一个安全关键边界：

- **Tailscale peer identity**（`WhoIs` 返回）：由 bridge 在 TCP Accept 后解析，
  绑定 `peer.StableID()` / node key / user / tags；它不是 Shell 权限本身。
- **bridge 是身份转换边界**：SSH daemon 看到的源地址是 `127.0.0.1`，因此
  `authorized_keys from=` 与 sshd 日志**不能**作为原始 Controller 身份依据。
  审计必须记录 bridge 验证后的 Tailnet stable identity + session ID。
- **三个独立闸门**（不可互相替代）：Headscale TCP ACL → bridge WhoIs +
  应用 allowlist → OpenSSH manager 公钥认证。
- **fail-closed**：WhoIs 错误、未知 peer、空身份、策略查询错误、吊销状态
  都不得触达本地 `127.0.0.1:<sshd-port>` dial。
- **撤销**：应用层 revoke 必须关闭活跃 bridge session；Headscale 设备过期
  仅阻止新连接，不能假设即时切断已有 TCP 流。
- **凭据分离**：tsnet state / SSH host key / manager key / PreAuthKey /
  应用身份 / session ID 是不同类型、不同存储、不同轮换语义（见
  `docs/01-V2-ARCHITECTURE.md` §7 与 `internal/identity/v2`）。

## v2 补充：传输层与路径控制信任边界（Tier 1 + Tier 3）

两条可用路径引入新的信任边界（详见 `docs/01-V2-ARCHITECTURE.md` §1、§4.5）：

- **delay 机是配置角色，不是固定主机**：当前部署可用 Linux `102`，换机器
  只改配置与凭据。delay 机的身份由 ed25519 公钥绑定，不能只靠地址。
- **两条数据面的可见性不同，必须在状态与审计中显式标注**：
  - Tier 1（tailnet 直连/DERP）：delay 机不在路径上；
  - Tier 2 已退役：v2 不创建 SSH 反向回环，也不把 Node loopback sshd
    发布到 delay 机；
  - Tier 3（应用转发）：delay 机终止并重新封装，**是协议层中间人**；
    delay 机经 tailnet 到达 Node，PQ 来自混合 WireGuard 握手与每条
    SSH 腿的 PQ KEX，没有穿过 delay 机的端到端 SSH。
- **路径控制是独立的授权通道**，不承载 Shell 数据：
  - Node 报告用 Node 自己的报告私钥签名；delay 机用 delay 私钥签发决策；
  - 报告需验签、验新鲜度、防重放（单调 `seq`）；决策需验签、绑定 node、
    未过期、序号不回退；
  - 决策内嵌**所选层的 PQ 判定与证据引用**以及它依据的报告序号，
    因此「只签了层名、没有 PQ 依据」的决策无法通过校验。
- **PQ 断言必须是结构化证据**：`pass` 必须带具体证据引用（SSH 的
  `kex: algorithm:` 行、WireGuard 混合握手日志/指标），`fail` /
  `unverified` 一律不可入选。**classical-only 永不入选**，宁可
  `NO_TRANSPORT` 也不为「保连通」降级。
- **无有效决策 = 不放行**：Node 侧桥接在拨本地 `127.0.0.1:<sshd-port>`
  之前必须通过 `PathAdmitter`；决策过期即视为无决策。
- **切换要抗抖动**：失败立即回退；恢复需连续胜出且超过延迟滞后门限。
  仲裁状态在 delay 机侧按 node 保存（对齐 Tailscale `magicsock` 的
  `bestAddr` / `derpAddr` 与 1% 滞后做法）。

# OutboundAll 操作手册

本手册是 v1（reverse SSH）与 v2（tailnet/bridge）的入口索引；各版本的
详细步骤见对应文档，避免混淆两套拓扑。

## 版本选择

| 分支/角色 | 拓扑 | 手册 |
|---|---|---|
| `main` / v1 | 反向 SSH：节点出站 `ssh -N -R` 到 relay，Controller 经 relay 回环回拨 | `docs/NODE_MANUAL.md`（v1 部分）、`docs/CONTROLLER_MANUAL.md`（v1 部分）、`docs/RELAY_MANUAL.md` |
| `v2` | `tsnet` tailnet 监听 + WhoIs 门控 TCP 桥 → 127.0.0.1 rootless sshd；并有 PQ 门控的路径选择（Tier 1 tailnet → Tier 3 delay 应用转发；Tier 2 SSH 回环已退役） | `docs/NODE_MANUAL.md`（v2 补充）、`docs/CONTROLLER_MANUAL.md`（v2 补充）、`docs/V2_TRANSPORT_LADDER_STATUS.md` |

## 通用约束（两个版本共同）

- 受控节点只以**普通用户**运行；不装服务/驱动/TUN，不改系统路由/DNS/防火墙。
- 任何凭据（PreAuthKey、SSH 私钥、tsnet state）不得进入源码、配置、日志或备份。
- `node run` 之前先读 `docs/CONFIG_SCHEMA.md` 的配置校验规则与
  `docs/SECURITY_MODEL.md` 的身份边界。
- 连接失败先看 `docs/PITFALLS.md`；真机接受结果见 `docs/PHASE4_ACCEPTANCE.md`。

## v2 快速路径（实验分支）

1. 准备 Headscale ≥ 0.29.8 + 自托管 DERP，Controller 官方 Tailscale ≥ 1.106。
2. 用 `docs/CONFIG_SCHEMA.md` §7 写 `config_version=2` 配置；sshd 仅
   `127.0.0.1:<port>`，tailnet 监听仅 `:<port>`。
3. 短寿命 PreAuthKey 从受保护输入路径提供，注册后即丢弃。
4. 启动 Node：验证 tailnet listener 无宿主 OS 监听；`WhoIs` + 应用 allowlist
   放行后再 dial 本地 sshd。
5. Controller：系统 `ssh` 走 MagicDNS/IP 直连 tailnet 端口，host key 严格 pinning；
   `ssh -Q kex` 必须含 PQ 算法。
6. PQ 要求：两端 Tailscale v1.106+、OpenSSH PQ-only KEX；低于门槛的 peer
   （CapabilityVersion < 152）一律拒绝，不会静默降级。签名/控制面仍为经典算法。

## v2 传输路径（Tier 1 / Tier 3；Tier 2 已退役）

当 Tier 1（tailnet 直连或 DERP）不可用时，Node 可以回退到经过 delay 机的
两层。delay 机是**角色**：当前部署可用 Linux `102`，换机器只改配置与凭据。

| 层 | 流量是否过 delay 机 | delay 机能否读 Shell 明文 |
|---|---|---|
| Tier 1 tailnet | 否 | — |
| Tier 2 SSH 反向隧道 | 已退役，v2 不创建 | — |
| Tier 3 delay 应用转发 | 过，终止并重新封装 | **是**（协议层中间人） |

运维要点：

- **只有 PQ 判定通过的层才可被选中**；每层都必须带具体证据
  （SSH `kex: algorithm:` 行 / WireGuard 混合握手日志），不会用「connected」
  这类自由文本。
- **没有有效路径决策就不放行新会话**（`NO_TRANSPORT`）；这是 fail-closed，
  不是降级放行。
- **切换抗抖动**：当前层失效立即回退；恢复要连续胜出并超过延迟滞后门限才
  切回（与 Tailscale `magicsock` 做法一致）。
- 控制通道只传元数据（签名报告/决策），**不承载 Shell 数据**，且强制
  PQ-only KEX + 严格 host key 校验。
- Node 与 delay 机的 SSH 客户端必须来自 OutboundAll 的 pinned 便携 OpenSSH，
  并用 `ssh -Q kex` 实测确认支持 PQ 算法；**不要用 PATH 里的 `ssh.exe`**
  （Windows System32 9.5p2 无 PQ KEX）。

### delay 机（路径注册与决策签发）

`delay` 是一个**角色**，当前部署可用 Linux `102`。在一台能被 Node 出站
SSH 到达的机器上执行：

```bash
OutboundAll v2 delay init --store <secure-dir>/delay-store.json
# 记下打印的 DELAY PUBLIC KEY，写进 Node 配置的 transport.delay_identity
OutboundAll v2 delay register --store <...> --node node-1 --pubkey-file node.pub
OutboundAll v2 delay show --store <...>
```

把 `delay path-control` 配成该 SSH 用户的 **forced command**，它只在 stdin/
stdout 上处理签名报告/决策，绝不承载 Shell 数据：

```bash
OutboundAll v2 delay path-control --store <...> --max-age 1m --decision-ttl 30s
```

Tier 3 是可选的数据面，按需用环境变量开启（不设置时只有 Tier 1）：

| 环境变量 | 含义 | 对应层 |
|---|---|---|
| `OUTBOUNDALL_TIER3_RELAY_ADDR` | delay 应用转发监听地址（设置后才探测 Tier 3） | Tier 3 |

Tier 3 只有在 Tier 1 的混合 WireGuard 握手证据通过后才可能被选中；
delay 机必须已加入同一 tailnet，能够直接经 tailnet 到达 Node。delay 侧启动 Tier 3：

```bash
OutboundAll v2 delay relay --listen 127.0.0.1:PORT --target 127.0.0.1:PORT
```

`delay relay` 会在 delay 机上终止 TCP 并重新发起连接，启动输出明确标注
**application middlebox**；它不解析 SSH 包。

Node 的私有材料**不进配置 JSON**，通过环境变量提供（值本身禁止落盘/打日志）：

| 环境变量 | 含义 |
|---|---|
| `OUTBOUNDALL_PATH_REPORT_KEY` | Node 报告签名私钥（standard-base64 ed25519） |
| `OUTBOUNDALL_DELAY_STORE` | delay 机 store 路径（CLI 默认也可） |
| `OUTBOUNDALL_PQ_SSH` | pinned 便携 `ssh.exe` 路径（`ssh -Q kex` 会被实测） |
| `OUTBOUNDALL_PATH_SSH_KEY` | Node 连 delay 的 SSH 身份私钥 |
| `OUTBOUNDALL_PATH_KNOWN_HOSTS` | 严格 pin 的 dedicated known_hosts |

当前实现进度与未完成项见 `docs/V2_TRANSPORT_LADDER_STATUS.md`。

## v2 Node 安装与自启动

```powershell
OutboundAll v2 node install --token <one-time-token> [--data-dir <dir>] [--dry-run]
OutboundAll v2 node start [--data-dir <dir>]
OutboundAll v2 node status
OutboundAll v2 node logs [-n 50]
OutboundAll v2 node stop
OutboundAll v2 node uninstall [--reset]
```

安装器：SHA-256 bootstrap 校验、端口从 19022 起分配并写当前用户预留文件、
token 只保存哈希、默认复用已有 tsnet state/host key；`READY` 只在运行时
验证（IPC/SSHD/tailnet）通过后输出。自启动为用户级 HKCU Run（Windows）
或 systemd --user（Linux），不要求 UAC/管理员，且只在用户登录后运行。

## v2 授权撤销（四类操作，互不混用）

```bash
OutboundAll v2 access revoke-device <peer-stable-id>      # 只撤销一台 B 设备
OutboundAll v2 access revoke-user <headscale-user-id>     # 撤销用户及全部设备会话
OutboundAll v2 access revoke-node <node-id> --mode expire|remove  # Headscale 中的 A 节点
OutboundAll v2 access uninstall <node-id> [--keep-data]   # 本地卸载
```

所有操作留下 `<data>/logs/audit.jsonl` 审计记录。前两项通过运行中的 Node IPC
生效；Headscale 节点撤销与本地卸载在 Control API / 安装器阶段接入前显式
NOT IMPLEMENTED，不会伪造成功。

## 诊断命令

- `go version -m <binary>` — 检查构建元数据（含 `DefaultGODEBUG=tlsmlkem=0` 审计）。
- `ssh -V` / `ssh -Q kex` / `sshd -T -f <config>` / `ssh -G <alias>` — PQ KEX 能力与实际生效配置。
- 形式化模型：`formal/README.md`（TLA+/TLC，日志 `formal/TLC-OutboundAllV2.log`）。
- 验收状态：`docs/V2_IMPLEMENTATION_REPORT.md`（A01–A20）。
- 传输路径进度：`docs/V2_TRANSPORT_LADDER_STATUS.md`（A21–A25 尚未 E2E）。

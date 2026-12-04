# OutboundAll 操作手册

本手册是 v1（reverse SSH）与 v2（tailnet/bridge）的入口索引；各版本的
详细步骤见对应文档，避免混淆两套拓扑。

## 版本选择

| 分支/角色 | 拓扑 | 手册 |
|---|---|---|
| `main` / v1 | 反向 SSH：节点出站 `ssh -N -R` 到 relay，Controller 经 relay 回环回拨 | `docs/NODE_MANUAL.md`（v1 部分）、`docs/CONTROLLER_MANUAL.md`（v1 部分）、`docs/RELAY_MANUAL.md` |
| `v2` | `tsnet` tailnet 监听 + WhoIs 门控 TCP 桥 → 127.0.0.1 rootless sshd | `docs/NODE_MANUAL.md`（v2 补充）、`docs/CONTROLLER_MANUAL.md`（v2 补充） |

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

## 诊断命令

- `go version -m <binary>` — 检查构建元数据（含 `DefaultGODEBUG=tlsmlkem=0` 审计）。
- `ssh -V` / `ssh -Q kex` / `sshd -T -f <config>` / `ssh -G <alias>` — PQ KEX 能力与实际生效配置。
- 形式化模型：`formal/README.md`（TLA+/TLC，日志 `formal/TLC-OutboundAllV2.log`）。
- 验收状态：`docs/V2_IMPLEMENTATION_REPORT.md`（A01–A20）。

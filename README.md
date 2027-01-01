# OutboundAll

> **Current status (2026-12-10):** the v2 productionization line is on branch
> `v2`. **To resume work, start with
> [docs/V2_RESUME_HANDOFF.md](docs/V2_RESUME_HANDOFF.md)** — it lists exactly
> what is done, what is deliberately deferred, and the next action for each
> remaining NO-GO/NOT IMPLEMENTED item. Then read
> [docs/V2_FINAL_ACCEPTANCE.md](docs/V2_FINAL_ACCEPTANCE.md)
> (status classes and the remaining NO-GO list), then
> [docs/V2_USER_AUTHORIZATION.md](docs/V2_USER_AUTHORIZATION.md),
> [docs/V2_SSH_CA.md](docs/V2_SSH_CA.md),
> [docs/V2_CONTROL_API.md](docs/V2_CONTROL_API.md) and the deployment unit
> [docs/V2_CONTROL_DEPLOY_102.md](docs/V2_CONTROL_DEPLOY_102.md).


把**没有公网 IP、不能开入站端口、不给管理员**的机器拨回家。

一台中转机（*relay*）只需要原版 OpenSSH + `authorized_keys`；每台被控机主动**出站**连上去，
在 relay 的**回环口**上开一对反向端口；你在工作站经 relay 回拨进去。
外部扫描永远看不到节点，邮箱/路由器只映射 relay 一个端口。

Go 单二进制，三个角色同仓：`node` / `controller` / `relay`。

> **分支说明**
> - `main` — 当前版本：Go 重构版（本文件所述）。
> - `pwsh` — **存档分支**：旧 PowerShell + Bash + Python 版（原 `main`，末提交 `46b3468`，
>   另打不可变 tag `pwsh-legacy-final`）。仅作历史参考，新部署请勿使用。
> - `go-refactor` — 重构工作分支，内容与 `main` 相同，保留以备追溯。
> - `v2` — **下一代传输实验分支**（tailnet/桥接）。用 `tsnet` + Headscale/DERP
>   替代 v1 反向 SSH relay，保留现有 rootless OpenSSH Shell 协议；以
>   Windows 标准用户、无 UAC/TUN/服务/宿主监听运行。默认关闭 PQ 降级：
>   要求两端 Tailscale ≥ v1.106（混合 WireGuard X25519+ML-KEM-768）、
>   Headscale ≥ v0.29.8、OpenSSH PQ-only KEX（mlkem768x25519-sha256 等）。
>
>   **PQ 覆盖范围（重要：不是“全 PQ”）：**
>   - ✅ 数据面：Tailscale v1.106+ **hybrid WireGuard**（X25519 + ML-KEM-768），
>     两端都必须 ≥ v1.106，否则不称 PQ。
>   - ✅ Shell 会话密钥交换：OpenSSH **PQ-only KEX**
>     （`mlkem768x25519-sha256` / `sntrup761x25519-sha512`），无经典 fallback。
>   - ❌ SSH host/user 签名：仍是 **Ed25519（经典）**，不是 PQ。
>   - ❌ Tailscale/Headscale 控制面：Noise 为 **X25519（经典）**；设备签名 /
>     Tailnet Lock 为 Ed25519（经典）。
>   - ⚠️ DERP/TLS 不能一概称为 PQ；DERP 只转发已加密的 WireGuard 包，但可见
>     流量大小/时间/对端等元数据。直连失败时 DERP 会承载会话流量。
>
>   因此准确口径是：**“数据面与 Shell 会话的 hybrid PQ 机密性”**，不是
>   “全面后量子安全”。如果需求包含 **PQ 身份签名 / PQ 控制面**，当前上游
>   OpenSSH/Tailscale 没有成熟支持；本项目不会自研替换密码协议，此类需求
>   应判 `NO-GO` 或等待上游能力。
>
>   详见 `docs/01-V2-ARCHITECTURE.md`、`docs/V2_IMPLEMENTATION_REPORT.md`、
>   `docs/V2_HARDENING_REPORT.md`（加固/完成度与最终判定）、
>   `docs/SECURITY_ASSURANCE.md`（证明边界）。
>
>   ```bash
>   OutboundAll v2 node run --config config-v2.json --registry registry-v2.json --sshd /usr/sbin/sshd
>   OutboundAll v2 controller status [--probe]
>   OutboundAll v2 controller exec <machine> -- 'hostname && whoami'
>   OutboundAll v2 controller shell <machine>
>   ```
>
>   **可选 UDP 转发（默认关闭，2027-01-01 加入）：** 除 TCP SSH 桥之外，Node
>   支持显式配置的 tailnet→回环 UDP 数据报转发（复用同一个 `tsnet.Server`、
>   同一套 WhoIs + 应用授权 + 撤销门控，不新增宿主监听/TUN/服务/管理员权限）：
>
>   ```bash
>   OutboundAll v2 node install --udp-forward 9000:127.0.0.1:9001 ...
>   OutboundAll v2 node configure --udp-forward 9000:127.0.0.1:9001 --restart
>   # config-v2.json: {"node": {"udp_forwards": [{"listen_port": 9000, "target": "127.0.0.1:9001"}]}}
>   ```
>
>   本地目标**必须**是字面量 `127.0.0.1:<port>`；本地 UDP 服务看到的源地址是
>   OutboundAll 而非原始远端 peer（应用层 UDP 转发，不是保留源地址的包路由）。
>   仅提供 TCP/UDP 应用转发，不提供任意 IP 协议、ICMP、透明拦截或系统 VPN。
>   详见 `docs/CONFIG_SCHEMA.md` §7.4 与 `docs/01-V2-ARCHITECTURE.md` §4.7。
>
>   手工登记闭环（PreAuthKey → tsnet state → host-key pin → allowlist）见
>   `docs/V2_ENROLLMENT_CLOSURE.md`。v2 命令是**追加命名空间**，v1 的
>   `OutboundAll node|controller|relay` 行为不变。

```
   节点（NAT 后的 Windows / Linux）        relay（Linux，唯一有公网口）        你的工作站
 ┌──────────────────────────────┐      ┌──────────────────────────────┐
 │ rootless sshd  127.0.0.1:19xxx│◄────┤ 127.0.0.1:<node的SSH端口>      │── controller ──► 你
 │ 任意本地服务   127.0.0.1:xxxx  │◄────┤ 127.0.0.1:<node的APP端口>      │
 │                              │  -R  │                              │
 │ OutboundAll node run ──出站──────┼─────►│ sshd（唯一对外端口）           │
 └──────────────────────────────┘      └──────────────────────────────┘
```

---

## 三条不变式

| 不变式 | 含义 |
|---|---|
| **零管理员** | 不写系统配置、不装系统服务、不需 UAC/sudo、不动防火墙。默认自启动是**用户级**（Windows `HKCU\Run` / Linux `systemd --user` / macOS LaunchAgent）。 |
| **回环限定** | 所有通道地址是**字面量** `127.0.0.1:<port>`。代码里拒绝 `localhost` / `0.0.0.0`，relay 侧用 `permitlisten` 精确匹配。 |
| **三身份分离** | Node Tunnel Key（**本机生成，私钥不出机**）、Controller Management Key（只在控制器）、一次性 Enrollment Credential（只够提交一把公钥）。 |

详见 [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md)（含 N1–N10 负向测试矩阵）。

---

## 五分钟上手

### 1) relay：一次性初始化（在 relay 上，普通用户即可）

```bash
OutboundAll relay init                      # 建 ~/.OutboundAll，管理系统 authorized_keys
OutboundAll relay init --advertise 127.0.0.1:22   # 同机部署：节点该拨的本机 sshd 端口
```

> relay 数据目录**恒定** `~/.OutboundAll`。节点侧 `OUTBOUNDALL_DATA_DIR` 覆盖只影响 node/controller。

### 2) relay：签发一张一次性凭证

```bash
# 控制器公钥先放到 relay（同机则直接指定路径）
OutboundAll relay credentials issue my-node --manager-pub ~/.OutboundAll/manager.pub
# 输出 CREDENTIAL-B64 = ... ；把它（或解码后的 JSON 文件）交给节点
```

凭证**一次性、短期**，能力仅为提交一把 tunnel 公钥，绑死预分配槽位。

### 3) 节点：装一次（普通用户，无需管理员）

```powershell
# Windows（把凭证 json 放好；--openssh-zip 可指定本地固定版本包）
OutboundAll node install --mode persistent --credential C:\path\cred.json

# Linux
OutboundAll node install --mode persistent --credential /path/cred.json
```

安装会：本地生成 host key + tunnel key（**私钥不出机**）→ 用凭证私钥向 relay 提交 tunnel 公钥
→ 写 `config.json` / `identity.json` / 节点自己的 `authorized_keys` → 按 `--mode` 决定是否注册用户级自启动。

### 4) 节点：跑起来

```powershell
OutboundAll node run      # 前台：rootless sshd 子进程 + 多通道 supervisor + 实例锁
OutboundAll node status   # 通道与 relay 监听状态
```

`--mode persistent` 下登录即自启；`temporary` 不写任何自启动项。
重试梯：5 → 10 → 20 → 40 → 60s，≥10 次失败转 3600s；**认证失败立即跳小时级**；成功清零。
开机早于网络时先探测 relay ≤10 分钟（30s 一次）。

### 5) 控制器：连进去

```bash
OutboundAll controller init          # 生成 manager 密钥对（私钥留本机；公钥发到 relay 的 manager.pub）
OutboundAll controller list          # 已注册机器
OutboundAll controller anchors my-node   # 逐条打印锚点探测结果（失败给真实原因）
OutboundAll controller exec my-node 'hostname && whoami'
OutboundAll controller shell my-node     # 交互式 PTY
```

`machines.json` 支持两类锚点：你**自己的 `~/.ssh/config` 别名**（从不迁移），
或 OutboundAll 锚点（经 relay 的 ProxyJump + manager key 落节点回环口）。

**真机验收**（relay 102 / Debian 13）：`controller exec e2e-node 'hostname && whoami'` → `debian-h61` / `user`。

---

## 平台与验证状态

| 平台 | 状态 |
|---|---|
| Linux（Debian 13 / OpenSSH 10.0p1） | **已实测**：rootless sshd、隧道、enroll、controller exec、systemd --user + XDG 自启动 |
| Windows（Win11 / Win32-OpenSSH 10.0.0.0p2 Preview） | **已实测**：便携 sshd、隧道、enroll、install/uninstall；用户级自启动需真实桌面会话复验（沙箱内注册表写入被拒，属环境限制） |
| macOS | **UNVERIFIED**：代码有 LaunchAgent 路径，本重构无 macOS 真机 |

---

## 命令总览

```
OutboundAll node install|run|status|stop|uninstall|logs
OutboundAll controller init|list|status|anchors|shell|exec
OutboundAll relay init|list|inspect|revoke|purge|ports|enroll|migrate-legacy|credentials issue|revoke
OutboundAll relay-helper --port <p> tunnel | --credential <id> enroll    # 内部 forced command
OutboundAll autostart install|uninstall|status            # 用户级，无管理员
OutboundAll service install|uninstall|status --scope system   # 可选，需 root，永不默认
OutboundAll migrate --from-legacy [--legacy-dir DIR]
OutboundAll doctor
OutboundAll keygen --out FILE [--comment TEXT]
OutboundAll version
```

退出码分类见 [internal/errs/errs.go](internal/errs/errs.go)：`0` 成功、`1` 一般失败、`2` 用法错误、`3` 未实现、`10+` 领域码（doctor 用）。

---

## 从旧版迁移

旧版（`main` 分支的 PS/Bash/Python 版）状态全在 relay：系统 `authorized_keys` 里的
`magpie-node-*` / `magpie-tunnel-node-*` 行 + `~/.magpie-connector/machines.json`。

```bash
OutboundAll relay migrate-legacy ~/.magpie-connector     # 或 OutboundAll migrate --from-legacy
```

迁移**只改 forced command**，key body 与端口**逐字节不变**，先写备份，生产隧道零中断。
命令**幂等**：已迁移的行只补登 registry，**完全不改 authorized_keys 字节**（有回归测试锁定）。
生产实测：2 个旧节点导入后，旧私钥经新 Go helper 仍可用，AK 与备份 KEYS-IDENTICAL。

详见 [docs/MIGRATION_GUIDE.md](docs/MIGRATION_GUIDE.md)。

---

## 文档

| 我要… | 读这个 |
|---|---|
| 部署一台节点 | [docs/NODE_MANUAL.md](docs/NODE_MANUAL.md) |
| 管理/连接节点 | [docs/CONTROLLER_MANUAL.md](docs/CONTROLLER_MANUAL.md) |
| 运维 relay | [docs/RELAY_MANUAL.md](docs/RELAY_MANUAL.md) |
| 从旧版迁移 | [docs/MIGRATION_GUIDE.md](docs/MIGRATION_GUIDE.md) |
| 理解设计/安全边界 | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · [docs/01-V2-ARCHITECTURE.md](docs/01-V2-ARCHITECTURE.md) · [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md) |
| 看协议/配置/端口 | [docs/PROTOCOL.md](docs/PROTOCOL.md) · [docs/CONFIG_SCHEMA.md](docs/CONFIG_SCHEMA.md) · [docs/PORTS.md](docs/PORTS.md) |
| 排障 | [docs/PITFALLS.md](docs/PITFALLS.md) · [docs/SSH_BACKEND_MATRIX.md](docs/SSH_BACKEND_MATRIX.md) |
| 命令手册 | [docs/man-OutboundAll.md](docs/man-OutboundAll.md) |
| 看验收证据 | [docs/REFACTOR_FINAL_REPORT.md](docs/REFACTOR_FINAL_REPORT.md) · [docs/PHASE4_ACCEPTANCE.md](docs/PHASE4_ACCEPTANCE.md) · [docs/v2-evidence/udp-forwarding/README.md](docs/v2-evidence/udp-forwarding/README.md) |

全部文档索引：[docs/README.md](docs/README.md)。

---

## 构建与发布

```bash
# 本机
go build ./cmd/OutboundAll

# 全平台 + 校验和（见 scripts/build-matrix.sh）
./scripts/build-matrix.sh            # windows/linux/darwin × amd64/arm64 -> dist/ + SHA256SUMS
```

CI：[.github/workflows/ci.yml](.github/workflows/ci.yml)（vet + test + 跨平台构建 + 校验和）。

---

## 仓库结构

```
OutboundAll/
  cmd/OutboundAll/         单二进制入口（三角色子命令）
  internal/
    cli/                node / controller / relay / autostart / service / migrate / doctor
    relay/              authorized_keys 结构化读写 + registry + forced-command helper
    supervisor/         多通道隧道守护（重试梯 / 开机等待 / 实例锁）
    config/ crypto/ identity/ openssh/ platform/ logging/ lockfile/ errs/ controller/
  docs/                 ★ 手册、设计、验收证据（见 docs/README.md）
  scripts/build-matrix.sh   跨平台构建 + SHA256SUMS
```

旧版脚本（`node/*.ps1`、`relay/*.sh`、`client/dial.py`）保留在仓库作历史参考，
**新部署不要再用**；它们的行为已被 Go 版覆盖并有测试与真机证据。

**不进仓库**（`.gitignore`）：私钥、`*.zip`、`*.b64`、日志、`dist/`。

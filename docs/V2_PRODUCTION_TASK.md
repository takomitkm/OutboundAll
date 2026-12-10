# OutboundAll v2：生产化完成 + 用户级授权 + SSH CA + 一键部署

仓库：`takomitkm/OutboundAll`

目标分支：`v2`

当前已知基线：2026-12-09 的 `origin/v2`，commit `7ed1aa854b1c42f6b70747c93760931318bddad7`。执行前必须重新 fetch，使用实际最新 HEAD。

## 0. 总体目标

继续完成 OutboundAll v2，将目前的 PoC 改造成可供多人长期使用的完整产品。

最终部署体验：

**A（Windows）只需要执行一行 PowerShell 命令。**

此后：

- A 自动加入 Headscale。
- A 自动生成并持久化独立 Node 身份。
- A 自动选择可用的本机 SSHD 端口。
- A 自动建立 Tailnet Listener 和 Bridge。
- A 自动启动并保持运行。
- 用户可以在 B 上使用 OutboundAll 发现 A。
- B 不需要提前登记到 A。
- B 不需要把自己的设备公钥逐台交给 A。
- 同一个用户更换 B 设备不需要重新配置 A。
- A 依据 Headscale 用户身份和 OutboundAll 授权策略决定谁能访问。
- SSH User CA 为 B 签发短期 SSH 用户证书，A 不再逐台维护 B 的 authorized_keys。
- 用户撤销时立即阻止新连接并关闭已有 SSH 会话。
- 所有连接继续使用 WireGuard hybrid + PQ-only SSH KEX。

保留现有架构：

```text
                 Headscale / OutboundAll Control
                           102
                      ┌────┴────┐
                      │         │
                    DERP      Control API
                      │         │
             ┌────────┴─────────┴────────┐
             │                           │
          Controller B                 Node A
          tsnet / Tailnet               tsnet
             │                           │
          OpenSSH                  WhoIs + Bridge
                                         │
                                  127.0.0.1:<port>
                                         │
                                      SSHD
                                         │
                                  Windows Shell
```

v2 不再使用 v1 的 `ssh -N -R`、SSH ProxyJump、Relay remote port allocator。

不要为了实现新功能而删除 v1。不要修改 `main`、`pwsh` 分支。

---

# Phase 0：审计现有实现，防止重复造轮子

首先检查：

- `docs/01-V2-ARCHITECTURE.md`
- `docs/02-V2-AGENT-EXECUTION-PLAN.md`
- `docs/V2_HARDENING_REPORT.md`
- `docs/V2_ENROLLMENT_CLOSURE.md`
- `docs/V2_IMPLEMENTATION_REPORT.md`
- `docs/SECURITY_MODEL.md`
- `docs/SECURITY_ASSURANCE.md`
- `docs/CONFIG_SCHEMA.md`
- `internal/bridge/v2/`
- `internal/enroll/v2/`
- `internal/tailnet/v2/`
- `internal/node/v2/`
- `internal/controller/v2/`
- `internal/configv2/`
- `internal/cli/v2.go`
- `internal/sshpolicy/v2/`
- `formal/`

重点复核以下现状：

1. `Bridge.MarkRevoked()` 已经能关闭活跃 Session，不要重新实现。
2. `Registry.RevokeAndSave()` 已经具备持久化撤销能力。
3. `PeerRule` 已经定义 `StableID`、`NodeKey`、`Hostname`、`Tags`、`LoginName`，但其执行路径尚未完整接通。
4. `identityv2.TailnetPeerIdentity` 已取得设备 StableID、NodeKey 和 Login。
5. `registryAuth` 当前主要使用 `enrollv2.Registry.AuthorizePeer()`，仍以 StableID 为主要授权键。
6. `canonicalTo()`、`config/v2` adapter、`configv2` 之间存在字段转换边界，必须核对 PeerRule、Tags、LoginName 是否丢失。
7. `v2 node run` 已有完整 Node runtime，但缺安装、后台持续运行、status 和完整 revoke CLI。
8. `machines-v2.json` 当前仍需要人工准备。
9. `V2_ENROLLMENT_CLOSURE.md` 仍是手工 PreAuthKey 流程。
10. 当前 Controller E2E 使用了 WSL userspace Tailscale + SOCKS5 测试 forwarder，不能当作生产直连证据。

先写一份实际代码与文档差异表，给出实施计划，然后继续执行，不要只交计划。

所有旧证据都保留，新的验收结果独立记录。不得把已经过期的报告状态直接当作当前状态。

---

# Phase 1：完成文档中已经规定的 v2 工作

## 1.1 Headscale API 自动 Enrollment

目前文档明确规定：

- 使用短期 PreAuthKey。
- 不记录秘密。
- Node 加入正确的 Headscale。
- 校验 Tailnet 身份和 tag。
- 记录 OutboundAll Node 身份。
- 保留 SSH Host Key pin。
- 维护独立的应用授权 Registry。

现在补全 Headscale API 自动化。

建议在 102 部署统一的 OutboundAll Control 服务，负责：

- Headscale API 操作。
- Node enrollment。
- Node inventory。
- 用户授权管理。
- SSH CA 证书签发。
- 授权变更同步。
- Controller 发现服务。

具体 API 和部署方式先审计 Headscale v0.29.8+ 的真实接口。

安全要求：

- Headscale 管理 API 凭据只保存在 102 的受保护服务端。
- 不向 A 或 B 下发 Headscale 管理 API 凭据。
- 不允许将管理 token 写入日志、JSON、进程参数或安装包。
- 优先使用最小权限凭据；如果 Headscale 当前 API 不支持足够细的权限范围，不得虚构权限隔离，要通过服务端 API 封装限制操作。
- Node 注册使用一次性、短期有效的 Enrollment Token。
- Token 具有一次性使用、过期、撤销和防重放机制。
- Token 只允许创建指定的 Node，不得访问其他 Node 或修改其他用户权限。

## 1.2 Node 状态 CLI

实现：

```powershell
OutboundAll v2 node status
```

必须展示：

- Node ID / Node Name。
- Windows 用户。
- SSHD 状态。
- SSHD 本机监听地址。
- Tailnet 状态。
- Tailnet IP / MagicDNS。
- Bridge Listener 状态。
- 活跃 Session 数。
- 活跃用户数。
- PQ WireGuard 要求和实际状态。
- SSH KEX 生效状态。
- 最近一次策略同步时间。
- 最近错误。

不展示任何私钥、PreAuthKey、CA 私钥或敏感 token。

Node 运行在后台时，CLI 不能依赖重新启动一个 Node 进程来获取状态。

设计受保护的本地 IPC：

- Windows：Named Pipe，ACL 限制为当前 Windows SID。
- Linux/macOS：Unix Domain Socket，限制文件权限。

IPC 至少支持：

- status
- grant/revoke
- graceful stop
- policy reload

必须验证非当前用户不能通过 IPC 管理其他用户的 Node。

## 1.3 Node 热撤销

目前已有：

- `enrollv2.Registry.RevokeAndSave`
- `bridge.RevokePeer`
- `bridge.RevokeAll`
- Bridge active-session registry。

将它们接到真实运行时及 CLI。

支持两种不同的撤销：

### 设备撤销

```text
OutboundAll v2 access revoke-device <peer-stable-id>
```

撤销单台 Tailnet 设备，不影响同用户其他设备。

### 用户撤销

```text
OutboundAll v2 access revoke-user <headscale-user-id>
```

撤销用户全部访问权限：

1. 持久化用户 revoked 状态。
2. 阻止该用户所有设备建立新 Bridge Session。
3. 查找其全部活跃设备 Session。
4. 关闭所有匹配的 Bridge TCP 连接。
5. 确认 Session 均从 registry 移除。
6. 确认新连接失败。
7. 记录撤销审计事件。

必须处理撤销与连接建立、WhoIs、并发注册之间的竞态。

撤销完成不能只依赖 Headscale 设备过期，因为 Tailnet 控制面撤销不保证同步关闭现有 TCP Session。

### Node 设备撤销

Headscale 中的 A 节点也需要独立的 expire/remove 操作。

实现时区分：

- OutboundAll 用户授权撤销。
- OutboundAll B 设备撤销。
- Headscale A 节点撤销。
- Node 自身卸载。

不要把四种操作混为一个 revoke。

## 1.4 完成现有的真实生产形态验收

补齐 `V2_HARDENING_REPORT.md` 的未完成项。

必须完成：

1. Controller 机器安装官方 Tailscale 客户端后直接连接 Node，不使用 SOCKS5 测试 forwarder。
2. Node 在真实 102 / Headscale 网络环境运行产品配置。
3. 使用非 root / 非管理员账户执行真实 SSH Shell、PTY、exec。
4. 实测真实 OpenSSH SSHD Session 撤销延迟。
5. 收集完整日志和配置快照。
6. 复测 Node 停止、重启和网络中断后的恢复。

如果现有测试环境不能安装系统 Tailscale，应明确 BLOCKED，并使用隔离实验环境提供真实证据；不能将旧的 localhost harness 标为生产形态 PASS。

## 1.5 真实 SSHD 撤销时延

之前的 30 会话测试主要测 Bridge socket 关闭，不代表远程 SSHD PTY 完成退出。

补充 E2E：

- idle PTY。
- 活跃 PTY 输入输出。
- 长时间 exec。
- 高输出 exec。
- 多个并发 Session。
- 用户撤销与 Node shutdown 同时发生。
- 用户撤销与 Controller 重连同时发生。

每类重复测量至少 30 次。

输出：

```text
samples
p50
p95
max
failed_to_close
active_sessions_after_revoke
```

目标是撤销后所有匹配 Session 均关闭，延迟小于 1 秒作为验收目标，但不能把目标写成保证值。

---

# Phase 2：真正实现用户级 Tailnet 授权

这是新的核心架构要求。

## 2.1 不再把 B 的设备身份作为主要授权单位

当前 v2：

```text
PeerStableID -> Node allowlist
```

新设计：

```text
Headscale User ID
       │
       ├── B1
       ├── B2
       ├── B3
       └── B-new
```

同一 Headscale User 下的多个设备，应获得相同的应用授权范围。

例如：

```text
Alice
  ├── PC-1
  ├── Laptop-1
  └── Laptop-new

Bob
  ├── PC-2
  └── Laptop-2
```

授权 Alice 后，以上 Alice 的设备在合法加入相同 Headscale 用户且满足策略时都应可访问授权 Node。

Alice 换电脑不需要重新登记到 A。

### 2.2 身份来源

检查 `tailscale.com v1.106.3` 中 `WhoIsResponse` 的实际结构。

当前代码使用的字段包括：

- Node StableID
- NodeKey
- Hostname
- UserProfile.LoginName
- CapabilityVersion

优先使用 Headscale/Tailscale 提供的不可变 User ID 作为授权主键。

LoginName 仅用于展示、日志和兼容，不能在没有审计的情况下将可变用户名当成稳定安全身份。

如果 pinned API 不提供稳定用户 ID：

1. 检查 Headscale API 是否可以通过 StableID 查询用户记录。
2. 建立 StableID → Headscale User ID 的服务端映射。
3. 映射结果必须来自认证控制面，不能由客户端自行声明。
4. 明确无法保证的情况，不得声称已经实现稳定用户级授权。

保留设备身份：

- StableID 用于唯一设备标识和撤销。
- NodeKey 用于设备公钥一致性验证。
- UserID 用于用户级授权。
- LoginName 用于展示。

四种语义必须分离。

## 2.3 统一授权模型

重新设计 OutboundAll 应用授权 Registry。

推荐结构：

```json
{
  "schema_version": 3,
  "users": {
    "<headscale-user-id>": {
      "status": "active",
      "display_name": "Alice"
    }
  },
  "nodes": {
    "A-alice": {
      "status": "active",
      "os_user": "alice",
      "authorized_users": [
        "<headscale-user-id-1>",
        "<headscale-user-id-2>"
      ]
    }
  },
  "devices": {
    "<stable-device-id>": {
      "user_id": "<headscale-user-id>",
      "status": "active",
      "node_key": "nodekey:..."
    }
  }
}
```

仅为结构示意，Agent 应根据现有 schema 选择合理的最终结构。

授权逻辑：

1. WhoIs 获取真实设备身份。
2. 通过可信身份数据确定 Headscale User ID。
3. 检查设备未撤销。
4. 检查 Node 是否 active。
5. 检查 User 是否 active。
6. 检查该用户对目标 Node 是否有授权。
7. 检查 Tailscale capability version >= 152。
8. 执行 per-user / per-device 连接限制。
9. 原子创建 Session。
10. 最后才允许 dial 本地 SSHD。

任何身份缺失、API 错误、映射失败、权限不明确都必须拒绝访问。

## 2.4 授权关系

必须支持：

- 用户 Alice 对 Node A1 有 Shell 权限。
- 用户 Alice 对 Node A2 没有权限。
- 用户 Bob 对 Node A2 有权限。
- 一个用户拥有多台设备。
- 一个用户被撤销时所有设备均被禁止。
- 单台设备被撤销时同用户其他设备不受影响。
- 不同 Windows OS 账户可以对应不同 Node。
- 一个用户可以被授权访问指定 OS 用户的 Node，但不能因此访问同一物理机器上的其他 Windows 用户 Node。

授权不能依靠 Tailnet 可达性替代。

Tailnet ACL 和 OutboundAll Bridge 应用授权是两个独立门槛。

## 2.5 配置兼容

当前存在：

- `configv2.PeerRule`
- `enrollv2.Registry`
- `identityv2.TailnetPeerIdentity`
- `config/v2` adapter。

先统一唯一的授权事实来源，避免配置文件和 Registry 两处策略互相冲突。

老版本 peer-only registry 必须可迁移：

- 保留原有 StableID / NodeKey 设备授权。
- 对不能自动映射 UserID 的记录明确标记 legacy device-only。
- 不能因为升级而默默将整个 Headscale 网络的用户全部授权。
- 不能自动把未知设备归属给某个用户。
- 提供迁移预览和备份。

必要时增加 schema_version，而不是悄悄改变现有 `config_version=2` 的字段语义。

---

# Phase 3：SSH User CA，实现 B 与 A 的解耦

这是新设计的重要组成部分。

## 3.1 目标

当前：

```text
B 公钥 -> A authorized_keys
```

新设计：

```text
B 本地私钥
     │
     ▼
OutboundAll CA 签发服务
     │
     ▼
短期 SSH User Certificate
     │
     ▼
A 信任 User CA 公钥
```

A 不再需要知道 B 的具体 SSH 公钥或设备名称。

B 换电脑后：

- 新 B 本地生成自己的 SSH 私钥。
- 使用已经认证的 Headscale 用户身份申请证书。
- CA 根据用户权限和目标 Node 签发短期 SSH User Certificate。
- B 使用自己的私钥和证书连接 A。

私钥只保留在 B，CA 私钥只保留在受保护的服务端。

## 3.2 CA 签发服务

在 102 的 OutboundAll Control Service 中提供受保护的 SSH User CA 签发接口。

签发服务必须验证：

1. 请求来自真实 Tailnet 连接。
2. 通过 WhoIs 识别实际调用者。
3. 获取调用者的稳定 Headscale User ID。
4. 验证用户 active。
5. 验证用户有权访问目标 Node。
6. 验证申请的 Windows OS 用户属于该 Node 的允许 principal。
7. 验证提交的 SSH 公钥格式。
8. 生成短寿命 User Certificate。

建议有效期 5–15 分钟，可配置。

证书字段至少包含：

- User ID 或可审计的身份标识。
- Node ID。
- 目标 OS principal。
- 客户端公钥。
- 签发时间和失效时间。
- 唯一 Key ID。

不要在证书中存放密码、PreAuthKey 或其他秘密。

签发服务绝不能：

- 将 CA 私钥发送给 Node。
- 将 CA 私钥发送给 B。
- 允许客户端自行选择未经授权的 principal。
- 允许一个用户申请其他用户的 OS principal。
- 签发不受时效约束的永久证书。

优先使用现成、审计过的 OpenSSH 证书实现或 Go SSH 库，不要自定义 SSH 证书协议。

CA 私钥需要独立的受保护存储、审计、备份和轮换方案。

## 3.3 Windows OpenSSH 兼容性

必须核实当前 pinned Win32-OpenSSH 的实际支持情况。

检查：

- `TrustedUserCAKeys`
- `AuthorizedPrincipalsFile` / 其他适用的 principal 校验机制
- 用户证书认证
- `AllowUsers`
- 证书过期行为
- SSHD 日志和错误诊断。

不要仅根据上游 OpenSSH 文档假定 Windows 移植版本完全相同。

必须通过实际 Win32-OpenSSH 10.4 产品包的 `sshd -t`、`sshd -T` 和真实 SSH 连接测试。

A 的 SSHD 继续只监听 `127.0.0.1`。

使用 CA 验证客户端，不要取消：

- 用户 principal 约束。
- SSHD Windows 用户限制。
- Bridge 用户级 Tailnet 身份授权。
- Host Key pin。
- PQ-only SSH KEX。

如果 Windows 版本存在 CA 功能缺失，必须明确识别并提供最小可接受替代实现，不得偷偷退化成无认证访问。

## 3.4 B 端自动获取证书

`OutboundAll v2 controller` 应自动完成：

1. 加入 Tailnet / 验证 Headscale 用户身份。
2. 在 B 本地生成短期或持久化客户端密钥。
3. 将公钥发送到 CA 签发接口。
4. CA 验证用户和目标 Node 授权。
5. 返回短期 SSH User Certificate。
6. 本地安全保存证书。
7. 调用 OpenSSH。
8. 到期后自动续签。

B 的私钥绝不离开 B。

证书申请必须绑定目标 Node 和目标 Windows 用户。

建议 CLI：

```bash
OutboundAll v2 controller login
OutboundAll v2 controller list
OutboundAll v2 controller status
OutboundAll v2 controller shell A-alice
OutboundAll v2 controller exec A-alice -- "whoami"
```

不需要 B 自己管理 `authorized_keys`，不需要给每一个 A 逐台上传 B 公钥。

## 3.5 撤销机制

SSH 证书有有效期，但仅靠证书过期不能满足立即撤销要求。

因此：

- User revoke 必须首先更新 OutboundAll 用户授权状态。
- Bridge 根据真实 User ID 检查授权。
- 拒绝新连接。
- 关闭该 User 所有已经存在的 Bridge Session。
- 即使旧证书尚未过期，用户也不能继续使用。
- 撤销后其他用户完全不受影响。

CA 可以支持 SSH KRL 作为额外机制，但不能把 KRL 作为唯一的应用撤销手段。

---

# Phase 4：Headscale / DERP / Control Plane 完整自动化

## 4.1 102 的角色

将 102 上的基础设施整理为：

- Headscale：Tailnet 控制面。
- DERP：连接无法 P2P 时的中继。
- OutboundAll Control API：Node Enrollment、用户授权、Node Catalog、SSH CA。
- 可选 HTTPS reverse proxy：公开 enrollment bootstrap 入口。

102 不再承担 v1 SSH Reverse Tunnel 的职责。

根据已有 2026-12-09 UDP probe，A 与当前校园网之间纯 UDP 打洞未成功。生产设计必须准备 DERP，不得假设一定能够直接连接。

优先使 Headscale 和 DERP 通过明确配置的 TCP 443 入口工作。测试直连与 DERP-only 两种条件。

不允许把公共 Tailscale DERP 的测试结果当作自托管 102 的生产证据。

## 4.2 Node 邀请

提供：

```bash
OutboundAll v2 admin invite create --user <headscale-user>
```

生成：

- 一次性 Enrollment Token。
- 自动分配的 Node Name。
- 允许的 Node Tags。
- 指定 Windows 用户或用户账号归属策略。
- 过期时间。
- 完整的一行 PowerShell 安装命令。

邀请 token 只能创建指定用户名下的新 Node，不能自行改变归属。

## 4.3 Node 自动发现与登记

Node 完成 Enrollment 后自动上报：

- OutboundAll Node ID。
- Headscale StableID。
- NodeKey。
- Headscale User ID。
- Windows 用户名。
- Hostname。
- Tailscale 版本。
- SSHD 版本。
- Tailnet 地址。
- Tailnet Listener 端口。
- SSH Host Public Key。
- Host Key Fingerprint。
- PQ 能力。
- Node 健康状态。

服务端保存 Node Catalog。

不能把 Node Catalog 和 Headscale 内部设备数据库混成一个数据源。

## 4.4 Controller 自动发现

当前 v2 Controller 需要手工编辑 `machines-v2.json`，将其改为自动发现为主。

实现：

```bash
OutboundAll v2 controller list
OutboundAll v2 controller status
OutboundAll v2 controller shell <node>
OutboundAll v2 controller exec <node> -- <command>
```

自动取得：

- 当前用户有权访问的 Node。
- MagicDNS / Tailnet IP。
- Tailnet Listener 端口。
- Node OS 用户。
- Node Host Key 公钥及其 fingerprint。
- PQ 版本信息。
- Node 状态。

Controller 只能列出当前用户有权访问的 Node。

首次 Host Key pin 必须从可信 Enrollment / Node Catalog 获得，不可直接对任意远端公钥执行 accept-new。

现有 `machines-v2.json` 和 `known_hosts-v2` 继续作为缓存/兼容配置，禁止直接取消严格 Host Key 验证。

---

# Phase 5：Windows A 一行安装

这是最重要的最终用户体验要求。

## 5.1 最终命令

同学在自己的 Windows 账户下只执行一行 PowerShell 命令：

```powershell
irm https://102.example.com/install.ps1?token=ONE_TIME_TOKEN | iex
```

具体 URL 和实现可以修改，但交互仍然必须是一行命令。

不得要求同学：

- 安装系统级 Tailscale。
- 安装管理员服务。
- 下载和解压多个 ZIP。
- 运行 ssh-keygen。
- 编辑 JSON。
- 手动获取 SSH Host Key。
- 编辑 authorized_keys。
- 选择端口。
- 手动设置 PATH。
- 手动输入 Headscale PreAuthKey。
- 执行 scp。
- 了解 Node、Bridge、DERP 等内部概念。

## 5.2 安全 Bootstrap

不能因为追求一行命令而执行未经验证的远程脚本。

要求：

- HTTPS。
- 固定受信任的发布公钥或可信签名验证。
- 下载固定版本安装包。
- 验证 SHA-256 / 签名。
- 不允许未经校验执行安装程序。
- Enrollment Token 短期、一次性、绑定目标账号。
- 安装失败安全回滚。

## 5.3 自动安装行为

安装器自动：

1. 检测 Windows 版本。
2. 检测当前 Windows 用户及 SID。
3. 创建唯一 Node Name。
4. 创建用户级数据目录。
5. 下载并验证 OutboundAll 和 portable Win32-OpenSSH。
6. 自动选择可用本机 SSHD 端口。
7. 生成并保护 SSH Host Key。
8. 创建独立 tsnet state。
9. 向 102 完成 Enrollment。
10. 自动获得 Headscale PreAuthKey，并仅通过安全内存输入传递给 tsnet。
11. 启动 SSHD。
12. 启动 tsnet。
13. 启动 Bridge。
14. 上报 Host Key 和 Node Catalog。
15. 注册用户级自启动。
16. 检查实际连接状态。
17. 输出最终成功结果。

成功后输出：

```text
OutboundAll v2 installed successfully.

NODE          = A-takomi
WINDOWS-USER  = COMPUTER\takomi
TAILNET       = 100.x.x.x
SSHD-LOCAL    = 127.0.0.1:19022
TAILNET-PORT  = 2222
SSH-KEX       = PQ
STATUS        = READY
AUTOSTART     = ENABLED
```

## 5.4 多 Windows 用户端口分配

同一台物理 Windows 机器可能由多个 Windows 账户使用。

例如：

```text
Windows user1:
  Node = A-user1
  SSHD = 127.0.0.1:19022

Windows user2:
  Node = A-user2
  SSHD = 127.0.0.1:19023
```

注意：

本机 SSHD 监听的是 Windows 主机网络命名空间中的真实 loopback socket，不会按 Windows 用户自动隔离。

因此：

- 每个 Node 独立分配 SSHD local port。
- 默认从 19022 开始向上尝试。
- 必须考虑其他用户已经安装但尚未启动的 Node。
- 不能只检查当前是否有 LISTEN socket。
- 设计跨 Windows Session 的安全端口预留机制。
- 不需要管理员权限。
- 处理并发初始化和失效预留。
- 保持每个 Node 的独立 tsnet state、Host Key 和 Node ID。
- 每次重启使用保存的端口，不重新分配。
- 不得将 tailnet 内的 `:2222` 错误当作 Windows 宿主机端口。

如果无法在普通用户权限下实现永久端口预留，必须诚实记录边界，并通过启动时再次验证端口、冲突恢复机制保障服务正确性。

## 5.5 自启动

必须是用户级，不要求 UAC。

Windows 用户重新登录后：

- 自动启动其自己的 Node。
- 使用原来的 tsnet state。
- 不重新创建 Tailnet 设备。
- 不重新生成 SSH Host Key。
- 不重新分配 SSHD 端口。
- 不重复创建 Enrollment。

用户注销、切换用户、重启机器时正确清理进程和恢复。

明确说明用户级自启动只在用户登录后运行，不得把它宣传成未登录也能提供 SSH 服务。

---

# Phase 6：Controller 端简化

## 6.1 首先完成现有官方 Tailscale Client 形态

这是当前硬化报告明确要求但未验证的生产路径。

必须在实际 Controller 安装官方 Tailscale 客户端的情况下完成：

```bash
OutboundAll v2 controller status --probe
OutboundAll v2 controller exec A-alice -- "whoami"
OutboundAll v2 controller shell A-alice
```

不使用 SOCKS5 测试 forwarder。

必须验证：

- 官方 Tailscale 连接。
- Tailnet IP / MagicDNS。
- Headscale User 身份。
- 端到端 SSH Host Key pin。
- PQ KEX。
- SSH 认证。
- DERP fallback。

## 6.2 增加可选的 Controller 内嵌 tsnet 模式

现有架构已经将 Controller-side tsnet proxy 作为未来可选方向。

现在评估并实现一个用户态 Controller 模式，使 B 不一定需要安装系统级 Tailscale 客户端。

要求：

- 使用 `tsnet` 用户态网络。
- 不创建 TUN 或系统网络接口。
- 不改系统路由和 DNS。
- 不安装驱动或管理员服务。
- 不占用宿主机 Tailnet listener 端口。
- 不需要管理员/UAC。
- 仍然通过 OpenSSH 客户端进行 SSH 认证。
- 对接相同的 OutboundAll Control / Headscale 身份授权。
- Tailnet 传输可以走直连或 DERP。

优先检查当前 pinned `tsnet` 的实际 Dial / LocalClient API。

如果没有适合的接口，可以采用仅绑定 loopback 的本地 TCP proxy，将外部 OpenSSH 客户端流量转发到 tsnet Dial 连接。

不能把本地 proxy 暴露到 LAN 或公网。

提供显式模式：

```bash
OutboundAll v2 controller login
OutboundAll v2 controller list
OutboundAll v2 controller status
OutboundAll v2 controller shell A-alice
```

默认选择已安装的系统 Tailscale 或内嵌 tsnet，并提供明确诊断。

重要边界：

v2 不代表只要某个地方可以 SSH 到 102:18322 就能连接 A。客户端至少必须能够访问所配置的 Headscale 和 DERP 网络端点。若网络策略只允许 SSH 端口而不允许 Tailnet 控制面/DERP 流量，必须明确报错，不得声称兼容。

---

# Phase 7：SSH 与网络安全

继续保留当前 v2 的安全基线：

- Tailnet Client Version >= 1.106。
- Headscale v0.29.8+。
- CapabilityVersion >= 152。
- WireGuard hybrid handshake。
- PQ-only SSH KEX。
- Strict Host Key pin。
- Bridge WhoIs authorization。
- no SSH password authentication。
- no Agent forwarding。
- no X11 forwarding。
- no TCP forwarding。
- no Tunnel。
- SSHD 仅监听 127.0.0.1。
- tsnet listener 不成为宿主机 listener。
- Windows 普通用户运行。
- SSHD 进程树正确清理。

注意：

- WireGuard hybrid 是设备数据面密钥协商层。
- SSH PQ KEX 是 Shell 数据流密钥协商层。
- SSH Host Key 和 SSH User Certificate 签名属于身份认证层。
- 不要把 PQ KEX 宣传成 PQ 签名认证。
- 不要把 Node 的 Tailnet 身份当作 SSH 用户身份。
- 不要让成功通过 WhoIs 就绕过 SSH 用户证书认证。

CA 轮换时支持新旧 CA 公钥短期并存，避免轮换过程中所有 Node 断连。

---

# Phase 8：授权和撤销的最终用户体验

需要提供简单 CLI。

管理员：

```bash
OutboundAll v2 admin user list
OutboundAll v2 admin user grant alice --node A-alice
OutboundAll v2 admin user revoke alice --node A-alice

OutboundAll v2 admin invite create --user alice
OutboundAll v2 admin node list
OutboundAll v2 admin node revoke A-alice
```

Node 用户：

```powershell
OutboundAll v2 node status
OutboundAll v2 node logs
OutboundAll v2 node stop
OutboundAll v2 node start
OutboundAll v2 node uninstall
```

Controller：

```bash
OutboundAll v2 controller login
OutboundAll v2 controller list
OutboundAll v2 controller status
OutboundAll v2 controller shell A-alice
OutboundAll v2 controller exec A-alice -- "whoami"
```

要求：

- B 只看到自己有权访问的 Node。
- A 不需要记录 B 的具体设备。
- 不需要逐台向 A 上传 B 的 SSH 公钥。
- A 可以有多个 Headscale User 的授权记录。
- 某个 User 被撤销时，其全部 B 设备立即失去访问权限。
- 同一用户更换设备后，重新加入 Headscale 即可，不需要重新给 A 安装。
- OS 用户权限仍然独立。
- 不能让 Alice 访问 Bob 的 Windows 用户空间。
- 所有授权与撤销操作必须留下审计记录。

---

# Phase 9：一致性、迁移与失败恢复

这是涉及多项身份和多个服务的系统，不能只考虑成功路径。

至少处理：

1. Headscale 注册成功，OutboundAll Registry 写入失败。
2. OutboundAll Node 注册成功，SSH Host Key pin 上传失败。
3. SSH CA 签发成功，客户端接收失败。
4. Node 已加入 Tailnet，但 SSHD 启动失败。
5. SSHD 启动成功，但 tsnet 断网。
6. Headscale 不可用。
7. DERP 不可用。
8. 用户被撤销时仍存在活跃 Session。
9. 两个 Windows 用户同时执行安装。
10. Node 用户注销时其进程树仍有子进程。
11. Control Server 重启时已有 Node 正在运行。
12. 用户撤销和 Node 重新连接同时发生。
13. CA 轮换中断。
14. Node 重新安装时试图重复注册同一设备。

重要要求：

- 操作尽可能幂等。
- Enrollment 使用事务或明确补偿步骤。
- 身份材料不能因为一次失败被覆盖。
- TSNET state 不能被误删或复制。
- Node Host Key 在普通重启后保持不变。
- Node 重新安装时优先复用已登记身份，除非显式 revoke/reset。
- 不得让已撤销节点通过旧 Token 复活。
- Registry 写入失败不能使授权错误地扩大。

---

# Phase 10：测试、CI 和生产验收

不要仅以编译通过作为完成依据。

## 10.1 单元与静态检查

```bash
gofmt -l .
go vet ./...
go test ./... -count=1
go test -race ./...
```

同时保留现有：

- Bridge fuzz。
- TLC。
- SSH effective-config。
- govulncheck。
- 多平台交叉编译。
- GitHub Actions CI。

更新 TLA+ 模型，至少建模：

- User identity。
- Device identity。
- 用户授权。
- Node grant。
- SSH CA 签发和有效期。
- Session admission。
- 用户撤销。
- 设备撤销。
- 活跃 Session 清理。
- Node 停止和恢复。
- 策略同步。

新增不变量：

```text
NoUnauthorizedUserAccess
NoDeviceIdentityConfusion
NoCertificateForUnauthorizedPrincipal
NoNewSessionAfterUserRevocation
UserRevocationClosesAllUserSessions
OneUserMayHaveMultipleDevices
OneDeviceCannotImpersonateAnotherUser
NoUnauthenticatedLocalDial
NoCredentialConfusion
ShutdownIsTerminal
```

TLA+ 是应用状态机模型检查，不得称为 Go 实现精化证明。

## 10.2 真实 Windows E2E

至少覆盖：

### 单个 Node

- Windows 11 标准用户。
- 无 UAC。
- portable Win32-OpenSSH。
- 一行安装。
- Headscale Enrollment。
- tsnet。
- Bridge。
- SSH User CA。
- Controller 登录。
- Shell / PTY / exec。
- 用户撤销。
- 进程树清理。
- 自启动。
- 重启恢复。

### 同一物理机器多个 Windows 用户

例如：

```text
Windows user alice
  A-alice
  SSHD 127.0.0.1:19022
  independent tsnet state

Windows user bob
  A-bob
  SSHD 127.0.0.1:19023
  independent tsnet state
```

确认：

- 两个 Node 身份不同。
- 本地端口不冲突。
- Tailnet 设备均存在。
- 两个 Node 可以同时在线。
- Alice 只能访问获授权的 Node。
- Bob 只能访问获授权的 Node。
- 一个用户停止或卸载不影响另一个用户。
- 一个用户撤销不影响其他用户。

### 多 B 设备

同一个 Alice：

```text
B1 → Headscale user Alice
B2 → Headscale user Alice
B3 → Headscale user Alice
```

确认：

1. B1 已加入 Tailnet 并可以连接。
2. B2 新设备加入相同用户后无需在 A 操作即可连接。
3. B3 同样可用。
4. B1 换电脑后重新登录 Alice，可以重新获取证书。
5. Alice 被撤销后，B1/B2/B3 全部不能新建连接。
6. 撤销时三台设备已有的活跃 Session 全部关闭。
7. Bob 的会话完全不受影响。

### DERP fallback

在实际 UDP 受限的环境：

- 确认直连探测失败时可回落 DERP。
- 确认实际流量通过配置的 DERP。
- 收集双端 hybrid handshake 证据。
- 确认 Headscale 与 DERP 中断时的恢复行为。

禁止使用仅有 localhost 测试 forwarder 的结果替代真实 Tailnet E2E。

## 10.3 PQ 验收

分别记录：

- 双端 Tailscale 版本。
- Headscale 版本。
- CapabilityVersion。
- WireGuard hybrid initiation / response 双端日志。
- SSH `ssh -vvv` 实际协商算法。
- SSHD `sshd -T` 有效 KEX。
- Controller `ssh -G` 生效 KEX。
- 低于 PQ 能力下限的负向连接测试。

不得根据版本号单独声称完成 PQ 验收。

## 10.4 最终生产门槛

报告必须区分：

- PASS：真实端到端验证。
- PASS(unit)：单元测试。
- PASS(model)：TLC 模型检查。
- UNVERIFIED：未获得足够证据。
- BLOCKED：被环境阻止。
- NOT IMPLEMENTED：未实现。

完成报告中的 Production NO-GO 项之后，再判断是否能够改成 Production Candidate: GO。

不要为了获得 GO 而降低安全验收条件。

---

# Phase 11：文档和交付

同步更新：

- `docs/01-V2-ARCHITECTURE.md`
- `docs/02-V2-AGENT-EXECUTION-PLAN.md`
- `docs/V2_ENROLLMENT_CLOSURE.md`
- `docs/V2_HARDENING_REPORT.md`
- `docs/CONFIG_SCHEMA.md`
- `docs/SECURITY_MODEL.md`
- `docs/SECURITY_ASSURANCE.md`
- `docs/NODE_MANUAL.md`
- `docs/CONTROLLER_MANUAL.md`
- `README.md`

必要时新增：

- `docs/V2_USER_AUTHORIZATION.md`
- `docs/V2_SSH_CA.md`
- `docs/V2_PRODUCTION_DEPLOYMENT.md`
- `docs/V2_CONTROL_API.md`
- `docs/V2_FINAL_ACCEPTANCE.md`

必须更新过期的手册命令，不能再将 `v2 node status`、`v2 node revoke` 描述成未实现，也不能在已经自动化后仍要求手工追加 authorized_keys。

更新后的文档应给出从 102 部署到 A 一行安装，再到 B 连接的完整真实操作路径。

---

# Phase 12：执行策略

这是一个较大的产品阶段，不允许只做文档或只做 API。

请按以下顺序执行：

1. 审计当前代码与文档差异。
2. 形成可执行实施计划和组件边界。
3. 先完成身份模型和 Control API 设计。
4. 完成用户级 Bridge 授权和 Session 撤销。
5. 完成 Headscale 自动 Enrollment。
6. 完成 SSH CA 和 Windows SSHD 认证。
7. 完成 Node 一行安装和自动端口分配。
8. 完成 Controller 自动登录和 Node 发现。
9. 完成真实 Windows / 102 E2E。
10. 完成 CI、TLA+、文档和生产验收报告。

每个阶段先运行必要测试，再进入后续阶段。

可以拆成多个逻辑清楚的 commit，但不要在中途放弃整个任务。

如果遇到不可完成的外部环境测试，继续完成可实现的代码和自动化测试，并明确记录 BLOCKED 项，不要等待人工确认。

保留现有旧配置迁移能力及 v1 代码。

不得直接删除旧证据、修改历史验收结果或覆盖用户现有工作。

最终提交：

- 完整实现。
- 所有测试和 CI。
- 一行 PowerShell Node 安装命令。
- 用户级授权管理命令。
- SSH CA 签发与续期。
- Controller 自动发现和连接。
- Windows 多用户 Node 实测。
- B 多设备测试。
- DERP fallback 测试。
- 安全负向测试。
- 最新 Production Acceptance Report。
- 所有未完成项及明确原因。

**最终产品验收标准：A 的普通 Windows 用户只需执行一行命令；每个 Headscale 用户可以用任意已加入同一 Tailnet 的 B 访问自己获授权的 A；A 不需要逐台登记 B；用户撤销能够关闭其所有活跃会话；整个系统不需要自定义 SSH 协议、不需要管理员权限，并保持现有 PQ 安全门槛。**
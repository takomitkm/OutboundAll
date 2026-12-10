# OutboundAll v1 — 一行部署与统一身份认证（新增能力）

本文描述在 `main`（v1）分支上新增的零 SSH 知识部署链路。它**保持 v1 的反向 SSH 隧道架构**，不引入 tsnet / Tailscale / WireGuard。

## 角色与身份边界

```text
B → 102(relay) → A(node)
```

- `relay_user`：102 上的 Linux SSH 用户（第一跳）。
- `node_user`：A 上的 Windows 用户（最终目标），由 Node 启动时自动记录，Controller 可用 `--user` 覆盖。
- 第一跳和最终跳使用**同一把 B 已有的 SSH 私钥 / agent**；Node 不再要求每个 B 单独生成或登记 Manager Key。
- 能够通过公钥登录 102 的普通用户，即获得其授权范围内 Node 的 Shell 权限。这是明确的权限后果。

Node 的 tunnel key 是受限 forced-command 身份，只用于建立反向端口与读取 `controller-keys`，**不具有普通 Shell 权限**。

## 102（Relay）侧部署：专用受限身份（无需 root，不给 102 shell）

在本方案里，Node 与 Controller 只需要访问 102 上的 OutboundAll 受限 helper，不需要也不应该拿到 102 的 shell。做法是在 102 现有 SSH 账号（例如 `user`）下增加一把**专用受限密钥**，用 `restrict` + `command=` 强制它只能执行 OutboundAll 的只读服务命令；不需要 `sudo`、不需要新建系统用户、不修改 `/etc/ssh`。

```bash
# 在 102 上用 OutboundAll 二进制生成专用服务密钥（私钥留 102 供分发，AK 行追加）
OutboundAll relay service-key init --out ~/.OutboundAll/service --append
```

生成条目形态（示意）：

```text
restrict,command="<helper> relay-helper service",no-port-forwarding,no-pty,no-user-rc,no-agent-forwarding,no-X11-forwarding ssh-ed25519 AAAA... OutboundAll-service
```

安全性质：

- `restrict` + `command=`：无论客户端请求什么，都只能执行 `relay-helper service`；拿不到 shell。
- `no-port-forwarding` / `no-pty` / `no-agent-forwarding` / `no-X11-forwarding`：不能转发、不能开终端、不能用 agent 跳到别处。
- 该密钥只提供只读的 `controller-keys` / `node-list`；**不能 enrollment、不能签发凭证、不能改 registry**。
- enrollment 仍走一次性邀请 token（HTTPS），与这把服务密钥无关。
- 需要撤销时删除 `~/.ssh/authorized_keys` 里的 `OutboundAll-service` 行即可，不影响任何普通登录密钥或已有隧道。

> 这就是"专用密钥代替专用系统用户"的落地方式：不新建用户、不需要 root，也不会给任何人操作 102 的 shell 权限。若将来希望连底层账号隔离也做到，可再由管理员用 root 建专用系统账户，但那不是本方案的依赖。

## 一行 Windows 部署

### 1. 102 管理员创建邀请

```bash
OutboundAll relay init --advertise 102.example.com:18322 --relay-user relay
OutboundAll relay controller-keys sync
OutboundAll relay invite create --ttl 15m --uses 1 --prefix node \
  --install-url https://102.example.com/install.ps1
```

输出：

```text
INVITE-ID   = invite-xxxxxxxx
TOKEN       = <high-entropy one-time token>
POWERSHELL  = irm 'https://102.example.com/install.ps1?token=<token>&invite=invite-xxxxxxxx' | iex
```

把 `POWERSHELL` 这一行原样发给同学即可。邀请 token 只存哈希、短期有效、默认一次、用完即失效。

### 2. 运行邀请服务器

`relay serve` 默认只监听 `127.0.0.1:18080`，由管理员在前面放 TLS（例如 nginx/caddy）并把 `/install.ps1` 指向仓库的 `install.ps1`：

```bash
OutboundAll relay serve --addr 127.0.0.1:18080 --install-script ./install.ps1
```

> 安全边界：OutboundAll 自身不开公网监听；`https://…/install.ps1` 必须由受控反向代理提供。

### 3. 同学只需执行一行

```powershell
irm 'https://102.example.com/install.ps1?token=<token>&invite=invite-xxxxxxxx' | iex
```

安装器会：下载固定版本二进制并校验 SHA-256 → 在当前用户LOCALAPPDATA安装 → 生成 host key / tunnel key → HTTP 一次性 enrollment → 自动分配本地 SSHD 端口（19022 起）→ 获取 Relay 分配的 remote ports → 生成 `sshd_config`（仅 `127.0.0.1`、`AllowUsers <当前用户>`）→ 注册用户级自启动 → 启动 Node。

成功输出示例：

```text
OutboundAll installed successfully.

NODE       = a-takomi
WINDOWS    = A\takomi
LOCAL-SSH  = 127.0.0.1:19022
RELAY-SSH  = 127.0.0.1:13441
STATUS     = CONNECTED
AUTOSTART  = ENABLED
```

失败时输出人类可读错误与下一步操作，绝不要求同学编辑 JSON / authorized_keys / 生成密钥 / 找端口。

## 本地端口分配

- 默认从 `19022` 开始，向上寻找可绑定 `127.0.0.1:<port>` 的端口，上限 `29122`。
- 使用 Go 标准库 `net.Listen("tcp", "127.0.0.1:…")` 探测；**从不监听 wildcard 或 LAN 地址**。
- 实际端口写入 `config.json` 与 `sshd_config`，重启保留。
- 同一 Windows 机器不同用户：使用 `%PROGRAMDATA%\OutboundAll\local-ports.lock` 做跨会话协调。若该目录无写权限（无管理员），退化为“仅检测当前监听端口”，**边界：两个尚未启动的 Node 可能在并发安装时短暂选到同一端口**；这是无管理员条件下无法永久预留端口的诚实边界。Relay remote ports 由 Relay allocator 唯一分配，不受此影响。

## 102 成为唯一 Controller 信任来源

- `relay controller-keys sync` 从 Relay 的 `~/.ssh/authorized_keys` 推导授权 Controller 公钥集合：只接受无 options 限制、非 `OutboundAll-node-*` / `OutboundAll-credential-*` 的普通 `ssh-ed25519` 行；forced-command / `restrict` / `permitlisten` 等受限 key 一律排除。
- Node 使用 tunnel key 定期（60s）调用受限 `controller-keys` helper 拉取权威集合，校验指纹后**原子替换**自己 `authorized_keys` 中带 `OutboundAll-controller` 标记的行；其他合法公钥原样保留；同步失败不改变现有文件。
- 102 增加/撤销普通 B 公钥后，运行 `relay controller-keys sync`（或用定时任务），所有 Node 在最多一个同步周期内生效。最大同步延迟 ≈ 60s。
- 初期仅支持普通 SSH 公钥认证。仅用密码或 SSH CA 登录 102 而无可复用公钥身份的 B，**不在支持范围**。

## B 端自动发现

Controller 使用已有的 102 SSH 身份自动查询 Node Registry：

```bash
OutboundAll controller list --relay relay@102.example.com:18322
OutboundAll controller shell a-takomi --user takomi --relay relay@102.example.com:18322
OutboundAll controller exec a-takomi 'whoami' --relay relay@102.example.com:18322
```

- `--relay` 指定第一跳（relay_user@host:port），Controller 通过普通 ssh 调用 `node-list` 获取节点名、Windows 用户、remote_port。
- `--user` 覆盖最终目标用户；缺省使用 Node 登记的 Windows 用户名，旧配置回退到 `relay_user`。
- `-J` 的跳板用户始终是 `relay_user`，最终 `127.0.0.1:<remote_port>` 的用户是 `node_user`，两阶段不再混淆。
- 发现结果合并进 `%APPDATA%\OutboundAll\machines.json` 缓存；旧的 `machines.json` 与 Manager Key 继续可用（若存在 `keys/manager.key`，仍会加 `-i`）。
- 免 Manager Key 模式：没有 `manager.key` 时不再加 `-i`，由 B 的 SSH agent/identity 同时认证两跳。

## 兼容性与边界

- 保留旧 `relay credentials issue` / `node install --credential` 流程；旧 credential 继续可用。
- 旧的无 token HTTP bootstrap（`relay/bootstrap-server.py`）**不得启用**；新部署必须使用邀请 token。
- Windows persistent 模式通过 `HKCU\Run` 自启，不装系统服务、不要 UAC。
- `--mode temporary` 不注册自启。

## UNVERIFIED / 未实现

1. **真实 Windows + Linux 102 E2E 尚未在本机执行**：按用户要求，编译/测试交由 GitHub Actions；真机部署与多用户/多 B 撤销传播需要实际环境验证。
2. 安装器源码中的 SHA-256 是全零哨兵值，由 `release.yml` 的 `scripts/stamp_installer.py` 在每次正式 release 时从 `SHA256SUMS` 注入真实校验和，产出 `install-amd64.ps1` / `install-arm64.ps1` 作为 Release 资产。未打桩的源码哨兵（`0000…`）会被安装器拒绝执行（安全默认）。
3. `relay serve` 需要外部 TLS 反向代理；直接暴露到公网不在支持范围。
4. 仅支持 SSH 公钥身份；密码/SSH CA 身份不在范围。
5. 跨用户端口“永久预留”在无管理员条件下不可保证，边界如上所述。
6. `go test -race ./...` 与真实撤销传播的多 B 场景需在 CI/真机确认。

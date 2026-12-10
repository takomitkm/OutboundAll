# Relay 快速上手：密码一行、多个 Windows 用户共用一台节点机

本文是把 OutboundAll 部署给**不懂 SSH / 不管理钥匙 / 不开管理员**的同学的最短路径。它沿用 v1 的反向 SSH 隧道（不引入 tsnet / Tailscale / WireGuard），把“节点”和“同学命令”都压成**可以复制粘贴的一行**。

真机原型：102（Debian 13，`192.168.1.102`，公网入口 `10.101.55.163`）+ 校机（Windows 11，`D:\outboundall`）。本文档里的地址、端口、密码都是**示例**，部署时按你的现场替换。

## 结果长什么样

- 管理员在节点机（A）上打开 Terminal 跑 `D:\outboundall\OutboundAll.exe node up`，它自动 enrollment → 起本地 sshd + 反向隧道 → **打印一条同学命令并写进 Windows 剪贴板 → 停住等回车**（`--no-pause` 给脚本用）。
- 同学在任何电脑上粘贴这一行回车，直接进入 A 的 Windows shell。**不需要密钥文件、不需要改配置、不需要记端口**。同一行可以多人同时用。
- 同一台 Windows 机的多个用户可以各自跑 `node up`：各自数据目录、各自 Node 名、各自本地端口、各自自启；密码相同，**node 名不同**，互不干扰。

## 前提

- Relay 是一台能跑原版 OpenSSH 的 Linux 主机；入站 SSH 对外映射一个端口（示例 `18222 → 22022`）。
- 额外一个 HTTP 端口（示例 `18223 → 18080`）只用于 `install.ps1` / enrollment；它可用普通 TCP 映射，密码不经过它。
- 节点机有普通用户权限即可（**不需要管理员 / UAC**）。
- 本方案把**一条密码等同于所有 bridge 可达节点的 shell 权限**，只发给可信同学；传输是明文 SSH/HTTP，建议只在可信网络使用，需要更强时前置 TLS。

## 1. Relay（Linux）一次性准备

### 1.1 HTTP enrollment 服务

用 systemd --user 起（普通用户即可）：

```ini
# ~/.config/systemd/user/outboundall-invite.service
[Unit]
Description=OutboundAll invite HTTP server
After=network-online.target

[Service]
ExecStart=%h/.OutboundAll/bin/outboundall relay serve \
  --addr 0.0.0.0:18080 \
  --install-script %h/.OutboundAll/www/install.ps1 \
  --public-base-url http://10.101.55.163:18223
Restart=on-failure

[Install]
WantedBy=default.target
```

```bash
systemctl --user daemon-reload
systemctl --user enable --now outboundall-invite.service
curl -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18080/install.ps1
```

### 1.2 专用账号（`oabridge` 密码桥接 + `oanode` 只转发）

节点和同学都**不应该拿到 relay 的 shell**。两个专用账号只做各自一件事：

```bash
# 以 root 执行
useradd -m -s /usr/sbin/nologin oabridge
useradd -m -s /usr/sbin/nologin oanode
# oanode 的公钥认证账户不能处于 locked 状态；给随机密码但禁止密码登录
usermod -p "$(openssl rand -base64 32)" oanode

# 密码桥接账户（密码只发给可信同学）
passwd oabridge
```

`sshd_config`（专用实例，示例 `/opt/revtunnel/sshd_config`，对外映射端口 22022）：

```text
Port 22022
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AllowUsers tunnel revjump oabridge oanode
AllowTcpForwarding yes
GatewayPorts no
StrictModes no            # AuthorizedKeysCommand 场景需要；仅针对专用实例

Match User oabridge
    AuthorizedKeysFile none
    PasswordAuthentication yes
    AllowTcpForwarding no
    PermitTTY yes
    ForceCommand /usr/local/bin/outboundall relay-helper --base <relay数据目录> bridge

Match User oanode
    AuthorizedKeysFile none
    AuthorizedKeysCommand /usr/local/bin/outboundall relay-helper --base /home/user/.OutboundAll node-ak %u
    AuthorizedKeysCommandUser root
    PasswordAuthentication no
    AllowTcpForwarding yes
    PermitTTY no
    X11Forwarding no
    AllowAgentForwarding no
```

> **`--base` 不能省**：`node-ak` / `bridge` 都从 relay 数据目录读文件。`AuthorizedKeysCommandUser root` 意味着命令以 **root** 身份运行，`~` 会解析成 `/root`，于是拿不到 relay 用户写的 `oanode_authorized_keys`。显式 `--base <relay用户数据目录>`（或设 `OUTBOUNDALL_NODE_AK` 绝对路径）才能读对。102 上这两条都带了 `--base`，所以现有节点公钥能正常命中。

`StrictModes no` 仅对这个专用 sshd 实例生效；如果你的 `AuthorizedKeysCommand` 由 root 读文件，也可以保持 `StrictModes yes` 并确认路径权限。

**oanode 的 sudoers（关键，容易漏）：**

```sudoers
Defaults:oanode env_keep += "SSH_ORIGINAL_COMMAND"
oanode ALL=(user) NOPASSWD: /usr/local/bin/outboundall relay-helper --port * tunnel
oanode ALL=(user) NOPASSWD: /home/<relay用户>/.OutboundAll/bin/outboundall relay-helper --port * tunnel
```

两条路径都要写：`oanode_authorized_keys` 里的强制命令用的是 **HTTP 服务正在运行的二进制路径**（可能是用户目录），而 root 也可能用 `/usr/local/bin/outboundall`。少写一条，新节点会表现为“隧道已建立到 relay，但 `ssh check` 卡住 / sudo 要密码”。

```bash
visudo -cf /etc/sudoers.d/outboundall-oanode
```

### 1.3 初始化 registry、邀请与 bridge

```bash
# 以 relay 普通用户执行（二进制放在 ~/.OutboundAll/bin/ 与 /usr/local/bin/ 都可以）
OutboundAll relay init --advertise 10.101.55.163:18222 --relay-user oanode \
  --node-forward-ak ~/.OutboundAll/oanode_authorized_keys

OutboundAll relay bridge-init --host 10.101.55.163 --port 18222 \
  --user oabridge --password '生成一个强密码' \
  --key /home/oabridge/.ssh/bridge.key \
  --pub ~/.OutboundAll/bridge.pub \
  --map /var/lib/outboundall/bridge.json

OutboundAll relay invite create --ttl 24h --uses 20 --prefix school
```

`bridge-init` 写 `/var/lib/outboundall/bridge.json`（世界可读、不含密钥）；每次 `Save` 会按 registry 的 active 节点自动重建它。记下 `INVITE-ID` 和 `TOKEN`。

## 2. 节点机（Windows）一次配置

把 `OutboundAll.exe` 放到一个**所有目标用户都能读、不能写**的位置，例如 `D:\outboundall`。给 `Users` 组 `Read & execute`；不要给普通用户管理员权限。

管理员预置 `D:\outboundall\outboundall.json`（多用户模板：**不要写 `name` 和 `data_dir`**）：

```json
{
  "relay_base": "http://10.101.55.163:18223",
  "invite": "invite-xxxxxxxx",
  "token": "<invite create 输出的 TOKEN>",
  "mode": "persistent"
}
```

每个 Windows 用户在自己的 Terminal（**不是 SSH 会话**）执行：

```powershell
D:\outboundall\OutboundAll.exe node up
```

它会：

1. 第一次用邀请 enrollment（之后复用自己的 `%LOCALAPPDATA%\OutboundAll`）；
2. 自动从 `19022` 起挑本地空闲端口；
3. 启动便携 sshd + 反向隧道，等隧道起来（最多约 90 秒）；
4. 打印同学命令、**写进剪贴板**、停住等回车；
5. 写入登录自启项：`"D:\outboundall\OutboundAll.exe" node run --data-dir "<该用户数据目录>"`——`--data-dir` 让自定义数据目录在重启后仍能找回配置。

要跳过“按回车”：加 `--no-pause`。同一台机多个用户各跑各的，Node 名唯一、端口自动错开。

## 3. 同学（任何电脑）粘贴一行

管理员把 `node up` 打印的那一行发给同学（在节点机上也能直接 Ctrl+V）。命令形如：

```powershell
powershell -NoProfile -Command "$p='<密码>';$f=\"$env:TEMP\oa-ap.cmd\";\"@echo $p\"|Set-Content -Encoding ascii $f;$env:SSH_ASKPASS=$f;$env:SSH_ASKPASS_REQUIRE='force';ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no -o StrictHostKeyChecking=accept-new -p 18222 oabridge@10.101.55.163 'connect school-hp66'"
```

它把密码临时写进 `%TEMP%\oa-ap.cmd` 供 OpenSSH 的 askpass 使用；连的是 `oabridge@relay:18222` 的强制 bridge 命令，再由 relay 用 bridge key 拨到目标 Node 的回环 sshd。同学**拿不到 relay 的 shell**，也拿不到 Node 的隧道私钥。

普通 ssh 客户端也可以（会提示密码）：

```bash
ssh -p 18222 oabridge@10.101.55.163 connect school-hp66
```

## 4. 运维与撤销

- `OutboundAll relay list` 看节点；`relay revoke <node>` / `relay purge <node>` 撤销/彻底删除。撤销后 bridge map 立即移除该节点，旧命令连不上。
- 端口复用：`bridge_known_hosts` 会缓存 `127.0.0.1:<relay端口>` 的主机密钥。撤销节点后其端口可能被新节点复用；如果同学报 `Host key ... has changed`，在 relay 上以 `oabridge` 身份清缓存：

  ```bash
  ssh-keygen -F '[127.0.0.1]:13447'         # 确认存在
  ssh-keygen -R '[127.0.0.1]:13447' -f /home/oabridge/.ssh/bridge_known_hosts
  ```

- 换 bridge 密码：改 `oabridge` 的 Linux 密码 + `relay bridge-init --password ...`，所有旧命令立即失效。
- 邀请过期/用完：再 `relay invite create` 一张新的，把新的 `invite`/`token` 写进节点机的 `outboundall.json`。

## 5. 已验证与已知边界

- **已验证**：Windows 真机（多用户、剪贴板/停住、跨用户登录自启携带 `--data-dir`）、Linux relay、密码桥接并发多连接、撤销后端口复用流程。
- **已知边界**：校园网 hairpin（节点机从自己所在 LAN 访问 relay 的公网映射地址）可能拿到 TCP banner 后卡在 KEX；校外新建连接正常。遇到这种情况不要重启已在运行的节点——存量隧道是好的，等网络恢复。
- **未做**：HTTPS 前置（示例用明文 HTTP 传邀请 token）、自动清理 `bridge_known_hosts`（需手动，见上）、macOS 真机。

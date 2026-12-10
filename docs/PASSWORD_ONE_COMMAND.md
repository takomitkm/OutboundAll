# 密码一行连接（傻瓜版）

目标：**同学不需要任何钥匙文件、不需要编辑器、不需要懂 SSH**。

## 在 A（校机 / Windows）上

1. 把 `OutboundAll.exe` 放到 `D:\outboundall\`（已放好）。
2. 在 `D:\outboundall\outboundall.json` 写好（管理员预置，同学不用改）：

```json
{
  "relay_base": "http://10.101.55.163:18223",
  "invite": "invite-xxxx",
  "token": "xxxx",
  "name": "school-hp66",
  "data_dir": "D:/outboundall/data",
  "mode": "persistent"
}
```

3. 打开 **Terminal**，执行：

```powershell
D:\outboundall\OutboundAll.exe node up
```

它会：自动 enrollment → 自动本地端口 → 启动 sshd + 反向隧道 → 等待隧道建立 → 打印一条同学可直接粘贴的命令（同时写入 Windows 剪贴板），然后停住等回车再关窗口。节点随后在后台持续运行；登录自启项写成 `"OutboundAll.exe" node run --data-dir "<数据目录>"`，所以即使 `data_dir` 不是默认的 `%LOCALAPPDATA%\OutboundAll`，重启登录也能自己回来。

每一步的外部调用都有超时：如果 NAT/防火墙把 SSH 握手卡住，`node up` 会在约 90 秒内报错退出（提示看 `node logs`），不会无限挂住窗口。

## 给同学（任何电脑）

管理员把 `node up` 打印的那**一行**发给同学，例如：

```powershell
powershell -NoProfile -Command "$p='PASSWORD';$f=\"$env:TEMP\oa-ap.cmd\";\"@echo $p\"|Set-Content -Encoding ascii $f;$env:SSH_ASKPASS=$f;$env:SSH_ASKPASS_REQUIRE='force';ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no -o StrictHostKeyChecking=accept-new -p 18222 oabridge@10.101.55.163 'connect school-hp66'"
```

同学复制 → 粘贴 → 回车，直接进入 A 的 Windows shell。**不需要钥匙文件、不需要改配置**。
同一行可以多人、多次同时粘贴，互不影响（每个连接是独立会话）。

不想用 PowerShell 一行的，也可以用普通 ssh（会提示密码）：

```bash
ssh -p 18222 oabridge@10.101.55.163 connect school-hp66
```

## Relay（102）上的最小配置

密码桥接使用**专用密码账号**，不给人 102 的 shell：

1. `oabridge`：密码登录，`ForceCommand` 只允许 `relay-helper bridge`；它把会话桥接到目标 Node 的回环 sshd（relay 持有 bridge key），同学拿不到 102 shell。
2. `oanode`：只允许反向端口转发（Node 的 `-R`），`AuthorizedKeysCommand` 读取 relay 维护的转发 AK；无 shell、无密码登录。
3. 两个账号都挂在 `/opt/revtunnel/sshd_config` 里，复用现有 `18222` 映射（`22022`），不改 `tunnel`/`revjump` 现有账号。

初始化命令（relay 管理员）：

```bash
# 1) 配置桥接（host 用校园入口，port 用已开的 18222）
OutboundAll relay bridge-init --host 10.101.55.163 --port 18222 \
  --user oabridge --password '生成的强密码' \
  --key /home/oabridge/.ssh/bridge.key \
  --pub /home/user/.OutboundAll/bridge.pub \
  --map /var/lib/outboundall/bridge.json

# 2) 节点反向隧道使用 oanode（转发专用）
OutboundAll relay init --advertise 10.101.55.163:18222 --relay-user oanode \
  --node-forward-ak /home/user/.OutboundAll/oanode_authorized_keys
```

`relay bridge-init`/`relay init` 会自动把**当前 active 节点**写入：
- `bridge.json`：`{node: {port, user}}`（世界可读，不含密钥）
- `oanode_authorized_keys`：每个节点一行 `restrict,command="sudo -u user ... tunnel",permitlisten=...`

新增/撤销节点时自动同步；撤销后 bridge 立即不可达（map 由 registry 保存时更新）。

## 安全边界（必须知道）

- 密码 = 所有通过 bridge 的 Node 的 Windows shell 权限。**只发给可信同学**；换密码后旧命令立即失效（同时要更新 `oabridge` 的 Linux 密码）。
- 密码只用于第一跳 `oabridge`；Node 侧仍只认 relay 持有的 bridge key，同学拿不到 Node 的 key。
- `oabridge`/`oanode` 都没有 102 shell；`oanode` 只能做 `-R` 转发，`oabridge` 只能做 `connect <node>`。
- 明文 HTTP/SSH 端口传输密码：校园内网可嗅探，建议只在可信网络使用；需要更强时再套 TLS 反代。

## 与旧版的关系

- 旧 `node install --credential`、`controller`、`classmate-key` 等仍保留可用。
- `node up` 是本机启动 + 打印同学命令的新入口；第一次用邀请 enrollment，之后复用本地 config。
- 多连接：同一密码可被多台电脑同时使用；每个 SSH 会话独立，Node 的 sshd 默认允许多会话。
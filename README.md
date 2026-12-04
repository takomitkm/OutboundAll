# pwshselfheal

**Windows 版自愈式反向 SSH 隧道守护**（PowerShell 5.1，免管理员）。

把一台 NAT 后、没有公网 IP、不能开入站端口的 Windows 主机，主动出站连到可达的 relay/路由器，
在 relay 的**回环口**开一对反向端口；你在工作站经 relay 回拨进去。外部扫描看不到主机。

与 `bashselfheal` 分支（Linux bash 版）是同一工具家族的两个变体：那一版是 88 行单文件 bash 循环，
本版是 Windows 原生 PowerShell 双锚实现，多了退避阶梯、日志截断、单实例互斥和一键修复。

## 拓扑

```
被控 Windows 主机                          relay / 路由器                    工作站
┌────────────────────────────────┐      ┌──────────────────────────┐
│ 便携 sshd 127.0.0.1:19022        │◄────┤ 127.0.0.1:13401（回环）    │◄── ssh -p 13401
│ start-ssh-tunnel.ps1  ──出站──►  │  -R  │ sshd（唯一对外端口）       │
│ start-ssh-tunnel-b.ps1 ──出站──► │  -R  │ 锚 B 的另一台 relay       │
└────────────────────────────────┘      └──────────────────────────┘
```

双锚：A（主 relay）+ B（备用 relay）。任一活着就能进；两个守护互不依赖。

## 文件

| 文件 | 作用 |
|---|---|
| `start-ssh-tunnel.ps1` | 锚 A 守护：`ssh -N -R <ReversePort>:127.0.0.1:<TargetPort>`，退出后自动重连 |
| `start-ssh-tunnel-b.ps1` | 锚 B 守护：同引擎，不同 relay/端口/日志 |
| `tunnel-common.ps1` | 共用库：退避阶梯 20→40→80→160→300s（单次存活 >120s 算健康、失败计数清零）、日志 1MB 截断留尾 200 行 |
| `tunnel-repair.ps1` | 一键诊断/修复：补桌面与自启动快捷方式、修 known_hosts pin、**拉起便携 sshd（19022）**、重启不健康的锚、三态总结（通道 OK / 服务 OK） |
| `start-sshd.ps1` | 便携 sshd 启动器：`127.0.0.1:19022`，已监听则直接退出（幂等） |
| `sshd_config.template` | 便携 sshd 配置模板（回环、仅公钥、无转发/无 X11） |

## 快速开始

1. 把便携 OpenSSH（Win32-OpenSSH zip）解到 `%USERPROFILE%\sshserver\OpenSSH-Win64`，
   按 `sshd_config.template` 改好 `sshd_config`（替换 `YOUR_USER` 和路径）。
2. 生成主机密钥 `ssh_host_ed25519_key`，以及隧道私钥 `~/.ssh/id_ed25519_tunnel`；
   把隧道公钥写进 relay 上专用账号的 `authorized_keys`，限制为
   `restrict,command="/bin/true",port-forwarding,no-pty,permitlisten="127.0.0.1:<ReversePort>"`。
3. 编辑两个守护脚本顶部的配置块：`RELAY_HOST_OR_IP`、端口、账号、密钥路径。
4. 启动：`powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File start-ssh-tunnel.ps1`
   （B 同理）；或双击 `tunnel-repair.ps1` 自动建好桌面/自启动快捷方式并拉起。
5. 工作站：`ssh -p <ReversePort> <host-user>@127.0.0.1`（经该 relay）。

## 修复工具

`tunnel-repair.ps1` 每次运行都幂等，可随时双击。开关：

- `-NoRestart` 只诊断，不动任何进程；
- `-ForceRestart` 强制重启两个锚；
- `-NoPause` 远程执行时不等待回车。

结果三态：`anchors up + sshd 19022 OK` → 能进；`anchors up + sshd DOWN` → DEGRADED（进不去，exit 2）；
两个锚都挂 → exit 1。

## 与 bash 版的取舍

| | `bashselfheal`（bash） | `pwshselfheal`（本分支） |
|---|---|---|
| 平台 | 任意 Linux | Windows（PS 5.1/7） |
| 形态 | 单文件 88 行 | 守护 + 共用库 + 修复工具 |
| 退避 | 固定 5s | 20/40/80/160/300s，健康 120s 清零 |
| 日志 | 启动时 >200KB 清空 | 1MB 留尾 200 行 + 等级 + 持续时间 |
| 锚点 | 单锚 | 双锚 + 一键修复 + sshd 自启 |

> 本分支从一台实际运行中的校机（NAT 后的 Win11）提取、脱敏后收录；脚本里的
> `RELAY_HOST_OR_IP` / `PASTE_RELAY_HOST_KEY_*` / `YOUR_USER` 都是占位符。

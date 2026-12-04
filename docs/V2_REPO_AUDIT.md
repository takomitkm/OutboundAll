# V2 Repository Audit — OutboundAll v2 实现前基线

- 日期：2026-12-04
- 分支：`v2`（基于 `main@985d2ce` + docs 提交 `72b49a5`，代码层与 main 完全相同）
- 方法：只读审计（14 个内部包 + 全部 docs + 测试基线），证据给 file:line
- 结论：v1 基线健康（10 包全绿、69 测试），v2 需新建的组件（tsnet provider、TCP bridge、enrollment、TLA+ 模型）目前**零代码零测试**

## 1. 测试基线（执行前实测）

```
$ go version
go version go1.27.0 windows/amd64   # toolchain 按 go.mod 自动下载

$ go vet ./...
vet exit=0

$ go test ./... -count=1
ok  internal/cli        1.013s
ok  internal/config     0.586s
ok  internal/controller 3.184s
ok  internal/crypto     0.113s
ok  internal/lockfile   0.600s
ok  internal/logging    1.133s
ok  internal/openssh    0.368s
ok  internal/platform   0.501s
ok  internal/relay      1.173s
ok  internal/supervisor 0.238s
```

69 个测试函数全部通过。**Shell/PTY/exec、key-only SSH 认证、autostart、进程树清理无自动化测试**（仅 `docs/PHASE4_ACCEPTANCE.md` 与 `docs/SSH_BACKEND_MATRIX.md` 的手工真机证据）。

## 2. 可直接复用（v2 命中）

| 组件 | 证据 | v2 用途 |
|---|---|---|
| `internal/lockfile` | lockfile.go:19-53（LockFileEx/flock） | tsnet/bridge 单实例 |
| `internal/platform` | platform.go:15-69 + harden_windows.go:13-29 | v2 数据目录、tsnet state ACL |
| `internal/logging` | logging.go:31-79, 92-109（slog + 双层脱敏） | 扩展 peer/session/PQ 字段 |
| `internal/openssh` | openssh.go:28-118 + windows.go:12-58 | 更新 pin + 部署逻辑 |
| `internal/crypto` | keys.go:43-164（ed25519→OpenSSH 容器） | SSH host/manager key（**不得**作 tailnet 身份） |
| `internal/config` | config.go:137-225（严格 loopback 校验、原子写、0600） | v2 schema 校验基础（迁移需新写） |
| `internal/controller` | registry.go:53-200（Registry/Anchor/failover）+ cli/controller.go:141-192（exec argv） | tailnet anchor 替换 Relay 字段 |
| `internal/cli/autostart.go` | autostart.go:23-235（HKCU Run/LaunchAgent/systemd user/XDG） | 用户级自启直接复用 |
| `internal/cli/sshd_run.go` | sshd_run.go:18-85（loopback-only key-only sshd_config + `sshd -t` + `-D`） | 补 PQ KEX 后的宿主机 sshd |
| `internal/supervisor/ladder.go` | ladder.go:58-100（5→60s→hourly 退避 + boot-wait） | tsnet 启动失败/重连 |
| `internal/identity` | identity.go:26-50（硬件事实） | 独立 host/device 事实保留 |
| `internal/relay/akfile` | akfile.go:70-276（AK 解析/原子写） | v1 维护与迁移工具 |

## 3. 必须替换/退休（v1 反向 SSH 拓扑假设，23 处）

### 节点侧
- `config.RelayAddr`/`Node.Relay`（config.go:35-39, 76）、默认 `10.101.54.192:18322`（config.go:95）、channel remote 默认 `13441/13440`（config.go:104-107）
- `node install --relay`、`parseRelay`、`applyEnrolledPorts`（cli/node.go:95, 116, 400-451）
- install 内 SSH enroll（node.go:181-202）
- 每通道 `ssh -N -R` runner 与 `Tunnel`（supervisor/runner.go:20-48, 90-193）
- boot-wait relay 探测（runner.go:78-86, 107-120）、`node status` relay 端口判断（cli/node.go:325-327）
- `ExitOnForwardFailure` 分支（runner.go:175-185）

### Controller 锚点
- `Anchor.ViaRelay/RelayPort/RelayUser/RemotePort` + `jumpTarget`/`-J`（controller/registry.go:27-30；cli/controller.go:231-304）
- `StrictHostKeyChecking=accept-new`（cli/controller.go:249）——v2 必须改严格 host-key pinning

### Relay 角色（v2 文档要求保留 v1 维护期，不立即物理删除）
- 端口池/成对端口分配（relay/registry.go:30-38, 184-201）
- forced-command tunnel helper + tunnel AK 行（relay/helper.go:47-59, 165-192；akfile.go:148-153）
- credential enroll 流程（relay/helper.go:62-154；cli/relay.go:207-294）
- `openssh.Fetch` 的 relay 回退路径（当前不可达：windows.go:27 传空 helper 参数，openssh.go:63-67 直接报错）

## 4. 关键缺口（v2 必须新建）

1. **config_version=2 schema**：现有只有 `Version=1` 常量 + 拒绝更新版本（config.go:19, 172-175），**无迁移函数**。v2 需独立 schema + 原子迁移 + 备份。
2. **TCP bridge（WhoIs 门控）**：零代码。需按执行计划 §6 新建 package：Accept → cap → WhoIs → 策略 → 注册 → dial loopback sshd → 双向 copy → 清理；fail-closed 全路径。
3. **tsnet provider**：零代码。需 provider 抽象（start/ready/close/restart），state 目录 ACL 硬化，身份持久化测试。
4. **enrollment**：v1 的 SSH enroll 流程退休；v2 用手动短寿命 PreAuthKey 流程（执行计划 Phase F）。
5. **Windows Job Object**：**仓库里没有实现**（仅 CREATE_NO_WINDOW，hide_windows.go:10-15）。v2 文档 §4.1 说 "where present"——实际不存在，bridge/ConPTY 子进程清理需新建 Job Object 封装。
6. **TLA+ 模型**：零代码。`formal/` 目录不存在。
7. **PQ 能力校验**：sshd_config 生成无 `KexAlgorithms`（sshd_run.go:24-59）；Controller 无 `ssh -Q kex` preflight。
8. **typed 身份**：无 `TailnetPeerIdentity` 等类型；identity 包只做硬件事实（与 Tailscale 身份无关系，符合 v2 边界要求）。

## 5. 文档与实际代码不一致（审计发现，v2 文档更新时一并修正）

1. `docs/ARCHITECTURE.md:34-53` 列出 `internal/process`、`internal/tunnel`、`internal/enrollment`、`internal/autostart`、`internal/service` 五个**不存在的包**（实际在 cli/sshd_run.go、supervisor、relay、cli/autostart.go）。
2. `docs/ARCHITECTURE.md:19` 的双二进制 `OutboundAlld.exe`（windowsgui）**未实现**（cmd/ 只有 OutboundAll）。
3. `docs/ARCHITECTURE.md:75-76` helper `get-config` 未实现；`docs/SECURITY_MODEL.md:43` 锁文件路径 `ak.lock` 实际是 `registry.lock`（cli/relay.go:54）。
4. `docs/CONFIG_SCHEMA.md:69` anchor 有 `kind` 字段（代码按字段推断）；`:111-116` credential 嵌套 relay 对象（代码是扁平字段）；`:52` identity `updated_at` 不存在。
5. `docs/SSH_BACKEND_MATRIX.md:31` Windows 下载失败经 enroll 回退——该回退路径**不可达**（openssh.go:63-67 直接拒绝空 helper 参数）。
6. `docs/01-V2-ARCHITECTURE.md:432` 引用 `internal/autostart` 包（实际是 cli 内的文件）；`:115` "Windows Job Object handling (where present)"——仓库无实现，v2 需新建。
7. `config.Node.SSHD.Listen`（config.go:97）从未被读取；实际监听端口来自 ssh channel local（sshd_run.go:87-103）。

## 6. 外部前置基线（§3 实测）

| 项 | 实测值 | 判定 |
|---|---|---|
| 本机 Git Bash ssh | OpenSSH 10.3p1，**含** `mlkem768x25519-sha256`、`sntrup761x25519-sha512` | PQ KEX 就绪 |
| 本机系统 ssh（C:\Windows\System32\OpenSSH） | 9.5p2，**不含** PQ KEX（grep count=0） | Controller preflight 必须检出版本 |
| 校机 ssh | C:\WINDOWS\System32\OpenSSH（9.x 系，待 preflight 实测） | Node 侧需 Win32-OpenSSH pin 更新 |
| 102 Debian ssh | OpenSSH 10.0p2 Debian-7+deb13u4，含 PQ KEX | 就绪 |
| Win32-OpenSSH 上游最新 | 10.4.0.0p1-Preview（2026-10），OpenSSH-Win64.zip | 执行计划 §3.1 要求的"当前稳定线" |
| Win32-OpenSSH 10.4 实测下载 | 6,021,393 字节，SHA-256 `b67ff8becd203502190ec42ac7787c24c2cd3325ed7700485fe7a1c83d2a7957` | **官方 hash 从 release asset 实测获得**（非编造） |
| 现有 pin（v1） | V10.0.0.0p2-Preview，sha256 `23f50f...aba5`，5,704,583 B | 与 SSH_BACKEND_MATRIX 一致；v2 评估是否换 10.4（需先 rootless 测试 PQ KEX） |
| Headscale（PoC 环境） | v0.29.7（139 上） | **不满足** v2 要求（v0.29.8+ 才有 per-peer capability-version 修复）；测试环境需升级 |
| tsnet（PoC 验证） | v1.106.3，Windows 标准用户实测通过 | 满足 v2 floor；v2 依赖 pin 沿用 |

## 7. v2 文档与仓库约定核对

- 执行计划要求 `docs/V2_REPO_AUDIT.md`（本文件）、`docs/SECURITY_ASSURANCE.md`、`formal/`——均不存在，按计划新建。
- 配置 schema：仓库用扁平 JSON（config.json/machines.json/registry.json），v2 的 `config_version=2` 按仓库风格扁平化，不引入 YAML（架构文档 §9 的 YAML 仅为示意）。
- CLI 风格：`Run()` switch（cli.go:26-53）+ 各角色子命令；v2 enrollment/status 子命令按此挂载。
- 错误模型：`internal/errs` 提供领域错误；bridge 错误码按此风格。
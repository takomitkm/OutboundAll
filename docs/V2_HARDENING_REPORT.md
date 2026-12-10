# OutboundAll v2 加固与完成度报告（V2_HARDENING_REPORT）

> **Current status (2026-12-10):** this report is a historical record of the
> 2026-12-05/08 baseline. Status/revoke CLIs, the Control API, the enrollment
> endpoint, the installer and the deployment unit now exist; the dated
> corrections are at the end of this file. Current acceptance state:
> [V2_FINAL_ACCEPTANCE.md](V2_FINAL_ACCEPTANCE.md).


- 日期：2026-12-05
- 分支：`v2`（本地；`origin/v2` 未推送，仍为基线 `98c27fe`）
- 基线（加固开始）：`98c27fe`（= origin/v2）
- 代码最终 HEAD：`a78937f`（H2 + 本地 E2E 支持）；报告/证据提交见 `git log`
- 依据：`03-V2-HARDENING-AND-COMPLETION-PLAN.md` Stage A–H
- **最终判定：`PoC GO / Production NO-GO`**

> 结论先行：核心数据面/授权/配置/Controller argv 的加固已完成并有单元/模型证据，
> PoC 可继续使用；且已在 **WSL Ubuntu 与 Windows（真实 Win32-OpenSSH portable
> 10.4，标准用户）** 上跑通当前代码的全仓 race 与产品配置 exec+PTY E2E。Windows
> 标准用户无法启动 sshd 的顾虑已证伪——问题在于 portable sshd 必须**不带 `-D`**
> 前台启动（第 7.3 节），修复后 Windows 真机 E2E PASS。2026-12-09 又在本机
> 隔离 Headscale/DERP 环境跑通 Windows 标准用户 `v2 node run` 完整
> sshd→tsnet→bridge→Controller 链路（双端 hybrid + `ssh -vvv` PQ KEX，见 §17）。
> CI 已在 GitHub Actions 实际全绿（run 48103368438）。剩余 NO-GO 理由：
> Controller 系统 Tailscale 直连形态未验证、102/tailnet 原路径未复测、
> 热撤销/状态 CLI 未实现。

## 1. 分支、基线、提交

| 项 | 值 |
|---|---|
| 工作分支 | `v2` |
| 基线 HEAD | `98c27fe evidence: archive ssh -G default vs generated PQ-only config` |
| 最终代码 HEAD | `a78937f fix(node): keep sshd capture inside data dir; add --verbose ...` |
| `main` | `985d2ce`（与 `origin/main` 一致，未改动） |

提交序列（`main..v2` 的加固段）：

| 提交 | 阶段 | 内容 |
|---|---|---|
| `beb7646` | A | Bridge P0：全局 admission cap（pending+active）、per-peer StableID 限流、half-close、revoke TOCTOU、Close/Serve 生命周期、真实 idle timeout、可注入 local dial |
| `cb9cead` | B | Identity/Registry：StableID/NodeKey 分离、CapVer 152 硬下限、registry 并发安全 + 持久化 revoke |
| `97a1b3a` | C | 单一 canonical `configv2` schema；`config/v2` 变薄 adapter；v1→v2 迁移 round-trip |
| `ff551fe` | D | Controller 真实强制 PQ-only KEX + StrictHostKeyChecking + HostKeyAlias pin |
| `12c4880` | D/E | sshd 范围收紧：无 SFTP subsystem；PermitUserRC/PermitUserEnvironment no |
| `680594e` | E | Node runtime 状态机：sshd `-t`/`-T` → tsnet → bridge → 回滚；Windows 目录 ACL 继承修复 |
| `2956782` | F | `OutboundAll v2 controller shell|exec|status` CLI + PQ preflight + known_hosts pin 校验 + 错误分类 |
| `04b90d1` | F/G | `OutboundAll v2 node run` 接入 Stage E runtime；手工 PreAuthKey 登记闭环文档 |
| `fc2df4f` | G | TLA+ 模型按 admission/revoke 对齐；证据 manifest 归档；A08/分级勘误 |
| `2d943d4` | H | CI v2 门禁：Linux race、bounded fuzz、TLC；gofmt 修正 |
| `408339d` | H/修复 | WSL E2E 抓到 `ssh` 目标被写成 `host:port`（双重端口）→ 改为裸主机；E2E 增加 PTY shell |
| `3314cc1` | H/修复 | WSL race 抓到 `enrollv2.Save` 与 `Revoke` 的 map 竞态→ Save 持 RLock 序列化 Validate+Marshal |
| `eebcff7` | H/证据 | WSL 全仓 `go test -race ./...` PASS（19 包）+ Controller exec+PTY E2E PASS 日志归档 |
| `84ba64e` | H/修复 | Windows：Win32-OpenSSH 不带 `-D` 前台启动（portable 需要）；测试复制完整包 + 非 `.tmp` 目录 |
| `d570fc0` | H2/P0 | Revoke 真正关闭 active session（旧实现只等 3s 超时、从未 close）；done 改到 unregister 之后；新增 30 会话延迟测试 |
| `dd7c884` | H2/P1 | Node 停止/回滚时杀 sshd 进程树（Windows `taskkill /T`，Unix 独立进程组） |
| `4c2de35` | H2/P1 | 删除从未实现的 `close_on_policy_change`（改为重启生效语义）；修正 `UsePAM` 反向逻辑 |
| `e7b0437` | H2/P0 | Anchor 增加 `host_key_public`；新增 `v2 controller pin` 从真实 host key 生成/校验 known_hosts |
| `b6125a4` | H2/test | rollback 测试断言确实通过 sshd 配置并进入 tailnet 步骤（避免因 sshd 配置失败而假绿） |
| `38f9fea` | H2/P1 | sshd 单一 Wait 所有权（`sshdDone` channel）；Stop 不再把主动 kill 的退出码当失败；新增真实 start→ready→Stop→端口关闭测试 |
| `a78937f` | H2/P1 | sshd 输出 capture 文件放 dataDir/logs（Windows `os.TempDir()` 拒绝）；`v2 node run --verbose` 透传 tsnet 日志；pin 用法修正 |
| `521cd75` | E2E/证据 | 本地隔离 Headscale/DERP 全链路 E2E（Windows 标准用户）与原始日志 |
| H2 docs 提交 | Final | `docs/V2_HARDENING_REPORT.md` 与证据归档（docs-only） |

## 2. v1 保持

- `main` 与 `origin/main` 均为 `985d2ce`，加固期间未产生任何 main 提交。
- v1 命令（`node|controller|relay|autostart|service|migrate|doctor`）未改行为；
  `cli.Run` 只新增 `v2` 分支，v1 分支顺序不变。
- `go test ./...` 包含全部 v1 包，全绿（见 §6）。
- v2 使用独立 `config_version=2`、独立 `machines-v2.json` / `registry-v2.json` /
  `known_hosts-v2`；不读取、不迁移、不覆盖 v1 的 `machines.json` 与 relay 状态。

## 3. 实际实现架构

```
Controller (external ssh.exe/ssh, PQ-only argv)
        │  tailnet (tsnet, hybrid WireGuard)
        ▼
Node: tsnet.Server.Listen(:2222)  ← 不是宿主监听
        │  Accept → admission lease → WhoIs(StableID) → 应用 allowlist
        ▼
Bridge (byte-transparent L4, 无 SSH 解析)
        │  dial 127.0.0.1:<port>（仅在授权 + 原子 register 之后）
        ▼
rootless OpenSSH sshd（loopback-only, PQ-only KEX, Shell/PTY/exec）
```

- 未引入自定义 SSH / gRPC Shell / ListenSSH / ConPTY / 新密码协议。
- Node 侧不修改系统网络、不安装服务、不写防火墙；tsnet 为用户态网络栈。
- Controller 保留 OpenSSH 客户端；`BuildSSHArgsOpts` 显式传
  `KexAlgorithms=mlkem768x25519-sha256,sntrup761x25519-sha512`、
  `StrictHostKeyChecking=yes`、专用 `UserKnownHostsFile`、`HostKeyAlias=<NodeID>`、
  `UpdateHostKeys=no`、`ClearAllForwardings=yes`、`ControlMaster=no` 等。
- 新增 `OutboundAll v2 node run` 驱动 Stage E runtime；新增 `v2 controller
  list|status|shell|exec`；两者均为 v2 追加命名空间。

## 4. Stage 状态与主要改动文件

| Stage | 状态 | 提交 | 主要文件 |
|---|---|---|---|
| A Bridge P0 | ✅ 完成 | `beb7646` | `internal/bridge/v2/bridge.go`, `hardening_test.go`, `fuzz_test.go` |
| B Identity/Registry | ✅ 完成 | `cb9cead` | `internal/identity/v2/identity.go`, `internal/enroll/v2/registry.go`, `internal/configv2/identity.go` |
| C Canonical config | ✅ 完成 | `97a1b3a` | `internal/configv2/config.go`, `migrate.go`, `internal/config/v2/config.go` |
| D Controller PQ + pin | ✅ 完成 | `ff551fe`, `12c4880` | `internal/controller/v2/sshcmd.go`, `registry.go`, `internal/sshpolicy/v2/policy.go` |
| E Node runtime | ✅ 完成 | `680594e` | `internal/node/v2/runtime.go`, `runtime_test.go`, `internal/platform/harden_*.go` |
| F Controller CLI + node CLI | ✅ 完成（WSL 真机 exec+PTY PASS） | `2956782`, `04b90d1` | `internal/cli/v2.go`, `internal/controller/v2/run.go`, `run_test.go`, `run_e2e_test.go` |
| G PQ/Formal/证据/报告 | ✅ 完成 | `fc2df4f` | `formal/OutboundAllV2.tla`, `.cfg`, `README.md`, `docs/v2-evidence/manifest.md`, `docs/V2_ENROLLMENT_CLOSURE.md`, `docs/V2_IMPLEMENTATION_REPORT.md`（勘误） |
| H CI 门禁 | ✅ CI 实际全绿（run 48103368438） | `2d943d4`/`819c142` | `.github/workflows/ci.yml` |

## 5. P0 根因 / 修复 / 测试

### 5.1 Bridge 全局 admission cap 与 pending 计数

- **根因**：旧实现只把已注册 active session 计入上限；WhoIs/授权前的 pending
  连接不占名额，攻击者可用大量半开连接绕过 `MaxConnections`，且 per-peer
  用 `RemoteAddr`（含临时端口）作 key 等于没有限制。
- **修复**：`admission{conn, peer, peerSet, session}` 在 Accept 循环中、创建
  goroutine 之前 `reserve()`，同一把 `b.mu` 下统计 pending+active；
  `bindPeer()` 按 StableID 计数并复查 revoked；`release()` 精确释放一次。
- **测试**：`TestGlobalAdmissionCapIncludingPending`、`TestPerPeerLimitByStableID`。

### 5.2 Revoke 与 register 的 TOCTOU

- **根因**：旧实现 WhoIs 与 session 注册分属不同临界区，revoke 可插入两者
  之间，导致已撤销 peer 仍拿到 session（并 dial 本地 sshd）。
- **修复**：`handle()` 中“复查 `b.closed`/`b.revoked[peer]` → 写 `b.active`”
  在同一 `b.mu` 临界区完成；revoke `MarkRevoked` 先置 revoked 再关闭 session；
  dial 在原子 admission 之后，且使用可取消的 `sessCtx`。
- **测试**：`TestRevokeBetweenWhoIsAndRegister`（WhoIs hook 在返回前 gate 住，
  revoke 后 dial 计数必须为 0）；`TestFailBeforeDialCounter` 的 unknown /
  unauthorized / 空 StableID 三子例同样断言 dial=0。

### 5.3 TCP half-close 与 idle timeout

- **根因**：旧实现用 `io.Copy` 双向直接关闭整条连接，单向 EOF 会把另一方向
  也截断；`IdleTimeout` 字段没有真实计时。
- **修复**：`duplexCopy` 两方向各自 `io.Copy`，EOF 时对支持 `CloseWrite()` 的
  conn 只关写方向；`activityConn` 以 atomic last-IO 计时，双向都静默超过
  idle 才关闭。
- **测试**：`TestHalfClosePropagates`。

### 5.4 Bridge 生命周期

- **根因**：旧实现 Accept 阻塞无法被 Close 打断；Serve/Close 并发可能泄漏
  worker。
- **修复**：Bridge 持有 listener；`Close()` 置 `closed`、关 listener、关闭
  active session、`wg.Wait()`；Serve 在 ctx.Done 时关闭 listener；两者幂等收敛。
- **测试**：`TestCloseUnblocksAccept`。

### 5.5 Identity / Registry

- **根因**：旧实现把 PublicKey 当 StableID，语义混淆；CapVersion 下限可被
  JSON 改小；registry 并发读写 map 有 data race；revoke 只改内存不落盘。
- **修复**：`identityv2.CanonicalNodeID` / `NewIdentityPair`；`Validate()` 拒绝
  `MinPeerCapVersion < 152`，Load 对缺失字段补 152；registry 用 `sync.RWMutex`；
  `RevokeAndSave` 先改内存、原子写盘、失败回滚。
- **测试**：`TestDowngradeRefused`、`TestEnrollmentFlow`、registry 并发/持久化测试。

### 5.6 Canonical config + migration

- **根因**：`internal/config/v2` 与 `internal/configv2` 两套 schema 漂移，字段
  丢失（例如 `Peers` 在 adapter 转换时被漏掉）；v1 无 control_url 字段。
- **修复**：`internal/configv2` 为唯一 canonical；`internal/config/v2` 只做
  `ToCanonical`/`FromCanonical` 薄适配；`MigrateV1ToV2` 增加 controlURL 参数，
  Plan 返回 `TailnetListen`；迁移端到端测试断言 v1 原件保留、备份存在、
  v2 无 relay 秘密、sshd 仍 loopback、tailnet 监听独立。
- **测试**：`internal/configv2/migrate_test.go`（RoundTrip / Plan / Declined）。

### 5.7 Controller PQ-only 与 host-key pin

- **根因**：旧 Controller 依赖用户 `~/.ssh/config`，可能被配置成经典 KEX；
  host key 首次连接 `accept-new`，无法抵御中间人/错误节点。
- **修复**：`BuildSSHArgsOpts` 显式 argv 传 PQ KEX、`StrictHostKeyChecking=yes`、
  专用 known_hosts、`HostKeyAlias=<NodeID>`、`UpdateHostKeys=no`；新增
  `VerifyKnownHostsPin` 从 known_hosts 行计算 SHA256 与 anchor 对比；
  `CheckEffectiveClientConfig` 用 `ssh -G` 验证生效 KEX 仅 PQ。
- **测试**：`TestBuildSSHArgsForcesPQAndPin`、`TestBuildSSHArgsRejects`（7 子例）、
  `TestVerifyKnownHostsPin`、`TestCheckEffectiveClientConfigRealSSH`（本机
  Git ssh 10.3p1 实测通过）。

### 5.8 Node runtime

- **根因**：v2 只有 `cmd/v2node` 的 tsnet+bridge 演示，没有 sshd 生命周期、
  没有 `sshd -t`/`-T` 校验、没有失败回滚。
- **修复**：`internal/node/v2/runtime.go` 状态机
  `Stopped→Starting→SSHDStarting→SSHDReady→TailnetStarting→Ready→Failed/Stopping`；
  每步失败逆序回滚；`Stop()` 幂等；Windows `HardenDir` 使用 `(OI)(CI)` 继承
  标志解决子进程（ssh-keygen/sshd）无法写目录；`startSSHD` 不再由父进程持有
  日志 fd。
- **测试**：5 个生命周期测试（坏 host key fail-closed、PQ-only 配置、
  tailnet 失败回滚、Stop 幂等、目录锚定）。
- **Windows 说明（见 §7.3）**：最初的 Stage E 实现给 sshd 加了 `-D` 参数，导致
  Win32-OpenSSH 在普通用户下无法绑定端口。修正为 portable 引导方式（不带
  `-D`）后，Windows 真机 exec+PTY E2E 通过。Stage E 当时的“仅证明回滚”结论已被
  推翻（`84ba64e`）。

## 6. 测试与门禁原始结果（2026-12-05）

| 命令 | 结果 | 证据/备注 |
|---|---|---|
| `gofmt -l .`（改后） | 空输出 = PASS | 修了 `internal/bridge/v2/hardening_test.go`、`internal/configv2/migrate_test.go` 两处历史格式 |
| `go vet ./...` | PASS（无输出） | 本机 go1.27.4 windows/amd64 |
| `go test ./... -count=1` | PASS（23 包） | 含全部 v1 包 + v2 包 |
| `go test -race ./...`（WSL Ubuntu，Go 1.27.4） | **PASS**（19 个有测试包，exit 0） | `docs/v2-evidence/tests/v2-race-20261205.log`；本机 Windows 因无 cgo 不能跑 |
| GitHub Actions `ci`（run 48103368438，head 5b5089f；后续 runs 48107337682/48109707181/48112692002 均 success） | **PASS**：5/5 job success | ubuntu+windows vet/test、smoke、v2 race/fuzz/TLC、6 平台 build+checksums；原始日志 `docs/v2-evidence/ci/ci-48103368438.log` |
| `go run golang.org/x/vuln/cmd/govulncheck@latest ./...` | PASS：`No vulnerabilities found` | `docs/v2-evidence/tests/govulncheck-20261209.log` |
| `go test ./internal/controller/v2 -run TestControllerExecEndToEnd -v`（WSL） | **PASS**（0.64s） | 真实产品 `GenerateSSHDConfig`（`PermitRootLogin no`）+ 非 root 用户 + exec + PTY shell；`docs/v2-evidence/tests/v2-controller-e2e-20261205.log` |
| `go test ./internal/controller/v2 -run TestControllerExecEndToEnd -v`（**Windows**） | **PASS**（7.7s） | **真实 Win32-OpenSSH 10.4 portable + 标准用户 + 无 `-D`**，exec + PTY shell；`docs/v2-evidence/tests/v2-controller-e2e-windows-20261205.log` |
| `go test ./internal/bridge/v2 -run '^$' -fuzz '^FuzzValidateLocalAddr$' -fuzztime 15s` | PASS，653,167 execs | 16.166s |
| `go test ./internal/bridge/v2 -run '^$' -fuzz '^FuzzPeerIdentityFailClosed$' -fuzztime 15s` | PASS，1,693,798 execs | 15.239s |
| TLC 2.16（tla2tools v1.7.1） | PASS：28450 states generated / 3501 distinct / depth 19 / exit 0 | `formal/TLC-OutboundAllV2.log` |
| 六平台交叉编译（linux/darwin/windows × amd64/arm64，`go build ./cmd/OutboundAll`） | PASS | `.tmp/stageh/`（临时产物，未提交） |
| CLI 退出码冒烟 | `v2`=0、`v2 bogus`=2、`v2 node run`（缺参）=2、`v2 controller list`（空 registry）=0 | `.tmp/stageh/OutboundAll-smoke.exe` |

## 7. 环境、特权与 Windows 限制

### 7.1 本机（Windows）

- OS：Windows 11 10.0.26300 x64；Go 1.27.4；Java 1.8（TLC 用 tla2tools v1.7.1）。
- 系统 ssh：`OpenSSH_for_Windows_9.5p2`（**无 PQ KEX**，preflight 会拒绝）。
- Git ssh：`OpenSSH_10.3p1`（含 `mlkem768x25519-sha256`，preflight 通过）。
- 历史 A02/A03 证据：`cmd/v2node` 以标准用户运行，TokenElevation=0；14 类
  宿主状态 before/after 零变更（`docs/v2-evidence/windows/`）。**但这是
  bridge-only 的 v2node + echo 目标，不是真实 sshd。**

### 7.2 Linux 102（2026-12-04 历史证据）

- Debian 13；OpenSSH 10.0p2；tsnet 100.64.0.12；`ss -tlnp` 仅
  `127.0.0.1:19022`（tailnet 2222 零宿主监听）；Headscale v0.29.8。

### 7.3 Windows real-sshd — 已被勘误：portable sshd 可用（2026-12-05 用户追问后复测）

> **勘误（2026-12-05）**：本节最初记录“Windows 标准用户无法启动 Win32-OpenSSH
> sshd = BLOCKED”，该结论有误。复测发现：
>
> 1. portable Win32-OpenSSH 10.4 在**普通用户、无 UAC**下完全可绑定回环端口并接受
>    SSH 登录（`ssh 127.0.0.1 -p 45678 'whoami'` → `tkmnopc\takomi`，rc=0）。
> 2. 先前“Permission denied”的真因：① sshd 启动带了 **`-D`（前台调试模式）**，
>    而 Win32-OpenSSH 在普通用户下 `-D` 会拒绝绑定；② 包只拷了 `sshd.exe`
>    单个 exe、放在了 Low-integrity 的 `.tmp` 里。pwsh 分支用的是完整 zip +
>    普通目录 + **不带 `-D`**。
>
> 已修复：
> - `internal/node/v2/runtime.go`：Windows 不再传 `-D`（Linux 仍传 `-D` 常驻）；
> - 测试 `sshdBin`/`e2eSSHD`：Windows 上把完整包（`os.CopyFS`）拷到 tempdir，
>   而非 `.tmp` 引用。
>
> 实测（E-EST-04）：`TestControllerExecEndToEnd` 在 Windows PASS（2.17s），
> 真实 Win32-OpenSSH 10.4 portable + 产品配置（`PermitRootLogin no`）+ 非 root
> 用户，exec + PTY shell 全过。**Windows 标准用户运行真实 sshd 的目标从
> BLOCKED 改为 PASS。**

### 7.4 WSL Ubuntu（2026-12-05，当前代码的真机补充证据）

- 环境：WSL Ubuntu，Go 1.27.4（toolchain），OpenSSH 10.2p1，gcc 15.2。
- `go test -race ./...`：19 个有测试包全部 `ok`，exit=0
  （`docs/v2-evidence/tests/v2-race-20261205.log`）。
- `TestControllerExecEndToEnd`：用产品 `GenerateSSHDConfig` 生成
  `PermitRootLogin no` 配置，以非 root 用户 `takomi` 启动真实 sshd，
  `Session.Exec` 与 `Session.Shell`（PTY）均 PASS
  （`docs/v2-evidence/tests/v2-controller-e2e-20261205.log`）。
- 该轮还抓到并修复两个真实缺陷：`BuildSSHArgs` 把 `host:port` 当目标主机
  （应为裸 host + `-p`）；`enrollv2.Save` 与并发 `Revoke` 的 map data race
  （Save 现在持 RLock 序列化 Validate+Marshal）。
- 该 E2E 是同一主机的 loopback sshd，**不是**远程 tailnet Node 的端到端。

## 8. PQ 证据（精确边界）

### 8.1 SSH PQ KEX

- 真实连接：`docs/v2-evidence/ssh/ssh-pq-kex-handshake.log:68`
  `debug1: kex: algorithm: mlkem768x25519-sha256`。
- 服务端有效配置：`docs/v2-evidence/ssh/sshd-effective-kex.txt`
  `kexalgorithms mlkem768x25519-sha256,sntrup761x25519-sha512`。
- 客户端生效配置：`docs/v2-evidence/ssh/ssh-G-pq-config.txt` 同上；
  默认系统 config 会含经典算法（`ssh-G-default.txt`），所以 v2 必须显式 argv。
- 负向：`docs/v2-evidence/downgrade/NOTE.md`（legacy v1.104.7 peer 在 TCP 层
  不可达；应用层 CapVer 152 门禁 `TestDowngradeRefused`）。
- **A08 勘误**：旧 exec/PTY 证据用 `.run-v2/setup-v2sshd-102.sh` 的
  `PermitRootLogin prohibit-password` + root；产品生成器是 `PermitRootLogin no`，
  因此 A08 = PASS(legacy manual config) / **PARTIAL for product config**，
  必须用非 root OS 用户重跑才能标 PASS。

### 8.2 WireGuard hybrid 双端

- Node 侧 `docs/v2-evidence/tailnet/v2node-server.log:173-174`：
  `Received handshake initiation (hybrid)` / `Sending handshake response (hybrid)`。
- Peer 侧 `docs/v2-evidence/tailnet/forwarder-client.log:301/304`：
  `Sending handshake initiation (hybrid)` / `Received handshake response (hybrid)`；
  同一 16:33:07 会话。
- 限制：两端 `udp=false`，会话走 DERP region 900（A13 环境约束）；hybrid
  handshake 仍成立。**该证据是 2026-12-04 的，Stage A–F 后未重跑**；tsnet/
  WireGuard 依赖未变，但报告只标“logged evidence”，不标“加固后 PASS”。

## 9. 形式化方法清单

- 模型：`formal/OutboundAllV2.tla`，配置 `formal/OutboundAllV2.cfg`。
- 模型内容：Node 生命周期、Accept pending lease（计入全局 cap）、WhoIs →
  StableID 绑定（per-peer cap）、应用 allowlist、原子 session 注册、LocalDial
  真实状态转移、Revoke 线性化点（同时清理 pending-bound + active + dialed）、
  shutdown/drain。
- 检查的 10 个不变量：`TypeInvariant`、`NoUnauthenticatedLocalDial`、
  `NoNewSessionAfterRevocation`、`RevocationClosesTrackedSessions`、
  `NoPendingBindAfterRevocation`、`NoCredentialConfusion`、
  `ShutdownIsTerminal`、`NoListenerBypass`、`GlobalCapRespected`、
  `PerPeerCapRespected`。
- 工具/结果：TLC 2.16（tla2tools v1.7.1，本机 Java 8），28450 states /
  3501 distinct / depth 19 / exit 0；日志 `formal/TLC-OutboundAllV2.log`。
- 边界/限制：2 peers / MaxConnections=3 / PerPeerLimit=2；显式状态模型检查，
  **不是 Go 实现的精化证明**；WhoIs 是非确定性 oracle，不建模线协议。

## 10. BLOCKED / UNVERIFIED / NOT IMPLEMENTED（不得标 PASS）

### BLOCKED

1. **Windows 本机 `go test -race`**：`-race requires cgo`，本机无 gcc/cgo；
   WSL Ubuntu 已跑全仓 race PASS（`docs/v2-evidence/tests/v2-race-20261207.log`），
   CI Linux job 也已配置，但本机 Windows 这一条仍不能算 PASS。
2. **102/tailnet Node 的旧 A08 路径未按原样重跑**：原证据是 legacy（root +
   `PermitRootLogin prohibit-password`）；产品配置已在 WSL/Windows 用非 root
   用户重跑 PASS（A08），但 102 上那条旧路径不再复现，也不作为产品证据。

### UNVERIFIED

1. **Controller 机器系统 Tailscale 直连**：2026-12-09 本地隔离 E2E 已跑通
   sshd→tsnet→bridge→Controller，但 Controller 侧通过 WSL userspace
   tailscale + SOCKS5 测试 forwarder，不是“Controller 机器安装系统 Tailscale
   后直接拨 tailnet IP”的生产形态。
2. Windows 加固后宿主状态 before/after 快照（只有 bridge-only v2node 历史快照）。
3. A15 远程 sshd PTY 的 revoke 退出时延（app-layer 30 样本已测，见 A15）。
4. 102/tailnet Node 的原路径复测（产品配置替代证据已在 WSL/Windows PASS）。

### NOT IMPLEMENTED

1. `v2 node status` / `v2 node revoke` 热撤销 CLI（当前只能编辑 registry JSON
   或调用 Go API，并重启/由嵌入程序触发 `bridge.RevokePeer`）。
2. Headscale API 自动化登记（当前只有手工 PreAuthKey 流程，见
   `docs/V2_ENROLLMENT_CLOSURE.md`）。
3. v2 `sftp`（v2 CLI 只实现 `list|status|shell|exec`；产品范围是 Shell/PTY/exec）。
4. 多锚点 failover（v2 anchor 目前取第一个有效 anchor；v1 的 failover 逻辑未移植）。

## 11. 验收矩阵 A01–A20（加固后分级）

| ID | 分级 | 说明 |
|---|---|---|
| A01 | PASS | `v2` 分支隔离；`main`/`origin/main` = `985d2ce` 未改；无 reset/clean/覆盖 |
| A02 | PASS | Windows 标准用户（`BUILTIN\Users`，无管理员）真实 Win32-OpenSSH 10.4 portable（无 `-D`）：sshd 回环监听、tsnet `100.64.0.2`、bridge `:2222`；Controller pin/status/exec/shell 全链路 PASS（§17, E-LOCAL-01） |
| A03 | PARTIAL | bridge-only v2node 的 14 类宿主状态零变更 PASS；完整 Node 未跑 |
| A04 | PASS（历史） | 102：仅 `127.0.0.1:19022` 监听，tailnet 2222 零宿主监听 |
| A05 | PASS（历史） | tsnet state 重启复用同一身份 |
| A06 | PASS（历史） | 授权 peer 经 tailnet 2222 完成 SSH；未授权 peer 在 kex 前断开 |
| A07 | PASS（历史） | registry 清空 → 连接在 kex 阶段关闭，sshd 无 Accept |
| A08 | PASS（product config, replacement evidence） | 旧 102 证据是 legacy：`/usr/sbin/sshd` 10.0p2、`/root/tspoc/v2sshd/sshd_config`、`PermitRootLogin prohibit-password`、用户 root、`setsid sshd -D`。2026-12-05 已用产品 `GenerateSSHDConfig`（`PermitRootLogin no`）+ 非 root 用户在 WSL 与 Windows 重跑 exec+PTY，均 PASS（E-TEST-04 / E-WIN-02）；旧 root 证据标为 legacy，不计入产品配置 |
| A09 | PASS（历史） | `kex: algorithm: mlkem768x25519-sha256`；sshd -T 仅 PQ |
| A10 | PASS（历史日志） | 双端 `handshake initiation/response (hybrid)`；DERP-only 环境 |
| A11 | PASS（历史） | Headscale v0.29.8 |
| A12 | PASS（unit + 观察） | CapVer 152 门禁单测；legacy peer TCP 层不可达 |
| A13 | PASS（环境约束） | DERP-only 承载；hybrid 握手证据存在 |
| A14 | PASS（历史） | iptables 阻断后恢复重连 |
| A15 | PASS(app-layer) / PARTIAL(real sshd) | 2026-12-07 新增 30 会话批量测量：p50 <1ms（Windows 计时器分辨率）、p95 ≈ 0.54ms、max ≈ 0.68ms（`docs/v2-evidence/tests/bridge-revoke-latency-20261207.log`）；该数据是 bridge socket 关闭/清理，未测远程 sshd PTY 的退出时延。修复前 `MarkRevoked` 实际不关闭 socket（只等 3s 超时），已修（d570fc0） |
| A16 | PASS（历史） | kill v2node 后客户端连接关闭 |
| A17 | PASS(model) | 新模型 10 不变量 TLC PASS（28450/3501/depth19） |
| A18 | PASS（WSL race + CI race + fuzz） | 2026-12-05 WSL `go test -race ./...` 19 包 exit 0；GitHub Actions run 48103368438 的 Linux `go test -race ./...` 与两个 fuzz target 全绿；本机 fuzz 653k/1.69M execs |
| A19 | PASS | 全仓 `hskey-auth-*` 真实 key 0 命中；typed secret 不可序列化 |
| A20 | PASS | v1 全量 go test 通过；main 未改 |

## 12. 最终判定

### `PoC GO / Production NO-GO`

**PoC GO 的理由：**

1. Stage A–F 的代码与单元测试闭环：bridge pending cap / StableID per-peer /
   half-close / revoke TOCTOU / lifecycle；identity/registry 并发与持久化；
   canonical config + migration；Controller 严格 PQ argv + known_hosts pin；
   Node runtime 状态机与回滚。
2. TLA+ 模型已按实现重写并通过 TLC（10 不变量）；证据归档可复核
   （`docs/v2-evidence/manifest.md`）。
3. 2026-12-04 的 102 真机证据仍成立（PQ KEX、双端 hybrid、exec/PTY、revoke），
   支撑“PoC 数据面可工作”。
4. **2026-12-09 本地隔离 Headscale/DERP E2E**：Windows 标准用户 `v2 node run`
   完整 sshd→tsnet→bridge→Controller 链路 PASS（localhost harness），双端
   hybrid 日志、`ssh -vvv` `mlkem768x25519-sha256`、pin/status/exec/shell 全过
   （§17）。
5. v1 未受影响，`main` 未改，全部 v1 测试通过。

**Production NO-GO 的理由（必须解决后才可改判）：**

1. **Controller 系统 Tailscale 直连形态未验证**：§17 的 Controller 侧用了
   WSL userspace tailscale + SOCKS5 测试 forwarder；生产形态要求在 Controller
   机器安装官方 Tailscale 客户端后直连 tailnet 节点。
2. **102/tailnet Node 原路径未复测**：A08 产品配置替代证据已在 WSL/Windows
   PASS，但 102 上那条旧路径未按原样重跑，仍为 PARTIAL 历史项。
3. **热撤销/状态 CLI 与 enrollment 自动化缺失**：`v2 node revoke|status`
   未实现，registry 修改需手工 JSON + 重启；Headscale API 未接入。
4. **A15 真实 sshd PTY 的 revoke 退出时延未测**：只有 bridge app-layer 30 样本。
5. TLA+ 只是有界模型检查，不是 Go 精化证明；安全保证边界见
   `docs/SECURITY_ASSURANCE.md`。

### 改判 Production Candidate: GO 的最低条件

- [x] 在 Windows 上以标准用户、portable sshd（无 `-D`）跑通 `v2 node run`
      完整 sshd→tsnet→bridge + Controller exec/shell，并提供日志（§17）；
- [ ] Controller 机器用**系统 Tailscale 客户端**直连同一个 Node（替换测试
      forwarder），并提供同一套 pin/status/exec/shell 日志；
- [ ] 用非 root OS 用户在产品生成的 `sshd_config`（`PermitRootLogin no`）下
      重跑 102/tailnet Node 的 A08 exec/PTY；
- [x] 在 Linux CI 实际跑 `go test -race ./...`、bounded fuzz、TLC 全绿
      （GitHub Actions run 48103368438 全绿）；
- [ ] 完成 `v2 node status|revoke` 与 enrollment 自动化（至少热撤销），
      并测真实 sshd PTY 的 revoke 延迟；
- [x] 重新采集加固后的双端 hybrid 证据（§17，本地隔离 E2E）。

## 13. §15 命令与诊断输出

```text
$ go version
go version go1.27.4 windows/amd64

$ go list -m tailscale.com
tailscale.com v1.106.3

$ go version -m .tmp/stageh/OutboundAll-smoke.exe
...: go1.27.4
        path    github.com/takomitkm/outboundall/cmd/OutboundAll
        mod     github.com/takomitkm/outboundall    v0.9.1-0.20261204191249-2d943d4d20b6+dirty

$ C:\Windows\System32\OpenSSH\ssh.exe -V
OpenSSH_for_Windows_9.5p2, LibreSSL 3.8.2          # 无 PQ KEX，preflight 拒绝

$ C:\Users\takomi\AppData\Local\Programs\Git\usr\bin\ssh.exe -V
OpenSSH_10.3p1, OpenSSL 3.5.7 9 Jun 2026           # PQ KEX 可用

$ ssh -Q kex | grep -E 'mlkem|sntrup'
sntrup761x25519-sha512
sntrup761x25519-sha512@openssh.com
mlkem768x25519-sha256

$ sshd -T -f <generated-sshd-config> | grep -i '^kexalgorithms'
kexalgorithms mlkem768x25519-sha256,sntrup761x25519-sha512

$ ssh -G <pq-argv-alias> | grep -i '^kexalgorithms'
kexalgorithms mlkem768x25519-sha256,sntrup761x25519-sha512
```

Windows 具体路径与版本：

| 项 | 值 |
|---|---|
| `ssh.exe`（系统） | `C:\Windows\System32\OpenSSH\ssh.exe`（9.5p2，无 PQ） |
| `ssh.exe`（Git） | `C:\Users\takomi\AppData\Local\Programs\Git\usr\bin\ssh.exe`（10.3p1，PQ） |
| `sshd.exe`（测试 fixture） | `S:\apps\llm\agentwork\.tmp\win32-ssh-check\OpenSSH-Win64\sshd.exe`（10.4 包，SHA-256 `00d61610…ff0a`） |
| OpenSSH 包 pin | Win32-OpenSSH 10.4.0.0p1-Preview，zip SHA-256 `b67ff8be…a7957`（`internal/openssh/openssh.go`） |
| 用户特权 | 本机标准用户；历史 A02 证据 TokenElevation=0 |

## 14. 证据索引

| 类别 | 位置 |
|---|---|
| 证据总清单 + SHA-256 | `docs/v2-evidence/manifest.md` |
| 环境/版本 | `docs/v2-evidence/environment/versions.md` |
| WireGuard hybrid 双端 | `docs/v2-evidence/tailnet/` |
| SSH PQ KEX / `ssh -G` / `sshd -T` | `docs/v2-evidence/ssh/` |
| revoke/shutdown | `docs/v2-evidence/bridge/` |
| downgrade 负测 | `docs/v2-evidence/downgrade/` |
| Windows 快照 | `docs/v2-evidence/windows/` |
| race/fuzz | `docs/v2-evidence/tests/` |
| TLA+ / TLC | `formal/` |
| 手工登记闭环 | `docs/V2_ENROLLMENT_CLOSURE.md` |
| 旧报告勘误 | `docs/V2_IMPLEMENTATION_REPORT.md` §12 |

## 15. 未改动 / 未伪造声明

- 本报告未把任何未执行的测试标为 PASS；所有 BLOCKED/UNVERIFIED/NOT
  IMPLEMENTED 项在 §10 明确列出。
- 本报告未把 TLC 模型检查称为“形式化验证”或“精化证明”。
- 本报告未把历史 2026-12-04 证据说成 Stage A–F 后的证据；每条都标注了日期。
- `main`、`origin/main`、v1 行为均未改；v2 仅为追加命名空间。

## 16. 2026-12-07 追加闭环（H2）

按任务书逐条复核时又发现并修复了以下问题；这些不是新架构，而是 P0/P1 收尾。

### 16.1 Revoke 实际不关闭会话（P0，最严重）

`Bridge.MarkRevoked` 原实现只把 peer 标记 revoked、收集 session，然后
`select { <-s.done; case <-time.After(3s) }`，**从未调用 `s.close()`**。
因此撤销返回后客户端连接仍活着，旧 `TestRevokeClosesSession` 把读超时当成
“连接已关闭”而假绿。修复：

- `MarkRevoked` 对每个 session 先 `s.close()`（关闭两端 socket），再等待 handler；
- `Session.done` 改为在 handler 清理（unregister）之后关闭，保证返回时
  `ActiveCount()==0`；
- 新增 30 会话批量测试：p50 < 1ms（Windows 计时器分辨率）、p95 ≈ 0.54ms、
  max ≈ 0.68ms（app-layer；不含远程 sshd PTY 退出）。
- 证据：`docs/v2-evidence/tests/bridge-revoke-latency-20261207.log`。

### 16.2 进程树清理

Node `Stop`/回滚原来只 `Process.Kill()` 父 sshd；Windows sshd 每个连接会
spawn `sshd-session.exe`，可能留下孤儿。现改为：

- Windows：`taskkill /T /F /PID <sshd>` 杀整树；
- Unix：sshd 放入独立进程组，`kill(-pid, SIGKILL)` 杀整组。

另修复 sshd 子进程的 wait 所有权：原 reaper goroutine 与 `Stop` 会并发
`Wait` 同一进程，且 `Stop` 把“主动 kill 的非零退出码”当失败。现在只有一个
reaper goroutine 调用 `cmd.Wait()`，结果经 `sshdDone` channel 交给 Stop；
`Stop` 只等退出、不把 kill 退出码当错误。真机测试
`TestStartStopReapsSSHD`（真实 sshd 启动→ready→Stop→端口关闭）PASS，
证据 `docs/v2-evidence/tests/node-lifecycle-20261209.log`。

### 16.3 Host key pin 闭环

Anchor 新增可选 `host_key_public`（OpenSSH 公钥行）。新增
`OutboundAll v2 controller pin <machine> --pubkey-file ...`：
计算 SHA-256 → 与 anchor `host_key_fingerprint` 比对 → 写入/校验
`known_hosts-v2`。缺公钥或指纹不一致 fail-closed；不再需要手工拼
known_hosts 行。`status` 仍只读校验。

### 16.4 无效配置项与 UsePAM

- 删除 `close_on_policy_change`：该字段从未实现热更新，保留会误导。
  策略变更（allowlist/revoke/上限）现在明确为**重启 Node 生效**。
- `GenerateSSHDConfig` 的 `UsePAM` 分支原先写成 “UsePAM no”，与字段语义
  相反；已改为 `UsePAM yes`（默认仍不写该行，保持既有行为）。

### 16.5 A08 结论更新

旧 A08（102）确实是 legacy：`/usr/sbin/sshd` 10.0p2、
`/root/tspoc/v2sshd/sshd_config`、`PermitRootLogin prohibit-password`、
用户 root、`setsid sshd -D`。产品配置（`PermitRootLogin no`）已用非 root
用户在 WSL 与 Windows 重跑 exec+PTY PASS（E-TEST-04 / E-WIN-02），A08 从
PARTIAL 改为 **PASS（replacement evidence）**；旧证据仅作 legacy 记录。

### 16.6 追加后仍不改变最终判定

剩余阻断与 §10/§12 一致：Windows 完整 `v2 node run` 链路未真机跑通、远程
tailnet Node 未复测、`v2 node status|revoke` 热撤销 CLI 未实现（历史记录，已由本节 errata 与验收报告更新）。故仍为
`PoC GO / Production NO-GO`。

### 16.7 GitHub Actions 实际全绿（2026-12-08/09）

推送 `v2` 到 `origin` 后，Actions run **48103368438**（head `5b5089f`）、
**48107337682**（head `0ee9cea`）、**48109707181**（head `b6125a4`）、
**48112692002**（head `38f9fea`）均 **5/5 job success** —— ubuntu/windows
`vet + test`、Linux smoke、v2 hardening（pinned PQ deps + `go test -race ./...`
+ 两个 fuzz target + TLC 28450/3501/depth19）、6 平台 build + SHA256SUMS。
首轮原始日志与 job 表见 `docs/v2-evidence/ci/README.md` /
`ci-48103368438.log`。CI 门禁不再是 NO-GO 理由。

## 17. 2026-12-09 本地隔离 Headscale/DERP 全链路 E2E（Windows）

为补上“Windows 完整 Node 成功路径”，在**不触碰 139/102 生产环境**的前提下搭了
本地隔离控制面：

- Headscale **v0.29.8**（commit 5aeae67）在 WSL Ubuntu 用户态运行，SQLite
  `/home/takomi/hs-test/data/db.sqlite`，`server_url=http://127.0.0.1:18080`；
- DERP 使用 Headscale 获取的公共 `controlplane.tailscale.com` map（未搭本地
  derper）；WSL `tailscaled --tun=userspace-networking --socks5-server=127.0.0.1:1055`
  以 Tailscale **1.106.3** 加入，节点 `v2-wsl-client` = 100.64.0.1；
- Windows 标准用户 `tkmnopc\takomi`（`BUILTIN\Users`，无管理员组）运行
  `OutboundAll v2 node run`：portable Win32-OpenSSH 10.4（完整包、无 `-D`）
  的 `sshd` 监听 `127.0.0.1:19022`，tsnet 节点 `v2-win-node` = 100.64.0.2，
  tailnet bridge `:2222`（宿主无 2222 监听）；
- Controller 使用同一 Windows 主机上的 `OutboundAll v2 controller` +
  Win32-OpenSSH 10.4 `ssh.exe`；通过 WSL 用户态 tailscale 的 SOCKS5 + 本地
  TCP forwarder `127.0.0.1:19023` 到达 Node（测试 harness，非产品代码）。

结果（原始日志 `docs/v2-evidence/local-headscale-e2e/`）：

| 项 | 结果 |
|---|---|
| Node 启动 | `V2 NODE READY`；sshd 19022 仅 loopback；tailnet 2222 无宿主监听 |
| Controller pin | `PIN = OK`（host key public + SHA256 pin 写入 known_hosts） |
| `status --probe` | `PQ-KEX = PASS` / `PIN = OK` / `READY` |
| `exec` | `V2_FULL_CHAIN_OK`、`tkmnopc\takomi`、host `tkmnopc`，rc=0 |
| `shell` | cmd banner + `V2_PTY_FULL_CHAIN_OK`，rc=0（stdin 为管道，非真实终端） |
| SSH KEX | `ssh -vvv`：`kex: algorithm: mlkem768x25519-sha256`，host key `ssh-ed25519` |
| 双端 hybrid | 同一秒（06:48:47 / 06:49:01）WSL `Sending/Received handshake ... (hybrid)` + Windows `Received/Sending ... (hybrid)` |

限制：
- Controller 走的是 WSL userspace-tailscale + SOCKS5 的**本地测试 forwarder**，
  不是“Controller 机器系统 Tailscale 直连”的最终生产形态；这一条仍
  UNVERIFIED。
- DERP 是公共 Tailscale DERP，不是本地 derper；控制面 Headscale 是隔离的。
- 本轮没有重新采 Windows before/after 全量宿主快照（旧 bridge-only 快照另存）。

**影响**：Windows 上 `v2 node run` 的 sshd→tsnet→bridge 成功路径已从
“未跑通”变为 **PASS（本地隔离 E2E，测试 forwarder）**；这不再是 NO-GO 的
主要阻断。剩余阻断见 §12。

### 17.1 本机↔校机直连可行性实测（2026-12-09，非侵入）

在同一时间、不修改现有 SSH/隧道的前提下，用两个临时 UDP socket + 公共 STUN
做双向 NAT 打洞测试（脚本与原始日志见 `docs/v2-evidence/direct-probe-20261209/`）：

- 本机映射：`183.36.189.145:45362`
- 校机映射：`183.11.219.30:52343`
- 双向互发 `PROBE` 60 秒：**双方均 0 收包，success=false**。

结论：本机与校机当前网络之间的**纯 UDP 打洞不可用**（与对称 NAT/CGNAT 或 UDP
过滤一致）；Tailscale 直连不能用这条结果担保，实际更可能回落到 DERP。若要在
102 上部署中转，DERP 至少在用户自控的机器上；若要真正省中转，需要进一步改善
NAT（UPnP/公网端口/IPv6）或用专门的直连方案，不能假定 tailnet 一定 direct。
`school-guest` SSH 连接仅用于启动/读回该探测，测试后仍正常，未改动任何现有隧道。

## 2026-12-10 errata for historical status claims

The status claims in §§10/12/16 were accurate at the time written
(2026-12-05/08) but are now superseded. Kept as history; corrected here
rather than silently rewritten:

- `v2 node status`, `v2 node stop` and the hot revoke CLI
  (`v2 access revoke-device|revoke-user|revoke-node|uninstall`) **are
  implemented** (protected IPC with named-pipe/UDS peer checks). They were
  exercised in the real Windows E2E: `revoke-user` closed the active
  session, denied reconnects, wrote the audit line and persisted the
  revocation (`docs/V2_E2E_PHASE10_WINDOWS.md`).
- The Windows complete `v2 node run` path **has now been run end to end**
  on a standard user account with portable Win32-OpenSSH 10.4p1,
  Headscale+DERP, tsnet, bridge, SSH User CA, exec/PTY and revocation —
  see the same E2E document. The six defects that path exposed were fixed
  in commit `4463d54`.
- Two independent Node instances on one host with separate data dirs,
  ports, pipes, tailnet identities and grants were verified in
  `docs/V2_E2E_DUAL_NODE_SAME_HOST.md` (mutual authorization denial,
  stop and revoke isolation). Two *distinct Windows logons* remain
  UNVERIFIED.
- Headscale HTTP enrollment automation, hosted/signed one-line installer
  and persistent Control store remain NOT IMPLEMENTED; the Production
  NO-GO verdict in `docs/V2_FINAL_ACCEPTANCE.md` still stands.

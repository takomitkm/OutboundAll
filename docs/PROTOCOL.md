# PROTOCOL — OutboundAll 登记与运行协议（Phase 2 冻结稿 v1）

## 1. 登记协议（Node ⇄ Relay）

前置：Controller 已在 Relay 上执行 `OutboundAll relay enroll <node-name>`：

```
relay 侧生成 Enrollment Credential（ec_kp + AK 行 restrict,command="<helper> enroll",no-port-forwarding,no-pty）
registry.json 记录: { node: <name>, ports: {ssh, app}, state: "pending", credential_id, expires_at(+24h) }
产出: credential 私钥(b64) + 节点安装参数( relay 地址/端口、node 名、管理公钥 )
```

Node 侧（`OutboundAll node install --credential cred.json`）：

```
1. 本机生成 host key + tunnel key（ed25519，私钥不出机）
2. HTTP(或经 SSH gate) POST enroll:
   SSH: ssh -i ec_priv relay "enroll <pubkey-b64> [fp]"        # helper 校验凭证
3. Relay helper 校验: 凭证有效且未过期未使用 → 取该凭证预分配槽位
   → AK 原子写入受限行（节点公钥）→ registry state=pending→active, credential used_at=now
   → 返回 JSON: { node_name, ports{ssh,app}, manager_pubkey, openssh_fetch }
4. Node 写 controller 公钥进本机 authorized_keys；生成 sshd_config；起 sshd
5. 隧道上线后 register {uuid,macs,user}（经节点 key forced command）
```

幂等保证：重复 `node install`（同机）→ 本机已有 tunnel key → 提交同公钥 → helper 检索
registry 公钥指纹 → 命中既有节点 → 返回原槽位（不新分配端口/不重复 AK 行）。
同硬件重装 → fp 命中既有记录（同 register/reconcile 归并规则）→ 复用槽位。

## 2. 运行期协议

- 隧道：每通道独立 `ssh -N -R 127.0.0.1:<remote>:127.0.0.1:<local>`（参数由 Go 构造），
  语义同基线 §3.3（keepalive 15×3、超时 10s、ExitOnForwardFailure、重试梯、boot-wait）。
- 探活：Controller `controller status` → 对每个通道做 relay 回环 TCP 连接探测 + 节点 forced
  command `check`（JSON：`{ok, listener, service}`）。
- 身份上报（register）：`{"uuid":"...","macs":"...","user":"..."}` → helper 以调用者端口反查
  节点 → 只写自己记录。reconcile 定期经 Controller/relay SSH 进节点比对实时硬件事实。

## 3. Relay authorized_keys 文件

**更正（2026-11-14 实测定案）**：authorized_keys 文件**不支持 Include 指令**（Include 属于
sshd_config，不属于 authorized_keys）。因此 helper **直接维护系统的 `~/.ssh/authorized_keys`**：

- 结构化解析：OutboundAll 行（`OutboundAll-node-<name>` / `OutboundAll-credential-<id>` 标记）
  与外部行（人工 key、旧体系 `magpie-node-*` / `magpie-tunnel-node-*` 行）**逐字节保留**
- 原子写（tmp+rename）+ 时间戳备份（`~/.OutboundAll/backups/`）+ flock 串行化
- 解析失败 → 中止并保留原文件（绝不整文件清空）

行格式（OutboundAll 管理的行）：
```
restrict,command="<helper> tunnel --port <P>",port-forwarding,permitlisten="127.0.0.1:<P>",permitlisten="127.0.0.1:<P2>",permitopen="127.0.0.1:1" <type> <b64> OutboundAll-node-<name>
restrict,command="<helper> enroll --credential <id>",no-port-forwarding,no-pty,no-user-rc <type> <b64> OutboundAll-credential-<id>
```
凭证/端口标识烘焙进调用者自己的 AK 行（`--credential <id>` / `--port <P>`）——
该行由 relay 自己写入，客户端无法冒认他人槽位。
非 OutboundAll 行原样保留；解析器输出 `{kind, ports[], key_fp, comment, raw}`。

## 4. 端口分配器

- 池：`[13440, 13600)`，步进 2，`(app=偶, ssh=奇)`；与旧实现兼容（迁移节点原样保留原端口）。
- 分配：registry 内所有 active/pending 节点的端口集合 ∪ `ss -ltn` 当前监听 → 池内首个空闲对；
  全程持 `ak.lock`；分配结果先写 registry（pending）再写 AK。
- 回收：`revoke` 后端口立即从 registry 移除（AK 行删除即失效；监听释放延迟由分配探测兜底）。

## 5. Controller ⇄ Node

- 一切经 relay 回环口：`ssh -p <relay-port> -J <relay-jump>` 或（现网形态）本机
  `ProxyCommand`/`-J` 别名。`machines.json` anchors 记录 local_port（经 `-L` 预建）或直接
  `ProxyJump` 链；两者都兼容，探测顺序取第一个活锚。
- 命令执行约束（规格 §4.3）：本地 exec.Command 参数数组；远端命令串仅作为 ssh 尾参；
  脚本体走 stdin（`ssh node "bash -s" < script` 形态由 Go `cmd.StdinPipe` 实现），
  杜绝多层引号拼接；退出码/stdout/stderr 分别保留；连接失败与远端失败分报（ssh rc=255 且
  stderr 含连接类错误 → 连接失败）。

## 6. 兼容协议（迁移期并存）

旧实现协议（PS 安装器、bootstrap HTTP /i、gate enroll 文本参数）在迁移窗口内保持可服务：
- helper 同时接受旧 `register {json}` 与新协议（同一入口）
- `migrate --from-legacy` 读取基线 §6 全部旧格式，生成新 config/identity，**不重分配**端口与身份
- 双版本并行验证步骤见规格 §10

---

## v2 协议定位（不发明新协议）

v1 的 reverse-SSH（`ssh -N -R` + relay 回环端口）在 `main` 分支保留为 legacy。

v2 不定义 OutboundAll 自己的加密/握手/SSH 线协议：
- 网络层：上游 Tailscale WireGuard（v1.106+ 可协商 X25519+ML-KEM-768 混合握手）
  + DERP 中继；控制面 Headscale v0.29.8+。
- Shell 层：标准 OpenSSH 协议（现有 rootless sshd + 系统 `ssh.exe`/`ssh`），
  PQ-only KEX 策略（`mlkem768x25519-sha256` / `sntrup761x25519-sha512`）。
- OutboundAll 新增的只有 **L4 字节桥**（transparent TCP copy），它在授权后
  把 tailnet TCP 连接转发到 `127.0.0.1:<sshd-port>`；它不解析、不改写 SSH 包。

详见 `docs/ARCHITECTURE.md` §7 与 `docs/01-V2-ARCHITECTURE.md`。

## v2 传输层与路径控制协议（Tier 1 + Tier 3；Tier 2 已退役）

两条可用路径（详见 `docs/01-V2-ARCHITECTURE.md` §1、§4.5）：

| 层 | 数据面 | 是否过 delay 机 | PQ 来源 |
|---|---|---|---|
| Tier 1 | Tailscale/tsnet 直连或 DERP | 否 | WireGuard 混合握手（双端 v1.106+） |
| Tier 2 | （退役的数字空档） | — | v2 不创建 `ssh -N -R` 反向回环 |
| Tier 3 | delay 机应用转发 | 过（终止并重新封装，是中间人） | 每段被终止的 SSH 腿各自的 KEX |

### 路径控制（新增，非加密协议）

路径控制只传**元数据**，不传 Shell 数据：

1. Node 探测各层，产出每层的 `{reachability, pq 判定+证据, latency}`。
2. Node 用自己的 ed25519 报告密钥签署 `PathReport`（含 `node_id`、单调
   `seq`、`issued_at`/`expires_at`、逐层状态），经一条**独立的** PQ-only SSH
   控制通道送到 delay 机。
3. delay 机验签、验新鲜度、防重放，用自由切换仲裁器选出当前层，签发
   `PathDecision`（含 `selected_tier`、该层 PQ 判定与证据引用、`report_seq`、
   `decision_id`、`expires_at`），回传 Node。
4. Node 验签后应用决策：**没有有效决策就不放行任何新会话**（`NO_TRANSPORT`）。

判定与切换语义（对齐 Tailscale `magicsock`）：

- `pq_assertion` 只能是 `pass` / `fail` / `unverified`；`pass` 必须带证据
  （SSH 的 `kex: algorithm:` 行、WireGuard 混合握手日志/指标引用），
  绝不用「connected」这类自由文本。
- 只有 `pq=pass` 且可达的层才可能被选中；classical-only 永不入选。
- 失败立即回退（failover）；恢复需要连续胜出（默认 3 次）才切回，
  并有延迟滞后门限（避免抖动）。仲裁器在 delay 机侧按 node 维护。

实现位置：`internal/transport/v2`（类型/报告/决策/仲裁/Runner）、
`internal/transport/v2/control`（SSH 控制通道与 delay 端 handler）、
`internal/bridge/v2`（`PathAdmitter` 门禁）、`internal/node/v2`（运行时装配）。

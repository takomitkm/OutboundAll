# CONFIG_SCHEMA — OutboundAll 配置模式（Phase 2 冻结稿 v1）

> **Current status (2026-12-10):** the schema below is the canonical v2 shape
> used by `v2 node run/install`. Additions since the freeze: `transport.*`
> (path reporting), `ca/` files under the data dir for SSH User CA, and the
> v3 authorization document `authorize-v3.json`. A complete, tested example
> lives in the Windows E2E doc ([V2_E2E_PHASE10_WINDOWS.md](V2_E2E_PHASE10_WINDOWS.md)).


全部 JSON、UTF-8、无 BOM；`config_version` 整数递增，`internal/config` 负责迁移。

## 1. Node — `<data>/config.json`

```json
{
  "config_version": 1,
  "node": {
    "name": "hp66",
    "relay": { "address": "10.101.54.192", "port": 18322, "user": "user" },
    "sshd": {
      "listen": "127.0.0.1:19022",
      "openssh_dir": "%LOCALAPPDATA%/OutboundAll/openssh",
      "host_key": "keys/host_ed25519",
      "authorized_keys": "keys/authorized_keys",
      "log": "logs/sshd.log",
      "pid_file": "state/sshd.pid"
    },
    "channels": [
      { "name": "ssh", "local": "127.0.0.1:19022", "remote": "127.0.0.1:13441", "enabled": true },
      { "name": "application", "local": "127.0.0.1:3425", "remote": "127.0.0.1:13440", "enabled": false }
    ],
    "mode": "persistent",
    "register": { "enabled": true, "interval_minutes": 30 }
  },
  "supervisor": {
    "boot_wait_max_seconds": 600,
    "retry": { "base_seconds": 5, "max_seconds": 60, "fails_to_hourly": 10, "hourly_seconds": 3600 },
    "keepalive": { "interval_seconds": 15, "count_max": 3 },
    "connect_timeout_seconds": 10
  }
}
```

不变式（config 加载器强制，违者拒载）：
- `channels[].local/remote` 必须以 `127.0.0.1:` 开头（规格 §2.3/§3.5）
- `channels` 至少含 `ssh`；`name` 唯一
- `mode ∈ {persistent, temporary}`
- `retry.fails_to_hourly ≥ 1`、`max_seconds ≤ hourly_seconds`

## 2. Node — `<data>/identity.json`（register/reconcile 产物，节点可写）

```json
{
  "uuid": "4C4C4544-0042-...",
  "macs": ["AA-BB-CC-DD-EE-FF"],
  "hostname": "HP66",
  "user": "Administrator",
  "fingerprint": "a1b2c3d4e5f60718",
  "updated_at": "2026-11-14T09:00:00Z"
}
```

## 3. Controller — `<cfg>/machines.json`（沿用旧概念，结构化升级）

```json
{
  "config_version": 1,
  "machines": {
    "school": {
      "display": "校机 Win11-HV1",
      "shell": "cmd",
      "note": "无 UAC；D 盘 1.8TB",
      "anchors": [
        { "alias": "school-guest",      "kind": "ssh_alias",  "local_port": null },
        { "alias": "school-guest-pc2",  "kind": "ssh_alias",  "local_port": 13401 },
        { "kind": "OutboundAll",           "node": "school",     "via_relay": "10.101.54.192:18322", "local_port": null }
      ]
    }
  },
  "defaults": { "connect_timeout_seconds": 10 }
}
```

`kind=ssh_alias` → 直接用 `~/.ssh/config` 别名（不迁移用户 SSH 配置）；
`kind=OutboundAll` → OutboundAll 自己的经 relay 路径。failover 按 anchors 顺序。

## 4. Relay — `<relay>/registry.json`

```json
{
  "config_version": 1,
  "port_pool": { "base": 13440, "top": 13600 },
  "helper_path": "/home/user/.OutboundAll/bin/OutboundAll",
  "nodes": {
    "hp66": {
      "state": "active",
      "ports": { "ssh": 13441, "app": 13440 },
      "tunnel_pubkey_fp": "SHA256:xxxx",
      "credential_id": "cred-7f3a",
      "hardware": { "uuid": "...", "macs": ["..."], "user": "Administrator", "hostname": "HP66" },
      "registered_at": "2026-11-13T12:00:00Z",
      "last_check": "2026-11-14T09:30:00Z"
    }
  },
  "credentials": {
    "cred-7f3a": { "node": "hp66", "pubkey_fp": "SHA256:yyyy", "expires_at": "2026-11-13T15:00:00Z", "used_at": null }
  }
}
```

`authorized_keys` 不在 registry 内（真实文件，规程见 SECURITY_MODEL §3）。

## 5. Credential 文件（Node 侧消费格式，Controller/Relay 产出）

```json
{
  "credential_version": 1,
  "relay": { "address": "10.101.54.192", "port": 18322, "user": "user" },
  "node_name": "hp66",
  "private_key_openssh_b64": "...",
  "manager_pubkey": "ssh-ed25519 AAAA... controller",
  "expires_at": "2026-11-13T15:00:00Z"
}
```

## 6. 迁移映射（`migrate --from-legacy` 输入→输出）

| 旧 | 新 |
|---|---|
| relay `machines.json`（fp/uuid/macs/user/…） | relay `registry.json[nodes].hardware` |
| relay `bootstrap-names.json` | 仅作 IP→fp 桥接提示，不迁移 |
| relay authorized_keys 双标记行 | 解析后并入 `registry.json` + 重写为 `~/.OutboundAll/authorized_keys`（原文件备份不动） |
| node `D:\zc\sshd\{host key, node_key, sshd_config}` | `keys/`（host key 原样保留——**变更会触发 relay known_hosts 告警**，迁移器显式处理）、node_key → `keys/tunnel.key` |
| node Startup lnk + HKCU Run | 卸载旧入口 → 注册 `OutboundAlld node run` 新入口 |
| node tunnel-*.err | 不迁移（日志非身份） |
| controller dial.py MACHINES | `machines.json`（ssh_alias anchors 原样引用） |

---

## 7. v2 配置（`config_version=2`，与 v1 互不解释）

v2 是独立 schema，实现在 `internal/config/v2`，不复用/不重解释 v1 字段。
v1 的 `config_version=1`（reverse SSH）保持不变；v2 分支与 v1 代码路径隔离。

### 7.1 Node 配置（`config.json`，v2 扁平 JSON）

```json
{
  "config_version": 2,
  "mode": "persistent",
  "tailnet": {
    "control_url": "https://headscale.example.invalid",
    "state_dir": "C:\Users\<user>\AppData\Local\OutboundAll\v2\tsnet-state",
    "listen_address": ":2222",
    "hostname": "outboundall-node",
    "tags": ["tag:outboundall-node"]
  },
  "sshd": {
    "listen": "127.0.0.1:19022",
    "openssh_dir": "openssh",
    "host_key": "keys/host_ed25519",
    "authorized_keys": "keys/authorized_keys",
    "log": "logs/sshd.log",
    "pid_file": "state/sshd.pid"
  },
  "bridge": {
    "max_connections": 16,
    "whois_timeout_ms": 3000,
    "require_authorized_peer": true,
    "per_peer_limit": 4,
    "idle_timeout_ms": 300000
  },
  "security": {
    "require_tailnet_client_version": "1.106.0",
    "require_pq_wireguard_handshake": true,
    "require_pq_ssh_kex": true,
    "allowed_ssh_kex": ["mlkem768x25519-sha256", "sntrup761x25519-sha512"]
  },
  "transport": {
    "delay_addr": "relay@delay.example.invalid:2222",
    "delay_identity": "<delay machine ed25519 public key reference>",
    "node_identity": "node-1",
    "report_ttl_seconds": 30,
    "decision_ttl_seconds": 30,
    "probe_interval_seconds": 5,
    "require_path_decision": true
  },
  "peers": [{ "stable_id": "42", "node_key": "nodekey:...", "hostname": "admin", "enabled": true }]
}
```

> 策略变更（allowlist/撤销/上限）在**重启 Node** 后生效；本版本没有热加载
> watcher，因此 `close_on_policy_change` 字段已删除（它此前从未实现，保留会
> 误导为热生效）。

### 7.1.1 传输路径配置（`transport`，v2）

`transport` 描述 Tier 1 / Tier 3 两条路径的运行参数与 delay 机角色；Tier 2 是已退役的 SSH 回环数字空档。**delay 机是角色不是固定
主机**：当前部署可以是 Linux `102`，换机器只改配置与凭据，不改代码。

| 字段 | 含义 | 校验 |
|---|---|---|
| `delay_addr` | delay 机控制通道地址 `user@host[:port]` | 非空 |
| `delay_identity` | delay 机身份（签名公钥引用） | 非空 |
| `node_identity` | 本节点在路径报告里的规范身份 | 非空 |
| `report_ttl_seconds` | 路径报告有效期 | 1..300 |
| `decision_ttl_seconds` | 路径决策有效期 | 1..300 |
| `probe_interval_seconds` | 探测周期 | 1..300，且必须短于上面两个 TTL |
| `require_path_decision` | 是否强制要求有效决策才放行 | `mode=persistent` 下必须为 true |

不满足上述规则时 `Validate()` 直接失败（fail-closed），不会带着半合法的
配置启动。

`transport.delay_identity` 是 delay 机的 **ed25519 公钥**（standard-base64），
由 `OutboundAll v2 delay init` 生成；Node 侧报告签名私钥
`OUTBOUNDALL_PATH_REPORT_KEY`、SSH 身份私钥与 known_hosts **只在环境变量中
提供**，绝不写进本 JSON。Node 连接 delay 的 SSH 客户端路径由
`OUTBOUNDALL_PQ_SSH` 指定，构建 Runner 时会实测 `ssh -Q kex` 是否包含 PQ
算法；不含则直接失败（不信任 PATH 里的 `ssh.exe`）。

### 7.2.1 应用注册表（`registry.json`，v2）

```json
{
  "config_version": 2,
  "min_peer_capability_version": 152,
  "peers": { "<stable-id>": { "peer_stable_id": "...", "status": "active" } }
}
```

`min_peer_capability_version` 默认 **152**（Tailscale CapabilityVersion，
"Client supports hybrid post-quantum handshakes"，对应 v1.106+）。低于该
值的 peer 即使出现在 allowlist 也会被 `AuthorizePeer` 拒绝
（`ErrPeerCapTooOld`）——这是 A12 降级负测的实现层保障。旧文件缺字段时
`Load` 自动补 152，fail-closed。

### 7.2 强校验规则

- `config_version` 必须等于 2；拒绝 v1/未来版本。
- `sshd.listen` 必须是字面量 `127.0.0.1:<port>`；wildcard/LAN/public 一律拒绝。
- `tailnet.listen_address` 只能是 `:<port>`；禁止宿主地址（它是 tsnet tailnet 监听器）。
- `tailnet.peer_relay_port` 默认 `0`（禁用）；非 0 时启用 Tailscale 原生 Peer Relay
  服务端，绑定宿主 UDP 端口（唯一允许的宿主监听，SSH 仍仅 127.0.0.1）。
  `tailnet.peer_relay_static_endpoints` 必须是合法 `ip:port`，仅作额外广播候选，不改变绑定。两者都经 CLI
  `--peer-relay-port` / `--peer-relay-static-endpoint` 与 `v2 node configure` 写入。
- `security.require_pq_wireguard_handshake` 与 `require_pq_ssh_kex` 在
  `mode=persistent` 下默认强制为 true；关闭需显式 `allow_insecure:true`。
- `allowed_ssh_kex` 只允许 PQ 混合算法（mlkem768x25519-sha256、
  sntrup761x25519-sha512）；classical-only 算法拒绝。
- `transport.require_path_decision` 在 `mode=persistent` 下必须为 true；
  `transport` 的 TTL 与探测周期范围见 §7.1.1。
- schema 中**不含** PreAuthKey / 私钥字段；短寿命凭据只经内存传递。
- 原子写 + `platform.HardenFile`（0600 / NTFS ACL）。

### 7.3 迁移

`config_version=1` → `v2` 是**新建**配置（原子写 + 备份），不重解释 v1 字段，
不复制 v1 relay 密钥。v1 的 machines.json/credential 文件保持原样。

# OutboundAll v2 enrollment closure (manual PreAuthKey flow)

> **Current status (2026-12-10):** the manual PreAuthKey flow below still works,
> and the automated path is now implemented in Go: `v2 admin invite create`
> persists a one-time invite, `v2 control serve` exposes `/enroll`, and the
> installer exchanges the invite for a short-lived key via `--enroll`
> (see [V2_CONTROL_API.md](V2_CONTROL_API.md)). `v2 node status` and the
> `v2 access revoke-*` commands are implemented and were exercised in the
> real Windows E2E.


Status: **manual, explicit, no Headscale API automation**. This document closes
the loop between a Headscale enrollment key, the Node's tsnet state, the
Controller's anchor, the SSH host-key pin, and the application allowlist.

> **Correction (2026-12-10):** `v2 node status`, `v2 node stop` and the
> protected IPC live revoke commands (`v2 access revoke-device/revoke-user/
> revoke-node/uninstall`) are now implemented and were exercised in the real
> Windows E2E (`docs/V2_E2E_PHASE10_WINDOWS.md`). Headscale API automation and
> automatic enrollment from Control API remain NOT IMPLEMENTED; this
> document's manual PreAuthKey path is therefore still the supported
> enrollment route. Nothing below was rewritten — the original scope note
> is retained as a historical record.

> Scope note (2026-12-05): `OutboundAll v2 node run` starts the Stage E runtime
> (sshd → tsnet → bridge). Headscale API automation, a `v2 node status` command,
> and a hot `v2 node revoke` CLI are **NOT IMPLEMENTED** (historical note — superseded by the 2026-12-10 correction above); the manual steps below
> are the supported closure. Anything not executed end-to-end on a given host
> must be reported as BLOCKED/UNVERIFIED in the hardening report.

## 0. Prerequisites

- Headscale **v0.29.8+** with a user and a pre-created policy/tag for the node.
- Node host: standard user, no UAC; OpenSSH server package (Win32-OpenSSH 10.4
  pin on Windows) or system `sshd` on Linux. `sshd -T` must list PQ-only KEX.
- Controller host: PQ-capable OpenSSH client (`ssh -Q kex` contains
  `mlkem768x25519-sha256` or `sntrup761x25519-sha512`).
- The Node data directory must be private to the node user; never commit or
  copy tsnet state or private keys.

## 1. Create a short-lived Headscale PreAuthKey

Run on the Headscale host (exact flags vary slightly by release; confirm with
`headscale preauthkeys create --help`):

```bash
headscale users list
headscale preauthkeys create --user <user> --reusable=false --ephemeral=false --expiration 1h
```

The key is a one-shot secret. Deliver it over a protected channel; it must not
appear in shell history, process listings, config files, or logs. The Node
runtime reads it only from the environment variable named by
`node.tailnet.auth_key_env` (default `OUTBOUNDALL_TAILNET_AUTHKEY`).

## 2. Prepare the Node identity and host key

Linux/macOS:

```bash
DATA="$HOME/.OutboundAll"
install -d -m 700 "$DATA/keys" "$DATA/state" "$DATA/logs"
ssh-keygen -t ed25519 -N '' -f "$DATA/keys/host_ed25519"
```

Windows (PowerShell, standard user):

```powershell
$Data = Join-Path $env:LOCALAPPDATA 'OutboundAll'
New-Item -ItemType Directory -Force "$Data\keys","$Data\state","$Data\logs" | Out-Null
& 'C:\Windows\System32\OpenSSH\ssh-keygen.exe' -t ed25519 -N '""' -f "$Data\keys\host_ed25519"
```

Record the host public key and fingerprint:

```bash
ssh-keygen -lf "$DATA/keys/host_ed25519.pub"
# -> 256 SHA256:... comment (ED25519)
```

## 3. Write the canonical v2 config

Create a `config_version=2` JSON file (see `docs/CONFIG_SCHEMA.md`). Minimum
shape:

```json
{
  "config_version": 2,
  "data_dir": "<node data dir>",
  "node": {
    "name": "node-a",
    "mode": "persistent",
    "tailnet": {
      "control_url": "https://<headscale-host>",
      "state_dir": "<node data dir>/v2/tsnet-state",
      "listen_addr": ":2222",
      "hostname": "node-a",
      "auth_key_env": "OUTBOUNDALL_TAILNET_AUTHKEY",
      "enroll_tags": ["tag:outboundall-node"],
      "require_ready": true
    },
    "sshd": {
      "listen": "127.0.0.1:19022",
      "openssh_dir": "<OpenSSH install dir>",
      "host_key": "<node data dir>/keys/host_ed25519",
      "authorized_keys": "<node data dir>/keys/authorized_keys",
      "log": "<node data dir>/logs/sshd.log",
      "pid_file": "<node data dir>/state/sshd.pid",
      "allowed_kex": ["mlkem768x25519-sha256", "sntrup761x25519-sha512"]
    },
    "bridge": {
      "max_connections": 16,
      "whois_timeout_seconds": 3,
      "require_authorized_peer": true,
      "max_idle_seconds": 300,
      "per_peer_limit": 4
    },
    "security": {
      "require_tailnet_client_version": "1.106.0",
      "require_pq_wireguard_handshake": true,
      "require_pq_ssh_kex": true,
      "allowed_ssh_kex": ["mlkem768x25519-sha256", "sntrup761x25519-sha512"]
    }
  }
}
```

`sshd.listen` must be literal `127.0.0.1:<port>`; the tailnet listener is
`:2222` (inside tsnet, not an OS listener); production mode requires both PQ
gates true.

## 4. Start the Node

Load the PreAuthKey into the environment without putting it on the command line.

Linux/macOS:

```bash
read -rs OUTBOUNDALL_TAILNET_AUTHKEY
export OUTBOUNDALL_TAILNET_AUTHKEY
OutboundAll v2 node run --config "$DATA/config-v2.json" --registry "$DATA/registry-v2.json" --sshd /usr/sbin/sshd
```

Windows PowerShell (pwsh):

```powershell
$env:OUTBOUNDALL_TAILNET_AUTHKEY = Read-Host -AsSecureString | ConvertFrom-SecureString -AsPlainText
OutboundAll v2 node run --config "$Data\config-v2.json" --registry "$Data\registry-v2.json" --sshd 'C:\Program Files\OpenSSH\sshd.exe'
```

The runtime performs, in order: state dirs → `sshd -t` + `sshd -T` PQ check →
sshd child → loopback readiness probe → tsnet start → bridge listener. Any
failure rolls back already-started resources and exits non-zero.
After a successful enrollment, unset/clear the environment variable and discard
the PreAuthKey.

## 5. Application registry (allowlist) entry

`registry-v2.json` is the application allowlist (separate from Headscale's node
registry). Example:

```json
{
  "config_version": 2,
  "min_peer_capability_version": 152,
  "nodes": {
    "node-a": {
      "node_id": "node-a",
      "peer_stable_id": "<tailnet stable node id>",
      "peer_node_key": "nodekey:<node public key>",
      "host_key_fingerprint": "SHA256:<node host key fingerprint>",
      "manager_key_id": "<controller key id>",
      "tags": ["tag:outboundall-node"],
      "min_tailscale_version": "1.106.0",
      "status": "active"
    }
  },
  "peers": {
    "<tailnet stable node id>": {
      "node_id": "node-a",
      "peer_stable_id": "<tailnet stable node id>",
      "peer_node_key": "nodekey:<node public key>",
      "min_tailscale_version": "1.106.0",
      "status": "active"
    }
  }
}
```

- `peer_stable_id` must match the stable ID returned by WhoIs (Tailscale stable
  node ID, with the numeric node ID as fallback). Do not use a hostname.
- `peer_node_key` is mandatory for peers; it pins the node public key.
- `min_peer_capability_version` cannot be lowered below 152 (loader refuses).

## 6. Controller side: key, anchor, and host-key pin

1. Provision a Controller SSH key (or reuse an existing one) and put its public
   key line in the Node's `<data>/keys/authorized_keys`:

   ```bash
   ssh-keygen -t ed25519 -N '' -f "$CTRL/keys/controller_v2"
   cat "$CTRL/keys/controller_v2.pub" >> "<node data>/keys/authorized_keys"
   ```

2. Pin the Node's SSH host key in the dedicated Controller file
   `known_hosts-v2` using the Node ID as the alias. The anchor must carry the
   host **public key** (not just its fingerprint) so the pin can be built:

   ```bash
   OutboundAll v2 controller pin \
     --pubkey-file "<node data>/keys/host_ed25519.pub" node-a
   ```

   `pin` recomputes the SHA-256 fingerprint, compares it with the anchor's
   `host_key_fingerprint`, and writes/verifies the `known_hosts-v2` line
   (`node_id keytype base64`). A mismatch fails closed. The `status` command
   re-verifies the line; there is no `accept-new` path.

3. Create `machines-v2.json`:

   ```json
   {
     "config_version": 2,
     "machines": {
       "node-a": {
         "display": "node-a",
         "anchors": [
           {
             "node_id": "node-a",
             "tailnet_target": "node-a",
             "tailnet_port": 2222,
             "os_user": "<node OS user>",
             "identity_file": "<controller data dir>/keys/controller_v2",
             "host_key_public": "ssh-ed25519 AAAA...",
             "host_key_fingerprint": "SHA256:<node host key fingerprint>",
             "expected_peer_stable_id": "<tailnet stable node id>",
             "min_tailscale_version": "1.106.0",
             "min_openssh_version": "9.6",
             "allowed_kex": ["mlkem768x25519-sha256", "sntrup761x25519-sha512"]
           }
         ]
       }
     }
   }
   ```

   `expected_peer_stable_id` is **advisory** in this CLI: the Controller verifies
   the SSH host key pin; the Node-side bridge verifies the tailnet peer StableID
   via WhoIs before authorizing. The Controller does not query a tailnet API, so
   presence of this field is not peer-identity verification.

## 7. Verify the closure

```bash
OutboundAll v2 controller status
OutboundAll v2 controller status --probe        # active connection check
OutboundAll v2 controller exec node-a -- 'echo V2_ENROLL_OK && whoami'
OutboundAll v2 controller shell node-a
```

Expected: `PQ-KEX = PASS`, `PIN = OK`, probe `READY`. If `--ssh` is needed on
Windows because the system ssh is 9.5:

```powershell
OutboundAll v2 controller status --ssh 'C:\Users\<user>\AppData\Local\Programs\Git\usr\bin\ssh.exe' --probe
```

## 8. Revocation

Application-level revocation is two separate operations:

1. Mark the peer revoked in `registry-v2.json` (status `revoked`) or call
   `enrollv2.Registry.RevokeAndSave(path, peerStableID)`.
2. Close active bridge sessions with `bridge.RevokePeer(peerStableID)` /
   `RevokeAll()` (the running Node must expose this; a hot `v2 node revoke`
   command is **NOT IMPLEMENTED** as of 2026-12-05).

A Headscale device expiry/removal is a separate control-plane operation and does
not instantly destroy established TCP streams; do not treat it as the
application revoke.

## Secret-handling checklist

- PreAuthKey only via the configured environment variable; never in argv.
- Private keys and tsnet state never leave the host or enter git.
- `host_key_fingerprint` and `known_hosts-v2` are public values; keep them
  consistent.
- Logs may contain peer IDs, never tokens or key material.

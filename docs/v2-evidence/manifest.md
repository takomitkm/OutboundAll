# OutboundAll v2 evidence manifest

Updated: 2026-12-05 (Stage G). This manifest indexes the v2 acceptance
evidence, states exactly what each file proves, and marks what it does **not**
prove. Evidence was produced on 2026-12-04 by the v2 acceptance run (commits
before the 2026-12-05 hardening series unless stated otherwise); no file in
this directory is fabricated or hand-written as a substitute for a real log.

## Layout

```
docs/v2-evidence/
  manifest.md              this index
  environment/             exact versions, toolchains, package hashes
  tailnet/                 WireGuard hybrid handshake evidence (both endpoints)
  ssh/                     SSH PQ KEX / effective-config evidence
  bridge/                  bridge session revoke/shutdown evidence
  downgrade/               pre-v1.106 peer downgrade negative test
  windows/                 Windows no-UAC / host-state snapshots
  tests/                   race/fuzz logs from the 102 Linux host
  (root *.log/*.txt)       original flat paths kept for compatibility
```

Category directories contain byte-identical copies; SHA-256 values below let a
reviewer confirm that. Root originals are retained so older reports' links keep
working.

## Evidence index

| ID | File | Proves | Grade |
|---|---|---|---|
| E-ENV-01 | `environment/versions.md` | exact host/toolchain/package versions and the Windows sshd limitation | reference |
| E-TN-01 | `tailnet/v2node-server.log` | Node side: `Received handshake initiation (hybrid)` + `Sending handshake response (hybrid)` at 2026-12-04 16:33:07 | PASS (logged evidence) |
| E-TN-02 | `tailnet/forwarder-client.log` | Peer side: `Sending handshake initiation (hybrid)` + `Received handshake response (hybrid)` at the same second | PASS (logged evidence) |
| E-SSH-01 | `ssh/ssh-pq-kex-handshake.log` | Actual SSH session negotiated `kex: algorithm: mlkem768x25519-sha256` (`debug1`) | PASS |
| E-SSH-02 | `ssh/sshd-effective-kex.txt` | `sshd -T` effective KEX is only `mlkem768x25519-sha256,sntrup761x25519-sha512` | PASS |
| E-SSH-03 | `ssh/ssh-G-default.txt`, `ssh/ssh-G-pq-config.txt` | default client config vs explicit PQ-only config (`ssh -G`) | PASS |
| E-SSH-04 | `ssh/ssh-pq-kex-exec.log` | exec over PQ-only SSH (manual acceptance sshd config) | PASS (legacy config) |
| E-SSH-05 | `ssh/ssh-pty.log` | PTY allocation over PQ-only SSH | PASS (legacy config) |
| E-SSH-06 | `ssh/ssh-deny-callback.log` | unauthorized / denied path at SSH layer | PASS (scope: manual config) |
| E-BR-01 | `bridge/ssh-revoke.log` | active session revocation closes the connection | PASS (single run) |
| E-BR-02 | `bridge/ssh-shutdown.log`, `bridge/v2node-revoke.log` | shutdown/revoke behavior on the node side | PASS (single run) |
| E-DN-01 | `downgrade/NOTE.md`, `downgrade/oldpeer-v1.104.7.log`, `downgrade/v2node-during-oldpeer.log` | pre-v1.106 peer cannot reach the Shell (TCP-layer timeout + CapVer gate unit test) | PASS (unit + observed timeout) |
| E-WIN-01 | `windows/before.integrity.txt`, `windows/after.integrity.txt`, `windows/snapshot-diff.txt`, `windows/v2node.log` | Windows standard-user run: TokenElevation=0 and before/after host-state diff empty | PASS (bridge-only node; no real sshd on Windows) |
| E-TEST-01 | `tests/v2-race.log` | `go test -race` on 102 (5 packages) | PASS (2026-12-04) |
| E-TEST-02 | `tests/v2-fuzz1.log`, `tests/v2-fuzz2.log` | bounded fuzz smoke, 250k+ executions | PASS (2026-12-04) |
| E-TEST-03 | `tests/v2-race-20261205.log` | `go test -race ./...` on WSL Ubuntu (Go 1.27.4) after Stage A–F; 19 packages ok, exit 0 | PASS (2026-12-05, current code) |
| E-TEST-04 | `tests/v2-controller-e2e-20261205.log` | `TestControllerExecEndToEnd`: real product `GenerateSSHDConfig` (`PermitRootLogin no`), non-root user, exec + PTY shell through strict PQ argv | PASS (2026-12-05, WSL) |
| E-WIN-02 | `tests/v2-controller-e2e-windows-20261205.log` | **Same E2E on Windows**: real Win32-OpenSSH 10.4 portable package (complete copy, standard user, no `-D`), exec + PTY shell through strict PQ argv | **PASS (2026-12-05, Windows real sshd)** |
| E-TEST-05 | `tests/bridge-revoke-latency-20261207.log` | Revoke closes sessions and `ActiveCount==0`; 30-session latency p50<1ms / p95≈0.54ms / max≈0.68ms (app-layer) | PASS (2026-12-07) |
| E-TEST-06 | `tests/v2-race-20261207.log` | `go test -race ./...` on WSL after revoke/process-tree/pin changes; no FAIL | PASS (2026-12-07) |
| E-TEST-07 | `tests/go-test-20261207.log`, `tests/go-vet-20261207.log` | Windows full `go test ./...` and `go vet ./...` after H2 fixes | PASS (2026-12-07) |
| E-SSH-07 | `tests/ssh-known-host-pin-20261207.log` | known_hosts pin write/verify + mismatch rejection (`HostKeyPublic`) | PASS (2026-12-07) |
| E-TEST-08 | `tests/v2-controller-e2e-windows-20261207.log` | Windows real sshd exec+PTY after H2 fixes | PASS (2026-12-07) |
| E-TEST-09 | `tests/v2-race-targeted-20261207.log` | WSL race on bridge/controller/cli/node after H2; 4 packages ok | PASS (2026-12-07) |
| E-TEST-10 | `tests/v2-fuzz-20261207.log` | two bridge fuzz targets, 10s each, PASS | PASS (2026-12-07) |
| E-CI-01 | `ci/README.md`, `ci/ci-48103368438.log` | GitHub Actions run 48103368438 (head 5b5089f): 5/5 jobs success — ubuntu/windows vet+test, smoke, v2 race+fuzz+TLC, 6-target build | PASS (2026-12-08, hosted runner) |
| E-TEST-11 | `tests/node-lifecycle-20261209.log` | real sshd start→ready→Stop→port closed (`TestStartStopReapsSSHD`) + rollback reached tailnet step | PASS (2026-12-09) |
| E-TEST-12 | `tests/govulncheck-20261209.log` | `govulncheck ./...` on the v2 module: `No vulnerabilities found` | PASS (2026-12-09) |
| E-LOCAL-01 | `local-headscale-e2e/` | Local isolated Headscale v0.29.8 + WSL tailscale 1.106.3 + Windows standard-user `v2 node run` full sshd→tsnet→bridge→Controller chain: pin/status/exec/shell, dual-end hybrid, `ssh -vvv` mlkem KEX | **PASS (2026-12-09, harness forwarder; see README limitations)** |
| E-DIRECT-01 | `direct-probe-20261209/` | Non-invasive UDP/STUN direct probe local ↔ school: both mapped endpoints discovered, 0 packets received both directions in 60s → raw direct path failed; existing SSH unaffected | **FAIL (direct not available)** |
| E-FORMAL-01 | `../formal/OutboundAllV2.tla`, `../formal/OutboundAllV2.cfg` | Stage A-aligned admission/revoke model incl. pending + LocalDial transition | PASS (model) |
| E-FORMAL-02 | `../formal/TLC-OutboundAllV2.log` | TLC 2.16: 28450 states generated / 3501 distinct / depth 19 / exit 0 | PASS (model) |

1f430e4dccc84bda2c0054fba38385601cd121af112c5e929c5af06f3930e3ee  direct-probe-20261209/README.md
660aa13237079b0ddb103054c6e7214d9f87fb201ef60ddcf5720a227b6426eb  direct-probe-20261209/local_probe.log
80c44825dbac9a1158d963541e8c87aa445f9ad225b1c1686020392450ec1d2c  direct-probe-20261209/run_stun_pair.sh
39f91e18787fabc9340ed6bc666bfa3fce91e1e75da74de773530b4e6c0a2991  direct-probe-20261209/school_probe.log
f77de18c8e45625733b35e6a3220e9691d8308b629a0758303e12f9d1dcac408  direct-probe-20261209/stun_probe.py

## Exact excerpts (line numbers refer to copies)

### Dual-end WireGuard hybrid (E-TN-01/02)

`tailnet/v2node-server.log:173-174`:

```text
2026/12/04 16:33:07 wg: [v2] [Ve0S6] - Received handshake initiation (hybrid)
2026/12/04 16:33:07 wg: [v2] [Ve0S6] - Sending handshake response (hybrid)
```

`tailnet/forwarder-client.log:301/304`:

```text
2026/12/04 16:33:07 wg: [v2] [Zr23U] - Sending handshake initiation (hybrid)
2026/12/04 16:33:07 wg: [v2] [Zr23U] - Received handshake response (hybrid)
```

The two logs are from the two endpoints of the same 16:33:07 session; the peer
labels differ because each side labels the other by its own disco identity.
`udp=false` in both netchecks means the session was carried over DERP region
900 (A13 environmental constraint), which does not change the hybrid
WireGuard handshake evidence.

### SSH KEX (E-SSH-01/02)

`ssh/ssh-pq-kex-handshake.log:68`:

```text
debug1: kex: algorithm: mlkem768x25519-sha256
```

`ssh/sshd-effective-kex.txt`:

```text
kexalgorithms mlkem768x25519-sha256,sntrup761x25519-sha512
```

### A08 correction (config mismatch)

The original A08 exec/PTY run used `.run-v2/setup-v2sshd-102.sh`, whose config
contains `PermitRootLogin prohibit-password` and logs in as `root`. The current
product generator `internal/sshpolicy/v2.GenerateSSHDConfig` emits
`PermitRootLogin no`, so the original A08 evidence is **PASS (legacy manual
config)** only; it is **not** a pass of the hardened product config with a root
account. A product-config rerun must use a non-root OS user. This is recorded
again in `docs/V2_HARDENING_REPORT.md`.

## Integrity hashes (SHA-256)

```text
88e270dbb90be64f5bc65be59f9ec1d31e6da1afa55d56a3e9531acd7583bcea  bridge/ssh-revoke.log
b6d0cc0d47eab0b08a1dddefe64d7d6ae5b848d44ca43cfae9cbebac8ef81e14  bridge/ssh-shutdown.log
99fb80e2bfd0c0277a4f82d8ff50be73004b0c2e8f2f176f7714c6ed9c71296d  bridge/v2node-revoke.log
75d5cc25a26849ab628267179ca3ab8e1bd839a6b271b62fcd303c4538604eb0  downgrade/NOTE.md
4baf95532ba15387f0c88ad722ce80aa236c52c659554937ac6000a37252db22  downgrade/oldpeer-v1.104.7.log
c6c2d6a72a0a014cd144802b808d5d420c4cf8e1a5900d03aab29d358698e856  downgrade/v2node-during-oldpeer.log
c5abd76a7f0fb0d97f7ec2c4f94e53fc71d45f8eb9753703940e532b763a7fdb  tailnet/forwarder-client.log
20a5bf0112ac04714d8248aa1d2a43720451b6bea0c2773e956e83824404fd31  tailnet/v2node-server.log
07ce8824562e8e4328db77b7b905dce1bf05d751eaeb2909f2c6d16ab167f598  ssh/ssh-pq-kex-handshake.log
1981024f815214c9fa2da237f6a719057b20e96037d8213f6799634b61b58be4  ssh/ssh-pq-kex-exec.log
b2b42dbaaf64959a02baa4a75c31ccd5cf76a26d2afd1383c3e6e31980705755  ssh/ssh-pty.log
47e8b448b7855e7885d7944699fce5a9663699998dcd6912f34a011dd0688484  ssh/sshd-effective-kex.txt
c998f04e5c042daf102403c3e930f19f6983fa2ebdedb1491a5a04c795c1adff  ssh/ssh-G-default.txt
d30dce6cd1bd6f8ef71e7a3cb3bb330b3738f7bb87e0c4c254ff5fed43e62a15  ssh/ssh-G-pq-config.txt
72c07fc65019ba1fd1e4b11b811c1c464bd26fc270222b81f1a12d2f5474a457  tests/v2-fuzz1.log
7ee0ba905093b0b22596621d3d02a47db83bdafb1ff8e7d1e93dbcf2cec8f84d  tests/v2-fuzz2.log
ed75f2dc535ac266fb4d027ab2d24f76c6b744d2bcff5293c895314f53d89cab  tests/v2-race.log
d4ac445c3ff365c25a73657de7267d4dba523122e1b0edf6d7762104025df111  tests/v2-race-20261205.log
91c1f6ceb6d6a1be87221adbb7f222bd164486c6820cb705bca225c25cb4e8b4  tests/v2-controller-e2e-20261205.log
50a3dedf2fe7929b9f5b1ab196998e74cbaeb90765048485d3c2f42ef91bf3ee  tests/v2-controller-e2e-windows-20261205.log
c3e2933de945bdf5197f055486015e3307f47193e8f15a1e1dcc2ab099ff8d18  tests/bridge-revoke-latency-20261207.log
874ddc13486e394a6b9aa0325b4c8751cc278528cedc80abc14ed895743302f7  tests/v2-race-20261207.log
1f1e949e3ff0a80c63bbbb40f2e77868a60070d68eab258665d07fde91cf4657  tests/go-test-20261207.log
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  tests/go-vet-20261207.log
6c5d619f85c58db492a397cde1285fb02734be2e93e8ee35273c502fbc0be78a  tests/ssh-known-host-pin-20261207.log
c225121558d55aeef8b777de0cb36543ff196fe460f40b18f327d47d005199a9  tests/v2-controller-e2e-windows-20261207.log
fb68252b31e83aee3997fcc8143e1d0b90d980ce1c96f23eb5ace7dfeb7e6615  tests/v2-race-targeted-20261207.log
c49266b5e864634b6b2c4c4be2b782a7ee636b8969f3acc68d6a33822bb04929  tests/v2-fuzz-20261207.log
26551d3707a04a9597a4811d85c1502c704648e6e22413c74872f8d7c84fb4da  ci/ci-48103368438.log
335ef69cced0889765f910acb84dc5e8853bca7d09c350da527982e5e5cea5fb  ci/README.md
415f12c153350547757e234c558e23e95aba57c343909dd4ec176b3db0941329  tests/node-lifecycle-20261209.log
53b4ac90db42510b78120248395c05b1e7ebebdcbf786981f6f25fa9aa83e550  tests/govulncheck-20261209.log
0c2b8a05bee9d454fbcb0b03211ebe7db866de07af0985c535c472367ab84335  local-headscale-e2e/README.md
76a3fc1b66660b7cab59762d7baadfc10781523e05b2bb547ffe89cc5ba8a701  local-headscale-e2e/controller-exec.log
0c53c1f2ea38655bafc720c50b74b8665048629c6d898e520a803a11e6fa340d  local-headscale-e2e/controller-pin.log
10812a56f3379defe5bc0198002ca1a378345ed433e0869a1cf6720db7792968  local-headscale-e2e/controller-shell.log
ce76bda1896ffeb895ab43dabedf524fe669c77bf4a63996606b4aca79e169b7  local-headscale-e2e/controller-status.log
35eb389246c758aa6ad8cad22ee17760f54665763984cbdedb20fa755c7d73f4  local-headscale-e2e/headscale-nodes.json
f0591d9f69558eeab66eda8f2a672508723ffddae63ac0ae642589412dfb57a5  local-headscale-e2e/headscale-version.txt
067b1754fbe4c55cae73dbf6413643039bc21d61877eb1bafa8894e334108abe  local-headscale-e2e/machines-v2.json
64de38bda31f1ab5ae05b9873c71114e975698e7cd4725bb7bf139bc9b1eff4e  local-headscale-e2e/node-config.json
6051f2aa67c3cee4ba15a376f8523aeea4238d96425517d67ac2313a3f1dce0e  local-headscale-e2e/node-verbose.log
cbb361e22f694b2688dd6cc75773b6ce4ef9aef6f004b4facbf8b475cff34f57  local-headscale-e2e/registry-v2.json
b4fde720c428517f722e4c1db2db1cab372b65ce11e2cc294acb546a6b8a30b4  local-headscale-e2e/ssh-vvv-fullchain.log
6433cc80effb7d65bea1cd604d7df8a9a10fb55a404ed4c9e5d393bded63df13  local-headscale-e2e/tailscale-version.txt
7d1667bf77a67e3c9a24f3f4feb1ba1771eac11974ebc48e933706480c9434ce  local-headscale-e2e/windows-hybrid-lines.txt
efdcd0ead01283c05170dab42425498a82316adba48224cf980e1b592c918723  local-headscale-e2e/windows-listeners.txt
887b9d762e7266a6184d05ae7608bef01b9182e1e164b455c303a6267c320990  local-headscale-e2e/windows-whoami-groups.txt
095512de29d29ba8915910f68e6015de6e7093ac0450edda03c8870d34231f29  local-headscale-e2e/wsl-hybrid-lines.txt
f7d09be901e5127440d977d475725d3d9917ce86dc8cd8b486be6e931a4f66e6  windows/before.integrity.txt
f7d09be901e5127440d977d475725d3d9917ce86dc8cd8b486be6e931a4f66e6  windows/after.integrity.txt
51f2c8ddb79bb444f55bdec9cec22173d9d7ce742eeab0ca5f15781d0ba32792  windows/snapshot-diff.txt
dc14d6f5710c2c6d0dd48bf25531d10e722bf86710c205648d1f97077027e7bf  windows/v2node.log
```

## Known gaps (must not be graded PASS)

1. The 2026-12-04 dual-end/tailnet evidence predates the 2026-12-05
   hardening commits (Stages A–F) but those commits do not change the tsnet
   provider or WireGuard stack; the evidence is still labelled "logged
   2026-12-04" and not re-generated after hardening.
2. A08/A09 exec/PTY evidence used the manual 102 sshd config
   (`PermitRootLogin prohibit-password`); product-config rerun with a non-root
   user is not done → **PARTIAL** for product config.
3. Windows A02/A03 evidence is for the bridge-only `cmd/v2node` against an
   echo target. Real Windows sshd E2E was initially misjudged BLOCKED; it now
   passes with the complete portable package launched without `-D`
   (`tests/v2-controller-e2e-windows-20261205.log`). A full `v2 node run`
   sshd→tsnet→bridge link on Windows is still unverified.
4. The new `OutboundAll v2 controller` CLI has a real exec + PTY E2E PASS on
   both WSL Ubuntu and **Windows** (real Win32-OpenSSH portable 10.4, standard
   user) — E-TEST-04 / E-WIN-02. There is still no end-to-end run against a
   remote tailnet Node after the hardening stages.
5. TLC is bounded model checking (2 peers / 3 connections / 2 per peer), not
   a refinement proof of the Go implementation.

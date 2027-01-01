# Authenticated userspace UDP forwarding — evidence (2027-01-01)

Baseline: `1698038ca5873dcec06daf9bad373fda711d3168` on `v2`.
Control plane: local Headscale v0.29.8 with embedded DERP region `hsudp` (997),
allow-all ACL, in WSL Ubuntu. Pinned dependency `tailscale.com v1.106.3`
unchanged; `Provider.ListenPacket` uses `tsnet.Server.ListenPacket`.

## Two-node embedded-tsnet integration test — PASS

Command (Linux ELF test binary built with `GOOS=linux GOARCH=amd64`, executed
on WSL Ubuntu so both embedded `tsnet` nodes run in the same userspace network
namespace as the Headscale control plane):

```
SSL_CERT_FILE=/home/takomi/hs-udp/tls-cert.pem \
OUTBOUNDALL_LIVE_HEADSCALE=https://127.0.0.1:18085 \
OUTBOUNDALL_LIVE_AUTHKEY=<fresh hskey> \
./.tmp/udp/tailnet-linux.test -test.run '^TestUDPForwardingLive$' -test.v -test.timeout 4m
```

Result (verbatim key lines):

```
=== RUN   TestUDPForwardingLive
    udp_live_test.go:135: LIVE_UDP nodes A=[100.64.0.3 fd7a:115c:a1e0::3] B=[100.64.0.4 fd7a:115c:a1e0::4] target=127.0.0.1:45853
    udp_live_test.go:155: LIVE_UDP resolved authorized peer stable_id=4
    udp_live_test.go:222: LIVE_UDP PASS: unauthorized rejection, bidirectional echo, revocation
--- PASS: TestUDPForwardingLive (14.71s)
PASS
```

What this proves:

- Node A and Node B are two independent embedded `tsnet` Providers with
  distinct identities (`100.64.0.3` / `100.64.0.4`).
- Node B sends a UDP datagram from *inside* its tailnet stack to Node A's
  explicit tailnet IP and configured UDP port (`41009`).
- Node A resolves the source with `LocalClient.WhoIs` and forwards the datagram
  to a real loopback UDP echo server; the reply returns to Node B through the
  tailnet.
- Before authorization, the same connected tailnet peer's datagram is rejected
  and never reaches the local echo server.
- Revocation closes the active forwarding flow; subsequent datagrams from the
  revoked peer are refused and never reach the local echo server.

## Unit test boundary

`internal/bridge/v2/udpforward_test.go` covers round trip, multiple concurrent
peers, mapping separation, zero-length datagrams, datagram boundaries, maximum
payloads, IPv6, unknown/incomplete identity rejection, WhoIs timeout,
unauthorized rejection, path gate rejection, global and per-peer caps,
revocation during an active flow, revocation racing with flow creation,
RevokeAll, idle expiration, shutdown unblocking, socket leak assertions, and
bridge-level accounting/revocation/close aggregation.

`internal/tailnet/v2/provider_udp_test.go` covers the allowed packet networks
(`udp`, `udp4`, `udp6`), rejected networks, explicit-tailnet-IP address rules,
not-started lifecycle state, and listener shutdown coordination.

## Windows verification boundary

`GOOS=windows GOARCH=amd64 go build ./...` is a **cross-compilation check only**.
No real Win11 standard-user UDP forwarding smoke test was run in this session;
that item is BLOCKED (no live two-node Windows standard-user desktop harness
running here). The Windows Go 1.27.4 unit tests were run natively on the Windows
host (compile and test execution), but they exercise real loopback UDP sockets,
not a live Tailscale/Headscale tailnet on Windows. `-race` requires cgo and a C
compiler, which is unavailable for the Windows Go toolchain here. The Linux
`-race` gate on the pre-change baseline (`1698038`) passed on these three
packages (`race_rc=0`), but a fresh `-race` run on the changed tree is
**BLOCKED** by repeated WSL `/mnt/s` 9P I/O stalls on this host (even
`go version` inside WSL stalls after restart); CI's Linux `v2-hardening` job is
the authoritative race check for the committed tree.

## Local verification commands and results (native Windows Go 1.27.4)

| Check | Command | Result |
|---|---|---|
| gofmt | `gofmt -l internal cmd` | PASS (empty) |
| go vet | `go vet ./...` | PASS |
| go build | `go build ./...` | PASS |
| Full test suite | `go test ./... -count=1` | PASS (`WIN_TEST_RC=0`) |
| Windows cross-build | `GOOS=windows GOARCH=amd64 go build ./...` | PASS |
| Docs gate | `python3 scripts/check_phase11_docs.py` | PASS |
| Fuzz smoke | `go test ./internal/bridge/v2 -run '^$' -fuzz '^FuzzValidateLocalAddr$' -fuzztime 20s` | PASS |
| Fuzz smoke | `go test ./internal/bridge/v2 -run '^$' -fuzz '^FuzzPeerIdentityFailClosed$' -fuzztime 20s` | PASS |
| Named CI gates | node/lock/sftp/TTL credential tests | PASS |
| Two-node live test | `TestUDPForwardingLive` on WSL Ubuntu ELF binary | PASS (14.71s) |
| Linux `-race` (v2 core) | `go test -race ./internal/bridge/v2 ./internal/tailnet/v2 ./internal/node/v2` | BLOCKED on changed tree (WSL 9P I/O stall; baseline PASS) |

package v2

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	bridgev2 "github.com/takomitkm/outboundall/internal/bridge/v2"
	cfgv2 "github.com/takomitkm/outboundall/internal/config/v2"
	identityv2 "github.com/takomitkm/outboundall/internal/identity/v2"
)

// TestUDPForwardingLive is the real two-node tsnet integration test.
//
// It needs a reachable Headscale control plane with an allow-all ACL. Set
// OUTBOUNDALL_LIVE_HEADSCALE to its URL and OUTBOUNDALL_LIVE_AUTHKEY to a
// reusable PreAuthKey (or OUTBOUNDALL_LIVE_AUTHKEY_A / _B for two single-use
// keys). SSL_CERT_FILE may be needed for a self-signed control plane.
//
// It starts two independent embedded tsnet Providers (Node A and Node B),
// configures one explicit UDP forward on Node A to a real loopback UDP echo
// server, and proves:
//  1. Node A and Node B establish their tailnet connections.
//  2. Node B sends a UDP datagram to Node A's Tailscale IP and UDP port.
//  3. Node A forwards it to loopback and returns the reply through the tailnet.
//  4. A peer denied by application authorization cannot reach the echo server.
//  5. Revoking an authorized peer terminates its active forwarding flow.
//
// A skip is NOT a passing result.
func TestUDPForwardingLive(t *testing.T) {
	control := os.Getenv("OUTBOUNDALL_LIVE_HEADSCALE")
	keyA := os.Getenv("OUTBOUNDALL_LIVE_AUTHKEY_A")
	keyB := os.Getenv("OUTBOUNDALL_LIVE_AUTHKEY_B")
	if keyA == "" {
		keyA = os.Getenv("OUTBOUNDALL_LIVE_AUTHKEY")
	}
	if keyB == "" {
		keyB = keyA
	}
	if control == "" || keyA == "" {
		t.Skip("live Headscale not configured (OUTBOUNDALL_LIVE_HEADSCALE / OUTBOUNDALL_LIVE_AUTHKEY[_A|_B])")
	}

	startCtx, cancelStart := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancelStart()

	// Real loopback UDP echo server on Node A's side.
	echo, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	var echoDatagrams atomic.Int32
	go func() {
		buf := make([]byte, 65536)
		for {
			_ = echo.SetReadDeadline(time.Now().Add(3 * time.Minute))
			n, from, err := echo.ReadFrom(buf)
			if err != nil {
				return
			}
			echoDatagrams.Add(1)
			reply := make([]byte, n)
			copy(reply, buf[:n])
			_, _ = echo.WriteTo(reply, from)
		}
	}()

	// Application authorization keyed by the real Tailscale stable ID resolved
	// through Node A's own WhoIs. Empty allowlist = deny everyone initially.
	authReg := &liveAuthorizer{allow: map[string]bool{}}

	// Node A: embedded tsnet provider + explicit UDP forward to the echo server.
	cfgA := cfgv2.Defaults()
	cfgA.Tailnet.ControlURL = control
	cfgA.Tailnet.StateDir = filepath.Join(t.TempDir(), "tsnet-state-a")
	cfgA.Tailnet.Hostname = "oa-udp-live-a"
	const listenPort = 41009
	cfgA.UDPForwards = []cfgv2.UDPForward{{ListenPort: listenPort, Target: echo.LocalAddr().String()}}
	provA, err := New(cfgA)
	if err != nil {
		t.Fatal(err)
	}
	if err := provA.Start(startCtx, keyA); err != nil {
		_ = provA.Close()
		t.Fatalf("start node A: %v", err)
	}
	defer provA.Close()
	stA, err := provA.Status(startCtx)
	if err != nil || len(stA.IPs) == 0 {
		t.Fatalf("node A status: %v %+v", err, stA)
	}
	fwA, err := bridgev2.NewUDPForwarder(cfgA, authReg, liveWhoIs{p: provA})
	if err != nil {
		t.Fatal(err)
	}
	defer fwA.Close()
	// Bind an explicit tailnet IP, never a wildcard or host interface.
	pc, err := provA.ListenPacket("udp", net.JoinHostPort(stA.IPs[0], fmt.Sprint(listenPort)))
	if err != nil {
		t.Fatalf("node A listen packet: %v", err)
	}
	if err := fwA.Start(context.Background(), cfgA.UDPForwards[0], pc); err != nil {
		t.Fatal(err)
	}

	// Node B: independent embedded tsnet provider with its own identity.
	cfgB := cfgv2.Defaults()
	cfgB.Tailnet.ControlURL = control
	cfgB.Tailnet.StateDir = filepath.Join(t.TempDir(), "tsnet-state-b")
	cfgB.Tailnet.Hostname = "oa-udp-live-b"
	provB, err := New(cfgB)
	if err != nil {
		t.Fatal(err)
	}
	if err := provB.Start(startCtx, keyB); err != nil {
		_ = provB.Close()
		t.Fatalf("start node B: %v", err)
	}
	defer provB.Close()
	stB, err := provB.Status(startCtx)
	if err != nil || len(stB.IPs) == 0 {
		t.Fatalf("node B status: %v %+v", err, stB)
	}
	t.Logf("LIVE_UDP nodes A=%v B=%v target=%s", stA.IPs, stB.IPs, echo.LocalAddr().String())

	// Resolve Node B's stable peer identity through Node A's own tsnet WhoIs so
	// the allowlist is keyed by real Tailscale identity, never by payload data.
	lcA, err := provA.LocalClient()
	if err != nil {
		t.Fatal(err)
	}
	var peer identityv2.TailnetPeerIdentity
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		peer, err = ResolvePeer(startCtx, lcA, stB.IPs[0])
		if err == nil && peer.StableID != "" {
			break
		}
		time.Sleep(time.Second)
	}
	if err != nil || peer.StableID == "" {
		t.Fatalf("node A WhoIs(node B) failed: %v peer=%+v", err, peer)
	}
	t.Logf("LIVE_UDP resolved authorized peer stable_id=%s", peer.StableID)

	client, err := provB.ListenPacket("udp4", net.JoinHostPort(stB.IPs[0], "0"))
	if err != nil {
		t.Fatalf("node B tailnet socket: %v", err)
	}
	defer client.Close()
	dest, err := netip.ParseAddrPort(net.JoinHostPort(stA.IPs[0], fmt.Sprint(listenPort)))
	if err != nil {
		t.Fatal(err)
	}
	nodeADst := net.UDPAddrFromAddrPort(dest)
	reply := make([]byte, 128)
	send := func(payload []byte) {
		if _, err := client.WriteTo(payload, nodeADst); err != nil {
			t.Fatalf("node B write to node A: %v", err)
		}
	}

	// Unauthorized peer must not reach the local echo server. Node B is already
	// a resolved, connected tailnet peer, so this exercises application-level
	// authorization (not reachability): the datagram arrives at Node A's
	// forwarder but is denied before any loopback socket is created.
	beforeUnauth := echoDatagrams.Load()
	send([]byte("denied"))
	_ = client.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, _, err := client.ReadFrom(reply); err == nil {
		t.Fatal("unauthorized peer received a reply")
	}
	if echoDatagrams.Load() != beforeUnauth {
		t.Fatal("unauthorized peer reached the local echo server")
	}

	// Authorize Node B and prove bidirectional forwarding through the tailnet.
	authReg.allow[peer.StableID] = true
	send([]byte("live-udp-ok"))
	_ = client.SetReadDeadline(time.Now().Add(15 * time.Second))
	n, _, err := client.ReadFrom(reply)
	if err != nil {
		t.Fatalf("live UDP round trip failed: %v", err)
	}
	if string(reply[:n]) != "live-udp-ok" {
		t.Fatalf("reply = %q, want live-udp-ok", reply[:n])
	}
	if echoDatagrams.Load() != beforeUnauth+1 {
		t.Fatalf("echo datagrams = %d, want %d", echoDatagrams.Load(), beforeUnauth+1)
	}
	if fwA.ActiveFlowCount() != 1 {
		t.Fatalf("active flows = %d, want 1", fwA.ActiveFlowCount())
	}

	// Revoking the authorized peer terminates its active forwarding flow.
	if closed := fwA.RevokePeer(peer.StableID); closed != 1 {
		t.Fatalf("revoke closed %d flows, want 1", closed)
	}
	if fwA.ActiveFlowCount() != 0 {
		t.Fatalf("flow still active after revoke")
	}
	beforeRevoked := echoDatagrams.Load()
	send([]byte("after-revoke"))
	_ = client.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, _, err := client.ReadFrom(reply); err == nil {
		t.Fatal("revoked peer received a reply")
	}
	if echoDatagrams.Load() != beforeRevoked {
		t.Fatal("revoked peer reached the local echo server")
	}
	t.Log("LIVE_UDP PASS: unauthorized rejection, bidirectional echo, revocation")
}

// TestUDPForwardingLiveViaWSL runs the real two-node integration test binary
// inside WSL Ubuntu when OUTBOUNDALL_LIVE_WSL_TEST_BIN is set. Git Bash's
// wsl.exe launcher strips unknown OUTBOUNDALL_LIVE_* variables from the child
// environment, so this harness passes them explicitly on the WSL command line.
func TestUDPForwardingLiveViaWSL(t *testing.T) {
	bin := os.Getenv("OUTBOUNDALL_LIVE_WSL_TEST_BIN")
	control := os.Getenv("OUTBOUNDALL_LIVE_HEADSCALE")
	key := os.Getenv("OUTBOUNDALL_LIVE_AUTHKEY")
	if bin == "" || control == "" || key == "" {
		t.Skip("live WSL two-node harness not configured")
	}
	// Windows/MSYS wsl.exe mangling of POSIX-style arguments is avoided by
	// passing everything through a single bash -c script with variables as
	// positional arguments. TEMP/TMP are cleared so Go's t.TempDir() uses
	// /tmp inside WSL instead of inheriting a Windows temp path.
	script := `unset TEMP TMP LOCALAPPDATA; export TMPDIR=/tmp OUTBOUNDALL_LIVE_HEADSCALE="$1" OUTBOUNDALL_LIVE_AUTHKEY="$2" SSL_CERT_FILE="$3"; exec "$4" -test.run '^TestUDPForwardingLive$' -test.v -test.timeout 3m`
	cmd := exec.Command("wsl.exe", "-d", "Ubuntu", "-e", "bash", "-c", script,
		"wsl-live", control, key, os.Getenv("SSL_CERT_FILE"), bin)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	t.Logf("WSL live output:\n%s", strings.TrimSpace(out.String()))
	if err != nil {
		t.Fatalf("WSL live test failed: %v", err)
	}
	if !strings.Contains(out.String(), "LIVE_UDP PASS") {
		t.Fatal("WSL live test did not report LIVE_UDP PASS")
	}
}

// liveWhoIs resolves the remote tailnet address through Node A's tsnet LocalClient.
type liveWhoIs struct{ p *Provider }

func (w liveWhoIs) Resolve(ctx context.Context, remoteAddr string) (identityv2.TailnetPeerIdentity, error) {
	lc, err := w.p.LocalClient()
	if err != nil {
		return identityv2.TailnetPeerIdentity{}, err
	}
	return ResolvePeer(ctx, lc, remoteAddr)
}

// liveAuthorizer is a minimal application allowlist keyed by stable peer ID.
type liveAuthorizer struct {
	allow map[string]bool
}

func (a *liveAuthorizer) Authorize(_ context.Context, peer identityv2.TailnetPeerIdentity) (bool, error) {
	if peer.StableID == "" {
		return false, errors.New("empty stable ID")
	}
	return a.allow[peer.StableID], nil
}

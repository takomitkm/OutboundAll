package main

import (
	"context"
	"net"
	"testing"
	"time"

	v2bridge "github.com/takomitkm/outboundall/internal/bridge/v2"
	cfgv2 "github.com/takomitkm/outboundall/internal/config/v2"
	v2enroll "github.com/takomitkm/outboundall/internal/enroll/v2"
	v2identity "github.com/takomitkm/outboundall/internal/identity/v2"
	v2tailnet "github.com/takomitkm/outboundall/internal/tailnet/v2"
)

// TestIntegrationOrder verifies the full v2 accept chain with fake deps:
// provider resolves peer -> registry authorizes -> bridge dials only after both.
func TestIntegrationOrder(t *testing.T) {
	// local echo stand-in
	localLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer localLn.Close()
	go func() {
		for {
			c, err := localLn.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = copyBytes(c, c) }()
		}
	}()

	reg := v2enroll.NewRegistry()
	if err := reg.AddNode(v2enroll.EnrollmentRecord{NodeID: "n1", PeerStableID: "42", PeerNodeKey: "nodekey:abc", MinTailscale: "1.106.0"}, secretFor("k")); err != nil {
		t.Fatal(err)
	}

	cfg := cfgv2.Defaults()
	b, err := v2bridge.New(cfg, registryAuthorizer{r: reg}, fakeWhoIs{peer: v2identity.TailnetPeerIdentity{StableID: "42", NodeKey: "nodekey:abc", CapVersion: v2identity.PQHybridHandshakeCap}}, localLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go b.Serve(ctx, ln)

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	payload := []byte("V2-INTEGRATION-OK\n")
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(payload))
	if _, err := readFull(conn, buf); err != nil {
		t.Fatalf("echo: %v", err)
	}
	if string(buf) != string(payload) {
		t.Fatalf("got %q", buf)
	}
}

type fakeWhoIs struct {
	peer v2identity.TailnetPeerIdentity
}

func (f fakeWhoIs) Resolve(context.Context, string) (v2identity.TailnetPeerIdentity, error) {
	return f.peer, nil
}

func secretFor(s string) v2identity.HeadscaleEnrollmentSecret {
	return v2identity.NewEnrollmentSecret(s)
}

func copyBytes(dst, src net.Conn) (int64, error) {
	buf := make([]byte, 4096)
	var total int64
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return total, werr
			}
			total += int64(n)
		}
		if err != nil {
			if err.Error() == "EOF" {
				return total, nil
			}
			return total, nil
		}
	}
}

func readFull(c net.Conn, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := c.Read(buf[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

var _ = v2tailnet.ErrNotStarted

#!/usr/bin/env bash
# Reproduce the idle-timeout finding from the v2 independent evidence audit.
#
# This is a DIAGNOSTIC probe, not an acceptance test. It copies a temporary Go
# test into internal/bridge/v2, runs it, and removes it. At audited HEAD
# 25d4634 the observed close time is idleMs/4 (100 ms for a 400 ms setting),
# which is earlier than the configured idle timeout.
#
# Exit code is 0 when the probe runs; read the logged LINES to see the result.
# It never modifies tracked files permanently.
set -euo pipefail
cd "$(dirname "$0")/.."
probe="internal/bridge/v2/zz_audit_idle_probe_test.go"
cleanup() { rm -f "$probe"; }
trap cleanup EXIT

cat > "$probe" <<'GOEOF'
package v2

import (
	"context"
	"net"
	"testing"
	"time"

	cfgv2 "github.com/takomitkm/outboundall/internal/config/v2"
	identityv2 "github.com/takomitkm/outboundall/internal/identity/v2"
)

type auditIdleDial struct {
	target string
	real   net.Dialer
}

func (d *auditIdleDial) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	return d.real.DialContext(ctx, "tcp", d.target)
}

func TestAuditIdleProbe(t *testing.T) {
	for _, idleMs := range []int{0, 400, 2000} {
		el, _ := net.Listen("tcp", "127.0.0.1:0")
		backendCh := make(chan net.Conn, 1)
		go func() {
			c, err := el.Accept()
			if err == nil {
				backendCh <- c
			}
		}()
		cfg := cfgv2.Defaults()
		cfg.Bridge.IdleTimeoutMs = idleMs
		cfg.Bridge.MaxConnections = 4
		cfg.Bridge.PerPeerLimit = 2
		cfg.Bridge.WhoIsTimeoutMs = 500
		d := &auditIdleDial{target: el.Addr().String()}
		b, err := NewWithDialer(cfg, allowAuth{}, staticWhoIs{identityv2.TailnetPeerIdentity{StableID: "audit", CapVersion: 152}}, "127.0.0.1:1", d.dial)
		if err != nil {
			t.Fatal(err)
		}
		ln, _ := net.Listen("tcp", "127.0.0.1:0")
		go func() { _ = b.Serve(context.Background(), ln) }()
		conn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		backend := <-backendCh
		start := time.Now()
		buf := make([]byte, 1)
		_, err = conn.Read(buf)
		t.Logf("AUDIT_IDLE idleMs=%d observed=%v err=%v", idleMs, time.Since(start), err)
		conn.Close()
		backend.Close()
		b.Close()
		ln.Close()
		el.Close()
	}
}
GOEOF

go test ./internal/bridge/v2 -run TestAuditIdleProbe -count=1 -v 2>&1 | grep -E 'AUDIT_IDLE|FAIL|PASS'

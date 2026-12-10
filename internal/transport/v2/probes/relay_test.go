package probes

import (
	"context"
	"net"
	"testing"

	tv2 "github.com/takomitkm/outboundall/internal/transport/v2"
)

func TestTier3ProberRequiresPQOuter(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	p := &Tier3Prober{
		RelayAddr: ln.Addr().String(),
		PQSource: func(context.Context) tv2.PQVerdict {
			return tv2.PQVerdict{Status: tv2.PQFail, Evidence: "curve25519"}
		},
	}
	r := p.Probe(context.Background())
	if r.PQ.Status != tv2.PQFail || r.ErrorCategory != "tailnet_leg_not_pq" {
		t.Fatalf("rep = %+v", r)
	}
	if r.Reachability != tv2.ReachUp {
		t.Fatalf("reachability = %v", r.Reachability)
	}
}

func TestTier3ProberPQPass(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	p := &Tier3Prober{
		RelayAddr: ln.Addr().String(),
		PQSource: func(context.Context) tv2.PQVerdict {
			return tv2.PQVerdict{Status: tv2.PQPass, Evidence: "kex: algorithm: mlkem768x25519-sha256"}
		},
	}
	r := p.Probe(context.Background())
	if r.PQ.Status != tv2.PQPass || r.Reachability != tv2.ReachUp {
		t.Fatalf("rep = %+v", r)
	}
}

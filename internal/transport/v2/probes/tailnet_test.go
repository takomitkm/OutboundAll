package probes

import (
	"context"
	"testing"
	"time"

	tv2 "github.com/takomitkm/outboundall/internal/transport/v2"
)

func TestHybridEvidenceSinkRequiresBothDirections(t *testing.T) {
	sink := NewHybridEvidenceSink(0)
	p := NewTailnetProber(func(context.Context) (bool, error) { return true, nil }, sink, nil)

	// Tailnet is up but no hybrid handshake observed yet: PQ must be unverified.
	r := p.Probe(context.Background())
	if r.PQ.Status != tv2.PQUnverified {
		t.Fatalf("PQ = %v, want unverified", r.PQ.Status)
	}

	sink.Logf("Received handshake initiation (hybrid)")
	r = p.Probe(context.Background())
	if r.PQ.Status != tv2.PQUnverified {
		t.Fatalf("one direction must not be enough: %v", r.PQ.Status)
	}

	sink.Logf("Sending handshake response (hybrid)")
	r = p.Probe(context.Background())
	if r.PQ.Status != tv2.PQPass || r.PQ.Evidence == "" {
		t.Fatalf("PQ = %+v, want pass with evidence", r.PQ)
	}
}

func TestTailnetProberDown(t *testing.T) {
	sink := NewHybridEvidenceSink(0)
	sink.Logf("Received handshake initiation (hybrid)")
	sink.Logf("Sending handshake response (hybrid)")
	p := NewTailnetProber(func(context.Context) (bool, error) { return false, nil }, sink, nil)
	r := p.Probe(context.Background())
	if r.Reachability != tv2.ReachDown {
		t.Fatalf("reachability = %v", r.Reachability)
	}
	if r.ErrorCategory != "tailnet_not_ready" {
		t.Fatalf("error category = %q", r.ErrorCategory)
	}
}

func TestTailnetProberLatency(t *testing.T) {
	sink := NewHybridEvidenceSink(0)
	sink.Logf("Received handshake initiation (hybrid)")
	sink.Logf("Sending handshake response (hybrid)")
	p := NewTailnetProber(
		func(context.Context) (bool, error) { return true, nil },
		sink,
		func(context.Context) (int64, error) { return 12, nil },
	)
	r := p.Probe(context.Background())
	if r.LatencyMS != 12 {
		t.Fatalf("latency = %d", r.LatencyMS)
	}
	if _, err := time.Parse(time.RFC3339, r.LastSuccess); err != nil {
		t.Fatalf("last success not a valid RFC3339 time: %q", r.LastSuccess)
	}
}

// Package probes implements the tier health probers used by the v2
// three-tier transport runner. Probers never declare PQPass without concrete
// evidence; a missing signal is PQUnverified, never a silent pass.
package probes

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	tv2 "github.com/takomitkm/outboundall/internal/transport/v2"
)

// HybridEvidenceSink captures tsnet log lines that prove a WireGuard hybrid
// (post-quantum) handshake completed. Wire it to tsnet.Server.Logf.
//
// v1.106+ emits handshake lines containing "(hybrid)" for both initiator and
// responder. We require both directions before declaring PQPass.
type HybridEvidenceSink struct {
	mu        sync.Mutex
	initiator bool
	responder bool
	lines     []string
	maxLines  int
	lastAt    time.Time
}

// NewHybridEvidenceSink creates a sink. maxLines bounds retained evidence for
// diagnostics; 0 means 8.
func NewHybridEvidenceSink(maxLines int) *HybridEvidenceSink {
	if maxLines <= 0 {
		maxLines = 8
	}
	return &HybridEvidenceSink{maxLines: maxLines}
}

// Logf is suitable as tsnet.Server.Logf. It forwards to next (may be nil).
func (s *HybridEvidenceSink) Logf(format string, args ...any) {
	line := format
	if len(args) > 0 {
		line = sprintf(format, args...)
	}
	lower := strings.ToLower(line)
	if strings.Contains(lower, "hybrid") {
		s.mu.Lock()
		// Real v1.106 logs: "Received handshake initiation (hybrid)" /
		// "Sending handshake response (hybrid)" (and mirror images on the
		// other endpoint). Match the handshake phrase, not "initiator" or
		// "responder", which do not appear in these lines.
		if strings.Contains(lower, "initiation") {
			s.initiator = true
		}
		if strings.Contains(lower, "response") {
			s.responder = true
		}
		if len(s.lines) < s.maxLines {
			s.lines = append(s.lines, line)
		}
		s.lastAt = time.Now()
		s.mu.Unlock()
	}
}

// Snapshot reports whether both hybrid directions were observed.
func (s *HybridEvidenceSink) Snapshot() (both bool, evidence string, last time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	evidence = strings.Join(append([]string(nil), s.lines...), " | ")
	return s.initiator && s.responder, evidence, s.lastAt
}

// TailnetProber reports Tier 1 health using a status function and a hybrid
// evidence sink. It does not open sockets: connectivity is judged by the
// supplied Status function (wired to Provider.Status).
type TailnetProber struct {
	status  StatusFunc
	hybrid  *HybridEvidenceSink
	latency LatencyFunc
	now     func() time.Time
}

// StatusFunc returns the minimal tailnet reachability fact.
type StatusFunc func(ctx context.Context) (ready bool, err error)

// LatencyFunc measures the tailnet RTT in milliseconds. returning 0 is valid.
type LatencyFunc func(ctx context.Context) (int64, error)

// NewTailnetProber creates a Tier 1 prober.
func NewTailnetProber(status StatusFunc, hybrid *HybridEvidenceSink, latency LatencyFunc) *TailnetProber {
	if hybrid == nil {
		hybrid = NewHybridEvidenceSink(0)
	}
	return &TailnetProber{status: status, hybrid: hybrid, latency: latency, now: time.Now}
}

// Tier identifies this prober as Tier 1.
func (p *TailnetProber) Tier() tv2.Tier { return tv2.TierTailnet }

// Probe returns the current Tier 1 report. Note: at startup the hybrid
// handshake may not yet have been observed, so PQ is PQUnverified until both
// directions appear in the log stream. Once observed, the evidence persists
// for the lifetime of the tsnet peer (handshakes are re-keyed but the feature
// is a property of the peer pair).
func (p *TailnetProber) Probe(ctx context.Context) tv2.TierReport {
	r := tv2.TierReport{Tier: tv2.TierTailnet, Reachability: tv2.ReachDown,
		PQ: tv2.PQVerdict{Status: tv2.PQUnverified}}
	if p.status != nil {
		ready, err := p.status(ctx)
		if err != nil || !ready {
			r.ErrorCategory = "tailnet_not_ready"
			return r
		}
	}
	r.Reachability = tv2.ReachUp
	if p.latency != nil {
		if ms, err := p.latency(ctx); err == nil {
			r.LatencyMS = ms
		}
	}
	both, evidence, last := p.hybrid.Snapshot()
	if both && evidence != "" {
		r.PQ = tv2.PQVerdict{Status: tv2.PQPass, Evidence: evidence,
			CheckedAt: last.UTC().Format(time.RFC3339)}
		r.LastSuccess = last.UTC().Format(time.RFC3339)
	} else {
		r.ErrorCategory = "hybrid_handshake_unverified"
	}
	return r
}

// sprintf avoids a one-off fmt import at call sites.
func sprintf(format string, args ...any) string {
	return strings.TrimSpace(fmt.Sprintf(format, args...))
}

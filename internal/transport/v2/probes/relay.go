package probes

import (
	"context"
	"net"
	"time"

	tv2 "github.com/takomitkm/outboundall/internal/transport/v2"
)

// Tier3Prober reports the delay-machine application relay. The relay itself
// is a TCP middlebox; its PQ property comes from the outer reverse tunnel and
// the inner Controller↔Node SSH, so this prober requires a PQ source.
type Tier3Prober struct {
	RelayAddr string
	// PQSource returns the PQ verdict of the tailnet leg to the delay machine.
	// Without a PQPass tailnet handshake, the relay cannot be considered
	// PQ-protected.
	PQSource func(ctx context.Context) tv2.PQVerdict
	Dial     func(ctx context.Context, network, addr string) (net.Conn, error)
	Timeout  time.Duration
}

// Tier identifies this prober as Tier 3.
func (p *Tier3Prober) Tier() tv2.Tier { return tv2.TierDelayRelay }

// Probe dials the relay listener (a TCP reachability probe) and combines that
// with the outer tunnel's PQ verdict.
func (p *Tier3Prober) Probe(ctx context.Context) tv2.TierReport {
	r := tv2.TierReport{Tier: tv2.TierDelayRelay, Reachability: tv2.ReachDown,
		PQ: tv2.PQVerdict{Status: tv2.PQUnverified}}
	pq := tv2.PQVerdict{Status: tv2.PQUnverified}
	if p.PQSource != nil {
		pq = p.PQSource(ctx)
	}
	if pq.Status != tv2.PQPass || pq.Evidence == "" {
		r.PQ = tv2.PQVerdict{Status: pq.Status, Evidence: pq.Evidence}
		r.ErrorCategory = "tailnet_leg_not_pq"
		// Still probe reachability so status can distinguish "relay down" from
		// "relay up but no PQ outer tunnel".
		if p.dialOK(ctx) {
			r.Reachability = tv2.ReachUp
		}
		return r
	}
	if !p.dialOK(ctx) {
		r.ErrorCategory = "relay_unreachable"
		return r
	}
	r.Reachability = tv2.ReachUp
	r.PQ = tv2.PQVerdict{Status: tv2.PQPass,
		Evidence:  "outer tunnel: " + pq.Evidence + "; relay: tcp dial ok",
		CheckedAt: time.Now().UTC().Format(time.RFC3339)}
	r.LastSuccess = time.Now().UTC().Format(time.RFC3339)
	return r
}

func (p *Tier3Prober) dialOK(ctx context.Context) bool {
	if p.RelayAddr == "" {
		return false
	}
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	dial := p.Dial
	if dial == nil {
		d := net.Dialer{}
		dial = d.DialContext
	}
	c, err := dial(dctx, "tcp", p.RelayAddr)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

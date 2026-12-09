package v2

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"sync"
	"time"
)

var (
	ErrNoProbes    = errors.New("transport: no tier probes configured")
	ErrNoChannel   = errors.New("transport: no report channel configured")
	ErrNoReportKey = errors.New("transport: no report signing key")
)

// Prober produces the current health of one tier. Implementations must not
// return a PQPass verdict without concrete evidence.
type Prober interface {
	Tier() Tier
	Probe(ctx context.Context) TierReport
}

// Channel submits a signed path report and returns the delay machine's
// signed decision.
type Channel interface {
	Submit(ctx context.Context, r PathReport) (PathDecision, error)
}

// Runner drives the Node-side control loop: probe all tiers, sign a report,
// submit it, apply the returned decision. It is the piece that makes the
// three-tier ladder actually switch at runtime.
type Runner struct {
	mu sync.Mutex

	nodeID    string
	reportKey ed25519.PrivateKey
	probes    []Prober
	channel   Channel
	manager   *Manager

	reportTTL time.Duration
	interval  time.Duration
	seq       uint64
	now       func() time.Time

	// LastError and LastDecision are exposed for status/audit output.
	lastError    error
	lastDecision *PathDecision
}

// RunnerConfig configures a Runner.
type RunnerConfig struct {
	NodeID    string
	ReportKey ed25519.PrivateKey
	Probes    []Prober
	Channel   Channel
	Manager   *Manager
	ReportTTL time.Duration
	Interval  time.Duration
}

// NewRunner validates the configuration and returns a Runner.
func NewRunner(cfg RunnerConfig) (*Runner, error) {
	if cfg.NodeID == "" {
		return nil, errors.New("transport: runner node id is required")
	}
	if len(cfg.ReportKey) != ed25519.PrivateKeySize {
		return nil, ErrNoReportKey
	}
	if len(cfg.Probes) == 0 {
		return nil, ErrNoProbes
	}
	if cfg.Channel == nil {
		return nil, ErrNoChannel
	}
	if cfg.Manager == nil {
		return nil, errors.New("transport: runner manager is required")
	}
	if cfg.ReportTTL <= 0 {
		cfg.ReportTTL = 30 * time.Second
	}
	if cfg.Interval <= 0 {
		cfg.Interval = 5 * time.Second
	}
	return &Runner{
		nodeID:    cfg.NodeID,
		reportKey: cfg.ReportKey,
		probes:    cfg.Probes,
		channel:   cfg.Channel,
		manager:   cfg.Manager,
		reportTTL: cfg.ReportTTL,
		interval:  cfg.Interval,
		now:       time.Now,
	}, nil
}

// Cycle runs one probe/report/decide round and returns the applied decision.
func (r *Runner) Cycle(ctx context.Context) (PathDecision, error) {
	now := r.now()
	tiers := make([]TierReport, 0, len(r.probes))
	for _, p := range r.probes {
		if p == nil {
			continue
		}
		tr := p.Probe(ctx)
		if tr.Tier == 0 {
			tr.Tier = p.Tier()
		}
		tiers = append(tiers, tr)
	}
	r.mu.Lock()
	r.seq++
	seq := r.seq
	r.mu.Unlock()

	report, err := NewReport(r.nodeID, seq, now, r.reportTTL, tiers)
	if err != nil {
		r.setError(err)
		return PathDecision{}, err
	}
	if err := report.Sign(r.reportKey); err != nil {
		r.setError(err)
		return PathDecision{}, err
	}
	decision, err := r.channel.Submit(ctx, report)
	if err != nil {
		r.setError(err)
		return PathDecision{}, err
	}
	if err := r.manager.ApplyDecision(decision); err != nil {
		r.setError(err)
		return PathDecision{}, err
	}
	r.mu.Lock()
	cp := decision
	r.lastDecision = &cp
	r.lastError = nil
	r.mu.Unlock()
	return decision, nil
}

// Run loops until the context is cancelled. A failing cycle is recorded and
// retried on the next tick; it never clears an already valid decision by
// itself, but the decision's own expiry does.
func (r *Runner) Run(ctx context.Context) error {
	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()
	for {
		if _, err := r.Cycle(ctx); err != nil && ctx.Err() == nil {
			// Keep going: the next cycle may succeed. The manager refuses
			// admission once the current decision expires.
			_ = err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// Status returns the last decision and last error for status/audit output.
func (r *Runner) Status() (PathDecision, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.lastDecision == nil {
		return PathDecision{}, r.lastError
	}
	return *r.lastDecision, r.lastError
}

// ActiveTier reports the currently admitted tier.
func (r *Runner) ActiveTier() (Tier, string, error) {
	return r.manager.Current()
}

// Admit implements the bridge path gate: it returns the admitted tier number
// or an error when no currently valid decision exists.
func (r *Runner) Admit() (int, error) {
	tier, _, err := r.manager.Current()
	if err != nil {
		return 0, err
	}
	return int(tier), nil
}

func (r *Runner) setError(err error) {
	r.mu.Lock()
	r.lastError = err
	r.mu.Unlock()
}

// String describes the runner without leaking keys.
func (r *Runner) String() string {
	return fmt.Sprintf("transport.Runner{node=%s probes=%d}", r.nodeID, len(r.probes))
}

package v2

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"sync"
	"time"
)

var (
	ErrDelayKey = errors.New("transport: delay signer key is not ed25519")
	ErrNoReport = errors.New("transport: no report for node")
)

// DelayMachine validates signed Node path reports and issues signed path
// decisions. It holds no sockets; the transport that receives/decides reports
// feeds these methods. The maxAge/clockSkew values enforce report freshness.
type DelayMachine struct {
	mu        sync.Mutex
	nodePub   map[string]ed25519.PublicKey
	signPub   ed25519.PublicKey
	signPriv  ed25519.PrivateKey
	nodeSeq   map[string]uint64
	reports   map[string]PathReport
	arbiters  map[string]*Arbiter
	maxAge    time.Duration
	clockSkew time.Duration
	now       func() time.Time
}

// NewDelayMachine constructs a registry. signPriv is the delay machine's
// ed25519 private key used to authenticate decisions.
func NewDelayMachine(signPriv ed25519.PrivateKey, maxAge, clockSkew time.Duration) (*DelayMachine, error) {
	if len(signPriv) != ed25519.PrivateKeySize {
		return nil, ErrDelayKey
	}
	pub := append(ed25519.PublicKey(nil), signPriv.Public().(ed25519.PublicKey)...)
	return &DelayMachine{
		nodePub:   map[string]ed25519.PublicKey{},
		signPub:   pub,
		signPriv:  append(ed25519.PrivateKey(nil), signPriv...),
		reports:   map[string]PathReport{},
		arbiters:  map[string]*Arbiter{},
		nodeSeq:   map[string]uint64{},
		maxAge:    maxAge,
		clockSkew: clockSkew,
		now:       time.Now,
	}, nil
}

// RegisterNode records the public key used to verify a Node's reports.
func (d *DelayMachine) RegisterNode(nodeID string, pub ed25519.PublicKey) error {
	if nodeID == "" {
		return errors.New("transport: node id is required")
	}
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("transport: node key is not ed25519")
	}
	d.mu.Lock()
	d.nodePub[nodeID] = append(ed25519.PublicKey(nil), pub...)
	d.mu.Unlock()
	return nil
}

// SubmitReport verifies and stores a report for its node. A Node cannot use
// another node's key or replay a stale report.
func (d *DelayMachine) SubmitReport(r PathReport) error {
	if err := r.Validate(); err != nil {
		return err
	}
	d.mu.Lock()
	pub, ok := d.nodePub[r.NodeID]
	now := time.Now()
	if d.now != nil {
		now = d.now()
	}
	d.mu.Unlock()
	if !ok {
		return fmt.Errorf("%w: %s", ErrNoReport, r.NodeID)
	}
	if err := r.Verify(pub); err != nil {
		return err
	}
	if err := r.CheckFreshness(now, d.maxAge, d.clockSkew); err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if prev, exists := d.reports[r.NodeID]; exists && r.Seq <= prev.Seq {
		return fmt.Errorf("%w: report seq %d <= last %d", ErrDecisionReplay, r.Seq, prev.Seq)
	}
	d.reports[r.NodeID] = r
	return nil
}

// Decide selects the highest-priority eligible tier for a node and signs the
// decision. A decision embeds the selected tier's PQ verdict and the exact
// report sequence it was based on.
func (d *DelayMachine) Decide(nodeID, reason string, ttl time.Duration) (PathDecision, error) {
	if ttl <= 0 {
		return PathDecision{}, errors.New("transport: decision ttl must be positive")
	}
	d.mu.Lock()
	r, ok := d.reports[nodeID]
	d.nodeSeq[nodeID]++
	seq := d.nodeSeq[nodeID]
	now := time.Now()
	if d.now != nil {
		now = d.now()
	}
	d.mu.Unlock()
	if !ok {
		return PathDecision{}, fmt.Errorf("%w: %s", ErrNoReport, nodeID)
	}
	// Run the free-switch arbiter: it may keep the incumbent, fail over, or
	// switch after hysteresis and consecutive wins.
	arb := d.arbiterFor(nodeID)
	sel, err := arb.Select(r.Tiers, now, DefaultSwitchPolicy())
	if err != nil {
		return PathDecision{}, err
	}
	selected := sel.Tier
	var pq PQVerdict
	for _, tr := range r.Tiers {
		if tr.Tier == selected {
			pq = tr.PQ
			break
		}
	}
	id, err := RandomID()
	if err != nil {
		return PathDecision{}, err
	}
	decision := PathDecision{
		NodeID: nodeID, Seq: seq, ReportSeq: r.Seq, Selected: selected, PQ: pq,
		DecisionID: id, ExpiresAt: now.Add(ttl).UTC().Format(time.RFC3339),
		Reason: reason, Middlebox: selected == TierDelayRelay,
	}
	if err := decision.Sign(d.signPriv); err != nil {
		return PathDecision{}, err
	}
	return decision, nil
}

// NodePathState is the persistent per-node control state on the delay machine.
type NodePathState struct {
	LastReportSeq uint64       `json:"last_report_seq"`
	DecisionSeq   uint64       `json:"decision_seq"`
	Arbiter       ArbiterState `json:"arbiter"`
}

// MachineState is the serializable delay-machine path state.
type MachineState struct {
	Nodes map[string]NodePathState `json:"nodes"`
}

// ExportState returns a snapshot for persistence. path-control is a short-lived
// forced command, so the caller must save this after each handled report.
func (d *DelayMachine) ExportState() MachineState {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := MachineState{Nodes: map[string]NodePathState{}}
	for id := range d.nodePub {
		ns := NodePathState{}
		if r, ok := d.reports[id]; ok {
			ns.LastReportSeq = r.Seq
		}
		ns.DecisionSeq = d.nodeSeq[id]
		if a, ok := d.arbiters[id]; ok {
			ns.Arbiter = a.Snapshot()
		}
		out.Nodes[id] = ns
	}
	return out
}

// ImportState restores persisted path state before any report is submitted.
func (d *DelayMachine) ImportState(s MachineState) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	for id, ns := range s.Nodes {
		if ns.DecisionSeq > 0 {
			d.nodeSeq[id] = ns.DecisionSeq
		}
		if ns.LastReportSeq > 0 {
			// Restore the last report sequence so replays are rejected across
			// process restarts. Reconstruct a minimal report record.
			d.reports[id] = PathReport{NodeID: id, Seq: ns.LastReportSeq}
		}
		d.arbiterForLocked(id).Restore(ns.Arbiter)
	}
	return nil
}

// arbiterForLocked returns an arbiter while d.mu is already held.
func (d *DelayMachine) arbiterForLocked(nodeID string) *Arbiter {
	if d.arbiters == nil {
		d.arbiters = map[string]*Arbiter{}
	}
	a, ok := d.arbiters[nodeID]
	if !ok {
		a = NewArbiter()
		d.arbiters[nodeID] = a
	}
	return a
}

// arbiterFor returns the per-node switch state machine.
func (d *DelayMachine) arbiterFor(nodeID string) *Arbiter {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.arbiterForLocked(nodeID)
}

// PublicKey returns the delay machine's decision verification key.
func (d *DelayMachine) PublicKey() ed25519.PublicKey {
	return append(ed25519.PublicKey(nil), d.signPub...)
}

// SetNow overrides the clock for deterministic tests.
func (d *DelayMachine) SetNow(f func() time.Time) {
	d.mu.Lock()
	d.now = f
	d.mu.Unlock()
}

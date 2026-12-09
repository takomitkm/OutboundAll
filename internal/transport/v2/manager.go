package v2

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"sync"
	"time"
)

var (
	ErrNoPath  = errors.New("transport: no valid path decision")
	ErrNotNode = errors.New("transport: manager configured for a different node")
	ErrNilKey  = errors.New("transport: nil verification key")
)

// Manager is the Node-side gate. It is deliberately tiny: accept only
// signed, node-bound, unexpired, monotonic decisions for PQ-pass tiers.
// The real network transport that carries decisions feeds ApplyDecision.
type Manager struct {
	mu       sync.Mutex
	nodeID   string
	delayPub ed25519.PublicKey
	now      func() time.Time

	lastSeq uint64
	active  *PathDecision
}

func NewManager(nodeID string, delayPub ed25519.PublicKey) (*Manager, error) {
	if nodeID == "" {
		return nil, errors.New("transport: node id is required")
	}
	if len(delayPub) != ed25519.PublicKeySize {
		return nil, ErrNilKey
	}
	return &Manager{
		nodeID: nodeID, delayPub: append(ed25519.PublicKey(nil), delayPub...), now: time.Now,
	}, nil
}

// ApplyDecision atomically validates and installs a decision. It never
// replaces a newer decision with an older one.
func (m *Manager) ApplyDecision(d PathDecision) error {
	if err := d.Verify(m.delayPub); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	if m.now != nil {
		now = m.now()
	}
	if err := d.CheckValid(m.nodeID, m.lastSeq, now); err != nil {
		return err
	}
	cp := d
	m.active = &cp
	m.lastSeq = d.Seq
	return nil
}

// Current returns the active tier and a label suitable for status/audit.
func (m *Manager) Current() (Tier, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active == nil {
		return 0, "NO_TRANSPORT", ErrNoPath
	}
	now := time.Now()
	if m.now != nil {
		now = m.now()
	}
	if err := m.active.CheckValid(m.nodeID, m.lastSeq-1, now); err != nil {
		return 0, "NO_TRANSPORT", fmt.Errorf("%w: %v", ErrNoPath, err)
	}
	label := "l4-mapper"
	if m.active.Middlebox {
		label = "application-middlebox"
	}
	return m.active.Selected, label, nil
}

// Admit gates a new session on a currently valid decision. Authorizer and
// WhoIs checks are separate; this method only enforces the path invariant.
func (m *Manager) Admit() (Tier, error) {
	tier, _, err := m.Current()
	return tier, err
}

// BridgeAdaptor exposes the Manager as a bridgev2.PathAdmitter without making
// the transport package depend on the bridge package.
func (m *Manager) BridgeAdaptor() interface{ Admit() (int, error) } {
	return pathAdaptor{m}
}

type pathAdaptor struct{ m *Manager }

func (a pathAdaptor) Admit() (int, error) {
	tier, err := a.m.Admit()
	return int(tier), err
}

// SetNow overrides the clock for deterministic tests. It is not part of the
// production API.
func (m *Manager) SetNow(f func() time.Time) {
	m.mu.Lock()
	m.now = f
	m.mu.Unlock()
}

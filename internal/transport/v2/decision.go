package v2

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

const decisionDomain = "outboundall/path-decision/v1\x00"

var (
	ErrDecisionSignature = errors.New("transport: bad decision signature")
	ErrDecisionStale     = errors.New("transport: decision expired")
	ErrDecisionReplay    = errors.New("transport: decision sequence regression")
	ErrDecisionNode      = errors.New("transport: decision for different node")
)

// PathDecision is the authenticated delay-machine → Node selection. It is
// valid only for its node, within its expiry, and with a sequence strictly
// greater than the last decision applied by that Node.
type PathDecision struct {
	NodeID     string    `json:"node_id"`
	Seq        uint64    `json:"seq"`
	ReportSeq  uint64    `json:"report_seq"`
	Selected   Tier      `json:"selected_tier"`
	PQ         PQVerdict `json:"pq"`
	DecisionID string    `json:"decision_id"`
	ExpiresAt  string    `json:"expires_at"`
	Reason     string    `json:"reason,omitempty"`
	Middlebox  bool      `json:"middlebox"`
	Signature  string    `json:"signature,omitempty"` // hex ed25519
}

// Validate checks structure and tier invariants.
func (d *PathDecision) Validate() error {
	if d.NodeID == "" {
		return errors.New("transport: decision node_id is required")
	}
	if d.Seq == 0 {
		return errors.New("transport: decision seq must be > 0")
	}
	if d.ReportSeq == 0 {
		return errors.New("transport: decision report_seq must be > 0")
	}
	if !d.Selected.Valid() {
		return fmt.Errorf("%w: selected %d", ErrBadTier, int(d.Selected))
	}
	if err := d.PQ.Validate(); err != nil {
		return err
	}
	if d.PQ.Status != PQPass {
		return fmt.Errorf("transport: decision selected a non-PQ tier: %s", d.PQ.Status)
	}
	if d.DecisionID == "" {
		return errors.New("transport: decision_id is required")
	}
	if _, err := time.Parse(time.RFC3339, d.ExpiresAt); err != nil {
		return fmt.Errorf("transport: bad decision expires_at: %w", err)
	}
	if d.Middlebox != (d.Selected == TierDelayRelay) {
		return errors.New("transport: middlebox flag does not match tier")
	}
	return nil
}

func (d PathDecision) canonicalPayload() ([]byte, error) {
	d.Signature = ""
	return json.Marshal(d)
}

// Sign attaches an ed25519 signature over the domain-separated canonical JSON.
func (d *PathDecision) Sign(key ed25519.PrivateKey) error {
	if len(key) != ed25519.PrivateKeySize {
		return errors.New("transport: decision signing key is not ed25519")
	}
	if err := d.Validate(); err != nil {
		return err
	}
	payload, err := d.canonicalPayload()
	if err != nil {
		return err
	}
	sig := ed25519.Sign(key, append([]byte(decisionDomain), payload...))
	d.Signature = hex.EncodeToString(sig)
	return nil
}

// Verify checks the delay-machine signature. Freshness and node binding are
// checked separately so callers can report precise failure categories.
func (d PathDecision) Verify(pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("transport: decision verify key is not ed25519")
	}
	if d.Signature == "" {
		return ErrDecisionSignature
	}
	sig, err := hex.DecodeString(d.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return ErrDecisionSignature
	}
	payload, err := d.canonicalPayload()
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, append([]byte(decisionDomain), payload...), sig) {
		return ErrDecisionSignature
	}
	return nil
}

// CheckValid verifies node binding, expiry, and monotonic sequence against
// the last applied decision. lastSeq == 0 means no decision has been applied.
func (d PathDecision) CheckValid(nodeID string, lastSeq uint64, now time.Time) error {
	if err := d.Validate(); err != nil {
		return err
	}
	if d.NodeID != nodeID {
		return fmt.Errorf("%w: got %q want %q", ErrDecisionNode, d.NodeID, nodeID)
	}
	expires, _ := time.Parse(time.RFC3339, d.ExpiresAt) // Validate already parsed it.
	if now.After(expires) {
		return fmt.Errorf("%w: expired at %s", ErrDecisionStale, d.ExpiresAt)
	}
	if d.Seq <= lastSeq {
		return fmt.Errorf("%w: got %d last %d", ErrDecisionReplay, d.Seq, lastSeq)
	}
	return nil
}

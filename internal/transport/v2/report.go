package v2

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

const (
	reportVersion = 1
	reportDomain  = "outboundall/path-report/v1\x00"
)

var (
	ErrReportSignature = errors.New("transport: bad report signature")
	ErrReportExpired   = errors.New("transport: report expired")
	ErrReportFreshness = errors.New("transport: report timestamp outside allowed window")
	ErrReportDuplicate = errors.New("transport: duplicate tier in report")
)

// TierReport is the Node-observed state of one tier.
type TierReport struct {
	Tier          Tier              `json:"tier"`
	Reachability  Reachability      `json:"reachability"`
	PQ            PQVerdict         `json:"pq"`
	LatencyMS     int64             `json:"latency_ms,omitempty"`
	LastSuccess   string            `json:"last_success,omitempty"` // RFC3339
	VersionFacts  map[string]string `json:"version_facts,omitempty"`
	ErrorCategory string            `json:"error_category,omitempty"`
}

// PathReport is the authenticated Node → delay-machine health report.
type PathReport struct {
	Version   int          `json:"version"`
	NodeID    string       `json:"node_id"`
	Seq       uint64       `json:"seq"`
	IssuedAt  string       `json:"issued_at"`  // RFC3339
	ExpiresAt string       `json:"expires_at"` // RFC3339
	Tiers     []TierReport `json:"tiers"`
	Signature string       `json:"signature,omitempty"` // hex ed25519
}

// Validate checks structure, tier uniqueness, and PQ evidence rules. It does
// not verify the signature; call Verify for that.
func (r *PathReport) Validate() error {
	if r.Version != reportVersion {
		return fmt.Errorf("transport: unsupported report version %d", r.Version)
	}
	if r.NodeID == "" {
		return errors.New("transport: report node_id is required")
	}
	if r.Seq == 0 {
		return errors.New("transport: report seq must be > 0")
	}
	issued, err := time.Parse(time.RFC3339, r.IssuedAt)
	if err != nil {
		return fmt.Errorf("transport: bad issued_at: %w", err)
	}
	expires, err := time.Parse(time.RFC3339, r.ExpiresAt)
	if err != nil {
		return fmt.Errorf("transport: bad expires_at: %w", err)
	}
	if !expires.After(issued) {
		return errors.New("transport: report expires_at must be after issued_at")
	}
	if len(r.Tiers) == 0 {
		return errors.New("transport: report has no tiers")
	}
	seen := map[Tier]bool{}
	for i := range r.Tiers {
		t := r.Tiers[i]
		if !t.Tier.Valid() {
			return fmt.Errorf("%w: %d", ErrBadTier, int(t.Tier))
		}
		if seen[t.Tier] {
			return fmt.Errorf("%w: %s", ErrReportDuplicate, t.Tier)
		}
		seen[t.Tier] = true
		if !t.Reachability.Valid() {
			return fmt.Errorf("transport: tier %s has invalid reachability %q", t.Tier, t.Reachability)
		}
		if err := t.PQ.Validate(); err != nil {
			return fmt.Errorf("transport: tier %s: %w", t.Tier, err)
		}
	}
	return nil
}

// Sign attaches an ed25519 signature over the domain-separated canonical JSON.
func (r *PathReport) Sign(key ed25519.PrivateKey) error {
	if len(key) != ed25519.PrivateKeySize {
		return errors.New("transport: report signing key is not ed25519")
	}
	if err := r.Validate(); err != nil {
		return err
	}
	payload, err := r.canonicalPayload()
	if err != nil {
		return err
	}
	sig := ed25519.Sign(key, append([]byte(reportDomain), payload...))
	r.Signature = hex.EncodeToString(sig)
	return nil
}

// Verify checks the ed25519 signature. It does not check freshness.
func (r PathReport) Verify(pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("transport: report verify key is not ed25519")
	}
	if r.Signature == "" {
		return ErrReportSignature
	}
	sig, err := hex.DecodeString(r.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return ErrReportSignature
	}
	payload, err := r.canonicalPayload()
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, append([]byte(reportDomain), payload...), sig) {
		return ErrReportSignature
	}
	return nil
}

// CheckFreshness rejects reports outside [now-maxAge, now+clockSkew].
func (r PathReport) CheckFreshness(now time.Time, maxAge, clockSkew time.Duration) error {
	issued, err := time.Parse(time.RFC3339, r.IssuedAt)
	if err != nil {
		return fmt.Errorf("transport: bad issued_at: %w", err)
	}
	expires, err := time.Parse(time.RFC3339, r.ExpiresAt)
	if err != nil {
		return fmt.Errorf("transport: bad expires_at: %w", err)
	}
	if now.After(expires) {
		return fmt.Errorf("%w: expired at %s", ErrReportExpired, r.ExpiresAt)
	}
	if issued.After(now.Add(clockSkew)) {
		return fmt.Errorf("%w: issued in the future: %s", ErrReportFreshness, r.IssuedAt)
	}
	if maxAge > 0 && now.Sub(issued) > maxAge {
		return fmt.Errorf("%w: issued %s ago (max %s)", ErrReportFreshness, now.Sub(issued), maxAge)
	}
	return nil
}

// canonicalPayload marshals the report without its signature field. Go's
// struct field order is stable, and time fields are strings, so the bytes are
// deterministic for both signer and verifier.
func (r PathReport) canonicalPayload() ([]byte, error) {
	r.Signature = ""
	return json.Marshal(r)
}

// NewReport creates a report with the transport's standard version and
// timestamps. The caller must sign it.
func NewReport(nodeID string, seq uint64, now time.Time, ttl time.Duration, tiers []TierReport) (PathReport, error) {
	if ttl <= 0 {
		return PathReport{}, errors.New("transport: report ttl must be positive")
	}
	r := PathReport{
		Version:   reportVersion,
		NodeID:    nodeID,
		Seq:       seq,
		IssuedAt:  now.UTC().Format(time.RFC3339),
		ExpiresAt: now.Add(ttl).UTC().Format(time.RFC3339),
		Tiers:     tiers,
	}
	if err := r.Validate(); err != nil {
		return PathReport{}, err
	}
	return r, nil
}

// RandomID returns a 128-bit hex identifier for decisions.
func RandomID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// Package sshca implements OutboundAll's short-lived SSH User CA issuance.
// It signs OpenSSH user certificates only for verified Headscale users with
// an explicit grant to the target Node and OS principal.
package sshca

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

var (
	ErrNotImplemented = errors.New("sshca: not implemented")
	ErrUnauthorized   = errors.New("sshca: user not authorized for node")
	ErrPrincipal      = errors.New("sshca: principal not allowed for node")
	ErrBadPublicKey   = errors.New("sshca: invalid client public key")
	ErrBadTTL         = errors.New("sshca: invalid certificate lifetime")
	ErrRevoked        = errors.New("sshca: user or device revoked")
	ErrNoCAKey        = errors.New("sshca: CA private key is not ed25519")
)

const (
	DefaultTTL   int64 = 300
	MaxTTL       int64 = 900
	CertTypeUser       = ssh.UserCert
)

// VerifiedIdentity is produced by the Control service from an authenticated
// Tailnet WhoIs result. Claimed fields in a request cannot override it.
type VerifiedIdentity struct {
	UserID   string
	DeviceID string
}

// IssueRequest is the CA request. UserID/DeviceID in the request body cannot
// override Verified; the Control service supplies that from WhoIs.
type IssueRequest struct {
	Verified     VerifiedIdentity
	NodeID       string
	Principal    string
	ClientPubKey []byte
	TTL          int64
	KeyID        string
}

// Certificate is the issued credential. It never contains private material.
type Certificate struct {
	KeyID          string
	OpenSSHCert    string
	IssuedAt       int64
	ExpiresAt      int64
	Principal      string
	NodeID         string
	VerifiedUserID string
}

// GrantPolicy answers whether a verified user may use a principal on a Node.
type GrantPolicy interface {
	Allows(userID, nodeID, principal string) bool
}

// RevocationSource reports revoked users/devices.
type RevocationSource interface {
	IsRevoked(userID, deviceID string) bool
}

// Auditor records CA events.
type Auditor interface {
	RecordCA(action, keyID, detail string) error
}

// Signer owns the CA private key and grant policy.
type Signer struct {
	caKey   ed25519.PrivateKey
	policy  GrantPolicy
	revoked RevocationSource
	auditor Auditor
	now     func() time.Time
	mu      sync.Mutex
	keySeq  uint64
}

// NewSigner validates the CA key and dependencies.
func NewSigner(caKey ed25519.PrivateKey, policy GrantPolicy, revoked RevocationSource, auditor Auditor) (*Signer, error) {
	if len(caKey) != ed25519.PrivateKeySize {
		return nil, ErrNoCAKey
	}
	if policy == nil || revoked == nil || auditor == nil {
		return nil, errors.New("sshca: policy, revocation source and auditor are required")
	}
	return &Signer{caKey: caKey, policy: policy, revoked: revoked, auditor: auditor, now: time.Now}, nil
}

// Issue validates the request and returns a short-lived OpenSSH user cert.
func (s *Signer) Issue(req IssueRequest) (Certificate, error) {
	if s == nil {
		return Certificate{}, ErrNoCAKey
	}
	if req.Verified.UserID == "" || req.Verified.DeviceID == "" || req.NodeID == "" || req.Principal == "" {
		return Certificate{}, errors.New("sshca: verified identity, node and principal are required")
	}
	if s.revoked.IsRevoked(req.Verified.UserID, req.Verified.DeviceID) {
		return Certificate{}, ErrRevoked
	}
	if !s.policy.Allows(req.Verified.UserID, req.NodeID, req.Principal) {
		// Keep the message specific enough for the red tests and audit clarity.
		if !s.policy.Allows(req.Verified.UserID, req.NodeID, "") {
			return Certificate{}, fmt.Errorf("%w: user %s node %s", ErrUnauthorized, req.Verified.UserID, req.NodeID)
		}
		return Certificate{}, fmt.Errorf("%w: %s on %s", ErrPrincipal, req.Principal, req.NodeID)
	}
	pub, err := parseClientKey(req.ClientPubKey)
	if err != nil {
		return Certificate{}, err
	}
	ttl := req.TTL
	if ttl == 0 {
		ttl = DefaultTTL
	}
	if ttl <= 0 || ttl > MaxTTL {
		return Certificate{}, fmt.Errorf("%w: %d seconds", ErrBadTTL, ttl)
	}
	now := s.now()
	cert, keyID, err := s.sign(pub, req, now, ttl)
	if err != nil {
		return Certificate{}, err
	}
	out := Certificate{
		KeyID: keyID, OpenSSHCert: cert, IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Duration(ttl) * time.Second).Unix(),
		Principal: req.Principal, NodeID: req.NodeID, VerifiedUserID: req.Verified.UserID,
	}
	if err := s.auditor.RecordCA("issue", keyID, fmt.Sprintf("user=%s node=%s principal=%s ttl=%d", req.Verified.UserID, req.NodeID, req.Principal, ttl)); err != nil {
		return Certificate{}, fmt.Errorf("sshca: audit: %w", err)
	}
	return out, nil
}

// Renew rechecks authorization and revocation before issuing a fresh cert.
func (s *Signer) Renew(old Certificate, req IssueRequest) (Certificate, error) {
	if old.VerifiedUserID == "" || old.Principal == "" || old.NodeID == "" {
		return Certificate{}, errors.New("sshca: invalid prior certificate metadata")
	}
	if s.revoked.IsRevoked(req.Verified.UserID, req.Verified.DeviceID) || s.revoked.IsRevoked(old.VerifiedUserID, "") {
		return Certificate{}, ErrRevoked
	}
	return s.Issue(req)
}

func (s *Signer) sign(pub ssh.PublicKey, req IssueRequest, now time.Time, ttl int64) (string, string, error) {
	s.mu.Lock()
	s.keySeq++
	seq := s.keySeq
	s.mu.Unlock()

	caSigner, err := ssh.NewSignerFromKey(s.caKey)
	if err != nil {
		return "", "", err
	}
	keyID := fmt.Sprintf("oa-v2:%s:%s:%s:%d:%d", req.Verified.UserID, req.NodeID, req.Principal, now.Unix(), seq)
	if req.KeyID != "" {
		keyID = req.KeyID + ":" + fmt.Sprintf("%d:%d", now.Unix(), seq)
	}
	cert := &ssh.Certificate{
		Key:             pub,
		CertType:        CertTypeUser,
		KeyId:           keyID,
		ValidPrincipals: []string{req.Principal},
		ValidAfter:      uint64(now.Add(-30 * time.Second).Unix()),
		ValidBefore:     uint64(now.Add(time.Duration(ttl) * time.Second).Unix()),
		Permissions: ssh.Permissions{
			Extensions: map[string]string{
				"outboundall-node": req.NodeID,
				"outboundall-user": req.Verified.UserID,
			},
		},
	}
	if err := cert.SignCert(rand.Reader, caSigner); err != nil {
		return "", "", err
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert)))
	return line, keyID, nil
}

func parseClientKey(raw []byte) (ssh.PublicKey, error) {
	text := strings.TrimSpace(string(raw))
	if strings.HasPrefix(text, "ssh-") || strings.HasPrefix(text, "ecdsa-") || strings.HasPrefix(text, "sk-") {
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(text))
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrBadPublicKey, err)
		}
		return pub, nil
	}
	pub, err := ssh.ParsePublicKey(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadPublicKey, err)
	}
	return pub, nil
}

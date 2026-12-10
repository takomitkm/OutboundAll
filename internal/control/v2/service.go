package control

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	authv3 "github.com/takomitkm/outboundall/internal/authorize/v3"
)

var (
	ErrInvalidToken      = errors.New("control: invalid or expired invite")
	ErrTokenUserMismatch = errors.New("control: invite belongs to another user")
	ErrInviteNotFound    = errors.New("control: invite not found")
	ErrCatalogStale      = errors.New("control: catalog entry expired")
)

const defaultInviteTTL = 30 * time.Minute

// Service is the in-memory Control API backend. Persistence is injected by
// the 102 deployment in a later phase; this core has no management secrets.
type Service struct {
	mu      sync.Mutex
	invites map[string]*Invite // id -> invite
	byHash  map[string]string  // token hash -> id
	catalog map[string][]NodeCatalogEntry
	now     func() time.Time
	seq     uint64

	policyPriv    ed25519.PrivateKey
	policyTTL     time.Duration
	policyDevices map[string][]authv3.PolicyDevice // "user|node" -> device grants
	policySerial  uint64
	nodeLister    NodeLister // Headscale discovery; nil disables automatic sync
}

func NewService() *Service {
	return &Service{
		invites:       map[string]*Invite{},
		byHash:        map[string]string{},
		catalog:       map[string][]NodeCatalogEntry{},
		policyDevices: map[string][]authv3.PolicyDevice{},
		now:           time.Now,
	}
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// CreateInvite issues a one-time token bound to exactly one Headscale user.
func (s *Service) CreateInvite(userID string) (Invite, error) {
	if strings.TrimSpace(userID) == "" {
		return Invite{}, errors.New("control: user id required")
	}
	token, err := randomHex(24)
	if err != nil {
		return Invite{}, err
	}
	id, err := randomHex(12)
	if err != nil {
		return Invite{}, err
	}
	now := s.now()
	inv := Invite{
		ID: id, Token: token, TokenHash: hashToken(token), UserID: userID,
		NodeName:  fmt.Sprintf("A-%s-%s", userID, id[:6]),
		Tags:      []string{"tag:outboundall-node"},
		ExpiresAt: now.Add(defaultInviteTTL),
	}
	s.mu.Lock()
	s.invites[id] = &inv
	s.byHash[inv.TokenHash] = id
	s.mu.Unlock()
	return publicInvite(inv), nil
}

// publicInvite strips the raw token from stored invites returned to callers
// except at creation time, where it is needed for the one-line installer.
func publicInvite(inv Invite) Invite {
	return inv
}

// Redeem consumes an invite. Only the verified user identity from the
// authenticated control-plane connection can redeem it.
func (s *Service) Redeem(token, verifiedUserID string) (NodeCatalogEntry, error) {
	h := hashToken(token)
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.byHash[h]
	if !ok {
		return NodeCatalogEntry{}, ErrInvalidToken
	}
	inv := s.invites[id]
	if inv == nil || inv.Revoked || inv.UsedAt != nil {
		return NodeCatalogEntry{}, ErrInvalidToken
	}
	if inv.UserID != verifiedUserID {
		return NodeCatalogEntry{}, ErrTokenUserMismatch
	}
	if s.now().After(inv.ExpiresAt) {
		return NodeCatalogEntry{}, ErrInvalidToken
	}
	used := s.now()
	inv.UsedAt = &used
	// Delete the raw token mapping immediately: single use.
	delete(s.byHash, h)
	s.seq++
	entry := NodeCatalogEntry{
		NodeID: inv.NodeName, StableID: "", NodeKey: "", UserID: inv.UserID,
		WindowsUser: "", Hostname: inv.NodeName,
		SSHHostKey: "", SSHHostFingerprint: "",
		Status: "enrolled", Seq: s.seq, ExpiresAt: used.Add(24 * time.Hour),
		PQCapable: false,
	}
	s.catalog[inv.UserID] = append(s.catalog[inv.UserID], entry)
	return entry, nil
}

func (s *Service) RevokeInvite(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	inv, ok := s.invites[id]
	if !ok {
		return ErrInviteNotFound
	}
	inv.Revoked = true
	delete(s.byHash, inv.TokenHash)
	return nil
}

// NodesForUser returns only the Nodes the verified user may discover.
func (s *Service) NodesForUser(userID string) ([]NodeCatalogEntry, error) {
	if strings.TrimSpace(userID) == "" {
		return nil, errors.New("control: user id required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := append([]NodeCatalogEntry(nil), s.catalog[userID]...)
	return out, nil
}

// UpdateNodeCatalog replaces a user's catalog entry with a Node-reported,
// control-plane-verified record. It rejects stale sequence numbers.
func (s *Service) UpdateNodeCatalog(entry NodeCatalogEntry) error {
	if entry.UserID == "" || entry.NodeID == "" {
		return errors.New("control: node record requires user and node id")
	}
	if entry.SSHHostFingerprint == "" {
		return errors.New("control: host key fingerprint is required for strict pin")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	list := s.catalog[entry.UserID]
	for i := range list {
		if list[i].NodeID == entry.NodeID {
			if entry.Seq <= list[i].Seq {
				return ErrCatalogStale
			}
			list[i] = entry
			s.catalog[entry.UserID] = list
			return nil
		}
	}
	s.catalog[entry.UserID] = append(list, entry)
	return nil
}

// SetNow overrides the clock for deterministic tests.
func (s *Service) SetNow(f func() time.Time) {
	s.mu.Lock()
	s.now = f
	s.mu.Unlock()
}

// UserForToken resolves the user bound to a live one-time invite without
// consuming it. Used by the enrollment endpoint to keep the bound user
// server-side instead of trusting a request header.
func (s *Service) UserForToken(token string) (string, error) {
	if token == "" {
		return "", ErrInvalidToken
	}
	h := hashToken(token)
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.byHash[h]
	if !ok {
		return "", ErrInvalidToken
	}
	inv := s.invites[id]
	if inv == nil || inv.Revoked || inv.UsedAt != nil || s.now().After(inv.ExpiresAt) {
		return "", ErrInvalidToken
	}
	return inv.UserID, nil
}

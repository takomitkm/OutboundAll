package control

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	authv3 "github.com/takomitkm/outboundall/internal/authorize/v3"
)

var ErrPolicyNotConfigured = errors.New("control: policy signer not configured")

const defaultPolicyTTL = 5 * time.Minute

// SetPolicySigner configures the Control signing key used for /policy.
func (s *Service) SetPolicySigner(priv ed25519.PrivateKey, ttl time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.policyPriv = append(ed25519.PrivateKey(nil), priv...)
	if ttl <= 0 {
		ttl = defaultPolicyTTL
	}
	s.policyTTL = ttl
}

// RegisterPolicyDevice records a device grant for a user+node. The admin
// endpoint uses this surface; automatic Headscale discovery uses
// SyncPolicyDevicesFromHeadscale and ends in the same policy_devices store.
func (s *Service) RegisterPolicyDevice(userID, nodeID, stableID, nodeKey string) error {
	if strings.TrimSpace(userID) == "" || strings.TrimSpace(nodeID) == "" ||
		strings.TrimSpace(stableID) == "" || strings.TrimSpace(nodeKey) == "" {
		return errors.New("control: user, node, stable id and node key are required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.registerPolicyDeviceLocked(userID, nodeID, stableID, nodeKey)
	return err
}

// registerPolicyDeviceLocked records one grant and reports whether the
// stored device list changed. Callers must hold s.mu.
func (s *Service) registerPolicyDeviceLocked(userID, nodeID, stableID, nodeKey string) (bool, error) {
	key := userID + "|" + nodeID
	list := s.policyDevices[key]
	for i := range list {
		if list[i].StableID == stableID {
			if list[i].NodeKey == nodeKey {
				return false, nil
			}
			list[i].NodeKey = nodeKey
			s.policyDevices[key] = list
			return true, nil
		}
	}
	s.policyDevices[key] = append(list, authv3.PolicyDevice{StableID: stableID, NodeKey: nodeKey})
	return true, nil
}

// SetNodeLister configures automatic device discovery from Headscale.
func (s *Service) SetNodeLister(l NodeLister) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nodeLister = l
}

// SyncPolicyDevicesFromHeadscale pulls the current Headscale node list and
// registers every device owned by userID for nodeID. It never registers a
// device belonging to another user and never registers a node without a
// stable id or NodeKey. The returned count is the number of changed grants.
func (s *Service) SyncPolicyDevicesFromHeadscale(ctx context.Context, userID, nodeID string) (int, error) {
	if strings.TrimSpace(userID) == "" || strings.TrimSpace(nodeID) == "" {
		return 0, errors.New("control: user and node are required")
	}
	s.mu.Lock()
	lister := s.nodeLister
	s.mu.Unlock()
	if lister == nil {
		return 0, nil
	}
	nodes, err := lister.ListNodes(ctx)
	if err != nil {
		return 0, err
	}
	changed := 0
	for _, n := range nodes {
		if n.User.ID != userID || strings.TrimSpace(n.ID) == "" || strings.TrimSpace(n.NodeKey) == "" {
			continue
		}
		did, err := s.registerPolicyDevice(userID, nodeID, n.ID, n.NodeKey)
		if err != nil {
			return changed, err
		}
		if did {
			changed++
		}
	}
	return changed, nil
}

// registerPolicyDevice locks and delegates to registerPolicyDeviceLocked.
func (s *Service) registerPolicyDevice(userID, nodeID, stableID, nodeKey string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.registerPolicyDeviceLocked(userID, nodeID, stableID, nodeKey)
}

// IssuePolicy builds and signs a policy document for user+node. Each call
// increments the serial, so a Node rejects any replayed older document.
func (s *Service) IssuePolicy(userID, nodeID string, now time.Time) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.policyPriv) != ed25519.PrivateKeySize {
		return nil, ErrPolicyNotConfigured
	}
	if strings.TrimSpace(userID) == "" || strings.TrimSpace(nodeID) == "" {
		return nil, errors.New("control: user and node are required")
	}
	ttl := s.policyTTL
	if ttl <= 0 {
		ttl = defaultPolicyTTL
	}
	// The serial must be strictly increasing per (user,node) across Node
	// restarts and Control restarts. A time-based floor (milliseconds) means
	// a fresh Control process cannot issue a serial below one a Node already
	// applied (which would be rejected as stale forever).
	serial := uint64(now.UnixMilli())
	if serial <= s.policySerial {
		serial = s.policySerial + 1
	}
	s.policySerial = serial
	doc := authv3.PolicyDocument{
		Version:   1,
		UserID:    userID,
		NodeID:    nodeID,
		Devices:   append([]authv3.PolicyDevice(nil), s.policyDevices[userID+"|"+nodeID]...),
		IssuedAt:  now.UTC().Format(time.RFC3339),
		ExpiresAt: now.Add(ttl).UTC().Format(time.RFC3339),
		Serial:    serial,
	}
	return authv3.SignPolicy(s.policyPriv, doc)
}

// policyHandler serves the signed policy document for a user+node. The
// document is public-read but self-authenticating (ed25519), so no bearer
// token is required; a Node only trusts its pinned Control public key.
func policyHandler(svc *Service, persistPath string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodGet {
			writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		userID := r.URL.Query().Get("user")
		nodeID := r.URL.Query().Get("node")
		if userID == "" || nodeID == "" {
			writeErr(w, http.StatusBadRequest, "user and node required")
			return
		}
		if svc == nil {
			writeErr(w, http.StatusServiceUnavailable, "policy not configured")
			return
		}
		// Automatic device discovery: learn the user's current devices from
		// Headscale before signing. A discovery failure fails closed (503)
		// instead of serving a policy built from stale/partial data.
		changed, err := svc.SyncPolicyDevicesFromHeadscale(r.Context(), userID, nodeID)
		if err != nil {
			writeErr(w, http.StatusServiceUnavailable, "policy device discovery failed")
			return
		}
		if changed > 0 && persistPath != "" {
			if err := svc.Save(persistPath); err != nil {
				writeErr(w, http.StatusInternalServerError, "policy store write failed")
				return
			}
		}
		payload, err := svc.IssuePolicy(userID, nodeID, time.Now())
		if err != nil {
			if errors.Is(err, ErrPolicyNotConfigured) {
				writeErr(w, http.StatusServiceUnavailable, "policy not configured")
			} else {
				writeErr(w, http.StatusInternalServerError, "policy issuance failed")
			}
			return
		}
		_, _ = w.Write(payload)
	}
}

// adminPolicyHandler registers a device grant (authenticated admin surface).
func adminPolicyHandler(svc *Service, opts AdminOptions) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if opts.Token == "" {
			writeErr(w, http.StatusServiceUnavailable, "admin surface disabled")
			return
		}
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if !adminTokenOK(r.Header.Get("Authorization"), opts.Token) {
			writeErr(w, http.StatusUnauthorized, "invalid admin credential")
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 4<<10))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "bad request body")
			return
		}
		var req struct {
			UserID   string `json:"user_id"`
			NodeID   string `json:"node_id"`
			StableID string `json:"stable_id"`
			NodeKey  string `json:"node_key"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			writeErr(w, http.StatusBadRequest, "bad request json")
			return
		}
		if err := svc.RegisterPolicyDevice(req.UserID, req.NodeID, req.StableID, req.NodeKey); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if opts.PersistPath != "" {
			if err := svc.Save(opts.PersistPath); err != nil {
				writeErr(w, http.StatusInternalServerError, "persist policy device failed")
				return
			}
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}
}

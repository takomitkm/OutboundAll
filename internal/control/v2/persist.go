package control

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	authv3 "github.com/takomitkm/outboundall/internal/authorize/v3"
	"github.com/takomitkm/outboundall/internal/platform"
)

// storedInvite is the on-disk form: it deliberately has no Token field. Only
// the hash is persisted; the raw token exists only in the creation response.
type storedInvite struct {
	ID         string     `json:"id"`
	TokenHash  string     `json:"token_hash"`
	UserID     string     `json:"user_id"`
	NodeName   string     `json:"node_name"`
	Tags       []string   `json:"tags,omitempty"`
	ExpiresAt  time.Time  `json:"expires_at"`
	Revoked    bool       `json:"revoked,omitempty"`
	UsedAt     *time.Time `json:"used_at,omitempty"`
	InstallCmd string     `json:"install_cmd,omitempty"`
}

type storeDoc struct {
	Version       int                              `json:"version"`
	Seq           uint64                           `json:"seq"`
	Invites       []storedInvite                   `json:"invites"`
	Catalog       map[string][]NodeCatalogEntry    `json:"catalog"`
	PolicyDevices map[string][]authv3.PolicyDevice `json:"policy_devices,omitempty"`
}

const storeVersion = 1

// Save persists invites (hash-only) and the catalog atomically with
// restrictive permissions. The raw invite token is never written.
func (s *Service) Save(path string) error {
	if path == "" {
		return fmt.Errorf("control: store path required")
	}
	s.mu.Lock()
	doc := storeDoc{Version: storeVersion, Seq: s.seq, Catalog: map[string][]NodeCatalogEntry{},
		PolicyDevices: map[string][]authv3.PolicyDevice{}}
	for _, inv := range s.invites {
		doc.Invites = append(doc.Invites, storedInvite{
			ID: inv.ID, TokenHash: inv.TokenHash, UserID: inv.UserID,
			NodeName: inv.NodeName, Tags: append([]string(nil), inv.Tags...),
			ExpiresAt: inv.ExpiresAt, Revoked: inv.Revoked, UsedAt: inv.UsedAt,
			InstallCmd: inv.InstallCmd,
		})
	}
	for uid, list := range s.catalog {
		doc.Catalog[uid] = append([]NodeCatalogEntry(nil), list...)
	}
	for key, list := range s.policyDevices {
		doc.PolicyDevices[key] = append([]authv3.PolicyDevice(nil), list...)
	}
	s.mu.Unlock()

	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := platform.HardenFile(name); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// LoadService restores a service from disk. Invite raw tokens are gone by
// construction; only hashes and state (used/revoked) are reloaded.
func LoadService(path string) (*Service, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc storeDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("control: parse %s: %w", path, err)
	}
	if doc.Version != storeVersion {
		return nil, fmt.Errorf("control: unsupported store version %d", doc.Version)
	}
	s := NewService()
	s.seq = doc.Seq
	if doc.Catalog != nil {
		s.catalog = doc.Catalog
	}
	if doc.PolicyDevices != nil {
		s.policyDevices = doc.PolicyDevices
	}
	for _, st := range doc.Invites {
		inv := &Invite{
			ID: st.ID, TokenHash: st.TokenHash, UserID: st.UserID,
			NodeName: st.NodeName, Tags: append([]string(nil), st.Tags...),
			ExpiresAt: st.ExpiresAt, Revoked: st.Revoked, UsedAt: st.UsedAt,
			InstallCmd: st.InstallCmd,
		}
		s.invites[inv.ID] = inv
		if !inv.Revoked && inv.UsedAt == nil {
			s.byHash[inv.TokenHash] = inv.ID
		}
	}
	return s, nil
}

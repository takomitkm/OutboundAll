package v3

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/takomitkm/outboundall/internal/platform"
)

// Save writes the authorization registry atomically with restrictive
// permissions. No secret material is stored in this document.
func (r *Registry) Save(path string) error {
	if err := r.Validate(); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(r, "", "  ")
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

// Load reads and validates an authorization registry.
func Load(path string) (*Registry, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var r Registry
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("authorize-v3: parse %s: %w", path, err)
	}
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return &r, nil
}

// AppendAudit records an audited operation on a loaded registry and saves it.
func (r *Registry) AppendAudit(path, action, target, detail string, at time.Time) error {
	r.mu.Lock()
	r.Audit = append(r.Audit, AuditEvent{
		At: at.UTC().Format(time.RFC3339), Action: action, Target: target, Detail: detail,
	})
	r.mu.Unlock()
	return r.Save(path)
}

// RevokeUserAndSave persists a user revocation in one operation.
func (r *Registry) RevokeUserAndSave(path, userID string, at time.Time) error {
	if err := r.RevokeUser(userID, at); err != nil {
		return err
	}
	return r.Save(path)
}

// RevokeDeviceAndSave persists a device revocation in one operation.
func (r *Registry) RevokeDeviceAndSave(path, stableID string, at time.Time) error {
	if err := r.RevokeDevice(stableID, at); err != nil {
		return err
	}
	return r.Save(path)
}

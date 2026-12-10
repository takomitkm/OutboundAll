package sshca

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/takomitkm/outboundall/internal/platform"
)

// LoadOrCreateCAKey loads a standard-base64 ed25519 private key from path or
// generates and saves one with restrictive permissions. The key must remain
// on the Control service; it is never returned in API responses or logs.
func LoadOrCreateCAKey(path string) (ed25519.PrivateKey, error) {
	if path == "" {
		return nil, errors.New("sshca: CA key path required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if b, err := os.ReadFile(path); err == nil {
		raw, err := base64.StdEncoding.DecodeString(string(b))
		if err != nil {
			return nil, fmt.Errorf("sshca: decode CA key: %w", err)
		}
		if len(raw) != ed25519.PrivateKeySize {
			return nil, ErrNoCAKey
		}
		if err := platform.HardenFile(path); err != nil {
			return nil, err
		}
		return ed25519.PrivateKey(raw), nil
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(base64.StdEncoding.EncodeToString(priv)), 0o600); err != nil {
		return nil, err
	}
	if err := platform.HardenFile(tmp); err != nil {
		_ = os.Remove(tmp)
		return nil, err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return nil, err
	}
	return priv, nil
}

// CAPublicKeyAuthorizedKey renders the CA public key as an OpenSSH
// authorized_keys-compatible line for TrustedUserCAKeys.
func CAPublicKeyAuthorizedKey(priv ed25519.PrivateKey) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", ErrNoCAKey
	}
	return fmt.Sprintf("ssh-ed25519 %s OutboundAll-v2-User-CA",
		base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))), nil
}

package cli

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
)

// loadPolicyPublicKey reads a hex-encoded ed25519 public key (32 bytes) from
// a file. The key is the pinned Control policy signer.
func loadPolicyPublicKey(path string) (ed25519.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cli: policy key file: %w", err)
	}
	text := strings.TrimSpace(string(raw))
	key, err := hex.DecodeString(text)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, errors.New("cli: policy key must be 32 hex-encoded bytes")
	}
	return ed25519.PublicKey(key), nil
}

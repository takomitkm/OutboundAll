package installer

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
	"time"
)

// SignRelease builds the manifest for a payload using an ed25519 release key.
// The signature covers the canonical URL + lower-case SHA-256; the manifest
// never chooses its own trust anchor (the bootstrap pins the public key).

func SignRelease(url string, payload []byte, key ed25519.PrivateKey, expiresAt time.Time) (ReleaseManifest, error) {
	if !strings.HasPrefix(strings.ToLower(url), "https://") {
		return ReleaseManifest{}, fmt.Errorf("%w: release URL must be HTTPS", ErrBadRelease)
	}
	if len(key) != ed25519.PrivateKeySize {
		return ReleaseManifest{}, fmt.Errorf("%w: invalid ed25519 private key", ErrBadRelease)
	}
	if expiresAt.IsZero() || !expiresAt.After(time.Now()) {
		return ReleaseManifest{}, fmt.Errorf("%w: manifest expiry must be in the future", ErrBadRelease)
	}
	sum := sha256.Sum256(payload)
	pub := key.Public().(ed25519.PublicKey)
	m := ReleaseManifest{
		URL:       url,
		SHA256:    hex.EncodeToString(sum[:]),
		Signer:    hex.EncodeToString(pub),
		ExpiresAt: expiresAt.UTC().Format(time.RFC3339),
	}
	m.Signature = hex.EncodeToString(ed25519.Sign(key, []byte(m.canonical())))
	return m, nil
}

// LoadEd25519PrivateKey reads a PKCS#8 PEM or a hex-encoded ed25519 private
// key (32-byte seed or 64-byte expanded key). The caller owns the file and its
// permissions; key material is never logged or copied into the manifest.
func LoadEd25519PrivateKey(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%w: read private key: %v", ErrBadRelease, err)
	}
	if block, _ := pem.Decode(raw); block != nil {
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: parse PKCS#8 private key: %v", ErrBadRelease, err)
		}
		key, ok := parsed.(ed25519.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("%w: private key is not ed25519", ErrBadRelease)
		}
		if len(key) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("%w: invalid ed25519 private key", ErrBadRelease)
		}
		return key, nil
	}
	text := strings.TrimSpace(string(raw))
	decoded, err := hex.DecodeString(text)
	if err != nil {
		return nil, fmt.Errorf("%w: private key is neither PEM nor hex", ErrBadRelease)
	}
	switch len(decoded) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(decoded), nil
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(decoded), nil
	default:
		return nil, fmt.Errorf("%w: ed25519 private key must be 32-byte seed or 64-byte key", ErrBadRelease)
	}
}

package installer

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

var ErrBadRelease = errors.New("installer: release verification failed")

// ReleaseManifest binds a hosted installer payload to its exact bytes and a
// trusted signer. The signature covers the URL and digest so a swapped URL
// cannot be served under a valid payload signature.
type ReleaseManifest struct {
	URL       string `json:"url"`
	SHA256    string `json:"sha256"`
	Signer    string `json:"signer"`    // hex-encoded ed25519 public key
	Signature string `json:"signature"` // hex signature over canonical bytes
	ExpiresAt string `json:"expires_at,omitempty"`
}

func (m ReleaseManifest) canonical() string {
	return m.URL + "\n" + strings.ToLower(m.SHA256)
}

// ValidateRelease checks the manifest's own shape before any network fetch:
// HTTPS URL, full SHA-256, signer key, signature, unexpired manifest.
func ValidateRelease(m ReleaseManifest, now time.Time) error {
	if !strings.HasPrefix(strings.ToLower(m.URL), "https://") {
		return fmt.Errorf("%w: bootstrap URL must be HTTPS", ErrBadRelease)
	}
	if len(m.SHA256) != sha256.Size*2 || !isHex(m.SHA256) {
		return fmt.Errorf("%w: manifest SHA-256 is missing or malformed", ErrBadRelease)
	}
	if len(m.Signer) != ed25519.PublicKeySize*2 || !isHex(m.Signer) {
		return fmt.Errorf("%w: manifest signer key is missing or malformed", ErrBadRelease)
	}
	if len(m.Signature) != ed25519.SignatureSize*2 || !isHex(m.Signature) {
		return fmt.Errorf("%w: manifest signature is missing or malformed", ErrBadRelease)
	}
	if m.ExpiresAt == "" {
		return fmt.Errorf("%w: manifest expiry is required", ErrBadRelease)
	}
	exp, err := time.Parse(time.RFC3339, m.ExpiresAt)
	if err != nil {
		return fmt.Errorf("%w: manifest expiry is malformed: %v", ErrBadRelease, err)
	}
	if !now.Before(exp) {
		return fmt.Errorf("%w: manifest expired at %s", ErrBadRelease, m.ExpiresAt)
	}
	return nil
}

// trustedSignerSet normalizes and validates an out-of-band release trust set.
// Empty, malformed or duplicate entries reject the whole set (fail closed).
func trustedSignerSet(trustedSignerHexes []string) (map[string]struct{}, error) {
	if len(trustedSignerHexes) == 0 {
		return nil, fmt.Errorf("%w: at least one trusted release signer is required", ErrBadRelease)
	}
	seen := make(map[string]struct{}, len(trustedSignerHexes))
	for _, raw := range trustedSignerHexes {
		key := strings.ToLower(strings.TrimSpace(raw))
		if key == "" {
			return nil, fmt.Errorf("%w: trusted release signer list contains an empty key", ErrBadRelease)
		}
		if len(key) != ed25519.PublicKeySize*2 || !isHex(key) {
			return nil, fmt.Errorf("%w: trusted release signer key is malformed", ErrBadRelease)
		}
		if _, duplicate := seen[key]; duplicate {
			return nil, fmt.Errorf("%w: trusted release signer list contains a duplicate key", ErrBadRelease)
		}
		seen[key] = struct{}{}
	}
	return seen, nil
}

func requireTrustedSigner(m ReleaseManifest, trusted map[string]struct{}) error {
	signer := strings.ToLower(strings.TrimSpace(m.Signer))
	if _, ok := trusted[signer]; !ok {
		return fmt.Errorf("%w: manifest signer is not in the trusted release signer set", ErrBadRelease)
	}
	return nil
}

// VerifyReleaseManifest checks the manifest shape, the active trust set and
// the ed25519 signature **before** any payload is fetched. The caller can
// therefore reject a tampered manifest URL without making an attacker-chosen
// HTTP request; the full VerifyRelease still checks the payload digest.
func VerifyReleaseManifest(m ReleaseManifest, trustedSignerHexes []string, now time.Time) error {
	if err := ValidateRelease(m, now); err != nil {
		return err
	}
	trusted, err := trustedSignerSet(trustedSignerHexes)
	if err != nil {
		return err
	}
	if err := requireTrustedSigner(m, trusted); err != nil {
		return err
	}
	return verifyEd25519(m.Signer, m.Signature, m.canonical())
}

// VerifyRelease validates signature and payload digest before execution.
// It first validates the manifest shape (including expiry), then checks the
// ed25519 signature over the canonical URL+digest, then the payload digest.
func VerifyRelease(m ReleaseManifest, payload []byte, now time.Time) error {
	if err := ValidateRelease(m, now); err != nil {
		return err
	}
	if err := verifyEd25519(m.Signer, m.Signature, m.canonical()); err != nil {
		return err
	}
	sum := sha256.Sum256(payload)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), m.SHA256) {
		return fmt.Errorf("%w: payload SHA-256 mismatch", ErrBadRelease)
	}
	return nil
}

// VerifyReleaseWithTrustedSigner requires the manifest signer to equal the
// pinned release public key before applying the normal signature/digest
// checks. Without this binding any attacker could put their own key in the
// manifest's Signer field and sign their payload.
func VerifyReleaseWithTrustedSigner(m ReleaseManifest, payload []byte, trustedSignerHex string, now time.Time) error {
	if strings.TrimSpace(trustedSignerHex) == "" {
		return fmt.Errorf("%w: trusted release signer is required", ErrBadRelease)
	}
	if !strings.EqualFold(strings.TrimSpace(m.Signer), strings.TrimSpace(trustedSignerHex)) {
		return fmt.Errorf("%w: manifest signer does not match the pinned release key", ErrBadRelease)
	}
	return VerifyRelease(m, payload, now)
}

// VerifyReleaseWithTrustedSigners is the rotation-aware form: the manifest
// signer must be one of the currently pinned release keys. The trust set is
// supplied out of band; a manifest never chooses its own trust anchor. Any
// malformed or duplicate key rejects the whole set (fail closed), so an
// operator typo cannot silently widen trust.
func VerifyReleaseWithTrustedSigners(m ReleaseManifest, payload []byte, trustedSignerHexes []string, now time.Time) error {
	trusted, err := trustedSignerSet(trustedSignerHexes)
	if err != nil {
		return err
	}
	if err := requireTrustedSigner(m, trusted); err != nil {
		return err
	}
	return VerifyRelease(m, payload, now)
}

func isHex(s string) bool {
	for _, r := range s {
		if r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F' {
			continue
		}
		return false
	}
	return true
}

func verifyEd25519(pubHex, sigHex, message string) error {
	pub, err := hex.DecodeString(pubHex)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid signer key", ErrBadRelease)
	}
	sig, err := hex.DecodeString(sigHex)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: invalid signature", ErrBadRelease)
	}
	if !ed25519.Verify(pub, []byte(message), sig) {
		return fmt.Errorf("%w: signature does not match trusted signer", ErrBadRelease)
	}
	return nil
}

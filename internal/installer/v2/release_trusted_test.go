package installer

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"
)

// A manifest signed by an attacker key must not be accepted even though its
// own Signer field and signature are internally consistent. The trusted
// release key is supplied out of band by the bootstrap.
func TestVerifyReleaseWithTrustedSignerPinsKey(t *testing.T) {
	payload := []byte("hosted-installer-payload")
	now := time.Now()
	good, _ := signedManifest(t, "https://example.com/install.ps1?token=abc", payload)
	if err := VerifyReleaseWithTrustedSigner(good, payload, good.Signer, now); err != nil {
		t.Fatalf("trusted manifest rejected: %v", err)
	}
	attacker, _ := signedManifest(t, good.URL, payload)
	if attacker.Signer == good.Signer {
		t.Fatal("test generated duplicate signer")
	}
	if err := VerifyReleaseWithTrustedSigner(attacker, payload, good.Signer, now); err == nil {
		t.Fatal("signer-swapped manifest accepted")
	}
	if err := VerifyReleaseWithTrustedSigner(good, payload, attacker.Signer, now); err == nil {
		t.Fatal("manifest accepted under a different pinned signer")
	}
}

func TestTrustedSignerIsRequired(t *testing.T) {
	payload := []byte("payload")
	m, _ := signedManifest(t, "https://example.com/install.ps1", payload)
	if err := VerifyReleaseWithTrustedSigner(m, payload, "", time.Now()); err == nil {
		t.Fatal("empty trusted signer accepted")
	}
}

// sanity: the manifest digest covers exact payload bytes
func TestTrustedSignerDigestStillApplies(t *testing.T) {
	payload := []byte("payload")
	m, _ := signedManifest(t, "https://example.com/install.ps1", payload)
	sum := sha256.Sum256(payload)
	if m.SHA256 != hex.EncodeToString(sum[:]) || len(m.Signature) != ed25519.SignatureSize*2 {
		t.Fatalf("bad fixture: %+v", m)
	}
}

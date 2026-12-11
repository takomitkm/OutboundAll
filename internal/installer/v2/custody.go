package installer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// ReleaseSigner is the custody boundary: the product never reads the
// release private key. The signer returns a signature over the exact bytes
// passed to Sign; the public key is pinned out of band.
type ReleaseSigner interface {
	PublicKeyHex() string
	Sign(message []byte) ([]byte, error)
}

// SignReleaseWithSigner builds the manifest using an external signer. The
// signer receives only the canonical URL + lower SHA-256 bytes; the returned
// signature is verified locally against the pinned public key.
func SignReleaseWithSigner(url string, payload []byte, signer ReleaseSigner, expiresAt time.Time) (ReleaseManifest, error) {
	if !strings.HasPrefix(strings.ToLower(url), "https://") {
		return ReleaseManifest{}, fmt.Errorf("%w: release URL must be HTTPS", ErrBadRelease)
	}
	if expiresAt.IsZero() || !expiresAt.After(time.Now()) {
		return ReleaseManifest{}, fmt.Errorf("%w: manifest expiry must be in the future", ErrBadRelease)
	}
	if signer == nil {
		return ReleaseManifest{}, fmt.Errorf("%w: release signer is required", ErrBadRelease)
	}
	pubHex := strings.ToLower(strings.TrimSpace(signer.PublicKeyHex()))
	if len(pubHex) != ed25519.PublicKeySize*2 || !isHex(pubHex) {
		return ReleaseManifest{}, fmt.Errorf("%w: signer public key is malformed", ErrBadRelease)
	}
	sum := sha256.Sum256(payload)
	m := ReleaseManifest{
		URL:       url,
		SHA256:    hex.EncodeToString(sum[:]),
		Signer:    pubHex,
		ExpiresAt: expiresAt.UTC().Format(time.RFC3339),
	}
	sig, err := signer.Sign([]byte(m.canonical()))
	if err != nil {
		return ReleaseManifest{}, err
	}
	if len(sig) != ed25519.SignatureSize || !isHex(hex.EncodeToString(sig)) {
		return ReleaseManifest{}, fmt.Errorf("%w: signer returned a malformed signature", ErrBadRelease)
	}
	if err := verifyEd25519(pubHex, hex.EncodeToString(sig), m.canonical()); err != nil {
		return ReleaseManifest{}, fmt.Errorf("%w: signer signature does not match pinned public key", ErrBadRelease)
	}
	m.Signature = hex.EncodeToString(sig)
	return m, nil
}

// ExecSigner delegates signing to an external command (HSM client / remote
// signer). The canonical bytes go to stdin; a hex ed25519 signature is read
// from stdout. The private key is never passed in argv or via this package.
type ExecSigner struct {
	Path           string
	Args           []string
	PubKeyHex      string
	Timeout        time.Duration
	MaxOutputBytes int
}

func (s ExecSigner) PublicKeyHex() string { return s.PubKeyHex }

func (s ExecSigner) Sign(message []byte) ([]byte, error) {
	if strings.TrimSpace(s.Path) == "" {
		return nil, fmt.Errorf("%w: signer command is required", ErrBadRelease)
	}
	pubHex := strings.ToLower(strings.TrimSpace(s.PubKeyHex))
	pub, err := hex.DecodeString(pubHex)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: signer public key is malformed", ErrBadRelease)
	}
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	limit := s.MaxOutputBytes
	if limit <= 0 {
		limit = 4096
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, s.Path, s.Args...)
	cmd.Stdin = bytes.NewReader(message)
	out := &cappedBuffer{limit: limit}
	cmd.Stdout = out
	cmd.Stderr = &cappedBuffer{limit: limit}
	if err := cmd.Run(); err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return nil, fmt.Errorf("%w: signer command timed out", ErrBadRelease)
		}
		return nil, fmt.Errorf("%w: signer command failed: %v", ErrBadRelease, err)
	}
	if out.overflow {
		return nil, fmt.Errorf("%w: signer output exceeded %d bytes", ErrBadRelease, limit)
	}
	sig, err := hex.DecodeString(strings.TrimSpace(out.buf.String()))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("%w: signer returned a malformed signature", ErrBadRelease)
	}
	if !ed25519.Verify(pub, message, sig) {
		return nil, fmt.Errorf("%w: signer signature does not match pinned public key", ErrBadRelease)
	}
	return sig, nil
}

type cappedBuffer struct {
	buf      bytes.Buffer
	limit    int
	overflow bool
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	remain := b.limit - b.buf.Len()
	if remain <= 0 {
		b.overflow = true
		return len(p), nil
	}
	if len(p) > remain {
		b.overflow = true
		p = p[:remain]
	}
	_, _ = b.buf.Write(p)
	return len(p), nil
}

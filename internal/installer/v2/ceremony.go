package installer

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// ErrReleaseCeremony marks a rejected signing/distribution ceremony.
var ErrReleaseCeremony = errors.New("installer: release ceremony failed")

// maxCeremonyExpiryWindow bounds how far in the future a ceremony may publish
// a manifest. A release key that is being rotated should not leave a
// multi-year manifest behind.
const maxCeremonyExpiryWindow = 30 * 24 * time.Hour

// ReleaseCeremonyPlan describes one signed-release ceremony. The private key
// is behind the ReleaseSigner boundary; the trust set is supplied out of band.
type ReleaseCeremonyPlan struct {
	URL       string
	Payload   []byte
	ExpiresAt time.Time
	// TrustedSigners is the set currently trusted by installers.
	TrustedSigners []string
	// NextTrustedSigners, when set, is the set after the planned rotation; the
	// signer must stay valid under it for the overlap window.
	NextTrustedSigners []string
	Signer             ReleaseSigner
}

// ReleaseCeremonyRecord is the audit artifact of a ceremony. It carries no
// secret: only public keys, digests, the manifest and timestamps.
type ReleaseCeremonyRecord struct {
	Manifest           ReleaseManifest
	ManifestBytes      []byte
	PayloadSHA256      string
	PlanSHA256         string
	ManifestSHA256     string
	SignedAt           time.Time
	TrustedSigners     []string
	NextTrustedSigners []string
}

// ReleaseCeremonyAudit is the JSON form written next to the manifest.
type ReleaseCeremonyAudit struct {
	URL                string          `json:"url"`
	PayloadSHA256      string          `json:"payload_sha256"`
	PlanSHA256         string          `json:"plan_sha256"`
	ManifestSHA256     string          `json:"manifest_sha256"`
	SignedAt           string          `json:"signed_at"`
	TrustedSigners     []string        `json:"trusted_signers"`
	NextTrustedSigners []string        `json:"next_trusted_signers,omitempty"`
	Manifest           ReleaseManifest `json:"manifest"`
}

// RunReleaseCeremony signs a payload through the external signer boundary and
// self-verifies the result against the current trust set (and, when supplied,
// the next rotation set) before returning the manifest bytes.
func RunReleaseCeremony(plan ReleaseCeremonyPlan, now time.Time) (ReleaseCeremonyRecord, error) {
	var rec ReleaseCeremonyRecord
	if !strings.HasPrefix(strings.ToLower(plan.URL), "https://") {
		return rec, fmt.Errorf("%w: release URL must be HTTPS", ErrReleaseCeremony)
	}
	if plan.Signer == nil {
		return rec, fmt.Errorf("%w: a release signer is required", ErrReleaseCeremony)
	}
	if len(plan.Payload) == 0 {
		return rec, fmt.Errorf("%w: payload is empty", ErrReleaseCeremony)
	}
	if plan.ExpiresAt.IsZero() || !plan.ExpiresAt.After(now) {
		return rec, fmt.Errorf("%w: manifest expiry must be in the future", ErrReleaseCeremony)
	}
	if plan.ExpiresAt.Sub(now) > maxCeremonyExpiryWindow {
		return rec, fmt.Errorf("%w: manifest expiry is more than %s away", ErrReleaseCeremony, maxCeremonyExpiryWindow)
	}
	current, err := normalizedSignerSet(plan.TrustedSigners)
	if err != nil {
		return rec, fmt.Errorf("%w: current trust set: %v", ErrReleaseCeremony, err)
	}
	signerPub := strings.ToLower(strings.TrimSpace(plan.Signer.PublicKeyHex()))
	if !containsSigner(current, signerPub) {
		return rec, fmt.Errorf("%w: the signing key is not in the current trust set", ErrReleaseCeremony)
	}
	var next []string
	if len(plan.NextTrustedSigners) > 0 {
		next, err = normalizedSignerSet(plan.NextTrustedSigners)
		if err != nil {
			return rec, fmt.Errorf("%w: next trust set: %v", ErrReleaseCeremony, err)
		}
		if !containsSigner(next, signerPub) {
			return rec, fmt.Errorf("%w: the rotation would drop the signing key before this manifest expires", ErrReleaseCeremony)
		}
	}

	m, err := SignReleaseWithSigner(plan.URL, plan.Payload, plan.Signer, plan.ExpiresAt)
	if err != nil {
		return rec, fmt.Errorf("%w: sign: %v", ErrReleaseCeremony, err)
	}
	if err := VerifyReleaseWithTrustedSigners(m, plan.Payload, current, now); err != nil {
		return rec, fmt.Errorf("%w: self-verify against the current trust set: %v", ErrReleaseCeremony, err)
	}
	if len(next) > 0 {
		if err := VerifyReleaseWithTrustedSigners(m, plan.Payload, next, now); err != nil {
			return rec, fmt.Errorf("%w: self-verify against the next trust set: %v", ErrReleaseCeremony, err)
		}
	}

	body, err := MarshalReleaseManifest(m)
	if err != nil {
		return rec, fmt.Errorf("%w: encode manifest: %v", ErrReleaseCeremony, err)
	}
	sum := sha256.Sum256(plan.Payload)
	manifestSum := sha256.Sum256(body)
	rec = ReleaseCeremonyRecord{
		Manifest:           m,
		ManifestBytes:      body,
		PayloadSHA256:      hex.EncodeToString(sum[:]),
		PlanSHA256:         ceremonyPlanDigest(plan, current, next),
		ManifestSHA256:     hex.EncodeToString(manifestSum[:]),
		SignedAt:           now.UTC(),
		TrustedSigners:     current,
		NextTrustedSigners: next,
	}
	if rec.Manifest.SHA256 != rec.PayloadSHA256 {
		return rec, fmt.Errorf("%w: manifest digest does not match the signed payload", ErrReleaseCeremony)
	}
	return rec, nil
}

// MarshalReleaseManifest renders the published manifest bytes. The same bytes
// are what the ceremony records and what the operator distributes.
func MarshalReleaseManifest(m ReleaseManifest) ([]byte, error) {
	body, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(body, '\n'), nil
}

// CeremonyAudit builds the audit record for a completed ceremony.
func CeremonyAudit(rec ReleaseCeremonyRecord) ReleaseCeremonyAudit {
	return ReleaseCeremonyAudit{
		URL: rec.Manifest.URL, PayloadSHA256: rec.PayloadSHA256,
		PlanSHA256: rec.PlanSHA256, ManifestSHA256: rec.ManifestSHA256,
		SignedAt:       rec.SignedAt.UTC().Format(time.RFC3339),
		TrustedSigners: rec.TrustedSigners, NextTrustedSigners: rec.NextTrustedSigners,
		Manifest: rec.Manifest,
	}
}

// WriteCeremonyArtifacts writes the manifest and the audit record atomically.
// The manifest is public (0644); the audit contains no secret (0644).
func WriteCeremonyArtifacts(rec ReleaseCeremonyRecord, manifestPath, auditPath string) error {
	if strings.TrimSpace(manifestPath) == "" || strings.TrimSpace(auditPath) == "" {
		return fmt.Errorf("%w: manifest and audit paths are required", ErrReleaseCeremony)
	}
	if err := writeFileAtomic(manifestPath, rec.ManifestBytes, 0o644); err != nil {
		return fmt.Errorf("%w: write manifest: %v", ErrReleaseCeremony, err)
	}
	audit, err := json.MarshalIndent(CeremonyAudit(rec), "", "  ")
	if err != nil {
		return fmt.Errorf("%w: encode audit: %v", ErrReleaseCeremony, err)
	}
	audit = append(audit, '\n')
	if err := writeFileAtomic(auditPath, audit, 0o644); err != nil {
		return fmt.Errorf("%w: write audit: %v", ErrReleaseCeremony, err)
	}
	return nil
}

func normalizedSignerSet(list []string) ([]string, error) {
	set, err := trustedSignerSet(list)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(set))
	for key := range set {
		out = append(out, key)
	}
	sort.Strings(out)
	return out, nil
}

func containsSigner(list []string, signer string) bool {
	for _, key := range list {
		if key == signer {
			return true
		}
	}
	return false
}

// ceremonyPlanDigest binds the release parameters and both trust sets so the
// audit cannot be replayed under a different plan.
func ceremonyPlanDigest(plan ReleaseCeremonyPlan, current, next []string) string {
	canonical := strings.Join([]string{
		plan.URL,
		strings.ToLower(plan.ExpiresAt.UTC().Format(time.RFC3339)),
		strings.Join(current, ","),
		strings.Join(next, ","),
	}, "\n")
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".ceremony-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

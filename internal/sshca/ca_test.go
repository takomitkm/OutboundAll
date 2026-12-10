package sshca

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

type fakeGrant struct {
	user   string
	node   string
	status string
}

func (g fakeGrant) Allows(userID, nodeID, principal string) bool {
	if g.user != userID || g.node != nodeID || g.status != "active" {
		return false
	}
	return principal == "" || principal == "alice"
}

type fakeRevocations struct{ revoked bool }

func (r fakeRevocations) IsRevoked(userID, deviceID string) bool { return r.revoked }

type fakeAuditor struct {
	err    error
	events []string
}

func (a *fakeAuditor) RecordCA(action, keyID, detail string) error {
	if a.err != nil {
		return a.err
	}
	a.events = append(a.events, action+"|"+keyID+"|"+detail)
	return nil
}

func sshPubLine(t *testing.T) (string, []byte) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	p, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(p)))
	parts := strings.Fields(line)
	if len(parts) < 2 {
		t.Fatalf("bad pub line %q", line)
	}
	blob, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	return line, blob
}

func TestIssueRejectsUnauthorizedUser(t *testing.T) {
	_, blob := sshPubLine(t)
	s := newTestSigner(t, false, nil)
	_, err := s.Issue(IssueRequest{
		Verified: VerifiedIdentity{UserID: "u-bob", DeviceID: "dev-bob"},
		NodeID:   "A-alice", Principal: "alice", ClientPubKey: blob, TTL: 300,
	})
	if err == nil || !strings.Contains(err.Error(), "not authorized") {
		t.Fatalf("unauthorized user was not refused: %v", err)
	}
}

func TestIssueRejectsWrongPrincipal(t *testing.T) {
	_, blob := sshPubLine(t)
	s := newTestSigner(t, false, nil)
	_, err := s.Issue(IssueRequest{
		Verified: VerifiedIdentity{UserID: "u-alice", DeviceID: "dev-1"},
		NodeID:   "A-alice", Principal: "bob", ClientPubKey: blob, TTL: 300,
	})
	if err == nil || !strings.Contains(err.Error(), "principal") {
		t.Fatalf("wrong principal was not refused: %v", err)
	}
}

func TestIssueRejectsOverlongTTLAndBadKey(t *testing.T) {
	s := newTestSigner(t, false, nil)
	if _, err := s.Issue(IssueRequest{Verified: VerifiedIdentity{UserID: "u-alice", DeviceID: "dev-1"}, NodeID: "A-alice", Principal: "alice", ClientPubKey: []byte("not-a-key"), TTL: 300}); err == nil {
		t.Fatal("bad public key accepted")
	}
	if _, err := s.Issue(IssueRequest{Verified: VerifiedIdentity{UserID: "u-alice", DeviceID: "dev-1"}, NodeID: "A-alice", Principal: "alice", TTL: 3600}); err == nil {
		t.Fatal("overlong TTL accepted")
	}
}

func TestCertificateNeverContainsPrivateKey(t *testing.T) {
	_, blob := sshPubLine(t)
	s := newTestSigner(t, false, nil)
	cert, err := s.Issue(IssueRequest{Verified: VerifiedIdentity{UserID: "u-alice", DeviceID: "dev-1"}, NodeID: "A-alice", Principal: "alice", ClientPubKey: blob, TTL: 300})
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if strings.Contains(strings.ToLower(cert.OpenSSHCert), "private key") {
		t.Fatal("certificate output contains private key material")
	}
}

func TestRenewRejectsRevokedUser(t *testing.T) {
	s := newTestSigner(t, true, nil)
	_, err := s.Renew(Certificate{VerifiedUserID: "u-alice", NodeID: "A-alice", Principal: "alice"}, IssueRequest{Verified: VerifiedIdentity{UserID: "u-alice", DeviceID: "dev-1"}, NodeID: "A-alice", Principal: "alice", TTL: 300})
	if err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("renew after revoke not refused: %v", err)
	}
}

func TestAuditFailureBlocksIssue(t *testing.T) {
	_, blob := sshPubLine(t)
	s := newTestSigner(t, false, errors.New("audit disk full"))
	_, err := s.Issue(IssueRequest{Verified: VerifiedIdentity{UserID: "u-alice", DeviceID: "dev-1"}, NodeID: "A-alice", Principal: "alice", ClientPubKey: blob, TTL: 300})
	if err == nil || errors.Is(err, ErrNotImplemented) {
		t.Fatalf("audit failure was not reported: %v", err)
	}
}

func newTestSigner(t *testing.T, revoked bool, auditErr error) *Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	grant := fakeGrant{user: "u-alice", node: "A-alice", status: "active"}
	s, err := NewSigner(priv, grant, fakeRevocations{revoked: revoked}, &fakeAuditor{err: auditErr})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestKeyIDsAreUnique(t *testing.T) {
	_, blob := sshPubLine(t)
	s := newTestSigner(t, false, nil)
	req := IssueRequest{Verified: VerifiedIdentity{UserID: "u-alice", DeviceID: "dev-1"}, NodeID: "A-alice", Principal: "alice", ClientPubKey: blob, TTL: 300}
	c1, err := s.Issue(req)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := s.Issue(req)
	if err != nil {
		t.Fatal(err)
	}
	if c1.KeyID == c2.KeyID || c1.OpenSSHCert == c2.OpenSSHCert {
		t.Fatalf("duplicate certificate identifiers: %s", c1.KeyID)
	}
}

func TestLoadOrCreateCAKeyIsPersistentAndPrivate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ca.key")
	k1, err := LoadOrCreateCAKey(path)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := LoadOrCreateCAKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k1, k2) {
		t.Fatal("CA key changed across reload")
	}
	line, err := CAPublicKeyAuthorizedKey(k1)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(line, "ssh-ed25519 ") || strings.Contains(strings.ToLower(line), "private") {
		t.Fatalf("bad CA public line: %q", line)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(b)), "private key") {
		t.Fatal("CA key file contains PEM header (expected raw base64)")
	}
}

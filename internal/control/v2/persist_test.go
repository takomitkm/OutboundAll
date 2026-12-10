package control

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestControlStoreRoundTripKeepsOnlyTokenHash(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "control.json")
	s := NewService()
	inv, err := s.CreateInvite("u-alice")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Save(path); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), inv.Token) {
		t.Fatal("raw invite token persisted to disk")
	}
	if !strings.Contains(string(raw), inv.TokenHash) {
		t.Fatal("token hash missing from store")
	}
	loaded, err := LoadService(path)
	if err != nil {
		t.Fatal(err)
	}
	// The original token must still redeem after a restart.
	if _, err := loaded.Redeem(inv.Token, "u-alice"); err != nil {
		t.Fatalf("invite not redeemable after reload: %v", err)
	}
	// Single-use survives the restart boundary.
	if _, err := loaded.Redeem(inv.Token, "u-alice"); err == nil {
		t.Fatal("replayed invite accepted after reload")
	}
}

func TestControlStorePersistsRevocationAndCatalog(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "control.json")
	s := NewService()
	inv, _ := s.CreateInvite("u-alice")
	entry, err := s.Redeem(inv.Token, "u-alice")
	if err != nil {
		t.Fatal(err)
	}
	entry.SSHHostKey = "ssh-ed25519 AAAA"
	entry.SSHHostFingerprint = "SHA256:pin"
	entry.Seq++
	if err := s.UpdateNodeCatalog(entry); err != nil {
		t.Fatal(err)
	}
	rev, _ := s.CreateInvite("u-bob")
	if err := s.RevokeInvite(rev.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(path); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadService(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := loaded.Redeem(rev.Token, "u-bob"); err == nil {
		t.Fatal("revoked invite usable after reload")
	}
	nodes, err := loaded.NodesForUser("u-alice")
	if err != nil || len(nodes) == 0 {
		t.Fatalf("catalog lost after reload: %v %v", nodes, err)
	}
	if nodes[0].SSHHostFingerprint != "SHA256:pin" {
		t.Fatalf("host pin lost: %+v", nodes[0])
	}
}

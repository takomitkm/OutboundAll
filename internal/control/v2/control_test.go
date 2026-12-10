package control

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestInviteIsSingleUseAndUserBound(t *testing.T) {
	s := NewService()
	inv, err := s.CreateInvite("u-alice")
	if err != nil {
		t.Fatal(err)
	}
	if inv.Token == "" || inv.TokenHash == "" || inv.Token == inv.TokenHash {
		t.Fatalf("token storage is unsafe: %+v", inv)
	}
	if _, err := s.Redeem(inv.Token, "u-alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Redeem(inv.Token, "u-alice"); err == nil {
		t.Fatal("one-time token was reusable")
	}
}

func TestInviteRejectsWrongUser(t *testing.T) {
	s := NewService()
	inv, err := s.CreateInvite("u-alice")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Redeem(inv.Token, "u-bob"); err == nil {
		t.Fatal("token accepted for another user")
	}
}

func TestExpiredAndRevokedInvitesRejected(t *testing.T) {
	s := NewService()
	base := time.Now()
	s.SetNow(func() time.Time { return base })
	inv, err := s.CreateInvite("u-alice")
	if err != nil {
		t.Fatal(err)
	}
	s.SetNow(func() time.Time { return base.Add(2 * defaultInviteTTL) })
	if _, err := s.Redeem(inv.Token, "u-alice"); err == nil {
		t.Fatal("expired token accepted")
	}
	s.SetNow(func() time.Time { return base })
	inv2, err := s.CreateInvite("u-alice")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeInvite(inv2.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Redeem(inv2.Token, "u-alice"); err == nil {
		t.Fatal("revoked token accepted")
	}
}

func TestInviteNeverContainsManagementSecret(t *testing.T) {
	s := NewService()
	inv, err := s.CreateInvite("u-alice")
	if err != nil {
		t.Fatal(err)
	}
	text := inv.InstallCmd + inv.TokenHash + inv.Token
	for _, leak := range []string{"admin_token", "headscale_api_key", "ca_key"} {
		if strings.Contains(strings.ToLower(text), leak) {
			t.Fatalf("invite leaked %q", leak)
		}
	}
}

func TestCatalogIsUserFiltered(t *testing.T) {
	s := NewService()
	if _, err := s.CreateInvite("u-alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateInvite("u-bob"); err != nil {
		t.Fatal(err)
	}
	aliceNodes, err := s.NodesForUser("u-alice")
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range aliceNodes {
		if n.UserID != "u-alice" {
			t.Fatalf("catalog leaked node of %s to alice", n.UserID)
		}
	}
}

func TestCatalogRecordHasNoSecretAndStrictPinFields(t *testing.T) {
	s := NewService()
	inv, err := s.CreateInvite("u-alice")
	if err != nil {
		t.Fatal(err)
	}
	entry, err := s.Redeem(inv.Token, "u-alice")
	if err != nil {
		t.Fatal(err)
	}
	entry.SSHHostKey = "ssh-ed25519 AAAAATEST"
	entry.SSHHostFingerprint = "SHA256:test"
	entry.Seq++
	if err := s.UpdateNodeCatalog(entry); err != nil {
		t.Fatal(err)
	}
	listed, err := s.NodesForUser("u-alice")
	if err != nil || len(listed) == 0 {
		t.Fatalf("catalog lookup: %v %v", listed, err)
	}
	entry = listed[0]
	if entry.SSHHostFingerprint == "" || entry.SSHHostKey == "" {
		t.Fatalf("catalog record lacks host key pin material: %+v", entry)
	}
	if strings.Contains(strings.ToLower(entry.SSHHostKey), "private") {
		t.Fatal("catalog record contains a private key")
	}
}

func TestAnchorFromCatalogRequiresPinAndCopiesPQPolicy(t *testing.T) {
	entry := NodeCatalogEntry{
		NodeID: "A-alice", WindowsUser: "alice", TailnetPort: 2222,
		SSHHostKey: "ssh-ed25519 AAAAATEST", SSHHostFingerprint: "SHA256:test",
		StableID: "stable-1",
	}
	a, err := AnchorFromCatalog(entry)
	if err != nil {
		t.Fatal(err)
	}
	if a.HostKeyFP != "SHA256:test" || a.HostKeyPublic != entry.SSHHostKey {
		t.Fatalf("anchor lost strict pin: %+v", a)
	}
	if len(a.AllowedKEX) == 0 {
		t.Fatal("anchor has no PQ KEX policy")
	}
	for _, k := range a.AllowedKEX {
		if strings.Contains(k, "curve25519") {
			t.Fatalf("classical KEX in discovered anchor: %v", a.AllowedKEX)
		}
	}
	entry.SSHHostFingerprint = ""
	if _, err := AnchorFromCatalog(entry); err == nil {
		t.Fatal("catalog entry without pin accepted")
	}
}

func TestDiscoveryRegistryFiltersUserAndKeepsPins(t *testing.T) {
	s := NewService()
	invA, err := s.CreateInvite("u-alice")
	if err != nil {
		t.Fatal(err)
	}
	invB, err := s.CreateInvite("u-bob")
	if err != nil {
		t.Fatal(err)
	}
	for _, inv := range []Invite{invA, invB} {
		e, err := s.Redeem(inv.Token, inv.UserID)
		if err != nil {
			t.Fatal(err)
		}
		e.TailnetPort = 2222
		e.SSHHostKey = "ssh-ed25519 AAAAATEST"
		e.SSHHostFingerprint = "SHA256:test-" + inv.UserID
		e.Seq++
		if err := s.UpdateNodeCatalog(e); err != nil {
			t.Fatal(err)
		}
	}
	reg, err := DiscoveryRegistry(s, "u-alice")
	if err != nil {
		t.Fatal(err)
	}
	if len(reg.Machines) != 1 {
		t.Fatalf("alice sees %d machines, want 1", len(reg.Machines))
	}
	raw, err := json.Marshal(reg)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if !strings.Contains(text, "SHA256:test-u-alice") {
		t.Fatalf("missing strict pin: %s", text)
	}
	if strings.Contains(text, "SHA256:test-u-bob") {
		t.Fatalf("bob's node leaked to alice: %s", text)
	}
}

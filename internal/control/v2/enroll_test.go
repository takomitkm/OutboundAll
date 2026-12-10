package control

import (
	"errors"
	"strings"
	"testing"
	"time"
)

type stubIssuer struct {
	keys   int
	fail   bool
	issued []string
}

func (s *stubIssuer) IssuePreAuthKey(userID string) (string, error) {
	if s.fail {
		return "", ErrKeyIssue
	}
	s.keys++
	s.issued = append(s.issued, userID)
	return "hskey-generated-" + userID + "-" + string(rune('0'+s.keys)), nil
}

func TestEnrollNodeRedeemsOnceAndBindsUser(t *testing.T) {
	s := NewService()
	issuer := &stubIssuer{}
	inv, err := s.CreateInvite("u-alice")
	if err != nil {
		t.Fatal(err)
	}
	got, err := EnrollNode(s, issuer, inv.Token, "u-alice")
	if err != nil {
		t.Fatal(err)
	}
	if got.NodeID != inv.NodeName || got.UserID != "u-alice" || got.PreAuthKey == "" {
		t.Fatalf("bad enrollment result: %+v", got)
	}
	if !strings.HasPrefix(got.PreAuthKey, "hskey-") {
		t.Fatalf("result does not carry a short-lived key: %+v", got)
	}
	// replay must fail
	if _, err := EnrollNode(s, issuer, inv.Token, "u-alice"); err == nil {
		t.Fatal("enrollment token reused")
	}
}

func TestEnrollNodeRejectsWrongUserAndExpired(t *testing.T) {
	s := NewService()
	issuer := &stubIssuer{}
	inv, err := s.CreateInvite("u-alice")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := EnrollNode(s, issuer, inv.Token, "u-bob"); !errors.Is(err, ErrTokenUserMismatch) {
		t.Fatalf("wrong user accepted or wrong error: %v", err)
	}
	inv2, _ := s.CreateInvite("u-alice")
	base := time.Now()
	s.SetNow(func() time.Time { return base })
	inv2, _ = s.CreateInvite("u-alice")
	s.SetNow(func() time.Time { return base.Add(2 * defaultInviteTTL) })
	if _, err := EnrollNode(s, issuer, inv2.Token, "u-alice"); err == nil {
		t.Fatal("expired invite accepted")
	}
}

func TestEnrollNodeDoesNotLeakSecretInResultFields(t *testing.T) {
	s := NewService()
	issuer := &stubIssuer{}
	inv, _ := s.CreateInvite("u-alice")
	got, err := EnrollNode(s, issuer, inv.Token, "u-alice")
	if err != nil {
		t.Fatal(err)
	}
	// The only field that may contain the key is PreAuthKey.
	if strings.Contains(got.NodeID, "hskey") || strings.Contains(got.ExpiresAt, "hskey") {
		t.Fatalf("secret leaked into non-secret fields: %+v", got)
	}
}

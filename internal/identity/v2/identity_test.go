package v2

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestEnrollmentSecretNeverLeaks(t *testing.T) {
	s := NewEnrollmentSecret("hskey-auth-SUPERSECRET")
	if s.String() != "<redacted>" || s.GoString() != "<redacted>" {
		t.Fatal("secret leaked through String/GoString")
	}
	if s.Value() != "hskey-auth-SUPERSECRET" {
		t.Fatal("Value() must still return the secret for enrollment use")
	}
	b, _ := json.Marshal(s)
	if strings.Contains(string(b), "SUPERSECRET") {
		t.Fatalf("secret leaked through JSON: %s", b)
	}
}

func TestSessionID(t *testing.T) {
	id, err := NewSessionID()
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	if _, err := ParseSessionID(string(id)); err != nil {
		t.Fatalf("parse: %v", err)
	}
	if _, err := ParseSessionID("short"); err == nil {
		t.Fatal("accepted short session id")
	}
	if _, err := ParseSessionID(strings.Repeat("z", 32)); err == nil {
		t.Fatal("accepted non-hex session id")
	}
}

func TestIdentityStringSeparation(t *testing.T) {
	peer := TailnetPeerIdentity{StableID: "42", NodeKey: "nodekey:abcdef1234567890", Login: "tagged-devices"}
	if s := peer.String(); !strings.Contains(s, "peer(stable=42") || strings.Contains(s, "abcdef1234567890") {
		t.Fatalf("peer string wrong: %s", s)
	}
	if s := (SSHHostIdentity{Fingerprint: "SHA256:abc"}).String(); !strings.HasPrefix(s, "sshhost(") {
		t.Fatalf("ssh host string wrong: %s", s)
	}
}

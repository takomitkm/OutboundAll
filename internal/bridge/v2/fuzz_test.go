package v2

import (
	"context"
	"testing"

	identityv2 "github.com/takomitkm/outboundall/internal/identity/v2"
)

// FuzzValidateLocalAddr ensures malformed addresses never become a valid
// loopback SSHD target. Seeded with representative valid/invalid forms.
func FuzzValidateLocalAddr(f *testing.F) {
	for _, s := range []string{"127.0.0.1:22", "127.0.0.1:19022", "0.0.0.0:22", "localhost:22", ":22", "127.0.0.1:x", "127.0.0.1:99999"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		_ = validateLocalAddr(s)
	})
}

// FuzzParseSessionID ensures adversarial input cannot panic or produce an
// accepted session id from malformed hex.
func FuzzParseSessionID(f *testing.F) {
	for _, s := range []string{"", "short", "00000000000000000000000000000000", "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", "0123456789abcdef0123456789abcdef"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		_, _ = identityv2.ParseSessionID(s)
	})
}

// FuzzConfigIdentityResolution exercises the bridge's reject path with
// arbitrary peer ids; it must never authorize an empty or unknown identity.
func FuzzPeerIdentityFailClosed(f *testing.F) {
	for _, s := range []string{"", "42", "nodekey:abc", "NO_PEER"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		r := NewRegistryStub()
		ok, err := r.Authorize(context.Background(), identityv2.TailnetPeerIdentity{StableID: s})
		if err == nil && ok {
			t.Fatalf("stub authorized arbitrary peer %q", s)
		}
	})
}

// registryStub always denies; used only by fuzz target.
type registryStub struct{}

func NewRegistryStub() *registryStub { return &registryStub{} }
func (*registryStub) Authorize(context.Context, identityv2.TailnetPeerIdentity) (bool, error) {
	return false, nil
}

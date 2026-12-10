package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	controlv2 "github.com/takomitkm/outboundall/internal/control/v2"
)

// An invite created by the admin CLI must land in the durable control store,
// otherwise a later enrollment endpoint process cannot see it.
func TestAdminInvitePersistsToControlStore(t *testing.T) {
	dir := t.TempDir()
	inv, err := createPersistedInvite(dir, "u-alice")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "control.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("store not written: %v", err)
	}
	if strings.Contains(string(raw), inv.Token) {
		t.Fatal("raw invite token persisted to disk")
	}
	svc, err := controlv2.LoadService(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Redeem(inv.Token, "u-alice"); err != nil {
		t.Fatalf("invite not redeemable from reloaded store: %v", err)
	}
}

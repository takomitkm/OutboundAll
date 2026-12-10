package cli

import (
	"strings"
	"testing"

	"github.com/takomitkm/outboundall/internal/errs"
)

func TestV2AccessMissingArgsAreUsageErrors(t *testing.T) {
	for _, cmd := range []string{"revoke-device", "revoke-user", "revoke-node", "uninstall"} {
		err := runV2Access([]string{cmd})
		if err == nil {
			t.Fatalf("%s accepted missing args", cmd)
		}
		if !strings.Contains(err.Error(), errs.ErrUsage.Error()) {
			t.Fatalf("%s: got %v", cmd, err)
		}
	}
}

func TestV2RevokeNodeModeValidation(t *testing.T) {
	err := runV2Access([]string{"revoke-node", "--mode", "delete", "A-alice"})
	if err == nil || !strings.Contains(err.Error(), "mode must be expire or remove") {
		t.Fatalf("bad mode accepted: %v", err)
	}
}

func TestV2AccessUnknownCommand(t *testing.T) {
	if err := runV2Access([]string{"purge-everything"}); err == nil {
		t.Fatal("unknown access command accepted")
	}
}

func TestV2AdminInviteRequiresArgs(t *testing.T) {
	if err := runV2Admin([]string{}); err == nil {
		t.Fatal("empty admin command accepted")
	}
	err := runV2Admin([]string{"invite", "create"})
	if err == nil || !strings.Contains(err.Error(), errs.ErrUsage.Error()) {
		t.Fatalf("invite without --user should be a usage error, got %v", err)
	}
}

func TestV2ControllerDiscoverRequiresUser(t *testing.T) {
	err := runV2Controller([]string{"list", "--discover"})
	if err == nil || !strings.Contains(err.Error(), errs.ErrUsage.Error()) {
		t.Fatalf("discover without user: %v", err)
	}
}

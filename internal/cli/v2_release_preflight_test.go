package cli

import (
	"strings"
	"testing"

	"github.com/takomitkm/outboundall/internal/errs"
)

func TestReleasePreflightPublicCLIRequiresURL(t *testing.T) {
	if err := runV2ReleasePreflightPublic([]string{}); err == nil || !strings.Contains(err.Error(), errs.ErrUsage.Error()) {
		t.Fatalf("missing --url accepted: %v", err)
	}
}

func TestReleasePreflightPublicCLIRequiresSignerForManifest(t *testing.T) {
	err := runV2ReleasePreflightPublic([]string{
		"--url", "https://releases.example.com/install.ps1",
		"--manifest-url", "https://releases.example.com/manifest.json",
	})
	if err == nil || !strings.Contains(err.Error(), errs.ErrUsage.Error()) {
		t.Fatalf("manifest URL without trusted signer accepted: %v", err)
	}
}

func TestReleasePreflightPublicCLIRejectsNonHTTPS(t *testing.T) {
	err := runV2ReleasePreflightPublic([]string{"--url", "http://releases.example.com/install.ps1"})
	if err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("plain HTTP endpoint accepted: %v", err)
	}
}

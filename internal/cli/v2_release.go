package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/takomitkm/outboundall/internal/errs"
	installer "github.com/takomitkm/outboundall/internal/installer/v2"
)

// runV2Release routes release-integrity helpers used by the hosted bootstrap.
func runV2Release(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("%w: v2 release verify --manifest FILE --payload FILE --trusted-signer HEX", errs.ErrUsage)
	}
	switch args[0] {
	case "verify":
		return runV2ReleaseVerify(args[1:])
	default:
		return fmt.Errorf("%w: unknown v2 release subcommand %q (expected verify)", errs.ErrUsage, args[0])
	}
}

// runV2ReleaseVerify is the CLI surface used by the PowerShell bootstrap to
// call installer.VerifyRelease before executing a downloaded payload. The
// trusted signer is pinned out of band; a manifest can never choose its own
// trust anchor.
func runV2ReleaseVerify(args []string) error {
	fs := flag.NewFlagSet("v2 release verify", flag.ContinueOnError)
	manifestPath := fs.String("manifest", "", "signed release manifest JSON")
	payloadPath := fs.String("payload", "", "installer payload to verify")
	trustedSigner := fs.String("trusted-signer", "", "pinned ed25519 release public key (hex)")
	nowText := fs.String("now", "", "verification time override (RFC3339, tests)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *manifestPath == "" || *payloadPath == "" || *trustedSigner == "" {
		return fmt.Errorf("%w: --manifest, --payload and --trusted-signer are required", errs.ErrUsage)
	}
	raw, err := os.ReadFile(*manifestPath)
	if err != nil {
		return fmt.Errorf("%w: read manifest: %v", errs.ErrGeneric, err)
	}
	var m installer.ReleaseManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return fmt.Errorf("%w: parse manifest: %v", errs.ErrGeneric, err)
	}
	payload, err := os.ReadFile(*payloadPath)
	if err != nil {
		return fmt.Errorf("%w: read payload: %v", errs.ErrGeneric, err)
	}
	now := time.Now()
	if strings.TrimSpace(*nowText) != "" {
		parsed, perr := time.Parse(time.RFC3339, *nowText)
		if perr != nil {
			return fmt.Errorf("%w: --now must be RFC3339: %v", errs.ErrUsage, perr)
		}
		now = parsed
	}
	if err := installer.VerifyReleaseWithTrustedSigner(m, payload, *trustedSigner, now); err != nil {
		return fmt.Errorf("%w: release verification failed: %v", errs.ErrGeneric, err)
	}
	fmt.Printf("RELEASE VERIFIED signer=%s sha256=%s\n", m.Signer, m.SHA256)
	return nil
}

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
		return fmt.Errorf("%w: v2 release verify --manifest FILE --payload FILE --trusted-signer HEX [--trusted-signer HEX2]", errs.ErrUsage)
	}
	switch args[0] {
	case "verify":
		return runV2ReleaseVerify(args[1:])
	default:
		return fmt.Errorf("%w: unknown v2 release subcommand %q (expected verify)", errs.ErrUsage, args[0])
	}
}

// trustedSignerList is a repeatable/comma-separated --trusted-signer flag.
// It keeps the trust anchors out of the manifest while allowing an overlap
// window of old+new keys during rotation.
type trustedSignerList []string

func (l *trustedSignerList) String() string { return strings.Join(*l, ",") }

func (l *trustedSignerList) Set(value string) error {
	for _, raw := range strings.Split(value, ",") {
		key := strings.TrimSpace(raw)
		if key == "" {
			return fmt.Errorf("empty trusted signer")
		}
		*l = append(*l, key)
	}
	return nil
}

// runV2ReleaseVerify is the CLI surface used by the PowerShell bootstrap to
// call installer.VerifyRelease before executing a downloaded payload. The
// trusted signers are pinned out of band; a manifest can never choose its own
// trust anchor. Repeated flags allow a key-rotation overlap window.
func runV2ReleaseVerify(args []string) error {
	fs := flag.NewFlagSet("v2 release verify", flag.ContinueOnError)
	manifestPath := fs.String("manifest", "", "signed release manifest JSON")
	payloadPath := fs.String("payload", "", "installer payload to verify")
	var trustedSigners trustedSignerList
	fs.Var(&trustedSigners, "trusted-signer", "pinned ed25519 release public key (hex); repeatable or comma-separated")
	nowText := fs.String("now", "", "verification time override (RFC3339, tests)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *manifestPath == "" || *payloadPath == "" || len(trustedSigners) == 0 {
		return fmt.Errorf("%w: --manifest, --payload and at least one --trusted-signer are required", errs.ErrUsage)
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
	if err := installer.VerifyReleaseWithTrustedSigners(m, payload, trustedSigners, now); err != nil {
		return fmt.Errorf("%w: release verification failed: %v", errs.ErrGeneric, err)
	}
	fmt.Printf("RELEASE VERIFIED signer=%s sha256=%s\n", m.Signer, m.SHA256)
	return nil
}

package cli

import (
	"context"
	"flag"
	"fmt"
	"strings"
	"time"

	"github.com/takomitkm/outboundall/internal/errs"
	installer "github.com/takomitkm/outboundall/internal/installer/v2"
)

// runV2ReleasePreflightPublic checks that a release endpoint is really
// public: HTTPS, a globally routable address and a certificate chain that
// verifies against the system trust store. Optionally the hosted manifest is
// fetched and verified against the out-of-band trusted signer set.
func runV2ReleasePreflightPublic(args []string) error {
	fs := flag.NewFlagSet("v2 release preflight-public", flag.ContinueOnError)
	url := fs.String("url", "", "public HTTPS URL of the release payload")
	manifestURL := fs.String("manifest-url", "", "optional manifest URL (must be public HTTPS too)")
	expectSHA := fs.String("expect-sha256", "", "optional expected SHA-256 of the payload")
	timeout := fs.Duration("timeout", 15*time.Second, "per-request timeout")
	var signers signerArgList
	fs.Var(&signers, "trusted-signer", "trusted release signer public key (hex); repeatable")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *url == "" {
		return fmt.Errorf("%w: --url is required", errs.ErrUsage)
	}
	if *manifestURL != "" && len(signers) == 0 {
		return fmt.Errorf("%w: --manifest-url requires at least one --trusted-signer", errs.ErrUsage)
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout+*timeout)
	defer cancel()
	report, err := installer.VerifyPublicReleaseEndpoint(ctx, *url, installer.PublicEndpointOptions{
		ManifestURL:    *manifestURL,
		TrustedSigners: signers,
		ExpectSHA256:   *expectSHA,
		Timeout:        *timeout,
	})
	if err != nil {
		return fmt.Errorf("%w: %v", errs.ErrGeneric, err)
	}
	fmt.Printf("PUBLIC ENDPOINT OK url=%s addresses=%s issuer=%s not_after=%s sha256=%s manifest_verified=%t\n",
		report.URL, strings.Join(report.Addresses, ","), report.TLSIssuer,
		report.TLSNotAfter.UTC().Format(time.RFC3339), report.PayloadSHA256, report.ManifestVerified)
	return nil
}

package cli

import (
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/takomitkm/outboundall/internal/errs"
	installer "github.com/takomitkm/outboundall/internal/installer/v2"
)

const ed25519PublicHexLen = 64

// runV2ReleaseCeremony runs the self-verifying sign+publish ceremony through
// the external signer boundary. It never reads a private key itself. The
// published manifest and its audit record are both written atomically.
func runV2ReleaseCeremony(args []string) error {
	fs := flag.NewFlagSet("v2 release ceremony", flag.ContinueOnError)
	url := fs.String("url", "", "HTTPS URL of the hosted payload")
	payloadPath := fs.String("payload", "", "installer payload to sign")
	expiresText := fs.String("expires", "", "manifest expiry (RFC3339, future, <=30 days)")
	manifestPath := fs.String("manifest-out", "", "output manifest path (public, 0644)")
	auditPath := fs.String("audit-out", "", "audit record path (public, 0644)")
	signerCommand := fs.String("signer-command", "", "external signer command (HSM client)")
	signerPub := fs.String("signer-pub", "", "pinned signer public key (hex)")
	var signerArgs signerArgList
	fs.Var(&signerArgs, "signer-arg", "argument for --signer-command (repeatable)")
	var trusted signerArgList
	fs.Var(&trusted, "trusted-signer", "current trusted release signer (hex, repeatable)")
	var next signerArgList
	fs.Var(&next, "next-trusted-signer", "trusted signer set after rotation (hex, repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *url == "" || *payloadPath == "" || *expiresText == "" || *manifestPath == "" ||
		*auditPath == "" || *signerCommand == "" || *signerPub == "" || len(trusted) == 0 {
		return fmt.Errorf("%w: --url, --payload, --expires, --manifest-out, --audit-out, --signer-command, --signer-pub and --trusted-signer are required", errs.ErrUsage)
	}
	expires, err := time.Parse(time.RFC3339, *expiresText)
	if err != nil {
		return fmt.Errorf("%w: --expires must be RFC3339: %v", errs.ErrUsage, err)
	}
	payload, err := os.ReadFile(*payloadPath)
	if err != nil {
		return fmt.Errorf("%w: read payload: %v", errs.ErrGeneric, err)
	}
	pub, err := hex.DecodeString(*signerPub)
	if err != nil || len(pub) != ed25519PublicHexLen/2 {
		return fmt.Errorf("%w: --signer-pub must be a 64-hex ed25519 public key", errs.ErrUsage)
	}
	signer := installer.ExecSigner{Path: *signerCommand, Args: signerArgs, PubKeyHex: *signerPub}
	rec, err := installer.RunReleaseCeremony(installer.ReleaseCeremonyPlan{
		URL: *url, Payload: payload, ExpiresAt: expires,
		TrustedSigners: trusted, NextTrustedSigners: next, Signer: signer,
	}, time.Now())
	if err != nil {
		return fmt.Errorf("%w: %v", errs.ErrGeneric, err)
	}
	if err := installer.WriteCeremonyArtifacts(rec, *manifestPath, *auditPath); err != nil {
		return fmt.Errorf("%w: write artifacts: %v", errs.ErrGeneric, err)
	}
	fmt.Printf("RELEASE CEREMONY OK url=%s sha256=%s manifest_sha256=%s signer=%s\n",
		rec.Manifest.URL, rec.PayloadSHA256, rec.ManifestSHA256, rec.Manifest.Signer)
	return nil
}

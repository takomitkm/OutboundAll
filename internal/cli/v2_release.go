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
		return fmt.Errorf("%w: v2 release sign --url URL --payload FILE --key FILE --expires RFC3339 [--out FILE]; v2 release verify-manifest --manifest FILE --trusted-signer HEX [--trusted-signer HEX2]; v2 release verify --manifest FILE --payload FILE --trusted-signer HEX [--trusted-signer HEX2]; v2 release preflight-public --url URL [--manifest-url URL --trusted-signer HEX]; v2 release ceremony --url URL --payload FILE --expires RFC3339 --trusted-signer HEX [--next-trusted-signer HEX --signer-command CMD --signer-arg ARG --signer-pub HEX]", errs.ErrUsage)
	}
	switch args[0] {
	case "sign":
		return runV2ReleaseSign(args[1:])
	case "verify-manifest":
		return runV2ReleaseVerifyManifest(args[1:])
	case "verify":
		return runV2ReleaseVerify(args[1:])
	case "preflight-public":
		return runV2ReleasePreflightPublic(args[1:])
	case "ceremony":
		return runV2ReleaseCeremony(args[1:])
	default:
		return fmt.Errorf("%w: unknown v2 release subcommand %q (expected sign|verify|preflight-public|ceremony)", errs.ErrUsage, args[0])
	}
}

type signerArgList []string

func (a *signerArgList) String() string { return strings.Join(*a, " ") }

func (a *signerArgList) Set(value string) error {
	*a = append(*a, value)
	return nil
}

// runV2ReleaseSign builds a signed release manifest for a payload. The
// private key is read from a file (PKCS#8 PEM or hex) unless an external
// signer command is used; it is never printed or put on argv, and the
// manifest carries only the public signer key.
func runV2ReleaseSign(args []string) error {
	fs := flag.NewFlagSet("v2 release sign", flag.ContinueOnError)
	url := fs.String("url", "", "HTTPS URL of the hosted payload")
	payloadPath := fs.String("payload", "", "installer payload to sign")
	keyPath := fs.String("key", "", "ed25519 private key file (PKCS#8 PEM or hex)")
	signerCommand := fs.String("signer-command", "", "external signer command (HSM client); mutually exclusive with --key")
	signerPub := fs.String("signer-pub", "", "pinned signer public key (hex) for --signer-command")
	var signerArgs signerArgList
	fs.Var(&signerArgs, "signer-arg", "argument for --signer-command (repeatable)")
	expiresText := fs.String("expires", "", "manifest expiry (RFC3339, must be in the future)")
	outPath := fs.String("out", "", "output manifest path (default stdout)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *url == "" || *payloadPath == "" || *expiresText == "" {
		return fmt.Errorf("%w: --url, --payload and --expires are required", errs.ErrUsage)
	}
	if (*keyPath == "") == (*signerCommand == "") {
		return fmt.Errorf("%w: exactly one of --key or --signer-command is required", errs.ErrUsage)
	}
	if *signerCommand != "" && *signerPub == "" {
		return fmt.Errorf("%w: --signer-pub is required with --signer-command", errs.ErrUsage)
	}
	if *signerCommand == "" && (*signerPub != "" || len(signerArgs) > 0) {
		return fmt.Errorf("%w: --signer-pub and --signer-arg require --signer-command", errs.ErrUsage)
	}
	expires, err := time.Parse(time.RFC3339, *expiresText)
	if err != nil {
		return fmt.Errorf("%w: --expires must be RFC3339: %v", errs.ErrUsage, err)
	}
	payload, err := os.ReadFile(*payloadPath)
	if err != nil {
		return fmt.Errorf("%w: read payload: %v", errs.ErrGeneric, err)
	}
	var m installer.ReleaseManifest
	if *signerCommand != "" {
		signer := installer.ExecSigner{Path: *signerCommand, Args: signerArgs, PubKeyHex: *signerPub}
		m, err = installer.SignReleaseWithSigner(*url, payload, signer, expires)
	} else {
		key, kerr := installer.LoadEd25519PrivateKey(*keyPath)
		if kerr != nil {
			return fmt.Errorf("%w: load signing key: %v", errs.ErrGeneric, kerr)
		}
		m, err = installer.SignRelease(*url, payload, key, expires)
	}
	if err != nil {
		return fmt.Errorf("%w: sign release: %v", errs.ErrGeneric, err)
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return fmt.Errorf("%w: encode manifest: %v", errs.ErrGeneric, err)
	}
	raw = append(raw, '\n')
	if *outPath == "" {
		fmt.Print(string(raw))
		return nil
	}
	if err := os.WriteFile(*outPath, raw, 0o600); err != nil {
		return fmt.Errorf("%w: write manifest: %v", errs.ErrGeneric, err)
	}
	fmt.Printf("MANIFEST SIGNED signer=%s sha256=%s out=%s\n", m.Signer, m.SHA256, *outPath)
	return nil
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

// runV2ReleaseVerifyManifest verifies the manifest shape, trust set and
// signature without reading a payload. The bootstrap calls it before fetching
// manifest.url, so a tampered URL cannot cause an attacker-chosen fetch.
func runV2ReleaseVerifyManifest(args []string) error {
	fs := flag.NewFlagSet("v2 release verify-manifest", flag.ContinueOnError)
	manifestPath := fs.String("manifest", "", "signed release manifest JSON")
	var trustedSigners trustedSignerList
	fs.Var(&trustedSigners, "trusted-signer", "pinned ed25519 release public key (hex); repeatable or comma-separated")
	nowText := fs.String("now", "", "verification time override (RFC3339, tests)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *manifestPath == "" || len(trustedSigners) == 0 {
		return fmt.Errorf("%w: --manifest and at least one --trusted-signer are required", errs.ErrUsage)
	}
	raw, err := os.ReadFile(*manifestPath)
	if err != nil {
		return fmt.Errorf("%w: read manifest: %v", errs.ErrGeneric, err)
	}
	var m installer.ReleaseManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return fmt.Errorf("%w: parse manifest: %v", errs.ErrGeneric, err)
	}
	now := time.Now()
	if strings.TrimSpace(*nowText) != "" {
		parsed, perr := time.Parse(time.RFC3339, *nowText)
		if perr != nil {
			return fmt.Errorf("%w: --now must be RFC3339: %v", errs.ErrUsage, perr)
		}
		now = parsed
	}
	if err := installer.VerifyReleaseManifest(m, trustedSigners, now); err != nil {
		return fmt.Errorf("%w: manifest verification failed: %v", errs.ErrGeneric, err)
	}
	fmt.Printf("MANIFEST VERIFIED signer=%s sha256=%s\n", m.Signer, m.SHA256)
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

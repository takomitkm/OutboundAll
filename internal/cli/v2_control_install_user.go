package cli

import (
	"flag"
	"fmt"
	"os"
	"runtime"
	"strings"

	controlv2 "github.com/takomitkm/outboundall/internal/control/v2"
	"github.com/takomitkm/outboundall/internal/errs"
)

const (
	controlAPIKeyEnv     = "OUTBOUNDALL_HEADSCALE_API_KEY"
	controlAdminTokenEnv = "OUTBOUNDALL_ADMIN_TOKEN"
	controlPolicyKeyEnv  = "OUTBOUNDALL_POLICY_KEY"
)

// runV2ControlInstallUser installs the no-root control service: binary,
// 0600 env file, hardened user unit, then daemon-reload/enable/restart.
// Secret values come from protected files and are never placed on argv.
func runV2ControlInstallUser(args []string) error {
	fs := flag.NewFlagSet("v2 control install-user", flag.ContinueOnError)
	baseDir := fs.String("base-dir", "", "control data directory (binary, env, store)")
	unitDir := fs.String("unit-dir", "", "systemd user unit directory (e.g. ~/.config/systemd/user)")
	listen := fs.String("listen", "", "TLS listen address (loopback or tailnet)")
	headscaleURL := fs.String("headscale-url", "", "Headscale HTTPS base URL")
	tlsCert := fs.String("tls-cert", "", "TLS certificate path")
	tlsKey := fs.String("tls-key", "", "TLS private key path")
	store := fs.String("store", "", "control store path (default <base-dir>/control.json)")
	binary := fs.String("binary", "", "OutboundAll binary to install (default current executable)")
	apiKeyFile := fs.String("api-key-file", "", "file containing the Headscale API key")
	adminTokenFile := fs.String("admin-token-file", "", "file containing the admin bearer token (optional)")
	policyKeyFile := fs.String("policy-key-file", "", "file containing the hex ed25519 policy key (optional)")
	sslCAFile := fs.String("ssl-ca-file", "", "optional CA file written as SSL_CERT_FILE")
	noStart := fs.Bool("no-start", false, "write files but do not run systemctl")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *baseDir == "" || *unitDir == "" || *listen == "" || *headscaleURL == "" ||
		*tlsCert == "" || *tlsKey == "" || *apiKeyFile == "" {
		return fmt.Errorf("%w: --base-dir, --unit-dir, --listen, --headscale-url, --tls-cert, --tls-key and --api-key-file are required", errs.ErrUsage)
	}
	apiKey, err := readControlSecret(*apiKeyFile, true)
	if err != nil {
		return fmt.Errorf("%w: api key: %v", errs.ErrGeneric, err)
	}
	secrets := map[string]string{controlAPIKeyEnv: apiKey}
	adminToken, err := readControlSecret(*adminTokenFile, false)
	if err != nil {
		return fmt.Errorf("%w: admin token: %v", errs.ErrGeneric, err)
	}
	if adminToken != "" {
		secrets[controlAdminTokenEnv] = adminToken
	}
	policyKey, err := readControlSecret(*policyKeyFile, false)
	if err != nil {
		return fmt.Errorf("%w: policy key: %v", errs.ErrGeneric, err)
	}
	if policyKey != "" {
		secrets[controlPolicyKeyEnv] = policyKey
	}
	cfg := controlv2.UserInstallConfig{
		BinarySource: *binary, BaseDir: *baseDir, UnitDir: *unitDir,
		Listen: *listen, HeadscaleURL: *headscaleURL, TLSCert: *tlsCert, TLSKey: *tlsKey,
		Store: *store, APIKeyEnv: controlAPIKeyEnv,
		AdminTokenEnv: envNameIfSet(controlAdminTokenEnv, adminToken),
		PolicyKeyEnv:  envNameIfSet(controlPolicyKeyEnv, policyKey),
		SSLCAFile:     *sslCAFile, NoStart: *noStart,
	}
	res, err := controlv2.InstallUserControl(cfg, secrets, nil)
	if err != nil {
		return fmt.Errorf("%w: %v", errs.ErrGeneric, err)
	}
	fmt.Printf("CONTROL INSTALLED binary=%s\nENV=%s\nUNIT=%s\nSTORE=%s\n", res.BinaryPath, res.EnvFile, res.UnitPath, res.StorePath)
	if *noStart {
		fmt.Println("SYSTEMCTL SKIPPED (--no-start)")
	} else {
		fmt.Printf("SYSTEMCTL OK commands=%d\n", len(res.Commands))
	}
	return nil
}

func envNameIfSet(name, value string) string {
	if strings.TrimSpace(value) == "" {
		return ""
	}
	return name
}

func readControlSecret(path string, required bool) (string, error) {
	if strings.TrimSpace(path) == "" {
		if required {
			return "", fmt.Errorf("required secret file is missing")
		}
		return "", nil
	}
	st, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if st.IsDir() {
		return "", fmt.Errorf("%s is a directory", path)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("%s permissions %o are too open (want 0600)", path, st.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	value := strings.TrimRight(string(raw), "\r\n")
	if value == "" {
		return "", fmt.Errorf("%s is empty", path)
	}
	if strings.ContainsAny(value, "\r\n") {
		return "", fmt.Errorf("%s contains multiple lines", path)
	}
	return value, nil
}

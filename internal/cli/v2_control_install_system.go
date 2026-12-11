package cli

import (
	"flag"
	"fmt"

	controlv2 "github.com/takomitkm/outboundall/internal/control/v2"
	"github.com/takomitkm/outboundall/internal/errs"
)

// runV2ControlInstallSystem installs the control plane as a root-owned
// systemd system unit on the 102 host: binary, dedicated service user,
// root-only env file, TLS material and a hardened unit. Secret values come
// from protected files and are never placed on argv.
func runV2ControlInstallSystem(args []string) error {
	fs := flag.NewFlagSet("v2 control install-system", flag.ContinueOnError)
	baseDir := fs.String("base-dir", "/etc/outboundall", "root-owned config dir (env file, TLS material)")
	binPath := fs.String("bin-path", "/usr/local/bin/outboundall", "installed binary path")
	stateDir := fs.String("state-dir", "/var/lib/outboundall", "service-user-owned state dir")
	unitDir := fs.String("unit-dir", "/etc/systemd/system", "systemd system unit directory")
	listen := fs.String("listen", "", "TLS listen address (loopback or tailnet)")
	headscaleURL := fs.String("headscale-url", "", "Headscale HTTPS base URL")
	tlsCert := fs.String("tls-cert", "", "TLS certificate path")
	tlsKey := fs.String("tls-key", "", "TLS private key path")
	store := fs.String("store", "", "control store path (default <state-dir>/control.json)")
	binary := fs.String("binary", "", "OutboundAll binary to install (default current executable)")
	apiKeyFile := fs.String("api-key-file", "", "file containing the Headscale API key")
	adminTokenFile := fs.String("admin-token-file", "", "file containing the admin bearer token (optional)")
	policyKeyFile := fs.String("policy-key-file", "", "file containing the hex ed25519 policy key (optional)")
	sslCAFile := fs.String("ssl-ca-file", "", "optional CA file written as SSL_CERT_FILE")
	serviceUser := fs.String("service-user", "outboundall", "system user that runs the service")
	serviceGroup := fs.String("service-group", "outboundall", "system group that runs the service")
	noStart := fs.Bool("no-start", false, "write files but do not run systemctl")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *listen == "" || *headscaleURL == "" || *tlsCert == "" || *tlsKey == "" || *apiKeyFile == "" {
		return fmt.Errorf("%w: --listen, --headscale-url, --tls-cert, --tls-key and --api-key-file are required", errs.ErrUsage)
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
	cfg := controlv2.SystemInstallConfig{
		BinarySource: *binary, BaseDir: *baseDir, BinPath: *binPath,
		StateDir: *stateDir, UnitDir: *unitDir,
		Listen: *listen, HeadscaleURL: *headscaleURL, TLSCert: *tlsCert, TLSKey: *tlsKey,
		Store: *store, APIKeyEnv: controlAPIKeyEnv,
		AdminTokenEnv: envNameIfSet(controlAdminTokenEnv, adminToken),
		PolicyKeyEnv:  envNameIfSet(controlPolicyKeyEnv, policyKey),
		SSLCAFile:     *sslCAFile,
		ServiceUser:   *serviceUser, ServiceGroup: *serviceGroup,
		NoStart: *noStart,
	}
	res, err := controlv2.InstallSystemControl(cfg, secrets)
	if err != nil {
		return fmt.Errorf("%w: %v", errs.ErrGeneric, err)
	}
	fmt.Printf("CONTROL INSTALLED (system) binary=%s\nENV=%s\nUNIT=%s\nSTORE=%s\n",
		res.BinaryPath, res.EnvFile, res.UnitPath, res.StorePath)
	if res.CreatedUser {
		fmt.Printf("SERVICE USER CREATED user=%s\n", cfg.ServiceUser)
	}
	if *noStart {
		fmt.Println("SYSTEMCTL SKIPPED (--no-start)")
	} else {
		fmt.Printf("SYSTEMCTL OK commands=%d\n", len(res.Commands))
	}
	return nil
}

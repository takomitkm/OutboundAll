package control

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"path"
	"strings"
)

// ControlDeployConfig describes the 102-side control-plane deployment.
type ControlDeployConfig struct {
	Binary        string
	User          string
	Group         string
	Listen        string
	Store         string
	HeadscaleURL  string
	TLSCert       string
	TLSKey        string
	EnvFile       string
	APIKeyEnv     string
	AdminTokenEnv string
}

// defaultTailnetCIDRs are the Headscale default prefixes used by this
// deployment. Callers may pass additional CIDRs for custom tailnets.
var defaultTailnetCIDRs = []string{"100.64.0.0/10", "fd7a:115c:a1e0::/48"}

// ValidateListenAddress enforces tailnet-only (or loopback) binding: the
// control plane must never listen on an unspecified or public address.
func ValidateListenAddress(addr string, extraCIDRs []string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("control: invalid listen address %q: %v", addr, err)
	}
	if port == "" {
		return fmt.Errorf("control: listen address %q has no port", addr)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("control: listen host %q is not an IP address", host)
	}
	if ip.IsUnspecified() {
		return fmt.Errorf("control: listen %q binds all interfaces; use a loopback or tailnet address", addr)
	}
	if ip.IsLoopback() {
		return nil
	}
	for _, c := range append(append([]string(nil), defaultTailnetCIDRs...), extraCIDRs...) {
		_, cidr, err := net.ParseCIDR(c)
		if err != nil {
			return fmt.Errorf("control: bad tailnet CIDR %q: %v", c, err)
		}
		if cidr.Contains(ip) {
			return nil
		}
	}
	return fmt.Errorf("control: listen %q is not on the tailnet (allowed: loopback, %s)", addr, strings.Join(defaultTailnetCIDRs, ", "))
}

// validateDeployCommon checks the fields every control-plane unit needs,
// whether it runs as a system unit or a user unit.
func validateDeployCommon(cfg ControlDeployConfig) error {
	if strings.TrimSpace(cfg.Binary) == "" {
		return errors.New("control deploy: binary path is required")
	}
	if strings.TrimSpace(cfg.Listen) == "" {
		return errors.New("control deploy: listen address is required")
	}
	if err := ValidateListenAddress(cfg.Listen, nil); err != nil {
		return fmt.Errorf("control deploy: %w", err)
	}
	if strings.TrimSpace(cfg.Store) == "" {
		return errors.New("control deploy: store path is required")
	}
	u, err := url.Parse(cfg.HeadscaleURL)
	if err != nil || u.Host == "" {
		return errors.New("control deploy: headscale URL is invalid")
	}
	if u.Scheme != "https" {
		return errors.New("control deploy: headscale URL must be HTTPS")
	}
	if strings.TrimSpace(cfg.TLSCert) == "" || strings.TrimSpace(cfg.TLSKey) == "" {
		return errors.New("control deploy: TLS cert and key are required")
	}
	if strings.TrimSpace(cfg.EnvFile) == "" {
		return errors.New("control deploy: env file path is required")
	}
	if strings.TrimSpace(cfg.APIKeyEnv) == "" {
		return errors.New("control deploy: api-key-env is required")
	}
	return nil
}

// BuildSystemdUnit renders a hardened systemd unit for the 102 control plane.
// The Headscale API key never appears here: only the env-file path and the
// env var NAME are written, and the unit is expected to be installed 0600.
func BuildSystemdUnit(cfg ControlDeployConfig) (string, error) {
	if strings.TrimSpace(cfg.User) == "" || strings.TrimSpace(cfg.Group) == "" {
		return "", errors.New("control deploy: user and group are required")
	}
	if err := validateDeployCommon(cfg); err != nil {
		return "", err
	}
	storeDir := path.Dir(cfg.Store) // systemd paths are POSIX even when generated on Windows
	var b strings.Builder
	b.WriteString("[Unit]\n")
	b.WriteString("Description=OutboundAll v2 Control API (102 enrollment)\n")
	b.WriteString("After=network-online.target\n")
	b.WriteString("Wants=network-online.target\n\n")
	b.WriteString("[Service]\n")
	b.WriteString("Type=simple\n")
	fmt.Fprintf(&b, "User=%s\nGroup=%s\n", cfg.User, cfg.Group)
	fmt.Fprintf(&b, "EnvironmentFile=%s\n", cfg.EnvFile)
	fmt.Fprintf(&b, "ExecStart=%s v2 control serve --listen %s --store %s --headscale-url %s --api-key-env %s --tls-cert %s --tls-key %s",
		cfg.Binary, cfg.Listen, cfg.Store, cfg.HeadscaleURL, cfg.APIKeyEnv, cfg.TLSCert, cfg.TLSKey)
	if strings.TrimSpace(cfg.AdminTokenEnv) != "" {
		fmt.Fprintf(&b, " --admin-token-env %s", cfg.AdminTokenEnv)
	}
	b.WriteString("\n")
	b.WriteString("NoNewPrivileges=true\n")
	b.WriteString("ProtectSystem=strict\n")
	b.WriteString("ProtectHome=true\n")
	b.WriteString("PrivateTmp=true\n")
	b.WriteString("ProtectKernelTunables=true\n")
	b.WriteString("ProtectKernelModules=true\n")
	b.WriteString("ProtectControlGroups=true\n")
	b.WriteString("RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX\n")
	b.WriteString("RestrictNamespaces=true\n")
	b.WriteString("LockPersonality=true\n")
	b.WriteString("MemoryDenyWriteExecute=true\n")
	b.WriteString("UMask=0077\n")
	b.WriteString("Restart=on-failure\n")
	b.WriteString("RestartSec=5s\n")
	fmt.Fprintf(&b, "ReadWritePaths=%s\n", storeDir)
	b.WriteString("\n[Install]\n")
	b.WriteString("WantedBy=multi-user.target\n")
	return b.String(), nil
}

// BuildUserSystemdUnit renders a unit for `systemctl --user` where the
// operator has no root (the product's no-admin philosophy). It keeps the
// ExecStart contract and the hardening that is valid without privileges;
// ProtectSystem/ProtectHome/kernel protections are omitted because they
// need root and would make the unit fail to start.
func BuildUserSystemdUnit(cfg ControlDeployConfig) (string, error) {
	if err := validateDeployCommon(cfg); err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("[Unit]\n")
	b.WriteString("Description=OutboundAll v2 Control API (user-level enrollment)\n")
	b.WriteString("After=network-online.target\n")
	b.WriteString("Wants=network-online.target\n\n")
	b.WriteString("[Service]\n")
	b.WriteString("Type=simple\n")
	fmt.Fprintf(&b, "EnvironmentFile=%s\n", cfg.EnvFile)
	fmt.Fprintf(&b, "ExecStart=%s v2 control serve --listen %s --store %s --headscale-url %s --api-key-env %s --tls-cert %s --tls-key %s",
		cfg.Binary, cfg.Listen, cfg.Store, cfg.HeadscaleURL, cfg.APIKeyEnv, cfg.TLSCert, cfg.TLSKey)
	if strings.TrimSpace(cfg.AdminTokenEnv) != "" {
		fmt.Fprintf(&b, " --admin-token-env %s", cfg.AdminTokenEnv)
	}
	b.WriteString("\n")
	b.WriteString("NoNewPrivileges=true\n")
	b.WriteString("PrivateTmp=true\n")
	b.WriteString("RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX\n")
	b.WriteString("UMask=0077\n")
	b.WriteString("Restart=on-failure\n")
	b.WriteString("RestartSec=5s\n")
	b.WriteString("\n[Install]\n")
	b.WriteString("WantedBy=default.target\n")
	return b.String(), nil
}

package control

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// UserInstallConfig describes a no-root control-plane install for 102.
type UserInstallConfig struct {
	BinarySource  string // executable to copy; empty = current executable
	BaseDir       string // e.g. ~/.OutboundAll/control
	UnitDir       string // e.g. ~/.config/systemd/user
	Listen        string
	HeadscaleURL  string
	TLSCert       string
	TLSKey        string
	Store         string // empty = BaseDir/control.json
	APIKeyEnv     string
	AdminTokenEnv string
	PolicyKeyEnv  string
	SSLCAFile     string // optional; written as SSL_CERT_FILE
	NoStart       bool
	Systemctl     string // default "systemctl"
}

type UserInstallResult struct {
	BinaryPath string
	EnvFile    string
	UnitPath   string
	StorePath  string
	Commands   []string
}

// InstallUserControl writes a hardened user-level unit, env file and binary,
// then asks systemd --user to reload/enable/restart it. Secrets are passed in
// memory (from protected files), written only to the 0600 env file, and never
// appear in the unit or command arguments.
func InstallUserControl(cfg UserInstallConfig, secrets map[string]string, run func(name string, args ...string) error) (UserInstallResult, error) {
	var out UserInstallResult
	if err := validateUserInstall(cfg, secrets); err != nil {
		return out, err
	}
	base, err := filepath.Abs(cfg.BaseDir)
	if err != nil {
		return out, fmt.Errorf("control install: base dir: %w", err)
	}
	unitDir, err := filepath.Abs(cfg.UnitDir)
	if err != nil {
		return out, fmt.Errorf("control install: unit dir: %w", err)
	}
	store := cfg.Store
	if strings.TrimSpace(store) == "" {
		store = filepath.Join(base, "control.json")
	}
	binDir := filepath.Join(base, "bin")
	binPath := filepath.Join(binDir, "outboundall")
	envPath := filepath.Join(base, "control.env")
	unitPath := filepath.Join(unitDir, "outboundall-control.service")

	if err := os.MkdirAll(binDir, 0o750); err != nil {
		return out, fmt.Errorf("control install: create bin dir: %w", err)
	}
	if err := os.MkdirAll(unitDir, 0o700); err != nil {
		return out, fmt.Errorf("control install: create unit dir: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(store), 0o750); err != nil {
		return out, fmt.Errorf("control install: create store dir: %w", err)
	}
	if err := copyExecutable(cfg.BinarySource, binPath); err != nil {
		return out, err
	}

	envBody, err := renderControlEnv(cfg, secrets)
	if err != nil {
		return out, err
	}
	if err := writeAtomic(envPath, envBody, 0o600); err != nil {
		return out, fmt.Errorf("control install: write env: %w", err)
	}

	unit, err := BuildUserSystemdUnit(ControlDeployConfig{
		Binary: binPath, Listen: cfg.Listen, Store: store,
		HeadscaleURL: cfg.HeadscaleURL, TLSCert: cfg.TLSCert, TLSKey: cfg.TLSKey,
		EnvFile: envPath, APIKeyEnv: cfg.APIKeyEnv, AdminTokenEnv: cfg.AdminTokenEnv,
	})
	if err != nil {
		return out, fmt.Errorf("control install: build unit: %w", err)
	}
	if err := writeAtomic(unitPath, []byte(unit), 0o644); err != nil {
		return out, fmt.Errorf("control install: write unit: %w", err)
	}

	out = UserInstallResult{BinaryPath: binPath, EnvFile: envPath, UnitPath: unitPath, StorePath: store}
	if cfg.NoStart {
		return out, nil
	}
	systemctl := cfg.Systemctl
	if strings.TrimSpace(systemctl) == "" {
		systemctl = "systemctl"
	}
	if run == nil {
		run = func(name string, args ...string) error {
			cmd := exec.Command(name, args...)
			if err := cmd.Run(); err != nil {
				return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
			}
			return nil
		}
	}
	for _, args := range [][]string{
		{"--user", "daemon-reload"},
		{"--user", "enable", "outboundall-control.service"},
		{"--user", "restart", "outboundall-control.service"},
	} {
		if err := run(systemctl, args...); err != nil {
			return out, fmt.Errorf("control install: %w", err)
		}
		out.Commands = append(out.Commands, strings.Join(append([]string{systemctl}, args...), " "))
	}
	return out, nil
}

func validateUserInstall(cfg UserInstallConfig, secrets map[string]string) error {
	if strings.TrimSpace(cfg.BaseDir) == "" {
		return errors.New("control install: base dir is required")
	}
	if strings.TrimSpace(cfg.UnitDir) == "" {
		return errors.New("control install: unit dir is required")
	}
	if err := ValidateListenAddress(cfg.Listen, nil); err != nil {
		return fmt.Errorf("control install: %w", err)
	}
	if err := validateDeployCommon(ControlDeployConfig{
		Binary: "placeholder", Listen: cfg.Listen, Store: "placeholder",
		HeadscaleURL: cfg.HeadscaleURL, TLSCert: cfg.TLSCert, TLSKey: cfg.TLSKey,
		EnvFile: "placeholder", APIKeyEnv: cfg.APIKeyEnv,
	}); err != nil {
		return fmt.Errorf("control install: %w", err)
	}
	if strings.TrimSpace(cfg.APIKeyEnv) == "" {
		return fmt.Errorf("control install: api-key-env is required")
	}
	if err := validateControlSecrets(cfg.APIKeyEnv, cfg.AdminTokenEnv, cfg.PolicyKeyEnv, secrets); err != nil {
		return fmt.Errorf("control install: %w", err)
	}
	for _, p := range []string{cfg.TLSCert, cfg.TLSKey} {
		if st, err := os.Stat(p); err != nil || st.IsDir() {
			return fmt.Errorf("control install: TLS file %s is missing", p)
		}
	}
	if strings.TrimSpace(cfg.SSLCAFile) != "" {
		if st, err := os.Stat(cfg.SSLCAFile); err != nil || st.IsDir() {
			return fmt.Errorf("control install: CA file %s is missing", cfg.SSLCAFile)
		}
	}
	return nil
}

// validateControlSecrets enforces that every named secret has a value with no
// embedded newlines. The API key is mandatory; admin/policy secrets are only
// required when their env name is set.
func validateControlSecrets(apiKeyEnv, adminTokenEnv, policyKeyEnv string, secrets map[string]string) error {
	if strings.TrimSpace(secrets[apiKeyEnv]) == "" {
		return fmt.Errorf("%s is empty", apiKeyEnv)
	}
	for _, name := range []string{adminTokenEnv, policyKeyEnv} {
		if strings.TrimSpace(name) != "" && strings.TrimSpace(secrets[name]) == "" {
			return fmt.Errorf("%s is empty", name)
		}
	}
	for name, value := range secrets {
		if value == "" {
			continue
		}
		if strings.ContainsAny(value, "\r\n") {
			return fmt.Errorf("secret %s contains a newline", name)
		}
	}
	return nil
}

func renderControlEnv(cfg UserInstallConfig, secrets map[string]string) ([]byte, error) {
	return renderControlEnvSpec(controlEnvSpec{
		APIKeyEnv: cfg.APIKeyEnv, AdminTokenEnv: cfg.AdminTokenEnv,
		PolicyKeyEnv: cfg.PolicyKeyEnv, SSLCAFile: cfg.SSLCAFile,
	}, secrets)
}

type controlEnvSpec struct {
	APIKeyEnv     string
	AdminTokenEnv string
	PolicyKeyEnv  string
	SSLCAFile     string
}

func renderControlEnvSpec(spec controlEnvSpec, secrets map[string]string) ([]byte, error) {
	var b strings.Builder
	write := func(name, value string) {
		if strings.TrimSpace(name) == "" || value == "" {
			return
		}
		fmt.Fprintf(&b, "%s=%s\n", name, value)
	}
	write(spec.APIKeyEnv, secrets[spec.APIKeyEnv])
	write(spec.AdminTokenEnv, secrets[spec.AdminTokenEnv])
	write(spec.PolicyKeyEnv, secrets[spec.PolicyKeyEnv])
	if spec.SSLCAFile != "" {
		write("SSL_CERT_FILE", spec.SSLCAFile)
	}
	if b.Len() == 0 {
		return nil, errors.New("control install: empty env file")
	}
	return []byte(b.String()), nil
}

func copyExecutable(source, dest string) error {
	if strings.TrimSpace(source) == "" {
		exe, err := os.Executable()
		if err != nil {
			return fmt.Errorf("control install: current executable: %w", err)
		}
		source = exe
	}
	source, err := filepath.Abs(source)
	if err != nil {
		return fmt.Errorf("control install: binary source: %w", err)
	}
	dest, err = filepath.Abs(dest)
	if err != nil {
		return fmt.Errorf("control install: binary destination: %w", err)
	}
	if source == dest {
		return nil
	}
	in, err := os.Open(source)
	if err != nil {
		return fmt.Errorf("control install: open binary: %w", err)
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".outboundall-*")
	if err != nil {
		return fmt.Errorf("control install: temp binary: %w", err)
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		return fmt.Errorf("control install: copy binary: %w", err)
	}
	if err := tmp.Chmod(0o755); err != nil {
		tmp.Close()
		return fmt.Errorf("control install: chmod binary: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("control install: close binary: %w", err)
	}
	if err := os.Rename(name, dest); err != nil {
		return fmt.Errorf("control install: install binary: %w", err)
	}
	return nil
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".control-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

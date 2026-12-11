package control

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// SystemInstallConfig describes a root-owned systemd deployment on the 102
// host: binary, root-only env file, dedicated service user, TLS material and
// a system unit under /etc/systemd/system.
type SystemInstallConfig struct {
	BinarySource  string // executable to copy; empty = current executable
	BaseDir       string // root-owned config dir (env, TLS material)
	BinPath       string // installed binary path
	StateDir      string // service-user-owned state dir
	UnitDir       string // systemd system unit dir
	Listen        string
	HeadscaleURL  string
	TLSCert       string
	TLSKey        string
	Store         string // empty = StateDir/control.json
	APIKeyEnv     string
	AdminTokenEnv string
	PolicyKeyEnv  string
	SSLCAFile     string
	ServiceUser   string
	ServiceGroup  string

	AllowNonRoot bool // tests only; production installs must run as root
	Systemctl    string
	Groupadd     string
	Useradd      string

	LookupUser  func(name string) (uid, gid int, ok bool)
	LookupGroup func(name string) (gid int, ok bool)
	Chown       func(path string, uid, gid int) error
	Run         func(name string, args ...string) error

	NoStart bool
}

// SystemInstallResult reports what the system-level install wrote.
type SystemInstallResult struct {
	BinaryPath  string
	BaseDir     string
	StateDir    string
	EnvFile     string
	UnitPath    string
	StorePath   string
	TLSCertPath string
	TLSKeyPath  string
	Commands    []string
	CreatedUser bool
}

const systemUnitName = "outboundall-control.service"

// InstallSystemControl writes a root-owned systemd system unit for the 102
// control plane. It refuses non-Linux hosts and non-root operators (except
// for test seams), creates a dedicated service user/group when missing, and
// keeps secrets only in the 0600 root-owned env file.
func InstallSystemControl(cfg SystemInstallConfig, secrets map[string]string) (SystemInstallResult, error) {
	var out SystemInstallResult
	if runtime.GOOS != "linux" {
		return out, errors.New("control install-system: a systemd system install requires Linux")
	}
	if err := validateSystemInstall(cfg, secrets); err != nil {
		return out, err
	}
	if !cfg.AllowNonRoot && os.Geteuid() != 0 {
		return out, errors.New("control install-system: root is required for a system-level install (use install-user for a no-root deployment)")
	}
	base, err := filepath.Abs(cfg.BaseDir)
	if err != nil {
		return out, fmt.Errorf("control install-system: base dir: %w", err)
	}
	binPath, err := filepath.Abs(cfg.BinPath)
	if err != nil {
		return out, fmt.Errorf("control install-system: binary path: %w", err)
	}
	stateDir, err := filepath.Abs(cfg.StateDir)
	if err != nil {
		return out, fmt.Errorf("control install-system: state dir: %w", err)
	}
	unitDir, err := filepath.Abs(cfg.UnitDir)
	if err != nil {
		return out, fmt.Errorf("control install-system: unit dir: %w", err)
	}
	store := cfg.Store
	if strings.TrimSpace(store) == "" {
		store = filepath.Join(stateDir, "control.json")
	}
	store, err = filepath.Abs(store)
	if err != nil {
		return out, fmt.Errorf("control install-system: store path: %w", err)
	}

	uid, gid, created, err := ensureServiceIdentity(cfg)
	if err != nil {
		return out, err
	}

	if err := os.MkdirAll(filepath.Dir(binPath), 0o755); err != nil {
		return out, fmt.Errorf("control install-system: create binary dir: %w", err)
	}
	if err := os.MkdirAll(base, 0o750); err != nil {
		return out, fmt.Errorf("control install-system: create base dir: %w", err)
	}
	if err := os.MkdirAll(stateDir, 0o750); err != nil {
		return out, fmt.Errorf("control install-system: create state dir: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(store), 0o750); err != nil {
		return out, fmt.Errorf("control install-system: create store dir: %w", err)
	}
	if err := os.MkdirAll(unitDir, 0o755); err != nil {
		return out, fmt.Errorf("control install-system: create unit dir: %w", err)
	}
	chown := cfg.Chown
	if chown == nil {
		chown = os.Chown
	}
	if err := chown(stateDir, uid, gid); err != nil {
		return out, fmt.Errorf("control install-system: own state dir: %w", err)
	}
	if filepath.Dir(store) != stateDir {
		if err := chown(filepath.Dir(store), uid, gid); err != nil {
			return out, fmt.Errorf("control install-system: own store dir: %w", err)
		}
	}

	if err := copyExecutable(cfg.BinarySource, binPath); err != nil {
		return out, err
	}
	certPath := filepath.Join(base, "tls-cert.pem")
	keyPath := filepath.Join(base, "tls-key.pem")
	if err := copyFileAtomic(cfg.TLSCert, certPath, 0o644, nil); err != nil {
		return out, fmt.Errorf("control install-system: install TLS cert: %w", err)
	}
	if err := copyFileAtomic(cfg.TLSKey, keyPath, 0o640, func(path string) error {
		return chown(path, uid, gid)
	}); err != nil {
		return out, fmt.Errorf("control install-system: install TLS key: %w", err)
	}

	envPath := filepath.Join(base, "control.env")
	envBody, err := renderControlEnvSpec(controlEnvSpec{
		APIKeyEnv: cfg.APIKeyEnv, AdminTokenEnv: cfg.AdminTokenEnv,
		PolicyKeyEnv: cfg.PolicyKeyEnv, SSLCAFile: cfg.SSLCAFile,
	}, secrets)
	if err != nil {
		return out, err
	}
	if err := writeAtomic(envPath, envBody, 0o600); err != nil {
		return out, fmt.Errorf("control install-system: write env: %w", err)
	}

	unit, err := BuildSystemdUnit(ControlDeployConfig{
		Binary: binPath, User: cfg.ServiceUser, Group: cfg.ServiceGroup,
		Listen: cfg.Listen, Store: store, HeadscaleURL: cfg.HeadscaleURL,
		TLSCert: certPath, TLSKey: keyPath, EnvFile: envPath,
		APIKeyEnv: cfg.APIKeyEnv, AdminTokenEnv: cfg.AdminTokenEnv,
	})
	if err != nil {
		return out, fmt.Errorf("control install-system: build unit: %w", err)
	}
	unitPath := filepath.Join(unitDir, systemUnitName)
	if err := writeAtomic(unitPath, []byte(unit), 0o644); err != nil {
		return out, fmt.Errorf("control install-system: write unit: %w", err)
	}

	out = SystemInstallResult{
		BinaryPath: binPath, BaseDir: base, StateDir: stateDir, EnvFile: envPath,
		UnitPath: unitPath, StorePath: store, TLSCertPath: certPath, TLSKeyPath: keyPath,
		CreatedUser: created,
	}
	if cfg.NoStart {
		return out, nil
	}
	run := cfg.Run
	if run == nil {
		run = runCommand
	}
	systemctl := cfg.Systemctl
	if strings.TrimSpace(systemctl) == "" {
		systemctl = "systemctl"
	}
	for _, args := range [][]string{
		{"daemon-reload"},
		{"enable", systemUnitName},
		{"restart", systemUnitName},
	} {
		if err := run(systemctl, args...); err != nil {
			return out, fmt.Errorf("control install-system: %w", err)
		}
		out.Commands = append(out.Commands, strings.Join(append([]string{systemctl}, args...), " "))
	}
	return out, nil
}

func runCommand(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return nil
}

func validateSystemInstall(cfg SystemInstallConfig, secrets map[string]string) error {
	if strings.TrimSpace(cfg.BaseDir) == "" {
		return errors.New("control install-system: base dir is required")
	}
	if strings.TrimSpace(cfg.BinPath) == "" {
		return errors.New("control install-system: binary path is required")
	}
	if strings.TrimSpace(cfg.StateDir) == "" {
		return errors.New("control install-system: state dir is required")
	}
	if strings.TrimSpace(cfg.UnitDir) == "" || !filepath.IsAbs(cfg.UnitDir) {
		return errors.New("control install-system: unit dir must be an absolute path")
	}
	for _, p := range []string{cfg.BaseDir, cfg.BinPath, cfg.StateDir} {
		if !filepath.IsAbs(p) {
			return fmt.Errorf("control install-system: %s must be an absolute path", p)
		}
	}
	if strings.TrimSpace(cfg.ServiceUser) == "" || strings.TrimSpace(cfg.ServiceGroup) == "" {
		return errors.New("control install-system: service user and group are required")
	}
	if err := validateDeployCommon(ControlDeployConfig{
		Binary: "placeholder", Listen: cfg.Listen, Store: "placeholder",
		HeadscaleURL: cfg.HeadscaleURL, TLSCert: cfg.TLSCert, TLSKey: cfg.TLSKey,
		EnvFile: "placeholder", APIKeyEnv: cfg.APIKeyEnv,
	}); err != nil {
		return fmt.Errorf("control install-system: %w", err)
	}
	if err := validateControlSecrets(cfg.APIKeyEnv, cfg.AdminTokenEnv, cfg.PolicyKeyEnv, secrets); err != nil {
		return fmt.Errorf("control install-system: %w", err)
	}
	for _, p := range []string{cfg.TLSCert, cfg.TLSKey} {
		if st, err := os.Stat(p); err != nil || st.IsDir() {
			return fmt.Errorf("control install-system: TLS file %s is missing", p)
		}
	}
	if strings.TrimSpace(cfg.SSLCAFile) != "" {
		if st, err := os.Stat(cfg.SSLCAFile); err != nil || st.IsDir() {
			return fmt.Errorf("control install-system: CA file %s is missing", cfg.SSLCAFile)
		}
	}
	return nil
}

// ensureServiceIdentity returns the service uid/gid, creating the group and
// user with the configured commands only when they are missing. A command
// that "succeeds" without making the lookup work is treated as a failure.
func ensureServiceIdentity(cfg SystemInstallConfig) (uid, gid int, created bool, err error) {
	lookupUser := cfg.LookupUser
	if lookupUser == nil {
		lookupUser = func(name string) (int, int, bool) {
			u, err := user.Lookup(name)
			if err != nil {
				return 0, 0, false
			}
			uid, err1 := strconv.Atoi(u.Uid)
			gid, err2 := strconv.Atoi(u.Gid)
			if err1 != nil || err2 != nil {
				return 0, 0, false
			}
			return uid, gid, true
		}
	}
	lookupGroup := cfg.LookupGroup
	if lookupGroup == nil {
		lookupGroup = func(name string) (int, bool) {
			g, err := user.LookupGroup(name)
			if err != nil {
				return 0, false
			}
			gid, err := strconv.Atoi(g.Gid)
			if err != nil {
				return 0, false
			}
			return gid, true
		}
	}
	run := cfg.Run
	if run == nil {
		run = runCommand
	}
	uid, gid, userExists := lookupUser(cfg.ServiceUser)
	groupGID, groupExists := lookupGroup(cfg.ServiceGroup)
	if !groupExists {
		groupadd := cfg.Groupadd
		if strings.TrimSpace(groupadd) == "" {
			groupadd = "groupadd"
		}
		if err := run(groupadd, "--system", cfg.ServiceGroup); err != nil {
			return 0, 0, false, fmt.Errorf("control install-system: create service group: %w", err)
		}
		groupGID, groupExists = lookupGroup(cfg.ServiceGroup)
		if !groupExists {
			return 0, 0, false, fmt.Errorf("control install-system: service group %s is missing after groupadd", cfg.ServiceGroup)
		}
	}
	if userExists {
		// The unit runs with Group=<ServiceGroup>, so the state dir must be
		// owned by that group even when the user already exists.
		return uid, groupGID, false, nil
	}
	useradd := cfg.Useradd
	if strings.TrimSpace(useradd) == "" {
		useradd = "useradd"
	}
	if err := run(useradd, "--system", "--gid", cfg.ServiceGroup,
		"--home-dir", cfg.StateDir, "--no-create-home",
		"--shell", "/usr/sbin/nologin", cfg.ServiceUser); err != nil {
		return 0, 0, false, fmt.Errorf("control install-system: create service user: %w", err)
	}
	uid, _, ok := lookupUser(cfg.ServiceUser)
	if !ok {
		return 0, 0, false, fmt.Errorf("control install-system: service user %s is missing after useradd", cfg.ServiceUser)
	}
	return uid, groupGID, true, nil
}

// copyFileAtomic copies src to dest with the given mode, optionally chowning
// the temporary file before the rename so the destination never appears with
// the wrong owner or a partial body.
func copyFileAtomic(src, dest string, mode os.FileMode, own func(path string) error) error {
	src, err := filepath.Abs(src)
	if err != nil {
		return err
	}
	dest, err = filepath.Abs(dest)
	if err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dest), 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".outboundall-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if own != nil {
		if err := own(name); err != nil {
			tmp.Close()
			return err
		}
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, dest)
}

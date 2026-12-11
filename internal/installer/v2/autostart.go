package installer

import (
	"errors"
	"fmt"
	"strings"
)

const V2AutostartName = "OutboundAll-v2-node"

// AutostartSpec is the exact user-level autostart entry for one Node.
type AutostartSpec struct {
	Name    string
	Command string
}

// BuildAutostartCommand renders the v2-only command. It must never contain
// the legacy v1 reverse tunnel flags or require admin rights.
func BuildAutostartCommand(exe, configPath, registryPath string) AutostartSpec {
	return BuildAutostartCommandWithSSHD(exe, configPath, registryPath, "")
}

// BuildAutostartCommandWithSSHD adds an explicit portable sshd path. System
// OpenSSH may not provide the PQ-only KEX list; the node must use the same
// sshd binary after logon that the install verification used.
func BuildAutostartCommandWithSSHD(exe, configPath, registryPath, sshdPath string) AutostartSpec {
	cmd := fmt.Sprintf(`"%s" v2 node run --config "%s" --registry "%s"`, exe, configPath, registryPath)
	if strings.TrimSpace(sshdPath) != "" {
		cmd += fmt.Sprintf(` --sshd "%s"`, sshdPath)
	}
	return AutostartSpec{Name: V2AutostartName, Command: cmd}
}

// ValidateAutostartSpec rejects legacy/wrong entries before they are written.
func ValidateAutostartSpec(s AutostartSpec) error {
	if s.Name != V2AutostartName {
		return fmt.Errorf("installer: unexpected autostart name %q", s.Name)
	}
	if !strings.Contains(s.Command, "v2 node run") {
		return errors.New("installer: autostart command must run v2 node")
	}
	lower := strings.ToLower(s.Command)
	for _, legacy := range []string{" node run", "proxyjump", " -r ", "-n -r"} {
		if strings.Contains(lower, legacy) && !strings.Contains(lower, "v2 node run") {
			return fmt.Errorf("installer: autostart command contains legacy v1 flags: %q", s.Command)
		}
	}
	if strings.Contains(lower, "-r ") {
		return fmt.Errorf("installer: autostart command contains legacy reverse tunnel: %q", s.Command)
	}
	return nil
}

// InstallAutostart applies the spec through the platform setter. The setter is
// injectable so idempotency and failure rollback are testable without touching
// the real user's registry/systemd state.
type AutostartSetter func(name, command string) error

func InstallAutostart(s AutostartSpec, set AutostartSetter) error {
	if err := ValidateAutostartSpec(s); err != nil {
		return err
	}
	if set == nil {
		return errors.New("installer: nil autostart setter")
	}
	return set(s.Name, s.Command)
}

// PlatformAutostartSetter returns the real user-level setter. Windows uses
// HKCU Run; Linux uses a systemd --user unit. It never requests elevation.
func PlatformAutostartSetter() (AutostartSetter, error) {
	return platformAutostartSetter()
}

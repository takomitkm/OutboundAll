//go:build linux

package installer

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func platformAutostartSetter() (AutostartSetter, error) {
	return func(name, command string) error { return writeUserUnit(name, command) }, nil
}

func writeUserUnit(name, command string) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	dir := filepath.Join(home, ".config", "systemd", "user")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	unit := fmt.Sprintf(`[Unit]
Description=OutboundAll v2 Node
[Service]
ExecStart=%s
Restart=on-failure
[Install]
WantedBy=default.target
`, strings.ReplaceAll(command, `"`, ""))
	return os.WriteFile(filepath.Join(dir, name+".service"), []byte(unit), 0o600)
}

func readRegValue(name string) (string, bool, error) { return "", false, nil }

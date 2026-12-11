//go:build windows

package installer

import (
	"fmt"
	"os/exec"
	"strings"
)

func platformAutostartSetter() (AutostartSetter, error) {
	return func(name, command string) error { return runRegAdd(name, command) }, nil
}

func runRegAdd(name, command string) error {
	// Must be exactly one idempotent value; reg add /f replaces existing.
	out, err := exec.Command("reg", "add",
		`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`,
		"/v", name, "/t", "REG_SZ", "/d", command, "/f").CombinedOutput()
	if err != nil {
		return fmt.Errorf("reg add: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func readRegValue(name string) (string, bool, error) {
	cmd := exec.Command("reg", "query",
		`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, "/v", name)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", false, nil
	}
	s := string(out)
	i := 0
	for i < len(s) && !(i+6 <= len(s) && s[i:i+6] == "REG_SZ") {
		i++
	}
	if i+6 > len(s) {
		return "", false, nil
	}
	return fmt.Sprint(stringsTrim(s[i+6:])), true, nil
}

func stringsTrim(s string) string {
	for len(s) > 0 && (s[0] == ' ' || s[0] == '\t' || s[0] == '\r' || s[0] == '\n') {
		s = s[1:]
	}
	for len(s) > 0 {
		c := s[len(s)-1]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			s = s[:len(s)-1]
		} else {
			break
		}
	}
	return s
}

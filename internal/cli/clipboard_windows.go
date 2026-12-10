//go:build windows

package cli

import (
	"os/exec"
	"strings"
)

// copyToClipboard places text in the Windows clipboard via PowerShell's
// Set-Clipboard, reading the value from stdin. This avoids unsafe.Pointer /
// GlobalAlloc and works in the user's own session (per-session clipboard).
func copyToClipboard(text string) bool {
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "[Console]::In.ReadToEnd() | Set-Clipboard")
	cmd.Stdin = strings.NewReader(text)
	return cmd.Run() == nil
}

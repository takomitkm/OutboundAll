//go:build windows

package cli

import (
	"os/exec"
	"strings"
	"time"
)

// copyToClipboard places text in the Windows clipboard via PowerShell's
// Set-Clipboard, reading the value from stdin. This avoids unsafe.Pointer /
// GlobalAlloc and works in the user's own session (per-session clipboard).
// A clipboard owned by another window can block Set-Clipboard, so the child is
// killed after 5s; failure is reported to the caller and node up continues.
func copyToClipboard(text string) bool {
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "[Console]::In.ReadToEnd() | Set-Clipboard")
	cmd.Stdin = strings.NewReader(text)
	if err := cmd.Start(); err != nil {
		return false
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return err == nil
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		<-done
		return false
	}
}

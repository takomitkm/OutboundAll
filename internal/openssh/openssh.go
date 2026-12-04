// Package openssh acquires and verifies the portable OpenSSH distribution.
// Contract (spec §11): pinned version + SHA-256, never "latest"; download falls
// back to the relay helper `get openssh` (the same raw-byte passthrough the PS
// edition used), and the hash is verified either way.
package openssh

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// PinnedPackage is the Win32-OpenSSH release the project ships (REFACTOR_BASELINE §2).
type PinnedPackage struct {
	URL     string
	SHA256  string
	Size    int64
	Version string
}

// Current is the v2 baseline: Win32-OpenSSH 10.4.0.0p1-Preview with PQ KEX
// (mlkem768x25519-sha256, sntrup761x25519-sha512). Hash and size were
// computed from the upstream release asset on 2026-12-04 (V2_REPO_AUDIT §6).
func Current() PinnedPackage {
	return PinnedPackage{
		URL:     "https://github.com/PowerShell/Win32-OpenSSH/releases/download/10.4.0.0p1-Preview/OpenSSH-Win64.zip",
		SHA256:  "b67ff8becd203502190ec42ac7787c24c2cd3325ed7700485fe7a1c83d2a7957",
		Size:    6021393,
		Version: "10.4.0.0p1-Preview",
	}
}

// ErrHashMismatch is fatal (a tampered or truncated download must not be extracted).
var ErrHashMismatch = errors.New("openssh: sha256 mismatch")

// VerifyFile hashes a file and compares it to want.
func VerifyFile(path, want string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	got := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(got, want) {
		return fmt.Errorf("%w: got %s want %s", ErrHashMismatch, got, want)
	}
	return nil
}

// Fetch downloads the pinned package to dest, falling back to the relay helper.
func Fetch(dest, helperSSHArgs string) error {
	if err := httpDownload(Current().URL, dest); err == nil {
		return nil
	}
	if helperSSHArgs == "" {
		return fmt.Errorf("openssh: download failed and no relay fallback configured")
	}
	return helperPull(helperSSHArgs, dest)
}

func httpDownload(url, dest string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("openssh: http %d", resp.StatusCode)
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return err
	}
	out, err := os.CreateTemp(filepath.Dir(dest), filepath.Base(dest)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := out.Name()
	defer os.Remove(tmpName)
	if _, err := io.Copy(out, resp.Body); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, dest)
}

// helperPull runs `ssh <args> get openssh` with OS-level stdout redirection so the
// zip arrives byte-exact (the PS-edition lesson: never pipe through text layers).
func helperPull(sshArgs, dest string) error {
	parts := strings.Fields(sshArgs)
	cmdLine := append(parts, "get", "openssh")
	tmp := dest + ".gatemode"
	cmd := exec.Command(cmdLine[0], cmdLine[1:]...)
	out, err := os.Create(tmp)
	if err != nil {
		return err
	}
	cmd.Stdout = out
	cmd.Stderr = os.Stderr
	runErr := cmd.Run()
	out.Close()
	if runErr != nil {
		os.Remove(tmp)
		return fmt.Errorf("openssh gate pull: %w", runErr)
	}
	return os.Rename(tmp, dest)
}

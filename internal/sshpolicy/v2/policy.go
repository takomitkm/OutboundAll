// Package v2 implements the v2 OpenSSH policy: PQ-only KEX, loopback-only
// binding, and no legacy fallbacks. It generates sshd_config content and
// provides helpers for Controller-side preflight (ssh -Q kex / -G).
//
// The SSH host-user signature algorithms remain classical Ed25519; this
// package only enforces PQ confidentiality for the session key exchange.
package v2

import (
	"errors"
	"fmt"
	"strings"
)

// AllowedKEX is the exclusive PQ hybrid KEX set. Classical-only algorithms
// are never included; a peer without a shared PQ KEX must fail closed.
var AllowedKEX = []string{
	"mlkem768x25519-sha256",
	"sntrup761x25519-sha512",
}

var ErrNoPQKEX = errors.New("sshpolicy: no shared PQ KEX")

// KEXList returns the sshd_config KexAlgorithms value.
func KEXList() string { return strings.Join(AllowedKEX, ",") }

// IsPQKEX reports whether a KEX name is one of the approved hybrid algorithms.
func IsPQKEX(name string) bool {
	n := strings.TrimSpace(name)
	for _, k := range AllowedKEX {
		if strings.EqualFold(n, k) || strings.EqualFold(n, k+"@openssh.com") {
			return true
		}
	}
	return false
}

// CheckServerKEX verifies that the effective `sshd -T` output lists only the
// approved PQ algorithms (the effective list is a subset of AllowedKEX and
// contains at least one).
func CheckServerKEX(effectiveLine string) error {
	line := strings.TrimSpace(effectiveLine)
	if line == "" {
		return ErrNoPQKEX
	}
	lower := strings.ToLower(line)
	if !strings.HasPrefix(lower, "kexalgorithms ") {
		return fmt.Errorf("%w: malformed line %q", ErrNoPQKEX, effectiveLine)
	}
	list := strings.FieldsFunc(line[len("kexalgorithms "):], func(r rune) bool { return r == ',' || r == ' ' })
	found := false
	for _, k := range list {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		if !IsPQKEX(k) {
			return fmt.Errorf("%w: classical KEX %q present", ErrNoPQKEX, k)
		}
		found = true
	}
	if !found {
		return ErrNoPQKEX
	}
	return nil
}

// CheckClientKEX verifies that a client's `ssh -Q kex` output contains at
// least one approved PQ algorithm.
func CheckClientKEX(available []string) error {
	for _, k := range available {
		if IsPQKEX(k) {
			return nil
		}
	}
	return ErrNoPQKEX
}

// SSHDConfigParams holds the values needed to generate a v2 sshd_config.
type SSHDConfigParams struct {
	Port                     string
	HostKey                  string
	AuthorizedKeys           string
	PidFile                  string
	AllowUsers               string
	UsePAM                   bool
	TrustedUserCAKeys        string
	AuthorizedPrincipalsFile string
}

// slashPath renders a filesystem path in the forward-slash form sshd_config
// requires: Win32-OpenSSH treats backslashes in config values as escapes, so
// "S:\data\ca.pub" would be mangled and the file not found at runtime.
// Forward slashes are accepted on Windows by OpenSSH and are the native form
// on POSIX, so this is safe on every platform.
func slashPath(p string) string {
	return strings.ReplaceAll(p, string(rune(92)), "/")
}

// GenerateSSHDConfig builds a strict, loopback-only, key-only, PQ-KEX config.
func GenerateSSHDConfig(p SSHDConfigParams) string {
	lines := []string{
		"Port " + p.Port,
		"ListenAddress 127.0.0.1",
		"HostKey " + slashPath(p.HostKey),
		"PidFile " + slashPath(p.PidFile),
		"AuthorizedKeysFile " + slashPath(p.AuthorizedKeys),
		"PubkeyAuthentication yes",
		"PasswordAuthentication no",
		"KbdInteractiveAuthentication no",
		"PermitEmptyPasswords no",
		"PermitRootLogin no",
		"StrictModes no",
		"MaxAuthTries 3",
		"X11Forwarding no",
		"AllowAgentForwarding no",
		"AllowTcpForwarding no",
		"PermitTunnel no",
		"GatewayPorts no",
		"PermitUserRC no",
		"PermitUserEnvironment no",
		"KexAlgorithms " + KEXList(),
		"LogLevel INFO",
	}
	if p.TrustedUserCAKeys != "" {
		lines = append(lines, "TrustedUserCAKeys "+slashPath(p.TrustedUserCAKeys))
	}
	if p.AuthorizedPrincipalsFile != "" {
		lines = append(lines, "AuthorizedPrincipalsFile "+slashPath(p.AuthorizedPrincipalsFile))
	}
	if p.AllowUsers != "" {
		lines = append(lines, "AllowUsers "+p.AllowUsers)
	}
	if p.UsePAM {
		lines = append(lines, "UsePAM yes")
	}
	// Product scope is Shell / PTY / exec only: no SFTP subsystem.
	return strings.Join(lines, "\n") + "\n"
}

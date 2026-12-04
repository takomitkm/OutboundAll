// Package v2 builds the strict Controller-side OpenSSH invocation for v2.
//
// Policy (plan §4): PQ-only KEX passed explicitly on argv (never relying on
// the user's ssh_config), strict host-key checking against a dedicated
// known_hosts with a stable HostKeyAlias, no forwarding/agent/X11, no
// ControlMaster, no UpdateHostKeys.
package v2

import (
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	sshpolicy "github.com/takomitkm/outboundall/internal/sshpolicy/v2"
)

var (
	ErrBadTailnetTarget = errors.New("controllerv2: invalid tailnet target")
	ErrNoPQKEXAllowed   = errors.New("controllerv2: anchor has no approved PQ KEX")
	ErrNoHostKeyPin     = errors.New("controllerv2: host key pin required")
)

// targetRe restricts tailnet targets to hostname/IP characters (no spaces,
// newlines, '@', '/', or option-like leading dashes).
var targetRe = regexp.MustCompile(`^[A-Za-z0-9._:-]+$`)

// ValidateTarget rejects unsafe tailnet target strings.
func ValidateTarget(target string) error {
	if target == "" || strings.HasPrefix(target, "-") || !targetRe.MatchString(target) {
		return fmt.Errorf("%w: %q", ErrBadTailnetTarget, target)
	}
	return nil
}

// ValidateUser restricts the SSH login name.
func ValidateUser(user string) error {
	if user == "" || strings.HasPrefix(user, "-") {
		return fmt.Errorf("%w: bad os user %q", ErrBadTailnetTarget, user)
	}
	for _, r := range user {
		ok := r == '_' || r == '-' || r == '.' || (r >= 'a' && r <= 'z') ||
			(r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
		if !ok {
			return fmt.Errorf("%w: bad os user %q", ErrBadTailnetTarget, user)
		}
	}
	return nil
}

// ApprovedKEX returns the anchor's allowed KEX, refusing an empty list.
func (a Anchor) ApprovedKEX() ([]string, error) {
	if len(a.AllowedKEX) == 0 {
		return nil, ErrNoPQKEXAllowed
	}
	for _, k := range a.AllowedKEX {
		if !sshpolicy.IsPQKEX(k) {
			return nil, fmt.Errorf("%w: %q", ErrNoPQKEXAllowed, k)
		}
	}
	return a.AllowedKEX, nil
}

// SSHCommand describes one prepared ssh invocation.
type SSHCommand struct {
	Path string   // ssh binary
	Args []string // argv (no shell)
}

// BuildOptions carries per-invocation options that do not weaken the base
// policy. Zero value keeps BuildSSHArgs' exact historical argv.
type BuildOptions struct {
	ForcePTY       bool          // -t: interactive shell/PTY
	ConnectTimeout time.Duration // -o ConnectTimeout=N (bounded probes)
	IdentityFile   string        // -i FILE -o IdentitiesOnly=yes
}

// HostKeyAlias returns the stable alias used for the host-key pin: the
// OutboundAll Node ID when present, otherwise the expected peer stable ID.
func (a Anchor) HostKeyAlias() string {
	if strings.TrimSpace(a.NodeID) != "" {
		return a.NodeID
	}
	return a.ExpectedPeerID
}

// BuildSSHArgs builds the strict argv for a remote command (empty = shell).
// knownHostsPath must be a dedicated v2 file; hostKeyAlias must equal the
// OutboundAll Node ID so the pin survives tailnet IP/DNS changes.
func BuildSSHArgs(a Anchor, knownHostsPath, hostKeyAlias string, remoteCmd []string) ([]string, error) {
	return BuildSSHArgsOpts(a, knownHostsPath, hostKeyAlias, remoteCmd, BuildOptions{})
}

// BuildSSHArgsOpts is BuildSSHArgs plus non-weakening invocation options.
func BuildSSHArgsOpts(a Anchor, knownHostsPath, hostKeyAlias string, remoteCmd []string, opts BuildOptions) ([]string, error) {
	kex, err := a.ApprovedKEX()
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(a.HostKeyFP) == "" {
		return nil, ErrNoHostKeyPin
	}
	if strings.TrimSpace(knownHostsPath) == "" || strings.TrimSpace(hostKeyAlias) == "" {
		return nil, errors.New("controllerv2: known_hosts path and host key alias required")
	}
	if strings.ContainsAny(knownHostsPath, "\r\n") || strings.ContainsAny(hostKeyAlias, " \t\r\n") {
		return nil, errors.New("controllerv2: known_hosts path/alias contains unsupported whitespace")
	}
	if err := ValidateUser(a.OSUser); err != nil {
		return nil, err
	}
	// ssh takes the port via -p; the destination must be the bare host.
	// Passing host:port here makes ssh treat the whole string as a hostname
	// (scp/sftp syntax does not apply to ssh).
	host, err := a.SSHHost()
	if err != nil {
		return nil, err
	}
	if _, err := a.SSHTarget(); err != nil { // validates the port range too
		return nil, err
	}
	var args []string
	if opts.ForcePTY {
		args = append(args, "-t")
	}
	args = append(args, "-p", strconv.Itoa(a.TailnetPort), "-l", a.OSUser)
	if opts.IdentityFile != "" {
		args = append(args, "-i", opts.IdentityFile, "-o", "IdentitiesOnly=yes")
	}
	args = append(args,
		"-o", "KexAlgorithms="+strings.Join(kex, ","),
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile="+filepath.ToSlash(knownHostsPath),
		"-o", "GlobalKnownHostsFile=none",
		"-o", "HostKeyAlias="+hostKeyAlias,
		"-o", "UpdateHostKeys=no",
		"-o", "BatchMode=yes",
		"-o", "PasswordAuthentication=no",
		"-o", "KbdInteractiveAuthentication=no",
		"-o", "ForwardAgent=no",
		"-o", "ForwardX11=no",
		"-o", "ClearAllForwardings=yes",
		"-o", "ControlMaster=no",
		"-o", "ControlPath=none",
		"-o", "PermitLocalCommand=no",
	)
	if opts.ConnectTimeout > 0 {
		args = append(args, "-o", "ConnectTimeout="+strconv.Itoa(int(opts.ConnectTimeout/time.Second)))
	}
	args = append(args, host)
	args = append(args, remoteCmd...)
	return args, nil
}

// PreflightClient checks the client binary advertises an approved PQ KEX.
// It runs `ssh -Q kex` and validates the output.
func PreflightClient(sshPath string) error {
	out, err := exec.Command(sshPath, "-Q", "kex").Output()
	if err != nil {
		return fmt.Errorf("controllerv2: ssh -Q kex: %w", err)
	}
	var avail []string
	for _, line := range strings.Split(string(out), "\n") {
		if s := strings.TrimSpace(line); s != "" {
			avail = append(avail, s)
		}
	}
	return sshpolicy.CheckClientKEX(avail)
}

// KnownHostsLine builds a known_hosts entry pinned by fingerprint.
// keyType/pubkeyB64 come from the enrolled host key; the alias is used as the
// hostname so the pin is independent of the tailnet address.
func KnownHostsLine(hostKeyAlias, keyType, pubkeyB64 string) (string, error) {
	if strings.TrimSpace(hostKeyAlias) == "" || strings.TrimSpace(keyType) == "" || strings.TrimSpace(pubkeyB64) == "" {
		return "", errors.New("controllerv2: host key alias, type and key required")
	}
	if strings.ContainsAny(hostKeyAlias, " \t\n") {
		return "", errors.New("controllerv2: host key alias must not contain whitespace")
	}
	return hostKeyAlias + " " + keyType + " " + pubkeyB64 + "\n", nil
}

// Package v2, controller-side execution layer.
//
// Everything here is deliberately argv-only: the Controller never builds a
// local shell command string and never executes a project command locally.
// The only child process is the system OpenSSH client with an explicit,
// PQ-only argv built by BuildSSHArgsOpts.
package v2

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/takomitkm/outboundall/internal/platform"
)

// ErrorCategory is a stable classification of controller-side failures. It
// lets operators distinguish a tailnet policy denial from a bad host-key pin
// or an SSH authentication failure without reading ssh's raw stderr.
type ErrorCategory string

const (
	CategoryUsage         ErrorCategory = "usage"
	CategoryLocal         ErrorCategory = "local"
	CategoryPreflight     ErrorCategory = "preflight"
	CategoryNetwork       ErrorCategory = "network_unreachable"
	CategoryTailnetPolicy ErrorCategory = "tailnet_policy"
	CategoryBridge        ErrorCategory = "bridge_authorization"
	CategoryHostKey       ErrorCategory = "host_key_mismatch"
	CategoryPQKEX         ErrorCategory = "pq_kex_unavailable"
	CategorySSHAuth       ErrorCategory = "ssh_auth_failure"
	CategoryUnknown       ErrorCategory = "unknown"
)

// ExitCode maps a category to the process exit code used by the CLI.
// 14/15 reuse the existing v1 domain codes (host key / auth).
func (c ErrorCategory) ExitCode() int {
	switch c {
	case CategoryUsage:
		return 2
	case CategoryHostKey:
		return 14
	case CategorySSHAuth:
		return 15
	case CategoryLocal, CategoryPreflight:
		return 21
	case CategoryNetwork:
		return 22
	case CategoryTailnetPolicy:
		return 23
	case CategoryBridge:
		return 24
	case CategoryPQKEX:
		return 25
	default:
		return 1
	}
}

// RunError is a classified controller failure. It implements ExitCode() so a
// wrapping CLI can expose the domain exit code without importing this package.
type RunError struct {
	Category ErrorCategory
	ExitStat int // ssh exit status, -1 when the process did not run
	Stderr   string
	Hint     string
	Err      error
}

func (e *RunError) Error() string {
	detail := e.Hint
	if detail == "" && e.Stderr != "" {
		detail = lastNonEmptyLine(e.Stderr)
	}
	if detail == "" && e.Err != nil {
		detail = e.Err.Error()
	}
	if detail == "" {
		detail = "command failed"
	}
	return fmt.Sprintf("v2 controller: %s: %s", e.Category, detail)
}

func (e *RunError) Unwrap() error { return e.Err }

// ExitCode implements the CLI's domain-exit-code interface.
func (e *RunError) ExitCode() int { return e.Category.ExitCode() }

func lastNonEmptyLine(s string) string {
	lines := strings.Split(s, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if t := strings.TrimSpace(lines[i]); t != "" {
			return t
		}
	}
	return ""
}

// ClassifySSHResult maps an ssh client failure to a category. The matching is
// deliberately text-based (OpenSSH's own diagnostics), with the target-aware
// hint added where the category depends on deployment context.
func ClassifySSHResult(stderr string, exitStatus int, cause error) error {
	cat := classifyStderr(stderr)
	return &RunError{Category: cat, ExitStat: exitStatus, Stderr: strings.TrimSpace(stderr), Hint: hintFor(cat), Err: cause}
}

func classifyStderr(stderr string) ErrorCategory {
	s := strings.ToLower(stderr)
	containsAny := func(needles ...string) bool {
		for _, n := range needles {
			if strings.Contains(s, n) {
				return true
			}
		}
		return false
	}
	switch {
	case containsAny("host key verification failed", "remote host identification has changed", "possible dns spoofing"):
		return CategoryHostKey
	case containsAny("no matching key exchange method found", "no matching kex", "key exchange method found"):
		return CategoryPQKEX
	case containsAny("unable to negotiate") && containsAny("key exchange", "kex"):
		return CategoryPQKEX
	case containsAny("permission denied (", "too many authentication failures", "no supported authentication methods available"):
		return CategorySSHAuth
	case containsAny("kex_exchange_identification: connection closed by remote host",
		"connection closed by remote host",
		"connection reset by peer"):
		return CategoryBridge
	case containsAny("access denied", "not permitted to access", "tailnet lock", "tailscale", "no matching peer", "peer not found"):
		return CategoryTailnetPolicy
	case containsAny("connection refused", "connection timed out", "operation timed out",
		"no route to host", "network is unreachable", "could not resolve hostname",
		"name or service not known", "temporary failure in name resolution",
		"connection attempt failed", "host is down"):
		return CategoryNetwork
	default:
		return CategoryUnknown
	}
}

func hintFor(c ErrorCategory) string {
	switch c {
	case CategoryHostKey:
		return "host key pin mismatch: verify the enrolled SSH host key fingerprint and the dedicated known_hosts-v2 file (never auto-accept)"
	case CategoryPQKEX:
		return "client or server lacks the approved PQ KEX: upgrade OpenSSH (Windows: use a build with mlkem768x25519-sha256); no classical fallback is permitted"
	case CategorySSHAuth:
		return "SSH authentication failed: provision the Controller public key in the Node authorized_keys and pass the right identity file"
	case CategoryBridge:
		return "connection closed before/inside the SSH handshake: the v2 bridge rejected the peer (allowlist/revoke) or the loopback sshd is not reachable"
	case CategoryTailnetPolicy:
		return "tailnet policy denied the connection: check Headscale ACLs, device approval, and the peer identity expected by the anchor"
	case CategoryNetwork:
		return "tailnet endpoint unreachable: check that the Controller is on the tailnet, the node is online, and the anchor target/port are correct"
	case CategoryLocal:
		return "local client problem: ssh binary missing or not executable"
	case CategoryPreflight:
		return "client preflight failed: install an OpenSSH client with the approved PQ KEX and re-run"
	case CategoryUsage:
		return "invalid command line"
	default:
		return "unclassified ssh failure; inspect the raw stderr above"
	}
}

// ClientInfo is the resolved local OpenSSH client identity.
type ClientInfo struct {
	Path    string
	Version string
}

// PreflightClientFull resolves `ssh -V` and verifies `ssh -Q kex` advertises
// an approved hybrid KEX. It fails closed: no classical fallback.
func PreflightClientFull(sshPath string) (*ClientInfo, error) {
	if strings.TrimSpace(sshPath) == "" {
		return nil, &RunError{Category: CategoryPreflight, Hint: "ssh binary path is empty", ExitStat: -1}
	}
	out, err := exec.Command(sshPath, "-V").CombinedOutput()
	if err != nil {
		return nil, &RunError{Category: CategoryPreflight, Hint: fmt.Sprintf("ssh -V failed for %s", sshPath), ExitStat: -1, Stderr: strings.TrimSpace(string(out)), Err: err}
	}
	version := strings.TrimSpace(string(out))
	if err := PreflightClient(sshPath); err != nil {
		return nil, &RunError{Category: CategoryPQKEX, Hint: fmt.Sprintf("%s does not advertise an approved PQ KEX", sshPath), ExitStat: -1, Err: err}
	}
	return &ClientInfo{Path: sshPath, Version: version}, nil
}

var openSSHVersionRe = regexp.MustCompile(`(\d+)\.(\d+)`)

// CheckVersionFloor verifies the client version line is >= min (e.g. "9.6").
func CheckVersionFloor(versionLine, min string) error {
	if strings.TrimSpace(min) == "" {
		return nil
	}
	m := openSSHVersionRe.FindStringSubmatch(versionLine)
	if m == nil {
		return fmt.Errorf("v2 controller: cannot parse OpenSSH version from %q", versionLine)
	}
	gotMajor, _ := strconv.Atoi(m[1])
	gotMinor, _ := strconv.Atoi(m[2])
	mw := strings.SplitN(strings.TrimSpace(min), ".", 3)
	wantMajor, err := strconv.Atoi(mw[0])
	if err != nil {
		return fmt.Errorf("v2 controller: bad min OpenSSH version %q", min)
	}
	wantMinor := 0
	if len(mw) > 1 {
		wantMinor, _ = strconv.Atoi(mw[1])
	}
	if gotMajor < wantMajor || (gotMajor == wantMajor && gotMinor < wantMinor) {
		return fmt.Errorf("v2 controller: OpenSSH %d.%d is below the anchor floor %s", gotMajor, gotMinor, min)
	}
	return nil
}

// CheckEffectiveClientConfig runs `ssh -G` with the same strict argv and
// asserts the effective kex list is exactly the anchor's approved PQ set.
func CheckEffectiveClientConfig(sshPath string, a Anchor, knownHostsPath string) error {
	args, err := EffectiveConfigArgs(a, knownHostsPath)
	if err != nil {
		return err
	}
	out, err := exec.Command(sshPath, args...).Output()
	if err != nil {
		return &RunError{Category: CategoryPreflight, Hint: "ssh -G rejected the strict PQ argv", ExitStat: -1, Err: err}
	}
	var line string
	for _, l := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(l)), "kexalgorithms ") {
			line = strings.TrimSpace(l)
			break
		}
	}
	if line == "" {
		return &RunError{Category: CategoryPreflight, Hint: "ssh -G output has no kexalgorithms line", ExitStat: -1}
	}
	want, err := a.ApprovedKEX()
	if err != nil {
		return err
	}
	got := strings.Split(strings.TrimSpace(line[len("kexalgorithms "):]), ",")
	for i := range got {
		got[i] = strings.TrimSpace(got[i])
	}
	if len(got) != len(want) {
		return &RunError{Category: CategoryPQKEX, Hint: fmt.Sprintf("effective client KEX %q != approved %q", got, want), ExitStat: -1}
	}
	for i := range want {
		if !strings.EqualFold(got[i], want[i]) {
			return &RunError{Category: CategoryPQKEX, Hint: fmt.Sprintf("effective client KEX %q != approved %q", got, want), ExitStat: -1}
		}
	}
	return nil
}

// EffectiveConfigArgs builds `ssh -G` argv (no connection is made).
func EffectiveConfigArgs(a Anchor, knownHostsPath string) ([]string, error) {
	args, err := BuildSSHArgsOpts(a, knownHostsPath, a.HostKeyAlias(), nil, BuildOptions{IdentityFile: a.IdentityFile})
	if err != nil {
		return nil, err
	}
	// -G must precede the destination host but follow global options.
	target := args[len(args)-1]
	args = append(args[:len(args)-1], "-G", target)
	return args, nil
}

// Session is one controller-side OpenSSH invocation carrier. All commands are
// executed as argv on the external ssh client; nothing is passed to a local
// shell.
type Session struct {
	SSHPath        string
	KnownHostsPath string
	Stdin          io.Reader
	Stdout         io.Writer
	Stderr         io.Writer
	ConnectTimeout time.Duration // optional -o ConnectTimeout for Shell/Exec

	// RunHook replaces the real ssh process in tests.
	RunHook func(ctx context.Context, args []string) error
}

func (s *Session) run(ctx context.Context, args []string, stdin io.Reader) error {
	if s.RunHook != nil {
		return s.RunHook(ctx, args)
	}
	if s.SSHPath == "" {
		return &RunError{Category: CategoryLocal, Hint: "ssh binary path is empty", ExitStat: -1}
	}
	if _, err := os.Stat(s.SSHPath); err != nil {
		return &RunError{Category: CategoryLocal, Hint: "ssh binary missing: " + s.SSHPath, ExitStat: -1, Err: err}
	}
	cmd := exec.CommandContext(ctx, s.SSHPath, args...)
	cmd.Stdin = stdin
	cmd.Stdout = s.Stdout
	var errBuf bytes.Buffer
	if s.Stderr != nil {
		cmd.Stderr = io.MultiWriter(s.Stderr, &errBuf)
	} else {
		cmd.Stderr = &errBuf
	}
	err := cmd.Run()
	if err == nil {
		return nil
	}
	exit := -1
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		exit = ee.ExitCode()
	}
	var exErr *exec.Error
	if errors.As(err, &exErr) {
		return &RunError{Category: CategoryLocal, Hint: "cannot execute ssh: " + exErr.Error(), ExitStat: -1, Err: err}
	}
	return ClassifySSHResult(errBuf.String(), exit, err)
}

// Shell starts an interactive SSH session with an explicitly allocated PTY.
func (s *Session) Shell(ctx context.Context, a Anchor) error {
	args, err := BuildSSHArgsOpts(a, s.KnownHostsPath, a.HostKeyAlias(), nil, BuildOptions{
		ForcePTY:       true,
		ConnectTimeout: s.ConnectTimeout,
		IdentityFile:   a.IdentityFile,
	})
	if err != nil {
		return err
	}
	return s.run(ctx, args, s.Stdin)
}

// Exec runs one remote command. `command` is passed as a single ssh argument
// (OpenSSH joins trailing argv with spaces and the remote shell parses it);
// no local shell ever sees it.
func (s *Session) Exec(ctx context.Context, a Anchor, command string) error {
	if strings.TrimSpace(command) == "" {
		return &RunError{Category: CategoryUsage, Hint: "exec requires a remote command", ExitStat: -1}
	}
	args, err := BuildSSHArgsOpts(a, s.KnownHostsPath, a.HostKeyAlias(), []string{command}, BuildOptions{
		ConnectTimeout: s.ConnectTimeout,
		IdentityFile:   a.IdentityFile,
	})
	if err != nil {
		return err
	}
	return s.run(ctx, args, s.Stdin)
}

// Probe performs a bounded, read-only connectivity check (remote `echo`).
func (s *Session) Probe(ctx context.Context, a Anchor, timeout time.Duration) error {
	args, err := BuildSSHArgsOpts(a, s.KnownHostsPath, a.HostKeyAlias(), []string{"echo OUTBOUNDALL_V2_PROBE_OK"}, BuildOptions{
		ConnectTimeout: timeout,
		IdentityFile:   a.IdentityFile,
	})
	if err != nil {
		return err
	}
	probe := *s
	probe.Stdout = io.Discard
	probe.Stderr = io.Discard
	return probe.run(ctx, args, nil)
}

var (
	ErrNoHostKeyEntry     = errors.New("controllerv2: no pinned host key entry for alias")
	ErrHostKeyPinMismatch = errors.New("controllerv2: host key fingerprint mismatch")
)

// VerifyKnownHostsPin checks the dedicated v2 known_hosts file contains an
// entry for alias whose SHA256 fingerprint equals wantFP. It fails closed when
// the entry is missing or the fingerprint differs; auto-accept is never used.
func VerifyKnownHostsPin(path, alias, wantFP string) error {
	if strings.TrimSpace(alias) == "" || strings.TrimSpace(wantFP) == "" {
		return ErrNoHostKeyPin
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %s does not exist", ErrNoHostKeyEntry, path)
		}
		return err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		found := false
		for _, h := range strings.Split(fields[0], ",") {
			if h == alias {
				found = true
				break
			}
		}
		if !found {
			continue
		}
		got, err := FingerprintFromKeyBlob(fields[2])
		if err != nil {
			return fmt.Errorf("controllerv2: malformed known_hosts key blob for %q: %w", alias, err)
		}
		if !sameFingerprint(got, wantFP) {
			return fmt.Errorf("%w: known_hosts %s != anchor %s", ErrHostKeyPinMismatch, got, wantFP)
		}
		return nil
	}
	return fmt.Errorf("%w: %q in %s", ErrNoHostKeyEntry, alias, path)
}

// FingerprintFromKeyBlob computes the OpenSSH SHA256 fingerprint of a
// base64-encoded public key blob (the third known_hosts field).
func FingerprintFromKeyBlob(b64 string) (string, error) {
	blob, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]), nil
}

// ParsePublicKeyLine parses an OpenSSH public key line ("ssh-ed25519 AAAA...")
// and returns its type, base64 blob and SHA256 fingerprint. Trailing comments
// are ignored.
func ParsePublicKeyLine(line string) (keyType, pubB64, fingerprint string, err error) {
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) < 2 {
		return "", "", "", errors.New("public key line needs at least a type and key")
	}
	keyType, pubB64 = fields[0], fields[1]
	if strings.ContainsAny(keyType, " \t\r\n") || strings.ContainsAny(pubB64, " \t\r\n") {
		return "", "", "", errors.New("public key line contains whitespace")
	}
	fingerprint, err = FingerprintFromKeyBlob(pubB64)
	if err != nil {
		return "", "", "", fmt.Errorf("bad public key blob: %w", err)
	}
	return keyType, pubB64, fingerprint, nil
}

// EnsureKnownHostsPin writes (or verifies) a dedicated known_hosts entry for
// alias, binding the host public key to wantFP. It is the enrollment-time
// counterpart to VerifyKnownHostsPin: fingerprint alone is not enough to build
// an OpenSSH known_hosts line, so the public key must be supplied here.
func EnsureKnownHostsPin(path, alias, keyType, pubB64, wantFP string) error {
	if strings.TrimSpace(alias) == "" || strings.TrimSpace(keyType) == "" || strings.TrimSpace(pubB64) == "" {
		return ErrNoHostKeyPin
	}
	fp, err := FingerprintFromKeyBlob(pubB64)
	if err != nil {
		return fmt.Errorf("controllerv2: bad public key blob: %w", err)
	}
	if !sameFingerprint(fp, wantFP) {
		return fmt.Errorf("%w: public key %s != anchor %s", ErrHostKeyPinMismatch, fp, wantFP)
	}
	// If an entry already exists, it must match; never rewrite a different pin.
	if err := VerifyKnownHostsPin(path, alias, wantFP); err == nil {
		return nil
	} else if !errors.Is(err, ErrNoHostKeyEntry) && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if strings.ContainsAny(alias, " \t\r\n") || strings.ContainsAny(keyType, " \t\r\n") {
		return errors.New("controllerv2: alias/key type contains whitespace")
	}
	line := alias + " " + keyType + " " + pubB64 + "\n"
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(line); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return platform.HardenFile(path)
}

func sameFingerprint(a, b string) bool {
	norm := func(s string) string {
		s = strings.TrimSpace(s)
		return strings.TrimPrefix(s, "SHA256:")
	}
	return strings.EqualFold(norm(a), norm(b))
}

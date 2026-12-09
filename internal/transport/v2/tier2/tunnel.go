// Package tier2 implements the Tier 2 SSH reverse tunnel: a pinned, PQ-only
// OpenSSH client that publishes the Node's loopback sshd on the delay
// machine's loopback. The delay machine performs L4 mapping only; it does not
// terminate the Controller↔Node Shell SSH.
package tier2

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/takomitkm/outboundall/internal/platform"
	sshpolicy "github.com/takomitkm/outboundall/internal/sshpolicy/v2"
	tv2 "github.com/takomitkm/outboundall/internal/transport/v2"
)

var (
	ErrSpec          = errors.New("tier2: invalid tunnel spec")
	ErrNoPQKEX       = errors.New("tier2: reverse tunnel negotiated a non-PQ KEX")
	ErrTunnelExited  = errors.New("tier2: tunnel process exited")
	ErrTunnelStopped = errors.New("tier2: tunnel stopped")
)

// Spec describes one reverse-forward channel.
type Spec struct {
	SSHExe        string
	IdentityKey   string
	KnownHosts    string
	Target        string // user@delay-host
	Port          string // delay SSH port
	RemoteBind    string // 127.0.0.1:<delay-port>
	LocalTarget   string // 127.0.0.1:<node-sshd-port>
	KexAlgorithms []string
}

// Args renders the ssh argument vector. It is exported for preflight tests.
func (s Spec) Args() ([]string, error) {
	if s.SSHExe == "" || s.IdentityKey == "" || s.KnownHosts == "" ||
		s.Target == "" || s.RemoteBind == "" || s.LocalTarget == "" {
		return nil, fmt.Errorf("%w: ssh exe/key/known_hosts/target/forward are required", ErrSpec)
	}
	if !isLoopback(s.RemoteBind) || !isLoopback(s.LocalTarget) {
		return nil, fmt.Errorf("%w: both forward endpoints must be 127.0.0.1:<port>", ErrSpec)
	}
	args := []string{"-N", "-v"}
	if s.Port != "" {
		args = append(args, "-p", s.Port)
	}
	args = append(args, "-i", s.IdentityKey)
	args = append(args,
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile="+s.KnownHosts,
		"-o", "PubkeyAuthentication=yes",
		"-o", "PasswordAuthentication=no",
		"-o", "ExitOnForwardFailure=yes",
		"-o", "ServerAliveInterval=30",
		"-o", "ServerAliveCountMax=3",
	)
	kex := s.KexAlgorithms
	if len(kex) == 0 {
		kex = []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512"}
	}
	args = append(args, "-o", "KexAlgorithms="+strings.Join(kex, ","))
	args = append(args, "-R", s.RemoteBind+":"+s.LocalTarget, s.Target)
	return args, nil
}

func isLoopback(addr string) bool {
	const p = "127.0.0.1:"
	if !strings.HasPrefix(addr, p) {
		return false
	}
	port := addr[len(p):]
	if port == "" {
		return false
	}
	for _, r := range port {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// Tunnel supervises one reverse-forward process.
type Tunnel struct {
	spec Spec

	mu       sync.Mutex
	cmd      *exec.Cmd
	done     chan error
	started  bool
	stopped  bool
	kex      string // negotiated KEX evidence
	lastErr  error
	evidence string
}

// New creates a tunnel. It does not start it.
func New(spec Spec) (*Tunnel, error) {
	if _, err := spec.Args(); err != nil {
		return nil, err
	}
	return &Tunnel{spec: spec}, nil
}

// Start launches the tunnel and waits (bounded) until the PQ KEX line appears.
// A process that exits early fails the start with its stderr tail.
func (t *Tunnel) Start(ctx context.Context) error {
	args, err := t.spec.Args()
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, t.spec.SSHExe, args...)
	platform.ConfigureChildProcess(cmd)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	t.mu.Lock()
	t.cmd = cmd
	t.done = done
	t.started = true
	t.mu.Unlock()

	// Parse the verbose SSH stream for the negotiated KEX.
	go t.scanStderr(stderr)
	go func() {
		err := cmd.Wait()
		t.mu.Lock()
		t.lastErr = err
		t.mu.Unlock()
		done <- err
	}()

	deadline := time.NewTimer(10 * time.Second)
	defer deadline.Stop()
	for {
		t.mu.Lock()
		kex := t.kex
		lastErr := t.lastErr
		t.mu.Unlock()
		if kex != "" {
			if !isApproved(kex) {
				t.Stop()
				return fmt.Errorf("%w: %s", ErrNoPQKEX, kex)
			}
			return nil
		}
		if lastErr != nil {
			return fmt.Errorf("%w: %v", ErrTunnelExited, lastErr)
		}
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-deadline.C:
			t.Stop()
			return fmt.Errorf("%w: no kex line within 10s", ErrTunnelExited)
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func (t *Tunnel) scanStderr(r io.ReadCloser) {
	defer r.Close()
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 4096), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if k, ok := parseKEXLine(line); ok {
			t.mu.Lock()
			t.kex = k
			t.evidence = line
			t.mu.Unlock()
		}
	}
}

// parseKEXLine extracts the KEX algorithm from an ssh -v line:
//
//	debug1: kex: algorithm: mlkem768x25519-sha256
func parseKEXLine(line string) (string, bool) {
	const marker = "kex: algorithm:"
	i := strings.Index(line, marker)
	if i < 0 {
		return "", false
	}
	alg := strings.TrimSpace(line[i+len(marker):])
	if alg == "" {
		return "", false
	}
	return alg, true
}

func isApproved(alg string) bool {
	return sshpolicy.IsPQKEX(alg)
}

// Probe reports Tier 2 health: the process must be alive and the negotiated
// KEX must be an approved PQ hybrid. The delay machine is not probed here; the
// tunnel's own SSH KEX is the evidence.
func (t *Tunnel) Probe(context.Context) tv2.TierReport {
	r := tv2.TierReport{Tier: tv2.TierSSHReverse, Reachability: tv2.ReachDown,
		PQ: tv2.PQVerdict{Status: tv2.PQUnverified}}
	t.mu.Lock()
	started, stopped, kex, evidence, lastErr := t.started, t.stopped, t.kex, t.evidence, t.lastErr
	t.mu.Unlock()
	if !started || stopped {
		r.ErrorCategory = "tunnel_not_started"
		return r
	}
	if lastErr != nil {
		r.ErrorCategory = "tunnel_exited"
		return r
	}
	r.Reachability = tv2.ReachUp
	if kex != "" && isApproved(kex) && evidence != "" {
		r.PQ = tv2.PQVerdict{Status: tv2.PQPass, Evidence: evidence,
			CheckedAt: time.Now().UTC().Format(time.RFC3339)}
		r.LastSuccess = time.Now().UTC().Format(time.RFC3339)
	} else if kex != "" {
		r.PQ = tv2.PQVerdict{Status: tv2.PQFail, Evidence: evidence}
		r.ErrorCategory = "non_pq_kex"
	} else {
		r.ErrorCategory = "kex_unverified"
	}
	return r
}

// Tier identifies this prober as Tier 2.
func (t *Tunnel) Tier() tv2.Tier { return tv2.TierSSHReverse }

// Stop terminates the tunnel and waits for the process to exit.
func (t *Tunnel) Stop() {
	t.mu.Lock()
	if t.stopped {
		t.mu.Unlock()
		return
	}
	t.stopped = true
	cmd := t.cmd
	done := t.done
	t.mu.Unlock()
	if cmd != nil && cmd.Process != nil {
		_ = platform.KillProcessTree(cmd)
	}
	if done != nil {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	}
}

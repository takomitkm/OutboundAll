// Package control implements the Node → delay-machine signed path control
// channel. It carries JSON path reports and path decisions over a pinned,
// PQ-only OpenSSH connection. It does not carry Shell data and must not be
// confused with the Tier 2 reverse tunnel.
package control

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"

	"github.com/takomitkm/outboundall/internal/platform"
	tv2 "github.com/takomitkm/outboundall/internal/transport/v2"
)

var (
	ErrChannelConfig = errors.New("transport-control: invalid channel config")
	ErrChannelRun    = errors.New("transport-control: channel command failed")
	ErrChannelDecode = errors.New("transport-control: bad response")
)

// Response is the delay machine's framed reply.
type Response struct {
	Decision *tv2.PathDecision `json:"decision,omitempty"`
	Error    string            `json:"error,omitempty"`
}

// SshChannel submits reports through a pinned portable OpenSSH client. The
// delay machine must expose a forced command / CLI that runs Handler.Serve.
type SshChannel struct {
	SSHExe         string
	IdentityKey    string
	KnownHosts     string
	Target         string // user@host
	Port           string
	RemoteCommand  []string
	KexAlgorithms  []string
	ConnectTimeout time.Duration
	DelayPub       ed25519.PublicKey
}

// Args renders the ssh argument vector. It is exported for preflight tests.
func (c *SshChannel) Args() ([]string, error) {
	if c.SSHExe == "" || c.IdentityKey == "" || c.KnownHosts == "" || c.Target == "" {
		return nil, fmt.Errorf("%w: ssh exe, key, known_hosts, target are required", ErrChannelConfig)
	}
	args := []string{"-T"}
	if c.Port != "" {
		args = append(args, "-p", c.Port)
	}
	args = append(args, "-i", c.IdentityKey)
	args = append(args,
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile="+c.KnownHosts,
		"-o", "PubkeyAuthentication=yes",
		"-o", "PasswordAuthentication=no",
	)
	kex := c.KexAlgorithms
	if len(kex) == 0 {
		kex = []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512"}
	}
	args = append(args, "-o", "KexAlgorithms="+strings.Join(kex, ","))
	timeout := c.ConnectTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	args = append(args, "-o", fmt.Sprintf("ConnectTimeout=%d", int(timeout/time.Second)))
	args = append(args, c.Target)
	remote := c.RemoteCommand
	if len(remote) == 0 {
		remote = []string{"OutboundAll", "path-control"}
	}
	args = append(args, remote...)
	return args, nil
}

// Submit sends one report and returns the verified decision. Sequence and
// expiry are enforced by the Node Manager when it applies the decision.
func (c *SshChannel) Submit(ctx context.Context, r tv2.PathReport) (tv2.PathDecision, error) {
	args, err := c.Args()
	if err != nil {
		return tv2.PathDecision{}, err
	}
	payload, err := json.Marshal(r)
	if err != nil {
		return tv2.PathDecision{}, err
	}
	payload = append(payload, '\n')
	cmd := exec.CommandContext(ctx, c.SSHExe, args...)
	platform.ConfigureChildProcess(cmd)
	var out, errb bytes.Buffer
	cmd.Stdin = bytes.NewReader(payload)
	cmd.Stdout = &out
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		return tv2.PathDecision{}, fmt.Errorf("%w: %v: %s", ErrChannelRun, err, strings.TrimSpace(errb.String()))
	}
	var resp Response
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		return tv2.PathDecision{}, fmt.Errorf("%w: %v", ErrChannelDecode, err)
	}
	if resp.Error != "" {
		return tv2.PathDecision{}, fmt.Errorf("%w: %s", ErrChannelDecode, resp.Error)
	}
	if resp.Decision == nil {
		return tv2.PathDecision{}, fmt.Errorf("%w: empty decision", ErrChannelDecode)
	}
	if len(c.DelayPub) == ed25519.PublicKeySize {
		if err := resp.Decision.Verify(c.DelayPub); err != nil {
			return tv2.PathDecision{}, err
		}
	}
	return *resp.Decision, nil
}

// Handler is the delay-machine side. It reads newline-framed reports, verifies
// and deides, and writes newline-framed responses.
// PersistFunc is called after a report is decided so short-lived forced
// commands can save the delay machine's state (sequence + switching arbiter).
type PersistFunc func(state tv2.MachineState) error

type Handler struct {
	Delay   *tv2.DelayMachine
	TTL     time.Duration
	Persist PersistFunc
	Logf    func(format string, args ...any)
}

// HandleLine processes one JSON report line and returns one JSON response line.
func (h *Handler) HandleLine(line []byte) ([]byte, error) {
	if h.Delay == nil {
		return nil, errors.New("transport-control: nil delay machine")
	}
	var r tv2.PathReport
	if err := json.Unmarshal(line, &r); err != nil {
		return json.Marshal(Response{Error: "bad report json"})
	}
	if err := h.Delay.SubmitReport(r); err != nil {
		return json.Marshal(Response{Error: err.Error()})
	}
	ttl := h.TTL
	if ttl <= 0 {
		ttl = 30 * time.Second
	}
	d, err := h.Delay.Decide(r.NodeID, "path-report", ttl)
	if err == nil && h.Persist != nil {
		if perr := h.Persist(h.Delay.ExportState()); perr != nil {
			return json.Marshal(Response{Error: "persist state: " + perr.Error()})
		}
	}
	if err != nil {
		return json.Marshal(Response{Error: err.Error()})
	}
	return json.Marshal(Response{Decision: &d})
}

// Serve loops until EOF. A malformed line produces an error response and the
// loop continues; the Node may retry with a new report.
func (h *Handler) Serve(in io.Reader, out io.Writer) error {
	br := bufio.NewReader(in)
	bw := bufio.NewWriter(out)
	defer bw.Flush()
	for {
		line, err := br.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			resp, herr := h.HandleLine(bytes.TrimSpace(line))
			if herr != nil {
				return herr
			}
			if _, werr := bw.Write(append(resp, '\n')); werr != nil {
				return werr
			}
			if ferr := bw.Flush(); ferr != nil {
				return ferr
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

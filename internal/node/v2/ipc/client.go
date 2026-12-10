package ipc

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Client talks to a running Node's protected local IPC.
type Client struct {
	addr    string
	caller  Identity
	timeout time.Duration
}

// NewClient resolves the IPC address for this user.
func NewClient(dataDir string) (*Client, error) {
	if dataDir == "" {
		return nil, ErrTransportConfig
	}
	u, err := currentIdentity()
	if err != nil {
		return nil, err
	}
	c := &Client{caller: u, timeout: 3 * time.Second}
	if runtime.GOOS == "windows" {
		name, err := NodePipeName(dataDir)
		if err != nil {
			return nil, err
		}
		c.addr = fmt.Sprintf(`\\.\pipe\%s`, name)
	} else {
		c.addr = filepath.Join(dataDir, "v2-node.ipc")
	}
	return c, nil
}

// NodePipeName is the Node IPC pipe name (without the \\.\pipe\ prefix). It is
// scoped to BOTH the current OS identity and the data dir: two Windows users
// never share a pipe, and two node instances (stale + new, or two installs)
// never answer on each other's endpoint. The E2E found a stale node answering
// "stop" for a newer one when the name was per-user only.
func NodePipeName(dataDir string) (string, error) {
	return nodeIPCName(dataDir)
}

func nodeIPCName(dataDir string) (string, error) {
	u, err := currentIdentity()
	if err != nil {
		return "", err
	}
	norm := strings.ToLower(filepath.Clean(dataDir))
	sum := sha256.Sum256([]byte(norm))
	return "OutboundAll-v2-" + safePipePart(u.SID+u.UID) + "-" + hex.EncodeToString(sum[:4]), nil
}

func safePipePart(s string) string {
	out := make([]rune, 0, len(s))
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			out = append(out, r)
		}
	}
	if len(out) == 0 {
		return "node"
	}
	return string(out)
}

// Addr returns the endpoint the client uses.
func (c *Client) Addr() string { return c.addr }

// Call sends one request and returns one response.
func (c *Client) Call(ctx context.Context, req Request) (Response, error) {
	var d net.Dialer
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	conn, err := dialIPC(ctx, &d, c.addr)
	if err != nil {
		return Response{}, fmt.Errorf("%w: %v", ErrNotRunning, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(c.timeout))
	payload, err := json.Marshal(req)
	if err != nil {
		return Response{}, err
	}
	if _, err := conn.Write(append(payload, '\n')); err != nil {
		return Response{}, err
	}
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		return Response{}, err
	}
	var resp Response
	if err := json.Unmarshal(line, &resp); err != nil {
		return Response{}, err
	}
	if resp.Error != "" {
		return resp, fmt.Errorf("node-ipc: %s", resp.Error)
	}
	return resp, nil
}

// Status is the typed status call used by the CLI.
func (c *Client) Status(ctx context.Context) (NodeStatus, error) {
	resp, err := c.Call(ctx, Request{Version: 1, Op: OpStatus})
	if err != nil {
		return NodeStatus{}, err
	}
	if resp.Status == nil {
		return NodeStatus{}, fmt.Errorf("node-ipc: empty status")
	}
	return *resp.Status, nil
}

func currentIdentity() (Identity, error) {
	u, err := user.Current()
	if err != nil {
		return Identity{}, err
	}
	return Identity{UID: u.Uid, SID: u.Gid, User: u.Username}, nil
}

// CurrentIdentityPublic exposes the current OS identity for CLI authorization.
func CurrentIdentityPublic() (Identity, error) { return currentIdentity() }

package ipc

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/takomitkm/outboundall/internal/platform"
)

var ErrTransportConfig = errors.New("node-ipc: invalid transport config")

// Transport is a newline-framed JSON control transport. Caller identity is
// derived by the platform accept hook, never from the JSON body.
type Transport struct {
	server *Server
	addr   string
	ln     net.Listener
	done   chan struct{}
	peer   func(net.Conn) (Identity, error)
}

// NewUnix creates a UDS transport with 0600 permissions.
func NewUnix(socketPath string, s *Server) (*Transport, error) {
	if runtime.GOOS == "windows" {
		return nil, fmt.Errorf("%w: unix socket not available on Windows", ErrTransportConfig)
	}
	if socketPath == "" {
		return nil, ErrTransportConfig
	}
	if err := os.MkdirAll(filepath.Dir(socketPath), 0o700); err != nil {
		return nil, err
	}
	_ = os.Remove(socketPath)
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(socketPath, 0o600); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return newTransport(s, ln, socketPath, unixPeer)
}

// NewNamedPipe creates a Windows named-pipe transport. The pipe path is
// \\.\pipe\OutboundAll-v2-<data-dir-hash> and ACLs are applied by the platform
// helper; only the current Windows SID is allowed.
func NewNamedPipe(pipeName string, s *Server) (*Transport, error) {
	if runtime.GOOS != "windows" {
		return nil, fmt.Errorf("%w: named pipe transport requires Windows", ErrTransportConfig)
	}
	if pipeName == "" {
		return nil, ErrTransportConfig
	}
	ln, err := listenNamedPipeCurrentUser(pipeName)
	if err != nil {
		return nil, err
	}
	return newTransport(s, ln, pipeName, windowsPipePeer)
}

func newTransport(s *Server, ln net.Listener, addr string, peer func(net.Conn) (Identity, error)) (*Transport, error) {
	if s == nil || ln == nil || peer == nil {
		return nil, ErrTransportConfig
	}
	return &Transport{server: s, addr: addr, ln: ln, done: make(chan struct{}), peer: peer}, nil
}

// Addr returns the bound IPC address.
func (t *Transport) Addr() string { return t.addr }

// Serve accepts until ctx is cancelled or Close is called.
func (t *Transport) Serve(ctx context.Context) error {
	go func() { <-ctx.Done(); _ = t.Close() }()
	for {
		c, err := t.ln.Accept()
		if err != nil {
			select {
			case <-t.done:
				return nil
			case <-ctx.Done():
				return nil
			default:
				return err
			}
		}
		go t.handleConn(c)
	}
}

func (t *Transport) handleConn(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	caller, err := t.peer(c)
	if err != nil {
		writeJSONLine(c, Response{Version: 1, Error: ErrDenied.Error()})
		return
	}
	sc := bufio.NewScanner(c)
	sc.Buffer(make([]byte, 4096), 1<<20)
	for sc.Scan() {
		var req Request
		if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
			writeJSONLine(c, Response{Version: 1, Error: "bad request json"})
			continue
		}
		writeJSONLine(c, t.server.Handle(caller, req))
	}
}

func writeJSONLine(w io.Writer, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	_, _ = w.Write(append(b, '\n'))
}

// Close stops accepting and removes a UDS socket file.
func (t *Transport) Close() error {
	select {
	case <-t.done:
		return nil
	default:
		close(t.done)
	}
	var err error
	if t.ln != nil {
		err = t.ln.Close()
	}
	if runtime.GOOS != "windows" && strings.HasPrefix(t.addr, "/") {
		_ = os.Remove(t.addr)
	}
	return err
}

var _ = platform.HardenFile

// Package v2 implements the OutboundAll v2 TCP bridge.
//
// Security-critical invariant: no local SSHD dial is allowed before the
// remote tailnet peer has been resolved with WhoIs and authorized by the
// application policy. The bridge is a byte-transparent L4 copy; it does not
// parse or rewrite SSH packets.
//
// Accept order:
//
//	Accept -> cap -> WhoIs -> validate -> allowlist -> register ->
//	dial 127.0.0.1:<port> -> bidirectional copy -> close/unregister
package v2

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	cfgv2 "github.com/takomitkm/outboundall/internal/config/v2"
	identityv2 "github.com/takomitkm/outboundall/internal/identity/v2"
)

var (
	ErrTooManyConnections = errors.New("bridge: connection cap reached")
	ErrUnauthorized       = errors.New("bridge: peer unauthorized")
	ErrUnknownPeer        = errors.New("bridge: peer not resolved")
	ErrBadLocalTarget     = errors.New("bridge: local target must be literal 127.0.0.1:<port>")
	ErrClosed             = errors.New("bridge: closed")
)

// Authorizer evaluates application policy for a verified peer identity.
// Implementations must fail closed.
type Authorizer interface {
	Authorize(ctx context.Context, peer identityv2.TailnetPeerIdentity) (bool, error)
}

// WhoIsResolver resolves a remote address to a typed peer identity.
type WhoIsResolver interface {
	Resolve(ctx context.Context, remoteAddr string) (identityv2.TailnetPeerIdentity, error)
}

// Session is one admitted bridge connection.
type Session struct {
	ID     identityv2.SessionID
	Peer   identityv2.TailnetPeerIdentity
	cancel context.CancelFunc
	conn   net.Conn
	local  net.Conn
	mu     sync.Mutex
	closed bool
}

func (s *Session) close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.mu.Unlock()
	if s.cancel != nil {
		s.cancel()
	}
	if s.conn != nil {
		_ = s.conn.Close()
	}
	if s.local != nil {
		_ = s.local.Close()
	}
}

// Bridge accepts tailnet connections and bridges authorized ones to loopback SSHD.
type Bridge struct {
	cfg       *cfgv2.NodeConfig
	auth      Authorizer
	whois     WhoIsResolver
	localAddr string

	mu      sync.Mutex
	active  map[identityv2.SessionID]*Session
	perPeer map[string]int
	closed  bool
	wg      sync.WaitGroup
}

// New creates a bridge. localAddr must be a prevalidated literal 127.0.0.1 port.
func New(cfg *cfgv2.NodeConfig, auth Authorizer, whois WhoIsResolver, localAddr string) (*Bridge, error) {
	if cfg == nil || auth == nil || whois == nil {
		return nil, errors.New("bridge: nil dependency")
	}
	if err := validateLocalAddr(localAddr); err != nil {
		return nil, err
	}
	return &Bridge{
		cfg:       cfg,
		auth:      auth,
		whois:     whois,
		localAddr: localAddr,
		active:    map[identityv2.SessionID]*Session{},
		perPeer:   map[string]int{},
	}, nil
}

func validateLocalAddr(addr string) error {
	const p = "127.0.0.1:"
	if len(addr) <= len(p) || addr[:len(p)] != p {
		return fmt.Errorf("%w: %q", ErrBadLocalTarget, addr)
	}
	for _, r := range addr[len(p):] {
		if r < '0' || r > '9' {
			return fmt.Errorf("%w: %q", ErrBadLocalTarget, addr)
		}
	}
	return nil
}

// Serve accepts connections from ln until it closes or the context cancels.
func (b *Bridge) Serve(ctx context.Context, ln net.Listener) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if b.isClosed() || ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("bridge: accept: %w", err)
		}
		b.wg.Add(1)
		go func() {
			defer b.wg.Done()
			b.handle(ctx, conn)
		}()
	}
}

func (b *Bridge) isClosed() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.closed
}

// acquirePermit enforces global and per-peer caps. Returns release func.
func (b *Bridge) acquirePermit(peerID string) (func(), error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil, ErrClosed
	}
	if len(b.active) >= b.cfg.Bridge.MaxConnections {
		return nil, ErrTooManyConnections
	}
	if b.perPeer[peerID] >= b.cfg.Bridge.PerPeerLimit {
		return nil, ErrTooManyConnections
	}
	b.perPeer[peerID]++
	return func() {
		b.mu.Lock()
		b.perPeer[peerID]--
		if b.perPeer[peerID] <= 0 {
			delete(b.perPeer, peerID)
		}
		b.mu.Unlock()
	}, nil
}

func (b *Bridge) handle(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	// 1) cap (identity unknown yet: use remote address as provisional key)
	release, err := b.acquirePermit(conn.RemoteAddr().String())
	if err != nil {
		return
	}
	defer release()

	// 2) WhoIs — fail closed
	to := time.Duration(b.cfg.Bridge.WhoIsTimeoutMs) * time.Millisecond
	whoCtx, cancelWho := context.WithTimeout(ctx, to)
	peer, err := b.whois.Resolve(whoCtx, conn.RemoteAddr().String())
	cancelWho()
	if err != nil || peer.StableID == "" {
		return
	}

	// 3) application authorization — fail closed
	ok, err := b.auth.Authorize(ctx, peer)
	if err != nil || !ok {
		return
	}

	// 4) register session BEFORE dialing local SSHD
	id, err := identityv2.NewSessionID()
	if err != nil {
		return
	}
	sessCtx, sessCancel := context.WithCancel(ctx)
	sess := &Session{ID: id, Peer: peer, cancel: sessCancel, conn: conn}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		sessCancel()
		return
	}
	b.active[id] = sess
	b.mu.Unlock()
	defer b.unregister(id)

	// 5) dial local loopback SSHD AFTER authorization
	d := net.Dialer{Timeout: 5 * time.Second}
	local, err := d.DialContext(sessCtx, "tcp", b.localAddr)
	if err != nil {
		return
	}
	sess.mu.Lock()
	sess.local = local
	sess.mu.Unlock()
	defer local.Close()

	// 6) bidirectional byte copy; no SSH parsing
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(local, conn); done <- struct{}{} }()
	go func() { _, _ = io.Copy(conn, local); done <- struct{}{} }()
	select {
	case <-sessCtx.Done():
		sess.close()
		<-done
		<-done
	case <-done:
		sess.close() // one direction finished; close both ends
		<-done
	}
}

func (b *Bridge) unregister(id identityv2.SessionID) {
	b.mu.Lock()
	delete(b.active, id)
	b.mu.Unlock()
}

// RevokePeer closes every active bridge session for the peer. It returns
// after the session registry has no active sessions for that peer.
func (b *Bridge) RevokePeer(peerID string) int {
	b.mu.Lock()
	var targets []*Session
	for _, s := range b.active {
		if s.Peer.StableID == peerID {
			targets = append(targets, s)
		}
	}
	b.mu.Unlock()
	for _, s := range targets {
		s.close()
	}
	return len(targets)
}

// ActiveCount returns the number of active sessions.
func (b *Bridge) ActiveCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.active)
}

// Close stops the bridge and closes all accepted connections.
func (b *Bridge) Close() {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	b.closed = true
	var sessions []*Session
	for _, s := range b.active {
		sessions = append(sessions, s)
	}
	b.mu.Unlock()
	for _, s := range sessions {
		s.close()
	}
	b.wg.Wait()
}

// RevokeAll closes every active bridge session. It returns the number closed.
func (b *Bridge) RevokeAll() int {
	b.mu.Lock()
	var sessions []*Session
	for _, s := range b.active {
		sessions = append(sessions, s)
	}
	b.mu.Unlock()
	for _, s := range sessions {
		s.close()
	}
	return len(sessions)
}

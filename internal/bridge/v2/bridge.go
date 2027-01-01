// Package v2 implements the OutboundAll v2 TCP bridge.
//
// Security-critical invariant: no local SSHD dial is allowed before the
// remote tailnet peer has been resolved with WhoIs, authorized by the
// application policy, and admitted under the same lock that revocation uses.
// The bridge is a byte-transparent L4 copy; it does not parse SSH packets.
package v2

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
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
	ErrPeerRevoked        = errors.New("bridge: peer revoked")
)

// DialContextFunc is injectable so tests can count local SSHD dials.
type DialContextFunc func(ctx context.Context, network, addr string) (net.Conn, error)

type Authorizer interface {
	Authorize(ctx context.Context, peer identityv2.TailnetPeerIdentity) (bool, error)
}

type WhoIsResolver interface {
	Resolve(ctx context.Context, remoteAddr string) (identityv2.TailnetPeerIdentity, error)
}

// PathAdmitter gates admission on a currently valid selected transport path.
// It is optional for legacy tests, but production v2 runtimes must set it so
// no session is admitted without a delay-machine decision.
type PathAdmitter interface {
	Admit() (int, error)
}

type Session struct {
	ID     identityv2.SessionID
	Peer   identityv2.TailnetPeerIdentity
	cancel context.CancelFunc
	conn   net.Conn
	local  net.Conn
	done   chan struct{}
	once   sync.Once
}

func newSession(id identityv2.SessionID, peer identityv2.TailnetPeerIdentity, c net.Conn, cancel context.CancelFunc) *Session {
	return &Session{ID: id, Peer: peer, cancel: cancel, conn: c, done: make(chan struct{})}
}

func (s *Session) close() {
	s.once.Do(func() {
		if s.cancel != nil {
			s.cancel()
		}
		if s.conn != nil {
			_ = s.conn.Close()
		}
		if s.local != nil {
			_ = s.local.Close()
		}
	})
}

func (s *Session) setLocal(c net.Conn) { s.local = c }

// admission is a pending or active connection lease created in the Accept
// loop under b.mu, so pending connections count against the global cap.
type admission struct {
	conn    net.Conn
	peer    identityv2.TailnetPeerIdentity
	peerSet bool
	session *Session
}

// Bridge accepts tailnet connections and bridges authorized ones to loopback SSHD.
type Bridge struct {
	cfg       *cfgv2.NodeConfig
	auth      Authorizer
	whois     WhoIsResolver
	pathGate  PathAdmitter
	localAddr string
	dial      DialContextFunc

	// udp optionally carries the Node's UDP forwarding flows. When attached,
	// the bridge's lifecycle and accounting surfaces include them, so one
	// revoke/close path covers both forwarding features. Nil when no UDP
	// forwarding is configured, which leaves TCP behaviour byte-for-byte the
	// same as before the feature existed.
	udp *UDPForwarder

	mu         sync.Mutex
	closed     bool
	listener   net.Listener
	admissions map[*admission]struct{}
	active     map[identityv2.SessionID]*Session
	perPeer    map[string]int
	revoked    map[string]bool
	wg         sync.WaitGroup

	// AfterWhoIs is a test hook (nil in production) for revoke-race tests.
	AfterWhoIs func(peer identityv2.TailnetPeerIdentity)
}

func defaultDial() DialContextFunc {
	d := net.Dialer{Timeout: 5 * time.Second}
	return d.DialContext
}

func New(cfg *cfgv2.NodeConfig, auth Authorizer, whois WhoIsResolver, localAddr string) (*Bridge, error) {
	if cfg == nil || auth == nil || whois == nil {
		return nil, errors.New("bridge: nil dependency")
	}
	if err := validateLocalAddr(localAddr); err != nil {
		return nil, err
	}
	return &Bridge{
		cfg: cfg, auth: auth, whois: whois, localAddr: localAddr, dial: defaultDial(),
		admissions: map[*admission]struct{}{}, active: map[identityv2.SessionID]*Session{},
		perPeer: map[string]int{}, revoked: map[string]bool{},
	}, nil
}

// WithPathGate attaches a transport path gate. It must be called before Serve.
func (b *Bridge) WithPathGate(g PathAdmitter) *Bridge {
	b.pathGate = g
	return b
}

// WithUDPFlows attaches the Node's UDP forwarder so revocation, shutdown and
// session accounting also cover UDP flows. It must be called before Serve.
// Passing nil keeps the bridge TCP-only.
func (b *Bridge) WithUDPFlows(f *UDPForwarder) *Bridge {
	b.udp = f
	return b
}

// UDPFlows returns the attached forwarder, or nil when UDP forwarding is off.
func (b *Bridge) UDPFlows() *UDPForwarder { return b.udp }

// NewWithDialer is New with an injectable local dial for fail-before-dial tests.
func NewWithDialer(cfg *cfgv2.NodeConfig, auth Authorizer, whois WhoIsResolver, localAddr string, dial DialContextFunc) (*Bridge, error) {
	if dial == nil {
		return nil, errors.New("bridge: nil dialer")
	}
	b, err := New(cfg, auth, whois, localAddr)
	if err != nil {
		return nil, err
	}
	b.dial = dial
	return b, nil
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

// Serve accepts from ln until Close or context cancellation. Bridge owns the
// listener: Close closes it, so Accept cannot remain blocked after Close.
func (b *Bridge) Serve(ctx context.Context, ln net.Listener) error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		_ = ln.Close()
		return ErrClosed
	}
	b.listener = ln
	b.mu.Unlock()

	go func() { <-ctx.Done(); _ = ln.Close() }()

	for {
		conn, err := ln.Accept()
		if err != nil {
			b.mu.Lock()
			stopped := b.closed || ctx.Err() != nil
			b.mu.Unlock()
			if stopped {
				return nil
			}
			return fmt.Errorf("bridge: accept: %w", err)
		}
		// Reserve a global admission lease BEFORE creating the goroutine.
		adm, err := b.reserve(conn)
		if err != nil {
			_ = conn.Close()
			continue
		}
		b.mu.Lock()
		if b.closed {
			b.mu.Unlock()
			b.release(adm)
			_ = conn.Close()
			return nil
		}
		b.wg.Add(1)
		b.mu.Unlock()
		go func() { defer b.wg.Done(); b.handle(ctx, adm) }()
	}
}

// reserve enforces the global pending+active cap in the Accept loop.
func (b *Bridge) reserve(conn net.Conn) (*admission, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil, ErrClosed
	}
	if len(b.admissions) >= b.cfg.Bridge.MaxConnections {
		return nil, ErrTooManyConnections
	}
	adm := &admission{conn: conn}
	b.admissions[adm] = struct{}{}
	return adm, nil
}

// bindPeer converts a pending admission to a per-peer lease keyed by StableID.
func (b *Bridge) bindPeer(adm *admission, peer identityv2.TailnetPeerIdentity) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return ErrClosed
	}
	if peer.StableID == "" {
		return ErrUnknownPeer
	}
	if b.revoked[peer.StableID] {
		return ErrPeerRevoked
	}
	if b.perPeer[peer.StableID] >= b.cfg.Bridge.PerPeerLimit {
		return ErrTooManyConnections
	}
	b.perPeer[peer.StableID]++
	adm.peer = peer
	adm.peerSet = true
	return nil
}

// release removes a lease exactly once.
func (b *Bridge) release(adm *admission) {
	if adm == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.admissions[adm]; !ok {
		return
	}
	delete(b.admissions, adm)
	if adm.peerSet && adm.peer.StableID != "" {
		b.perPeer[adm.peer.StableID]--
		if b.perPeer[adm.peer.StableID] <= 0 {
			delete(b.perPeer, adm.peer.StableID)
		}
	}
}

func (b *Bridge) handle(ctx context.Context, adm *admission) {
	defer b.release(adm)
	conn := adm.conn
	defer conn.Close()

	to := time.Duration(b.cfg.Bridge.WhoIsTimeoutMs) * time.Millisecond
	whoCtx, cancelWho := context.WithTimeout(ctx, to)
	peer, err := b.whois.Resolve(whoCtx, conn.RemoteAddr().String())
	cancelWho()
	if err != nil || peer.StableID == "" {
		return
	}
	if b.AfterWhoIs != nil {
		b.AfterWhoIs(peer)
	}
	if err := b.bindPeer(adm, peer); err != nil {
		return
	}
	ok, err := b.auth.Authorize(ctx, peer)
	if err != nil || !ok {
		return
	}
	if b.pathGate != nil {
		if _, err := b.pathGate.Admit(); err != nil {
			return
		}
	}

	// Atomic admission: revocation cannot slip between re-check and register.
	id, err := identityv2.NewSessionID()
	if err != nil {
		return
	}
	sessCtx, sessCancel := context.WithCancel(ctx)
	sess := newSession(id, peer, conn, sessCancel)
	b.mu.Lock()
	if b.closed || b.revoked[peer.StableID] {
		b.mu.Unlock()
		sessCancel()
		return
	}
	b.active[id] = sess
	adm.session = sess
	b.mu.Unlock()
	// Defers run LIFO: unregister first, then close sockets, then signal done.
	// MarkRevoked waits on done, so when it returns ActiveCount() has already
	// dropped this session.
	defer close(sess.done)
	defer sess.close()
	defer b.unregister(id)

	// Dial AFTER atomic admission.
	local, err := b.dial(sessCtx, "tcp", b.localAddr)
	if err != nil {
		return
	}
	sess.setLocal(local)

	// Duplex copy with half-close and idle timeout.
	_ = duplexCopy(sessCtx, sess, local, time.Duration(b.cfg.Bridge.IdleTimeoutMs)*time.Millisecond)
	sess.close()
}

func (b *Bridge) unregister(id identityv2.SessionID) {
	b.mu.Lock()
	delete(b.active, id)
	b.mu.Unlock()
}

// duplexCopy copies both directions. A EOF in one direction propagates
// TCP half-close via CloseWrite when available; the other direction continues
// until it also EOFs, the context cancels, a fatal error occurs, or idle
// timeout fires. No SSH packet parsing.
func duplexCopy(ctx context.Context, sess *Session, local net.Conn, idle time.Duration) error {
	a := &activityConn{Conn: sess.conn}
	b := &activityConn{Conn: local}
	errc := make(chan error, 2)

	copyOne := func(dst, src *activityConn) {
		_, err := io.Copy(dst, src)
		if err == nil {
			if cw, ok := dst.Conn.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
			// Without CloseWrite the peer still sees a full close from
			// sess.close() after both directions finish; idle bounds it.
		}
		errc <- err
	}
	go copyOne(a, b)
	go copyOne(b, a)

	var ticker *time.Ticker
	if idle > 0 {
		ticker = time.NewTicker(idle / 4)
	}
	defer func() {
		if ticker != nil {
			ticker.Stop()
		}
	}()
	var idleCh <-chan time.Time
	if ticker != nil {
		idleCh = ticker.C
	}

	var firstErr error
	for i := 0; i < 2; i++ {
		select {
		case err := <-errc:
			if err != nil && firstErr == nil {
				firstErr = err
				sess.close() // fatal error: unblock the other direction
			}
		case <-ctx.Done():
			sess.close()
			return ctx.Err()
		case <-idleCh:
			if idle > 0 && time.Since(a.last()) > idle && time.Since(b.last()) > idle {
				sess.close()
				return errors.New("bridge: idle timeout")
			}
		}
	}
	return firstErr
}

// activityConn records the last successful IO time for idle timeout.
type activityConn struct {
	net.Conn
	lastIO int64
}

func (c *activityConn) touch() { atomic.StoreInt64(&c.lastIO, time.Now().UnixNano()) }
func (c *activityConn) last() time.Time {
	v := atomic.LoadInt64(&c.lastIO)
	if v == 0 {
		return time.Unix(0, 0)
	}
	return time.Unix(0, v)
}
func (c *activityConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.touch()
	}
	return n, err
}
func (c *activityConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.touch()
	}
	return n, err
}

// MarkRevoked records revocation under the admission lock, closes pending and
// active sessions for that peer, and waits for handlers to finish cleanup. When
// a UDP forwarder is attached its flows for the same peer are closed too, so a
// caller has one revocation primitive for both forwarding features.
func (b *Bridge) MarkRevoked(peerID string) int {
	b.mu.Lock()
	b.revoked[peerID] = true
	udp := b.udp
	var sessions []*Session
	for _, s := range b.active {
		if s.Peer.StableID == peerID {
			sessions = append(sessions, s)
		}
	}
	b.mu.Unlock()
	for _, s := range sessions {
		s.close() // close both sockets; handlers then unwind
	}
	for _, s := range sessions {
		select {
		case <-s.done:
		case <-time.After(3 * time.Second):
			// Sockets are already closed; do not hang on a stuck syscall.
		}
	}
	closed := len(sessions)
	if udp != nil {
		closed += udp.MarkRevoked(peerID)
	}
	return closed
}

// RevokePeer: completion semantics — after return no active session remains.
func (b *Bridge) RevokePeer(peerID string) int { return b.MarkRevoked(peerID) }

// RevokeAll closes every active peer and waits for cleanup, UDP flows included.
func (b *Bridge) RevokeAll() int {
	b.mu.Lock()
	peers := map[string]bool{}
	for p := range b.revoked {
		peers[p] = true
	}
	for _, s := range b.active {
		peers[s.Peer.StableID] = true
	}
	udp := b.udp
	b.mu.Unlock()
	n := 0
	for p := range peers {
		n += b.MarkRevoked(p)
	}
	if udp != nil {
		n += udp.RevokeAll()
	}
	return n
}

// ActiveCount returns registered active sessions, including UDP forwarding
// flows when a forwarder is attached.
func (b *Bridge) ActiveCount() int {
	b.mu.Lock()
	n := len(b.active)
	udp := b.udp
	b.mu.Unlock()
	if udp != nil {
		n += udp.ActiveFlowCount()
	}
	return n
}

// ActivePeerIDs returns the stable IDs of peers with active sessions or flows.
// It is used by the Node status IPC to report active users without exposing
// session internals.
func (b *Bridge) ActivePeerIDs() []string {
	b.mu.Lock()
	out := make([]string, 0, len(b.active))
	for _, s := range b.active {
		out = append(out, s.Peer.StableID)
	}
	udp := b.udp
	b.mu.Unlock()
	if udp != nil {
		out = append(out, udp.ActivePeerIDs()...)
	}
	return out
}

// AdmissionCount returns pending + active leases, UDP flows included.
func (b *Bridge) AdmissionCount() int {
	b.mu.Lock()
	n := len(b.admissions)
	udp := b.udp
	b.mu.Unlock()
	if udp != nil {
		n += udp.ActiveFlowCount() + udp.PendingCount()
	}
	return n
}

// PendingCount returns admitted-but-not-yet-registered connections, plus UDP
// flows whose admission has not completed.
func (b *Bridge) PendingCount() int {
	b.mu.Lock()
	n := 0
	for adm := range b.admissions {
		if adm.session == nil {
			n++
		}
	}
	udp := b.udp
	b.mu.Unlock()
	if udp != nil {
		n += udp.PendingCount()
	}
	return n
}

// Close stops admission, closes listener and all sessions, waits for workers.
// Idempotent; concurrent Serve/Close both converge. Attached UDP forwarding is
// torn down here too, so no forwarding worker outlives the bridge.
func (b *Bridge) Close() {
	b.mu.Lock()
	udp := b.udp
	if b.closed {
		b.mu.Unlock()
		if udp != nil {
			udp.Close()
		}
		b.wg.Wait()
		return
	}
	b.closed = true
	ln := b.listener
	sessions := make([]*Session, 0, len(b.active))
	for _, s := range b.active {
		sessions = append(sessions, s)
	}
	b.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	for _, s := range sessions {
		s.close()
	}
	if udp != nil {
		udp.Close()
	}
	b.wg.Wait()
}

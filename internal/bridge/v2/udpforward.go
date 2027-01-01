// UDP datagram forwarding for the v2 Node.
//
// This file implements the second, opt-in v2 forwarding feature: an authorized
// tailnet peer sends a datagram to one of the Node's tailnet addresses on a
// configured port, and OutboundAll forwards that datagram to an explicitly
// configured literal-loopback UDP target and returns replies to the peer that
// sent it.
//
// It is deliberately NOT a fourth access path and NOT a packet forwarder:
//
//   - The target set is closed. A mapping may only name literal 127.0.0.1, so
//     this is never an open UDP relay or a remote-target proxy.
//   - Every new flow passes the same gates as a TCP bridge connection: tailnet
//     WhoIs identity resolution (fail closed), application authorization, the
//     transport path gate when configured, the global and per-peer limits, and
//     an atomic revocation re-check before the flow is registered.
//   - The peer address is always the one tsnet's PacketConn reports. Identity
//     or source information inside a UDP payload is never trusted.
//   - The local service sees OutboundAll as its peer address, not the original
//     tailnet peer: this is application-layer forwarding, not source-preserving
//     routing.
//
// UDP has no connection lifecycle, so a flow is a bounded, idle-expiring
// session keyed by (configured mapping, remote peer address). Datagram
// boundaries are preserved: a read produces exactly one write, a zero-length
// datagram is a valid datagram (not EOF), and nothing is concatenated or split.
//
// There is no identity or authorization cache: every new flow re-resolves and
// re-authorizes, so revocation invalidation cannot be delayed by a TTL.

package v2

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	cfgv2 "github.com/takomitkm/outboundall/internal/config/v2"
	identityv2 "github.com/takomitkm/outboundall/internal/identity/v2"
)

const (
	// maxDatagramBuf is larger than any possible UDP payload, so a datagram
	// read into it cannot be silently truncated by the buffer size.
	maxDatagramBuf = 65536
	// udpCloseWait bounds how long revocation and Close wait for a flow worker
	// whose sockets are already closed. Mirrors the TCP bridge's bound.
	udpCloseWait = 3 * time.Second
	// udpLocalDialTimeout bounds creation of the loopback-side socket.
	udpLocalDialTimeout = 5 * time.Second
	// udpIdleTickFloor keeps the idle janitor from spinning on a tiny config.
	udpIdleTickFloor = 10 * time.Millisecond
)

var (
	ErrUDPFlowCap     = errors.New("udpforward: flow cap reached")
	ErrUDPNilListener = errors.New("udpforward: nil packet listener")
)

// localSocket is the loopback-side socket: a packet conn that is also connected
// so one Write sends exactly one datagram to the configured target.
// *net.UDPConn satisfies it.
type localSocket interface {
	net.PacketConn
	net.Conn
}

// LocalPacketDialFunc creates the socket used to reach a configured loopback
// UDP target. It is injectable so tests can count and stub local dials, exactly
// like DialContextFunc does for the TCP bridge.
type LocalPacketDialFunc func(ctx context.Context, target string) (localSocket, error)

// UDPFlowKey is one forwarding flow's identity: the configured mapping plus the
// remote tailnet peer address that opened it.
type UDPFlowKey struct {
	// Forward identifies the configured mapping as "<listen_port>/<family>",
	// so two mappings never share flow state.
	Forward string
	// Remote is the peer address exactly as the tailnet PacketConn reported it.
	Remote string
}

// udpForwardID names a mapping by its bind identity rather than by slice
// position, so flows are not invalidated by config ordering.
func udpForwardID(fwd cfgv2.UDPForward) string {
	return fmt.Sprintf("%d/%s", fwd.ListenPort, udpForwardFamily(fwd))
}

func udpForwardFamily(fwd cfgv2.UDPForward) string {
	if fwd.Family == "" {
		return "ipv4"
	}
	return fwd.Family
}

// validateUDPTarget requires a literal loopback target with a real port. It
// reuses the TCP bridge's rule and adds the port-range bound.
func validateUDPTarget(addr string) error {
	if err := validateLocalAddr(addr); err != nil {
		return err
	}
	port := addr[len("127.0.0.1:"):]
	n := 0
	for _, r := range port {
		n = n*10 + int(r-'0')
	}
	if n < 1 || n > 65535 {
		return fmt.Errorf("%w: port out of range: %q", ErrBadLocalTarget, addr)
	}
	return nil
}

// udpFlow is one admitted forwarding session.
type udpFlow struct {
	key        UDPFlowKey
	peer       identityv2.TailnetPeerIdentity
	target     string
	pc         net.PacketConn // tailnet listener used for replies
	remote     netip.AddrPort // peer identity address (WhoIs, flow key)
	remoteAddr net.Addr       // same peer in the form WriteTo needs
	writeMu    *sync.Mutex    // serializes writes on pc across workers
	local      localSocket    // socket toward the loopback target
	last       atomic.Int64   // last successful forward/reply time
	done       chan struct{}  // closed by the worker when it exits
	closeOnce  sync.Once
}

func (f *udpFlow) touch() { f.last.Store(time.Now().UnixNano()) }

func (f *udpFlow) lastActivity() time.Time {
	v := f.last.Load()
	if v == 0 {
		return time.Now() // a flow that has not moved bytes yet is not idle
	}
	return time.Unix(0, v)
}

// close closes the loopback socket so the worker unblocks. The worker, not the
// closer, closes done, so waiting on done means the worker has also removed
// itself from the flow registry.
func (f *udpFlow) close() {
	f.closeOnce.Do(func() {
		if f.local != nil {
			_ = f.local.Close()
		}
	})
}

// UDPForwarder owns UDP forwarding flows for all configured mappings.
type UDPForwarder struct {
	cfg       *cfgv2.NodeConfig
	auth      Authorizer
	whois     WhoIsResolver
	pathGate  PathAdmitter
	dialLocal LocalPacketDialFunc
	logf      func(string, ...any)

	mu        sync.Mutex
	closed    bool
	listeners map[net.PacketConn]struct{}
	flows     map[UDPFlowKey]*udpFlow
	pending   int
	perPeer   map[string]int
	revoked   map[string]bool
	// janitorStarted guards the single idle-expiry goroutine. Guarded by mu.
	janitorStarted bool
	// janitorStop releases the idle janitor from its tick sleep on shutdown,
	// so Close cannot wait out a long idle period.
	janitorStop chan struct{}
	wg          sync.WaitGroup

	// Observability counters (never a security decision input).
	rejected  atomic.Int64
	truncated atomic.Int64

	// AfterWhoIs is a test hook (nil in production) for revoke-race tests,
	// mirroring Bridge.AfterWhoIs.
	AfterWhoIs func(peer identityv2.TailnetPeerIdentity)
}

// NewUDPForwarder builds a forwarder. Policy bounds come from the existing
// bridge policy so UDP cannot grow a second, unbounded resource budget:
// bridge.max_connections caps pending+active flows overall and
// bridge.per_peer_limit caps one peer's flows.
func NewUDPForwarder(cfg *cfgv2.NodeConfig, auth Authorizer, whois WhoIsResolver) (*UDPForwarder, error) {
	if cfg == nil || auth == nil || whois == nil {
		return nil, errors.New("udpforward: nil dependency")
	}
	for i, fwd := range cfg.UDPForwards {
		if fwd.ListenPort < 1 || fwd.ListenPort > 65535 {
			return nil, fmt.Errorf("udpforward: mapping %d: bad listen_port %d", i, fwd.ListenPort)
		}
		if err := validateUDPTarget(fwd.Target); err != nil {
			return nil, fmt.Errorf("udpforward: mapping %d: %w", i, err)
		}
		switch udpForwardFamily(fwd) {
		case "ipv4", "ipv6":
		default:
			return nil, fmt.Errorf("udpforward: mapping %d: unsupported family %q", i, fwd.Family)
		}
	}
	return &UDPForwarder{
		cfg:         cfg,
		auth:        auth,
		whois:       whois,
		dialLocal:   defaultLocalPacketDial,
		listeners:   map[net.PacketConn]struct{}{},
		flows:       map[UDPFlowKey]*udpFlow{},
		perPeer:     map[string]int{},
		revoked:     map[string]bool{},
		janitorStop: make(chan struct{}),
	}, nil
}

// WithPathGate attaches the transport path gate. Must be called before Start.
func (f *UDPForwarder) WithPathGate(g PathAdmitter) *UDPForwarder {
	f.pathGate = g
	return f
}

// WithLocalDialer replaces the loopback socket factory (tests).
func (f *UDPForwarder) WithLocalDialer(d LocalPacketDialFunc) *UDPForwarder {
	if d != nil {
		f.dialLocal = d
	}
	return f
}

// WithLogf routes forwarder diagnostics (tests/ops).
func (f *UDPForwarder) WithLogf(logf func(string, ...any)) *UDPForwarder {
	if logf != nil {
		f.logf = logf
	}
	return f
}

func defaultLocalPacketDial(ctx context.Context, target string) (localSocket, error) {
	d := net.Dialer{Timeout: udpLocalDialTimeout}
	c, err := d.DialContext(ctx, "udp", target)
	if err != nil {
		return nil, err
	}
	ls, ok := c.(localSocket)
	if !ok {
		_ = c.Close()
		return nil, errors.New("udpforward: local socket is not a connected packet conn")
	}
	return ls, nil
}

func (f *UDPForwarder) logfOrNoop(format string, args ...any) {
	if f.logf != nil {
		f.logf(format, args...)
	}
}

// lease is a pending flow reservation. It converts to a per-peer flow lease at
// bind time, exactly like the TCP bridge's admission.
type lease struct {
	peer     identityv2.TailnetPeerIdentity
	reserved bool // counted in pending
	bound    bool // counted in perPeer
}

// release returns whatever the lease still holds.
func (f *UDPForwarder) release(l *lease) {
	if l == nil {
		return
	}
	f.mu.Lock()
	f.releaseLocked(l)
	f.mu.Unlock()
}

func (f *UDPForwarder) releaseLocked(l *lease) {
	if l.reserved && f.pending > 0 {
		f.pending--
		l.reserved = false
	}
	if l.bound && l.peer.StableID != "" {
		f.perPeer[l.peer.StableID]--
		if f.perPeer[l.peer.StableID] <= 0 {
			delete(f.perPeer, l.peer.StableID)
		}
		l.bound = false
	}
}

// unbindPeer returns one flow's per-peer lease when the flow ends.
func (f *UDPForwarder) unbindPeer(peerID string) {
	if peerID == "" {
		return
	}
	f.mu.Lock()
	f.perPeer[peerID]--
	if f.perPeer[peerID] <= 0 {
		delete(f.perPeer, peerID)
	}
	f.mu.Unlock()
}

// Start serves one configured mapping on an already-created tailnet packet
// listener. The listener is created by the caller through the tailnet provider
// (so a partial start can be rolled back), and is closed by Close.
//
// It registers the listener synchronously: no listener can exist that Close does
// not know about, and no WaitGroup Add can race with Close's Wait.
func (f *UDPForwarder) Start(ctx context.Context, fwd cfgv2.UDPForward, pc net.PacketConn) error {
	if pc == nil {
		return ErrUDPNilListener
	}
	if err := validateUDPTarget(fwd.Target); err != nil {
		return err
	}
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		_ = pc.Close()
		return ErrClosed
	}
	f.listeners[pc] = struct{}{}
	f.wg.Add(1)
	// The janitor goroutine only exists when idle expiry is enabled; with
	// IdleTimeoutMs=0 it would otherwise tick forever and hang Close's Wait.
	startJanitor := !f.janitorStarted && f.cfg.Bridge.IdleTimeoutMs > 0
	f.janitorStarted = true
	f.mu.Unlock()

	if startJanitor {
		f.wg.Add(1)
		go f.idleJanitor()
	}
	go f.readLoop(ctx, fwd, pc)
	return nil
}

// readLoop turns datagrams from one tailnet listener into forwards. It is the
// only creator of flows for that listener, so flow creation for a given key is
// serialized and no per-key creation lock is needed.
func (f *UDPForwarder) readLoop(ctx context.Context, fwd cfgv2.UDPForward, pc net.PacketConn) {
	defer f.wg.Done()
	defer func() {
		f.mu.Lock()
		delete(f.listeners, pc)
		f.mu.Unlock()
	}()

	buf := make([]byte, maxDatagramBuf)
	var writeMu sync.Mutex
	id := udpForwardID(fwd)

	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			f.mu.Lock()
			stopped := f.closed || ctx.Err() != nil
			f.mu.Unlock()
			if stopped {
				return
			}
			// A live listener error is fatal for this mapping: stop serving it
			// rather than spinning.
			f.logfOrNoop("udpforward: mapping %s read stopped: %v", id, err)
			return
		}
		// Unreachable by construction (no UDP datagram is this large), but the
		// truncation case is handled explicitly rather than assumed away: a
		// datagram we cannot reproduce byte-for-byte is dropped, never split.
		if n >= len(buf) {
			f.truncated.Add(1)
			continue
		}
		remote, ok := remoteAddrPort(from)
		if !ok {
			f.rejected.Add(1)
			continue
		}
		f.forward(ctx, fwd, id, pc, &writeMu, remote, buf[:n])
	}
}

// remoteAddrPort canonicalizes the address a PacketConn reports. A link-local
// address with a zone cannot be resolved to a tailnet peer identity, so it is
// refused rather than guessed at.
func remoteAddrPort(a net.Addr) (netip.AddrPort, bool) {
	if a == nil {
		return netip.AddrPort{}, false
	}
	if udp, ok := a.(*net.UDPAddr); ok {
		if udp.Zone != "" || udp.Port < 0 {
			return netip.AddrPort{}, false
		}
		ip, ok := netip.AddrFromSlice(udp.IP)
		if !ok {
			return netip.AddrPort{}, false
		}
		return netip.AddrPortFrom(ip.Unmap(), uint16(udp.Port)), true
	}
	// tsnet reports its own address type; its String form is "ip:port".
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return netip.AddrPort{}, false
	}
	return ap, true
}

// forward delivers one datagram, creating a flow first if needed.
func (f *UDPForwarder) forward(ctx context.Context, fwd cfgv2.UDPForward, id string,
	pc net.PacketConn, writeMu *sync.Mutex, remote netip.AddrPort, payload []byte) {

	key := UDPFlowKey{Forward: id, Remote: remote.String()}
	fl := f.lookup(key)
	if fl == nil {
		var err error
		fl, err = f.admit(ctx, fwd, pc, writeMu, remote, key)
		if err != nil {
			f.rejected.Add(1)
			return
		}
	}
	fl.touch()
	// One datagram read is exactly one datagram write. A zero-length payload is
	// forwarded as a valid empty datagram, never treated as EOF.
	if _, err := fl.local.Write(payload); err != nil {
		// The target socket failed: drop this flow so the next datagram goes
		// through full admission again instead of writing to a dead socket.
		f.logfOrNoop("udpforward: flow %s->%s write failed: %v", key.Forward, key.Remote, err)
		f.dropFlow(fl)
	}
}

// lookup finds a live flow. Closed flows are never reused.
func (f *UDPForwarder) lookup(key UDPFlowKey) *udpFlow {
	f.mu.Lock()
	defer f.mu.Unlock()
	fl := f.flows[key]
	if fl == nil || f.closed {
		return nil
	}
	// A revoked peer must never get a datagram forwarded on a stale flow.
	if f.revoked[fl.peer.StableID] {
		return nil
	}
	return fl
}

// admit runs the full gate sequence for a new flow and returns it, or an error
// explaining the drop (logged/counted, never sent back to the sender).
func (f *UDPForwarder) admit(ctx context.Context, fwd cfgv2.UDPForward, pc net.PacketConn,
	writeMu *sync.Mutex, remote netip.AddrPort, key UDPFlowKey) (*udpFlow, error) {

	// 1. Reserve against the global pending+active cap, atomically with the
	//    closed check, so pending flows count just like TCP admissions.
	l := &lease{}
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return nil, ErrClosed
	}
	if f.pending+len(f.flows) >= f.cfg.Bridge.MaxConnections {
		f.mu.Unlock()
		return nil, ErrUDPFlowCap
	}
	f.pending++
	l.reserved = true
	f.mu.Unlock()

	// 2. Resolve the source identity through the tailnet. Only the address the
	//    PacketConn reported is used; payload data is never consulted.
	whoisTimeout := time.Duration(f.cfg.Bridge.WhoIsTimeoutMs) * time.Millisecond
	if whoisTimeout <= 0 {
		whoisTimeout = 3 * time.Second
	}
	whoCtx, cancelWho := context.WithTimeout(ctx, whoisTimeout)
	peer, err := f.whois.Resolve(whoCtx, remote.String())
	cancelWho()
	if err != nil || peer.StableID == "" {
		f.release(l)
		return nil, ErrUnknownPeer
	}
	if f.AfterWhoIs != nil {
		f.AfterWhoIs(peer)
	}

	// 3. Revocation and per-peer limit, under the same lock revocation uses.
	f.mu.Lock()
	if f.closed || f.revoked[peer.StableID] {
		f.mu.Unlock()
		f.release(l)
		return nil, ErrPeerRevoked
	}
	if f.perPeer[peer.StableID] >= f.cfg.Bridge.PerPeerLimit {
		f.mu.Unlock()
		f.release(l)
		return nil, ErrUDPFlowCap
	}
	f.perPeer[peer.StableID]++
	l.bound = true
	l.peer = peer
	f.mu.Unlock()

	// 4. Application authorization (v3 user/device policy).
	ok, err := f.auth.Authorize(ctx, peer)
	if err != nil || !ok {
		f.release(l)
		return nil, ErrUnauthorized
	}

	// 5. Transport path gate, when a control loop is configured.
	if f.pathGate != nil {
		if _, err := f.pathGate.Admit(); err != nil {
			f.release(l)
			return nil, err
		}
	}

	// 6. Only now create the loopback-side socket.
	local, err := f.dialLocal(ctx, fwd.Target)
	if err != nil {
		f.release(l)
		return nil, err
	}

	fl := &udpFlow{
		key:        key,
		peer:       peer,
		target:     fwd.Target,
		pc:         pc,
		remote:     remote,
		remoteAddr: net.UDPAddrFromAddrPort(remote),
		writeMu:    writeMu,
		local:      local,
		done:       make(chan struct{}),
	}
	fl.touch()

	// 7. Atomic admission: revocation or shutdown cannot slip between the
	//    re-check and registration, so no flow can outlive a revoke that has
	//    already returned.
	f.mu.Lock()
	if f.closed || f.revoked[peer.StableID] {
		f.mu.Unlock()
		_ = local.Close()
		f.release(l)
		return nil, ErrPeerRevoked
	}
	if existing := f.flows[key]; existing != nil {
		f.mu.Unlock()
		_ = local.Close()
		f.release(l)
		return existing, nil
	}
	f.flows[key] = fl
	if l.reserved && f.pending > 0 {
		f.pending--
		l.reserved = false
	}
	// The per-peer lease is now owned by the flow and returned on removal.
	l.bound = false
	f.wg.Add(1)
	f.mu.Unlock()

	go f.replyLoop(fl)
	return fl, nil
}

// replyLoop forwards replies from the local target back to the originating
// tailnet peer. It owns the flow's lifetime bookkeeping.
func (f *UDPForwarder) replyLoop(fl *udpFlow) {
	defer f.wg.Done()
	// LIFO, deliberately: remove from the registry first, then close the
	// socket, then signal done. Revocation waits on done, so when it returns
	// the flow is already gone from the registry.
	defer close(fl.done)
	defer fl.close()
	defer f.removeFlow(fl)

	buf := make([]byte, maxDatagramBuf)
	for {
		n, _, err := fl.local.ReadFrom(buf)
		if err != nil {
			return
		}
		if n >= len(buf) {
			f.truncated.Add(1)
			continue
		}
		fl.touch()
		fl.writeMu.Lock()
		_, err = fl.pc.WriteTo(buf[:n], fl.remoteAddr)
		fl.writeMu.Unlock()
		if err != nil {
			return
		}
	}
}

// dropFlow ends a flow whose socket failed; the worker still does the
// bookkeeping so accounting stays consistent.
func (f *UDPForwarder) dropFlow(fl *udpFlow) { fl.close() }

// removeFlow unregisters a finished flow and returns its per-peer lease. It
// only deletes the registry entry if it still points at this flow, so a
// replacement flow is never dropped by an older worker's exit.
func (f *UDPForwarder) removeFlow(fl *udpFlow) {
	f.mu.Lock()
	if cur, ok := f.flows[fl.key]; ok && cur == fl {
		delete(f.flows, fl.key)
	}
	f.mu.Unlock()
	f.unbindPeer(fl.peer.StableID)
}

// expireIdle closes flows idle for longer than the bridge idle policy and
// returns how many were expired. Idle 0 disables expiry, matching TCP.
func (f *UDPForwarder) expireIdle() int {
	idle := time.Duration(f.cfg.Bridge.IdleTimeoutMs) * time.Millisecond
	if idle <= 0 {
		return 0
	}
	cutoff := time.Now().Add(-idle)
	f.mu.Lock()
	var stale []*udpFlow
	for _, fl := range f.flows {
		if fl.lastActivity().Before(cutoff) {
			stale = append(stale, fl)
		}
	}
	f.mu.Unlock()
	for _, fl := range stale {
		fl.close()
	}
	return len(stale)
}

// idleJanitor expires idle flows. One goroutine for all mappings.
func (f *UDPForwarder) idleJanitor() {
	defer f.wg.Done()
	idle := time.Duration(f.cfg.Bridge.IdleTimeoutMs) * time.Millisecond
	if idle <= 0 {
		return
	}
	period := idle / 4
	if period < udpIdleTickFloor {
		period = udpIdleTickFloor
	}
	t := time.NewTicker(period)
	defer t.Stop()
	for {
		select {
		case <-f.janitorStop:
			return
		case <-t.C:
			f.mu.Lock()
			done := f.closed
			f.mu.Unlock()
			if done {
				return
			}
			if n := f.expireIdle(); n > 0 {
				f.logfOrNoop("udpforward: expired %d idle flow(s)", n)
			}
		}
	}
}

// MarkRevoked records a revocation under the forwarder lock, closes that peer's
// flows, and waits for their workers to leave the registry. Completion
// semantics match the TCP bridge: when this returns, no active flow for the
// peer remains.
func (f *UDPForwarder) MarkRevoked(peerID string) int {
	f.mu.Lock()
	f.revoked[peerID] = true
	var flows []*udpFlow
	for _, fl := range f.flows {
		if fl.peer.StableID == peerID {
			flows = append(flows, fl)
		}
	}
	f.mu.Unlock()
	for _, fl := range flows {
		fl.close()
	}
	for _, fl := range flows {
		select {
		case <-fl.done:
		case <-time.After(udpCloseWait):
			// Socket is closed; do not hang on a stuck write.
			f.logfOrNoop("udpforward: flow %s did not exit after revoke", fl.key.Remote)
		}
	}
	return len(flows)
}

// RevokePeer is MarkRevoked, named for the revoke call sites.
func (f *UDPForwarder) RevokePeer(peerID string) int { return f.MarkRevoked(peerID) }

// RevokeAll revokes every peer with a revoked mark or an active flow.
func (f *UDPForwarder) RevokeAll() int {
	f.mu.Lock()
	peers := map[string]bool{}
	for p := range f.revoked {
		peers[p] = true
	}
	for _, fl := range f.flows {
		peers[fl.peer.StableID] = true
	}
	f.mu.Unlock()
	n := 0
	for p := range peers {
		n += f.MarkRevoked(p)
	}
	return n
}

// ActiveFlowCount returns registered active flows.
func (f *UDPForwarder) ActiveFlowCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.flows)
}

// PendingCount returns flows whose admission has not finished.
func (f *UDPForwarder) PendingCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.pending
}

// ActivePeerIDs lists peers with active flows (one entry per flow), for status
// accounting alongside the TCP bridge's sessions.
func (f *UDPForwarder) ActivePeerIDs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, 0, len(f.flows))
	for _, fl := range f.flows {
		out = append(out, fl.peer.StableID)
	}
	return out
}

// RejectedCount and TruncatedCount expose the drop counters for tests/status.
func (f *UDPForwarder) RejectedCount() int64 { return f.rejected.Load() }
func (f *UDPForwarder) TruncatedCount() int64 {
	return f.truncated.Load()
}

// Close stops admission, closes every tracked listener and flow, and waits for
// all workers. Idempotent. Closing the listeners is what unblocks a read loop
// parked in ReadFrom, so shutdown cannot leave a worker behind.
//
// Listener conns are shared with the tailnet provider, which closes them again
// on Provider.Close; that second close is expected and is not a shutdown error.
func (f *UDPForwarder) Close() {
	f.mu.Lock()
	if !f.closed {
		f.closed = true
		close(f.janitorStop) // release the idle janitor immediately, no tick wait
	}
	conns := make([]net.PacketConn, 0, len(f.listeners))
	for pc := range f.listeners {
		conns = append(conns, pc)
	}
	flows := make([]*udpFlow, 0, len(f.flows))
	for _, fl := range f.flows {
		flows = append(flows, fl)
	}
	f.mu.Unlock()

	for _, pc := range conns {
		_ = pc.Close()
	}
	for _, fl := range flows {
		fl.close()
	}
	f.wg.Wait()
}

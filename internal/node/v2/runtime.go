// Package runtime implements the v2 Node lifecycle: config -> state dir ->
// sshd (loopback-only, PQ KEX) -> health check -> tsnet -> bridge -> shutdown
// with rollback on any failure. It never touches system network config or
// services. The only host socket it may open is the opt-in native Tailscale
// Peer Relay server (peer_relay_port); the SSH listener stays loopback-only.
package runtime

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	authv3 "github.com/takomitkm/outboundall/internal/authorize/v3"
	bridgev2 "github.com/takomitkm/outboundall/internal/bridge/v2"
	cfgv2 "github.com/takomitkm/outboundall/internal/config/v2"
	canonical "github.com/takomitkm/outboundall/internal/configv2"
	enrollv2 "github.com/takomitkm/outboundall/internal/enroll/v2"
	v2identity "github.com/takomitkm/outboundall/internal/identity/v2"
	"github.com/takomitkm/outboundall/internal/platform"
	"github.com/takomitkm/outboundall/internal/revoke"
	shpp "github.com/takomitkm/outboundall/internal/sshpolicy/v2"
	v2tailnet "github.com/takomitkm/outboundall/internal/tailnet/v2"
	v2transport "github.com/takomitkm/outboundall/internal/transport/v2"
	"github.com/takomitkm/outboundall/internal/transport/v2/probes"
)

// State is the runtime state machine.
type State int

const (
	StateStopped State = iota
	StateStarting
	StateSSHDStarting
	StateSSHDReady
	StateTailnetStarting
	StateReady
	StateFailed
	StateStopping
)

func (s State) String() string {
	switch s {
	case StateStopped:
		return "stopped"
	case StateStarting:
		return "starting"
	case StateSSHDStarting:
		return "sshd_starting"
	case StateSSHDReady:
		return "sshd_ready"
	case StateTailnetStarting:
		return "tailnet_starting"
	case StateReady:
		return "ready"
	case StateFailed:
		return "failed"
	case StateStopping:
		return "stopping"
	default:
		return fmt.Sprintf("unknown(%d)", int(s))
	}
}

var (
	ErrSSHDNotReady    = errors.New("runtime: sshd did not become ready")
	ErrTailnetNotReady = errors.New("runtime: tailnet did not become ready")
)

type Config struct {
	Config              *canonical.Config
	Registry            *enrollv2.Registry
	SSHdExe             string // sshd binary path (must exist; version -T checked)
	SSHDLog             string // log file path
	AllowUsers          string
	TailnetListen       func(network, addr string) (net.Listener, error) // injectable for tests
	ProviderFactory     func(cfg *canonical.Config, logf func(string, ...any)) (*v2tailnet.Provider, error)
	PathRunner          *v2transport.Runner        // optional transport control loop; gates admissions when set
	AuthorizeV3         *authv3.Registry           // user-level authorization source
	RevokeService       *revoke.Service            // four distinct revoke operations
	CAFiles             CAFiles                    // SSH User CA files to harden before sshd start
	HybridSink          *probes.HybridEvidenceSink // captures tsnet hybrid-handshake log lines
	PolicyPubKey        ed25519.PublicKey          // pinned Control policy signing key
	PolicyPuller        PolicyPuller               // fetches signed policy on demand
	Logf                func(format string, args ...any)
	AfterSSHDConfigTest func()
}

// CAFiles holds the CA-related file paths used by sshd certificate auth.
type CAFiles struct {
	TrustedUserCAKeys        string
	AuthorizedPrincipalsFile string
}

type Runtime struct {
	cfg      Config
	mu       sync.Mutex
	state    State
	provider *v2tailnet.Provider
	bridge   *bridgev2.Bridge
	sshd     *exec.Cmd
	sshdDone chan error // reaper result; only the reaper goroutine calls cmd.Wait
	listener net.Listener
	// udp carries the optional tailnet UDP forwarding state: the forwarder and
	// the tailnet packet listeners it serves. Both are nil when no UDP forward
	// is configured, which keeps the TCP-only path untouched.
	udp            *bridgev2.UDPForwarder
	udpListeners   []net.PacketConn
	pathCancel     context.CancelFunc
	pathDone       chan struct{}
	lastError      error
	lastPolicySync time.Time
	// hooks for tests
	AfterSSHDConfigTest func()
}

// New constructs a Runtime. Start/Stop drive the full lifecycle.
func New(cfg Config) *Runtime { return &Runtime{cfg: cfg} }

func (r *Runtime) setState(s State) {
	r.mu.Lock()
	r.state = s
	r.mu.Unlock()
}

func (r *Runtime) State() State {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.state
}

// Start runs the full lifecycle. On any failure it rolls back everything
// started so far and returns an error identifying the failing step.
func (r *Runtime) Start(ctx context.Context) error {
	r.mu.Lock()
	if r.state != StateStopped {
		r.mu.Unlock()
		return fmt.Errorf("runtime: start from state %s", r.State())
	}
	r.state = StateStarting
	r.mu.Unlock()

	if err := r.setupDirs(); err != nil {
		return r.fail(fmt.Errorf("setup dirs: %w", err))
	}
	if err := r.generateAndTestSSHDConfig(); err != nil {
		return r.fail(fmt.Errorf("sshd config: %w", err))
	}
	if err := r.startSSHD(); err != nil {
		return r.fail(fmt.Errorf("sshd start: %w", err))
	}
	if ok := r.waitSSHDReady(); !ok {
		r.rollbackSSHD()
		return r.fail(ErrSSHDNotReady)
	}
	setState(r, StateSSHDReady)

	if err := r.startTailnet(ctx); err != nil {
		r.rollbackSSHD()
		return r.fail(fmt.Errorf("tailnet: %w", err))
	}
	setState(r, StateTailnetStarting)
	st, err := r.provider.Status(ctx)
	if err != nil || st.BackendState == "" {
		r.rollbackTailnet()
		r.rollbackSSHD()
		return r.fail(ErrTailnetNotReady)
	}

	if err := r.startBridge(); err != nil {
		r.rollbackTailnet()
		r.rollbackSSHD()
		return r.fail(fmt.Errorf("bridge: %w", err))
	}

	if err := r.startPathRunner(); err != nil {
		r.rollbackBridge()
		r.rollbackTailnet()
		r.rollbackSSHD()
		return r.fail(fmt.Errorf("path runner: %w", err))
	}

	r.mu.Lock()
	r.state = StateReady
	r.mu.Unlock()
	return nil
}

// startPathRunner starts the transport control loop when one is configured.
// The loop probes every tier, reports to the delay machine, and applies the
// signed decision that gates admissions.
func (r *Runtime) startPathRunner() error {
	if r.cfg.PathRunner == nil {
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	r.mu.Lock()
	r.pathCancel = cancel
	r.pathDone = done
	r.mu.Unlock()
	go func() {
		defer close(done)
		_ = r.cfg.PathRunner.Run(ctx)
	}()
	return nil
}

func (r *Runtime) fail(err error) error {
	r.mu.Lock()
	r.state = StateFailed
	r.lastError = err
	r.mu.Unlock()
	return err
}

func setState(r *Runtime, s State) {
	r.mu.Lock()
	r.state = s
	r.mu.Unlock()
}

// setupDirs creates data-dir-anchored dirs with hardened ACLs.
func (r *Runtime) setupDirs() error {
	base := r.cfg.Config.DataDir
	for _, d := range []string{
		filepath.Join(base, "keys"),
		filepath.Join(base, "state"),
		filepath.Join(base, "logs"),
		r.cfg.Config.Node.Tailnet.StateDir,
	} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
		// Directories need inheritance flags so child processes (sshd
		// writing its pid/log, ssh-keygen) can create files inside.
		if err := platform.HardenDir(d); err != nil {
			return err
		}
	}
	for _, k := range []string{
		r.cfg.Config.Node.SSHD.HostKey,
		r.cfg.Config.Node.SSHD.AuthorizedKeys,
	} {
		if k == "" || filepath.IsAbs(k) {
			continue
		}
		p := filepath.Join(base, filepath.FromSlash(k))
		if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
			if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
				return err
			}
		}
	}
	return nil
}

func (r *Runtime) sshdConfigPath() string {
	return filepath.Join(r.cfg.Config.DataDir, "sshd_config")
}

// generateAndTestSSHDConfig runs sshd -t on the generated config and verifies
// the effective kex list.
func (r *Runtime) generateAndTestSSHDConfig() error {
	if r.cfg.SSHdExe == "" {
		return errors.New("runtime: sshd binary not configured")
	}
	cfgPath := r.sshdConfigPath()
	p := shpp.SSHDConfigParams{
		Port:                     portOf(r.cfg.Config.Node.SSHD.Listen),
		HostKey:                  absUnderBase(r.cfg.Config, r.cfg.Config.Node.SSHD.HostKey),
		AuthorizedKeys:           absUnderBase(r.cfg.Config, r.cfg.Config.Node.SSHD.AuthorizedKeys),
		PidFile:                  filepath.Join(r.cfg.Config.DataDir, "state", "sshd.pid"),
		TrustedUserCAKeys:        r.cfg.CAFiles.TrustedUserCAKeys,
		AuthorizedPrincipalsFile: r.cfg.CAFiles.AuthorizedPrincipalsFile,
	}
	if err := shpp.HardenCAFiles(
		p.AuthorizedKeys, p.TrustedUserCAKeys, p.AuthorizedPrincipalsFile,
	); err != nil {
		return err
	}
	if r.cfg.AllowUsers != "" {
		p.AllowUsers = r.cfg.AllowUsers
	}
	body := shpp.GenerateSSHDConfig(p)
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(cfgPath), "sshd_config-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.WriteString(body); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	if err := platform.HardenFile(name); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Rename(name, cfgPath); err != nil {
		os.Remove(name)
		return err
	}
	// Config test must pass.
	cmd := exec.Command(r.cfg.SSHdExe, "-t", "-f", cfgPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("sshd -t failed: %v: %s", err, strings.TrimSpace(string(out)))
	}
	// Effective KEX must be PQ-only.
	tcmd := exec.Command(r.cfg.SSHdExe, "-T", "-f", cfgPath)
	tout, err := tcmd.Output()
	if err != nil {
		return fmt.Errorf("sshd -T failed: %w", err)
	}
	for _, line := range strings.Split(string(tout), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToLower(line), "kexalgorithms ") {
			if err := shpp.CheckServerKEX(line); err != nil {
				return fmt.Errorf("effective sshd kex rejected: %w", err)
			}
		}
	}
	if r.cfg.AfterSSHDConfigTest != nil {
		r.cfg.AfterSSHDConfigTest()
	}
	return nil
}

func portOf(listen string) string {
	listen = strings.TrimSpace(listen)
	if i := strings.LastIndex(listen, ":"); i >= 0 {
		return listen[i+1:]
	}
	return "22"
}

func absUnderBase(c *canonical.Config, p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(c.DataDir, filepath.FromSlash(p))
}

// startSSHD launches the sshd child on the loopback port.
func (r *Runtime) startSSHD() error {
	cfgPath := r.sshdConfigPath()
	logPath := r.cfg.SSHDLog
	if logPath == "" {
		logPath = filepath.Join(r.cfg.Config.DataDir, "logs", "sshd.log")
	}
	if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
		return err
	}
	// sshd writes its own log via -E; the parent must not hold the file
	// open (it would block cleanup and leak a descriptor). Keep the capture
	// file inside the data dir: os.TempDir() can be a higher-integrity
	// location than the process token (Windows: Access is denied).
	outDir := filepath.Join(r.cfg.Config.DataDir, "logs")
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return err
	}
	out, err := os.CreateTemp(outDir, "sshd-out-*.log")
	if err != nil {
		return err
	}
	args := []string{"-f", cfgPath, "-E", logPath}
	// Win32-OpenSSH refuses to bind when launched with -D by an ordinary
	// desktop user on Windows; the portable/pwsh deployment uses plain
	// foreground mode (no -D). Unix sshd needs -D to stay in the foreground.
	if runtime.GOOS != "windows" {
		args = append([]string{"-D"}, args...)
	}
	cmd := exec.Command(r.cfg.SSHdExe, args...)
	platform.ConfigureChildProcess(cmd)
	cmd.Stdout = out
	cmd.Stderr = out
	if err := cmd.Start(); err != nil {
		out.Close()
		os.Remove(out.Name())
		return err
	}
	done := make(chan error, 1)
	r.mu.Lock()
	r.sshd = cmd
	r.sshdDone = done
	r.mu.Unlock()
	go func() {
		err := cmd.Wait() // the only Wait call for this process
		out.Close()
		os.Remove(out.Name())
		done <- err
	}()
	return nil
}

// waitSSHDReady probes the loopback port for a live listener.
func (r *Runtime) waitSSHDReady() bool {
	host, port := splitListen(r.cfg.Config.Node.SSHD.Listen)
	if host != "127.0.0.1" {
		return false
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), 500*time.Millisecond)
		if err == nil {
			c.Close()
			return true
		}
		time.Sleep(200 * time.Millisecond)
	}
	return false
}

func splitListen(listen string) (string, string) {
	listen = strings.TrimSpace(listen)
	const p = "127.0.0.1:"
	if strings.HasPrefix(listen, p) {
		return "127.0.0.1", listen[len(p):]
	}
	if i := strings.LastIndex(listen, ":"); i >= 0 {
		return listen[:i], listen[i+1:]
	}
	return listen, "22"
}

// startTailnet brings up the tsnet node and verifies readiness.
func (r *Runtime) startTailnet(ctx context.Context) error {
	factory := r.cfg.ProviderFactory
	if factory == nil {
		factory = func(cfg *canonical.Config, logf func(string, ...any)) (*v2tailnet.Provider, error) {
			return v2tailnet.NewWithLogf(canonicalTo(cfg), logf)
		}
	}
	logf := r.cfg.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	if r.cfg.HybridSink != nil {
		sink := r.cfg.HybridSink
		base := logf
		logf = func(format string, args ...any) {
			sink.Logf(format, args...)
			base(format, args...)
		}
	}
	prov, err := factory(r.cfg.Config, logf)
	if err != nil {
		return err
	}
	if err := prov.Start(ctx, os.Getenv(r.cfg.Config.Node.Tailnet.AuthKeyEnv)); err != nil {
		prov.Close()
		return err
	}
	r.mu.Lock()
	r.provider = prov
	r.mu.Unlock()
	return nil
}

// rollbackBridge closes the bridge, its UDP forwarding state and its listener
// during a failed start.
func (r *Runtime) rollbackBridge() {
	r.mu.Lock()
	br := r.bridge
	ln := r.listener
	udpLns := r.udpListeners
	r.bridge, r.listener, r.udp, r.udpListeners = nil, nil, nil, nil
	r.mu.Unlock()
	if br != nil {
		br.Close() // closes the attached forwarder and its flows too
	}
	for _, pc := range udpLns {
		_ = pc.Close()
	}
	if ln != nil {
		_ = ln.Close()
	}
}

func (r *Runtime) rollbackTailnet() {
	r.mu.Lock()
	prov := r.provider
	r.provider = nil
	r.mu.Unlock()
	if prov != nil {
		_ = prov.Close()
	}
}

func (r *Runtime) rollbackSSHD() {
	r.mu.Lock()
	cmd := r.sshd
	done := r.sshdDone
	r.sshd = nil
	r.sshdDone = nil
	r.mu.Unlock()
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = platform.KillProcessTree(cmd)
	if done != nil {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	}
}

// startBridge starts the listening tailnet-only listener and bridge worker.
func (r *Runtime) startBridge() error {
	prov := r.provider
	if prov == nil {
		return errors.New("runtime: provider missing")
	}
	ln, err := prov.Listen("tcp", r.cfg.Config.Node.Tailnet.ListenAddr)
	if err != nil {
		return err
	}
	br, err := bridgev2.New(r.bridgeCfg(), r.registryAuthorizer(),
		providerWhoIs{p: prov}, r.cfg.Config.Node.SSHD.Listen)
	if err != nil {
		ln.Close()
		return err
	}
	// When a transport control loop is configured, every admission must be
	// backed by a currently valid delay-machine decision.
	if r.cfg.PathRunner != nil {
		br.WithPathGate(r.cfg.PathRunner)
	}
	r.mu.Lock()
	r.bridge = br
	r.listener = ln
	r.mu.Unlock()

	go func() {
		if err := br.Serve(context.Background(), ln); err != nil {
			_ = err
		}
	}()

	// Optional, opt-in UDP forwarding on the same provider. The TCP SSH path
	// above is untouched: this only adds tailnet UDP listeners.
	if err := r.startUDPForwards(context.Background(), prov, br); err != nil {
		// Unwind everything this call created; the caller only rolls back the
		// tailnet and sshd after a bridge failure.
		r.rollbackBridge()
		return err
	}
	return nil
}

// startUDPForwards creates one tailnet UDP listener per configured mapping and
// serves them all from a single forwarder attached to the bridge.
//
// It is disabled by default: with no node.udp_forwards it creates nothing. Each
// listener binds an explicit tailnet address through the provider, never a host
// interface or a wildcard, and reuses the same Node identity. If any listener
// fails, the mappings already started are left attached to the forwarder, and
// the caller's rollback closes them.
func (r *Runtime) startUDPForwards(ctx context.Context, prov *v2tailnet.Provider, br *bridgev2.Bridge) error {
	bridgeCfg := r.bridgeCfg()
	if len(bridgeCfg.UDPForwards) == 0 {
		return nil
	}
	st, err := prov.Status(ctx)
	if err != nil {
		return fmt.Errorf("udp: tailnet status: %w", err)
	}
	v4, v6 := splitTailnetIPs(st.IPs)

	fw, err := bridgev2.NewUDPForwarder(bridgeCfg, r.registryAuthorizer(), providerWhoIs{p: prov})
	if err != nil {
		return fmt.Errorf("udp: forwarder: %w", err)
	}
	if r.cfg.PathRunner != nil {
		fw.WithPathGate(r.cfg.PathRunner)
	}
	if r.cfg.Logf != nil {
		fw.WithLogf(r.cfg.Logf)
	}
	br.WithUDPFlows(fw)
	r.mu.Lock()
	r.udp = fw
	r.mu.Unlock()

	for _, fwd := range bridgeCfg.UDPForwards {
		family := fwd.Family
		if family == "" {
			family = "ipv4"
		}
		var network, ip string
		switch family {
		case "ipv4":
			network, ip = "udp4", v4
		case "ipv6":
			network, ip = "udp6", v6
		default:
			return fmt.Errorf("udp: mapping %d: unsupported family %q", fwd.ListenPort, fwd.Family)
		}
		if ip == "" {
			return fmt.Errorf("udp: mapping %d: node has no tailnet %s address to bind", fwd.ListenPort, family)
		}
		addr := net.JoinHostPort(ip, strconv.Itoa(fwd.ListenPort))
		pc, err := prov.ListenPacket(network, addr)
		if err != nil {
			return fmt.Errorf("udp: listen %s: %w", addr, err)
		}
		r.mu.Lock()
		r.udpListeners = append(r.udpListeners, pc)
		r.mu.Unlock()
		if err := fw.Start(ctx, fwd, pc); err != nil {
			return fmt.Errorf("udp: serve %s: %w", addr, err)
		}
		if r.cfg.Logf != nil {
			r.cfg.Logf("udp: forwarding tailnet %s -> %s", addr, fwd.Target)
		}
	}
	return nil
}

// splitTailnetIPs classifies the Node's own tailnet addresses by family so a
// UDP mapping can bind an explicit address instead of a wildcard.
func splitTailnetIPs(ips []string) (v4, v6 string) {
	for _, raw := range ips {
		ip, err := netip.ParseAddr(raw)
		if err != nil {
			continue
		}
		switch {
		case ip.Is4() && v4 == "":
			v4 = ip.String()
		case ip.Is6() && v6 == "":
			v6 = ip.String()
		}
	}
	return v4, v6
}

func (r *Runtime) registryAuthorizer() bridgev2.Authorizer {
	// User-level v3 authorization takes precedence: it is the same registry
	// the revoke IPC/CLI path mutates, so revocations take effect here.
	if r.cfg.AuthorizeV3 != nil {
		base := &v3Authorizer{nodeID: r.cfg.Config.Node.Transport.NodeIdentity, reg: r.cfg.AuthorizeV3}
		// Automatic admission: when a Control public key and a puller are
		// configured, a denied (unknown-device) peer triggers one signed
		// policy fetch and a single retry. Hard denials (revoked user/device,
		// cap floor) are returned by the inner authorizer and never trigger a
		// pull, so a policy can never override a revocation.
		if len(r.cfg.PolicyPubKey) == ed25519.PublicKeySize && r.cfg.PolicyPuller != nil {
			return &SyncingAuthorizer{
				Inner: base, Registry: r.cfg.AuthorizeV3, Pub: r.cfg.PolicyPubKey,
				NodeID: base.nodeID, Puller: r.cfg.PolicyPuller,
				MinInterval: 5 * time.Second, OnApplied: r.markPolicySync,
			}
		}
		return base
	}
	if r.cfg.Registry == nil {
		return nil
	}
	return &registryAuth{r: r.cfg.Registry}
}

// v3Authorizer adapts the user-level registry to the bridge Authorizer.
type v3Authorizer struct {
	nodeID string
	reg    *authv3.Registry
}

func (a *v3Authorizer) Authorize(ctx context.Context, peer v2identity.TailnetPeerIdentity) (bool, error) {
	return a.reg.AuthorizeFor(ctx, a.nodeID, peer)
}

// Stop performs reverse teardown: no new connections, close bridge, tailnet
// state, then sshd, and confirm child exit.
func (r *Runtime) Stop() error {
	r.mu.Lock()
	if r.state == StateStopped {
		r.mu.Unlock()
		return nil
	}
	r.state = StateStopping
	br := r.bridge
	ln := r.listener
	prov := r.provider
	cmd := r.sshd
	done := r.sshdDone
	pathCancel := r.pathCancel
	pathDone := r.pathDone
	fw := r.udp
	udpLns := r.udpListeners
	r.bridge, r.listener, r.provider, r.sshd, r.sshdDone = nil, nil, nil, nil, nil
	r.pathCancel, r.pathDone = nil, nil
	r.udp, r.udpListeners = nil, nil
	r.mu.Unlock()

	var problems []error
	// Stop the transport control loop first so no new decision arrives while
	// the bridge is being torn down.
	if pathCancel != nil {
		pathCancel()
	}
	if pathDone != nil {
		select {
		case <-pathDone:
		case <-time.After(5 * time.Second):
			problems = append(problems, errors.New("path runner did not exit"))
		}
	}
	if br != nil {
		br.Close() // closes listener, all sessions, and attached UDP flows
	}
	if ln != nil {
		_ = ln.Close()
	}
	// UDP listeners and flows are fully stopped before the tailnet provider is
	// closed, so no forwarding worker can outlive the node it forwards for.
	for _, pc := range udpLns {
		_ = pc.Close()
	}
	if fw != nil {
		fw.Close()
	}
	if prov != nil {
		if err := prov.Close(); err != nil {
			problems = append(problems, err)
		}
	}
	if cmd != nil && cmd.Process != nil {
		_ = platform.KillProcessTree(cmd)
		if done != nil {
			select {
			case <-done:
				// Exit status after an intentional kill is not a stop failure.
			case <-time.After(5 * time.Second):
				problems = append(problems, errors.New("sshd did not exit after kill"))
			}
		}
	}
	r.mu.Lock()
	r.state = StateStopped
	r.mu.Unlock()
	if len(problems) > 0 {
		return fmt.Errorf("runtime: stop: %v", problems)
	}
	return nil
}

// bridgeCfg builds the bridge config from the canonical schema.
func (r *Runtime) bridgeCfg() *cfgv2.NodeConfig {
	return canonicalTo(r.cfg.Config)
}

// providerWhoIs adapts the tailnet provider to the bridge WhoIsResolver.
type providerWhoIs struct{ p *v2tailnet.Provider }

func (w providerWhoIs) Resolve(ctx context.Context, remoteAddr string) (v2identity.TailnetPeerIdentity, error) {
	lc, err := w.p.LocalClient()
	if err != nil {
		return v2identity.TailnetPeerIdentity{}, err
	}
	return v2tailnet.ResolvePeer(ctx, lc, remoteAddr)
}

// registryAuth adapts the enrollment registry to bridge.Authorizer.
type registryAuth struct{ r *enrollv2.Registry }

func (a registryAuth) Authorize(ctx context.Context, peer v2identity.TailnetPeerIdentity) (bool, error) {
	if a.r == nil {
		return false, nil // fail closed
	}
	return a.r.AuthorizePeer(peer)
}

// canonicalTo converts canonical schema to config/v2 adapter for provider.
func canonicalTo(c *canonical.Config) *cfgv2.NodeConfig {
	if c == nil {
		return nil
	}
	return &cfgv2.NodeConfig{
		ConfigVersion: 2,
		Mode:          c.Node.Mode,
		Tailnet: cfgv2.Tailnet{
			ControlURL: c.Node.Tailnet.ControlURL, StateDir: c.Node.Tailnet.StateDir,
			ListenAddress: c.Node.Tailnet.ListenAddr, Hostname: c.Node.Tailnet.Hostname,
			Tags: c.Node.Tailnet.EnrollTags,
		},
		SSHD: cfgv2.SSHD{Listen: c.Node.SSHD.Listen},
		Bridge: cfgv2.Bridge{
			MaxConnections: c.Node.Bridge.MaxConnections, WhoIsTimeoutMs: c.Node.Bridge.WhoIsTimeoutSeconds * 1000,
			RequireAuthorizedPeer: c.Node.Bridge.RequireAuthorizedPeer,
			PerPeerLimit:          c.Node.Bridge.PerPeerLimit, IdleTimeoutMs: c.Node.Bridge.MaxIdleSeconds * 1000,
		},
		Security: cfgv2.Security{
			RequireTailnetClientVersion: c.Node.Security.RequireTailnetClientVersion,
			RequirePQWireGuardHandshake: c.Node.Security.RequirePQWireGuardHandshake,
			RequirePQSSHKEX:             c.Node.Security.RequirePQSSHKEX,
			AllowedSSHKEX:               c.Node.Security.AllowedSSHKEX,
		},
		Transport: cfgv2.Transport{
			DelayAddr: c.Node.Transport.DelayAddr, DelayIdentity: c.Node.Transport.DelayIdentity,
			NodeIdentity:        c.Node.Transport.NodeIdentity,
			ReportTTLSeconds:    c.Node.Transport.ReportTTLSeconds,
			DecisionTTLSeconds:  c.Node.Transport.DecisionTTLSeconds,
			ProbeIntervalSecs:   c.Node.Transport.ProbeIntervalSecs,
			RequirePathDecision: c.Node.Transport.RequirePathDecision,
		},
		// UDP forwards must cross this conversion or they are dead config: the
		// bridge only ever sees the adapter view.
		UDPForwards: copyUDPForwards(c.Node.UDPForwards),
	}
}

// copyUDPForwards copies the canonical mapping list into the adapter view so
// the bridge never aliases the runtime's own config slice.
func copyUDPForwards(in []canonical.UDPForward) []cfgv2.UDPForward {
	if len(in) == 0 {
		return nil
	}
	return append(make([]cfgv2.UDPForward, 0, len(in)), in...)
}

// RevokePeer closes active bridge sessions for a stable peer ID.
func (r *Runtime) RevokePeer(stableID string) int {
	r.mu.Lock()
	br := r.bridge
	r.mu.Unlock()
	if br == nil {
		return 0
	}
	return br.RevokePeer(stableID)
}

// RevokeAll closes every active bridge session.
func (r *Runtime) RevokeAll() int {
	r.mu.Lock()
	br := r.bridge
	r.mu.Unlock()
	if br == nil {
		return 0
	}
	return br.RevokeAll()
}

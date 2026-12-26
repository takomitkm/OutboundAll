package cli

import (
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	configv2 "github.com/takomitkm/outboundall/internal/configv2"
	controlv2 "github.com/takomitkm/outboundall/internal/control/v2"
	controllerv2 "github.com/takomitkm/outboundall/internal/controller/v2"
	enrollv2 "github.com/takomitkm/outboundall/internal/enroll/v2"
	"github.com/takomitkm/outboundall/internal/errs"
	noderuntime "github.com/takomitkm/outboundall/internal/node/v2"
	"github.com/takomitkm/outboundall/internal/node/v2/ipc"
	"github.com/takomitkm/outboundall/internal/nodebuild"
	"github.com/takomitkm/outboundall/internal/platform"
	"github.com/takomitkm/outboundall/internal/revoke"
	tv2 "github.com/takomitkm/outboundall/internal/transport/v2"
	"github.com/takomitkm/outboundall/internal/transport/v2/probes"
)

// runV2Impl routes the next-generation (tailnet/bridge) role commands. v1
// stays untouched: this is an additive "v2" namespace, not a rewrite of the
// existing controller CLI.
func runV2Impl(args []string) error {
	if len(args) == 0 {
		return v2Usage()
	}
	switch args[0] {
	case "-h", "--help", "help":
		return v2Usage()
	case "node":
		return runV2Node(args[1:])
	case "controller":
		return runV2Controller(args[1:])
	case "delay":
		return runV2Delay(args[1:])
	case "access":
		return runV2Access(args[1:])
	case "admin":
		return runV2Admin(args[1:])
	case "control":
		return runV2Control(args[1:])
	case "release":
		return runV2Release(args[1:])
	default:
		return fmt.Errorf("%w: unknown v2 role %q (expected node|controller|delay|access|admin|control|release)", errs.ErrUsage, args[0])
	}
}

func v2Usage() error {
	fmt.Print(`OutboundAll v2 (tailnet/bridge) -- additive namespace; v1 commands unchanged

  OutboundAll v2 node run [--config FILE] [--registry FILE] [--sshd PATH] [--allow-users USER]
  OutboundAll v2 node install --token TOKEN --data-dir DIR --tailnet-control-url URL
       [--enroll --control-url CONTROL_API_URL] [--no-autostart?]
  OutboundAll v2 controller list   [--registry FILE]
  OutboundAll v2 controller pin    [--pubkey-file FILE] [--pubkey LINE] [--known-hosts FILE] <machine>
  OutboundAll v2 controller status [--probe] [--ssh PATH] [machine...]
  OutboundAll v2 controller shell  [--ssh PATH] [--timeout 10s] <machine>
  OutboundAll v2 controller exec   [--ssh PATH] [--timeout 10s] <machine> [--] <command...>

  OutboundAll v2 delay init         [--store FILE]
  OutboundAll v2 delay register     [--store FILE] --node ID (--pubkey-file FILE | --pubkey KEY)
  OutboundAll v2 delay show         [--store FILE]
  OutboundAll v2 delay path-control [--store FILE] [--max-age 1m] [--decision-ttl 30s]
  OutboundAll v2 access revoke-device <peer-stable-id>
  OutboundAll v2 access revoke-user <headscale-user-id>
  OutboundAll v2 access revoke-node <node-id> [--mode expire|remove]
  OutboundAll v2 access uninstall <node-id> [--keep-data]

  OutboundAll v2 delay relay     --listen 127.0.0.1:PORT --target 127.0.0.1:PORT

  OutboundAll v2 admin invite create --user <headscale-user> --control-dir DIR
  OutboundAll v2 control install-user --base-dir DIR --unit-dir DIR --listen ADDR
       --headscale-url URL --tls-cert FILE --tls-key FILE --api-key-file FILE
  OutboundAll v2 control install-system --base-dir DIR --state-dir DIR --unit-dir DIR
       --listen ADDR --headscale-url URL --tls-cert FILE --tls-key FILE --api-key-file FILE
  OutboundAll v2 control serve --listen ADDR --store FILE --headscale-url URL
       --api-key-env ENV --tls-cert FILE --tls-key FILE
  OutboundAll v2 release sign --url URL --payload FILE (--key FILE | --signer-command CMD --signer-pub HEX) --expires RFC3339
  OutboundAll v2 release verify-manifest --manifest FILE --trusted-signer HEX
  OutboundAll v2 release verify --manifest FILE --payload FILE --trusted-signer HEX
  OutboundAll v2 release preflight-public --url URL [--manifest-url URL --trusted-signer HEX]...
  OutboundAll v2 release ceremony --url URL --payload FILE --expires RFC3339
       --manifest-out FILE --audit-out FILE --signer-command CMD --signer-pub HEX
       --trusted-signer HEX [--next-trusted-signer HEX --signer-arg ARG]...

v2 anchors live in machines-v2.json (default: <controller data dir>/machines-v2.json).
Host keys are pinned in <controller data dir>/known_hosts-v2 with a dedicated
HostKeyAlias; StrictHostKeyChecking=yes and PQ-only KEX are always in argv.
` + "`controller pin`" + ` writes/verifies the known_hosts entry from the Node host
public key and its anchor fingerprint (restart the Node after policy changes).

The delay role is the three-tier path registry + path-decision signer. It is a
role, not a fixed host: the store file and its keys define the machine.
` + "`delay path-control`" + ` is meant to run as an SSH forced command; it carries
signed path reports/decisions only, never Shell data.
`)
	return nil
}

type v2Options struct {
	sshPath      string
	registryPath string
	knownHosts   string
	timeout      time.Duration
}

func addV2Flags(fs *flag.FlagSet, o *v2Options) {
	fs.StringVar(&o.sshPath, "ssh", envOr("OUTBOUNDALL_V2_SSH", ""), "ssh client binary (default: resolve from PATH)")
	fs.StringVar(&o.registryPath, "registry", envOr("OUTBOUNDALL_V2_REGISTRY", ""), "machines-v2.json path")
	fs.StringVar(&o.knownHosts, "known-hosts", envOr("OUTBOUNDALL_V2_KNOWN_HOSTS", ""), "dedicated v2 known_hosts file")
	fs.DurationVar(&o.timeout, "timeout", 10*time.Second, "SSH connect timeout")
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func controllerV2Layout() (dir, registryPath, knownHostsPath string) {
	dir = platform.DataDir("controller")
	return dir, filepath.Join(dir, "machines-v2.json"), filepath.Join(dir, "known_hosts-v2")
}

func (o *v2Options) resolve() error {
	_, defReg, defKH := controllerV2Layout()
	if o.sshPath == "" {
		p, err := exec.LookPath("ssh")
		if err != nil {
			return fmt.Errorf("%w: ssh client not found in PATH; pass --ssh", errs.ErrGeneric)
		}
		o.sshPath = p
	}
	if o.registryPath == "" {
		o.registryPath = defReg
	}
	if o.knownHosts == "" {
		o.knownHosts = defKH
	}
	return nil
}

func runV2Node(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("%w: v2 node run|status|logs|start|stop|uninstall|install|configure", errs.ErrUsage)
	}
	switch args[0] {
	case "status":
		return runV2NodeStatus(args[1:])
	case "logs":
		return runV2NodeLogs(args[1:])
	case "stop":
		return runV2NodeStop(args[1:])
	case "start":
		return runV2NodeStart(args[1:])
	case "uninstall":
		return runV2NodeUninstall(args[1:])
	case "install":
		return runV2NodeInstall(args[1:])
	case "configure":
		return runV2NodeConfigure(args[1:])
	case "run":
		// fall through to the existing foreground runner
	default:
		return fmt.Errorf("%w: v2 node run|status|logs|start|stop|uninstall|install|configure", errs.ErrUsage)
	}
	fs := flag.NewFlagSet("v2 node run", flag.ContinueOnError)
	configPath := fs.String("config", "", "canonical config_version=2 JSON")
	registryPath := fs.String("registry", "", "v2 application registry JSON")
	sshdPath := fs.String("sshd", envOr("OUTBOUNDALL_SSHD", ""), "sshd binary (default: search PATH / pinned locations)")
	allowUsers := fs.String("allow-users", os.Getenv("USERNAME"), "sshd AllowUsers value (default: current user)")
	verbose := fs.Bool("verbose", false, "log tsnet/transport diagnostics (includes hybrid handshake lines)")
	policyURL := fs.String("policy-url", "", "Control policy URL for automatic device admission")
	policyKey := fs.String("policy-key", "", "pinned Control policy public key file (hex ed25519)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *configPath == "" || *registryPath == "" {
		return fmt.Errorf("%w: v2 node run requires --config and --registry", errs.ErrUsage)
	}
	cfg, err := configv2.Load(*configPath)
	if err != nil {
		return fmt.Errorf("v2 node: %w", err)
	}
	// Single-instance OS lock for this data dir. Held for the entire lifetime
	// of the Node process; the OS releases it on exit, kill or crash, so a
	// live-but-IPC-not-ready Node is visible to configure (and a second Node
	// cannot double-bind sshd/IPC ports). No PID reuse hazard, no stale lock.
	instanceLock, err := acquireNodeInstance(cfg.DataDir)
	if err != nil {
		return fmt.Errorf("v2 node: another Node instance owns %s: %w", cfg.DataDir, err)
	}
	defer func() { _ = releaseNodeInstance(cfg.DataDir, instanceLock) }()
	reg, err := enrollv2.Load(*registryPath)
	if err != nil {
		return fmt.Errorf("v2 node: %w", err)
	}
	sshd, err := resolveV2SSHD(*sshdPath)
	if err != nil {
		return err
	}
	logf := func(string, ...any) {}
	if *verbose {
		logf = func(format string, args ...any) { log.Printf(format, args...) }
	}

	// The transport path control loop is optional for legacy acceptance runs,
	// but production (persistent mode) requires it: without a signed decision
	// the bridge admits no sessions.
	var pathRunner *tv2.Runner
	var hybridSink *probes.HybridEvidenceSink
	if cfg.Node.Mode == "persistent" {
		inputs, err := nodebuild.LoadInputs(cfg)
		if err != nil {
			return fmt.Errorf("v2 node: transport inputs: %w", err)
		}
		hybridSink = inputs.HybridSink
		pathRunner, err = nodebuild.BuildRunner(cfg, inputs)
		if err != nil {
			return fmt.Errorf("v2 node: transport runner: %w", err)
		}
	}

	// App authorization registry and protected revoke service. The Headscale
	// client and uninstaller are supplied by the Control API / installer in
	// later phases; nil means the corresponding CLI op fails explicitly.
	authReg := loadOrCreateV3Registry(cfg)
	auditPath := filepath.Join(cfg.DataDir, "logs", "audit.jsonl")
	auditor, err := revoke.NewFileAuditor(auditPath)
	if err != nil {
		return fmt.Errorf("v2 node: audit: %w", err)
	}
	revokeSvc := &revoke.Service{
		Registry:     authReg,
		RegistryPath: v3RegistryPath(cfg),
		Sessions:     nil, // set after Runtime is constructed
		Auditor:      auditor,
	}

	// SSH User CA files: enabled when <dataDir>/ca holds both the CA public key
	// and the principals file; half-configured CA auth fails closed.
	caFiles, err := caFilesFor(cfg)
	if err != nil {
		return err
	}

	var policyPuller noderuntime.PolicyPuller
	var policyPub ed25519.PublicKey
	if *policyURL != "" || *policyKey != "" {
		if *policyURL == "" || *policyKey == "" {
			return fmt.Errorf("%w: --policy-url and --policy-key are required together", errs.ErrUsage)
		}
		pub, perr := loadPolicyPublicKey(*policyKey)
		if perr != nil {
			return perr
		}
		policyPub = pub
		policyPuller = &noderuntime.HTTPPolicyPuller{URL: *policyURL}
	}

	rt := noderuntime.New(noderuntime.Config{
		Config:        cfg,
		Registry:      reg,
		SSHdExe:       sshd,
		AllowUsers:    *allowUsers,
		PathRunner:    pathRunner,
		AuthorizeV3:   authReg,
		RevokeService: revokeSvc,
		CAFiles:       caFiles,
		HybridSink:    hybridSink,
		PolicyPubKey:  policyPub,
		PolicyPuller:  policyPuller,
		Logf:          logf,
	})
	revokeSvc.Sessions = runtimeSessionCloser{rt: rt}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := rt.Start(ctx); err != nil {
		return fmt.Errorf("v2 node: %w", err)
	}
	backend, err := noderuntime.NewIPCBackend(rt)
	if err != nil {
		_ = rt.Stop()
		return fmt.Errorf("v2 node: ipc backend: %w", err)
	}
	ipcServer, err := ipc.NewServer(backend, CurrentUserAuthorizer())
	if err != nil {
		_ = rt.Stop()
		return fmt.Errorf("v2 node: ipc server: %w", err)
	}
	ipcTransport, err := newV2NodeIPC(cfg, ipcServer)
	if err != nil {
		_ = rt.Stop()
		return fmt.Errorf("v2 node: ipc transport: %w", err)
	}
	go func() { _ = ipcTransport.Serve(ctx) }()
	defer ipcTransport.Close()
	fmt.Printf("V2 NODE READY hostname=%s tailnet_listen=%s sshd=%s state=%s ipc=%s\n",
		cfg.Node.Tailnet.Hostname, cfg.Node.Tailnet.ListenAddr, cfg.Node.SSHD.Listen, rt.State(), ipcTransport.Addr())
	// A successful 'v2 node stop' via IPC must terminate the process, not only
	// the runtime: without this the node lingered after stop (E2E finding).
	select {
	case <-ctx.Done():
	case <-ipcServer.Stopped():
	}
	if err := rt.Stop(); err != nil {
		return fmt.Errorf("v2 node: stop: %w", err)
	}
	fmt.Println("V2 NODE STOPPED")
	return nil
}

// resolveV2SSHD finds an sshd binary. Product installs should pass --sshd or
// set OUTBOUNDALL_SSHD; the fallbacks are conventional portable locations.
func resolveV2SSHD(p string) (string, error) {
	if p != "" {
		if _, err := os.Stat(p); err != nil {
			return "", fmt.Errorf("v2 node: sshd %s: %w", p, err)
		}
		return p, nil
	}
	if p, err := exec.LookPath("sshd"); err == nil {
		return p, nil
	}
	var candidates []string
	if runtime.GOOS == "windows" {
		candidates = []string{
			`C:\Program Files\OpenSSH\sshd.exe`,
			filepath.Join(os.Getenv("LOCALAPPDATA"), "OutboundAll", "openssh", "sshd.exe"),
			filepath.Join(os.Getenv("LOCALAPPDATA"), "OutboundAll", "OpenSSH-Win64", "sshd.exe"),
		}
	} else {
		candidates = []string{"/usr/sbin/sshd", "/usr/local/sbin/sshd"}
	}
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c, nil
		}
	}
	return "", fmt.Errorf("v2 node: sshd not found; pass --sshd PATH")
}

func runV2Controller(args []string) error {
	if len(args) == 0 {
		return v2Usage()
	}
	switch args[0] {
	case "list":
		return runV2ControllerList(args[1:])
	case "pin":
		return runV2ControllerPin(args[1:])
	case "status":
		return runV2ControllerStatus(args[1:])
	case "shell":
		return runV2ControllerShell(args[1:])
	case "exec":
		return runV2ControllerExec(args[1:])
	default:
		return fmt.Errorf("%w: unknown v2 controller subcommand %q", errs.ErrUsage, args[0])
	}
}
func loadV2Registry(o *v2Options) (*controllerv2.Registry, error) {
	reg, err := controllerv2.Load(o.registryPath)
	if err != nil {
		return nil, fmt.Errorf("v2 controller: load registry %s: %w", o.registryPath, err)
	}
	return reg, nil
}

func runV2ControllerList(args []string) error {
	fs := flag.NewFlagSet("v2 controller list", flag.ContinueOnError)
	var o v2Options
	addV2Flags(fs, &o)
	discover := fs.Bool("discover", false, "discover Nodes from the Control API catalog")
	discoverUser := fs.String("user", "", "verified Headscale User ID for --discover")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *discover {
		if *discoverUser == "" {
			return fmt.Errorf("%w: --discover requires --user", errs.ErrUsage)
		}
		svc := controlv2.NewService()
		reg, err := controlv2.DiscoveryRegistry(svc, *discoverUser)
		if err != nil {
			return err
		}
		if len(reg.Machines) == 0 {
			fmt.Println("(no authorized nodes discovered)")
			return nil
		}
		fmt.Printf("%-24s %-34s %-14s %s\n", "NAME", "TARGET", "OS-USER", "HOST-KEY-PIN")
		for name, m := range reg.Machines {
			if len(m.Anchors) == 0 {
				continue
			}
			a := m.Anchors[0]
			target, _ := a.SSHTarget()
			fmt.Printf("%-24s %-34s %-14s %s\n", name, target, a.OSUser, a.HostKeyFP)
		}
		return nil
	}
	if err := o.resolve(); err != nil {
		return err
	}
	reg, err := loadV2Registry(&o)
	if err != nil {
		return err
	}
	names := reg.Names()
	if len(names) == 0 {
		fmt.Println("(no v2 machines registered -- create " + o.registryPath + ")")
		return nil
	}
	fmt.Printf("%-24s %-34s %-14s %s\n", "NAME", "TARGET", "OS-USER", "HOST-KEY-PIN")
	for _, n := range names {
		a, err := reg.SelectAnchor(n)
		if err != nil {
			fmt.Printf("%-24s %s\n", n, "INVALID: "+err.Error())
			continue
		}
		target, _ := a.SSHTarget()
		fmt.Printf("%-24s %-34s %-14s %s\n", n, target, a.OSUser, a.HostKeyFP)
	}
	return nil
}

// runV2ControllerPin writes or verifies the dedicated known_hosts entry from
// the Node's host public key. Enrollment must supply the public key out of
// band; the anchor fingerprint alone cannot construct a known_hosts line.
func runV2ControllerPin(args []string) error {
	fs := flag.NewFlagSet("v2 controller pin", flag.ContinueOnError)
	var o v2Options
	addV2Flags(fs, &o)
	pubFile := fs.String("pubkey-file", "", "file containing the Node host public key line (host_ed25519.pub)")
	pubLine := fs.String("pubkey", "", "host public key line: \"ssh-ed25519 AAAA...\"")
	keyType := fs.String("key-type", "", "override key type (default: read from the public key line)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	rest := fs.Args()
	if len(rest) != 1 {
		return fmt.Errorf("%w: v2 controller pin [--pubkey-file FILE | --pubkey LINE] <machine>", errs.ErrUsage)
	}
	if err := o.resolve(); err != nil {
		return err
	}
	reg, err := loadV2Registry(&o)
	if err != nil {
		return err
	}
	a, err := reg.SelectAnchor(rest[0])
	if err != nil {
		return fmt.Errorf("v2 controller: machine %q: %w", rest[0], err)
	}
	raw := strings.TrimSpace(*pubLine)
	if *pubFile != "" {
		data, err := os.ReadFile(*pubFile)
		if err != nil {
			return fmt.Errorf("v2 controller: read %s: %w", *pubFile, err)
		}
		for _, line := range strings.Split(string(data), "\n") {
			if t := strings.TrimSpace(line); t != "" && !strings.HasPrefix(t, "#") {
				raw = t
				break
			}
		}
	}
	if raw == "" {
		raw = strings.TrimSpace(a.HostKeyPublic)
	}
	if raw == "" {
		return fmt.Errorf("%w: supply --pubkey-file or --pubkey (or set host_key_public in the anchor)", errs.ErrUsage)
	}
	kt, b64, _, err := controllerv2.ParsePublicKeyLine(raw)
	if err != nil {
		return err
	}
	if *keyType != "" {
		kt = *keyType
	}
	if err := controllerv2.EnsureKnownHostsPin(o.knownHosts, a.HostKeyAlias(), kt, b64, a.HostKeyFP); err != nil {
		return err
	}
	fmt.Printf("PIN = OK alias=%s key_type=%s known_hosts=%s\n", a.HostKeyAlias(), kt, o.knownHosts)
	return nil
}

func runV2ControllerStatus(args []string) error {
	fs := flag.NewFlagSet("v2 controller status", flag.ContinueOnError)
	var o v2Options
	addV2Flags(fs, &o)
	probe := fs.Bool("probe", false, "actively connect to each machine (remote echo)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := o.resolve(); err != nil {
		return err
	}
	reg, err := loadV2Registry(&o)
	if err != nil {
		return err
	}
	info, err := controllerv2.PreflightClientFull(o.sshPath)
	if err != nil {
		fmt.Printf("SSH      = %s\n", o.sshPath)
		fmt.Printf("PQ-KEX   = FAIL: %v\n", err)
		return err
	}
	fmt.Printf("SSH      = %s\n", info.Path)
	fmt.Printf("VERSION  = %s\n", info.Version)
	fmt.Printf("PQ-KEX   = PASS\n")
	fmt.Printf("REGISTRY = %s\n", o.registryPath)
	fmt.Printf("KNOWNHOSTS = %s\n", o.knownHosts)

	names := fs.Args()
	if len(names) == 0 {
		names = reg.Names()
	}
	bad := false
	fmt.Printf("\n%-24s %-34s %-10s %s\n", "MACHINE", "TARGET", "PIN", "PROBE")
	for _, n := range names {
		a, err := reg.SelectAnchor(n)
		if err != nil {
			fmt.Printf("%-24s %-34s %-10s %s\n", n, "-", "MISSING", "machine not registered")
			bad = true
			continue
		}
		target, _ := a.SSHTarget()
		pin := "OK"
		if err := controllerv2.VerifyKnownHostsPin(o.knownHosts, a.HostKeyAlias(), a.HostKeyFP); err != nil {
			pin = "FAIL"
			bad = true
		}
		probeState := "skipped (use --probe)"
		if *probe {
			sess := &controllerv2.Session{SSHPath: o.sshPath, KnownHostsPath: o.knownHosts, Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr}
			if err := sess.Probe(context.Background(), a, o.timeout); err != nil {
				probeState = "FAIL " + v2ErrorSummary(err)
				bad = true
			} else {
				probeState = "READY"
			}
		}
		fmt.Printf("%-24s %-34s %-10s %s\n", n, target, pin, probeState)
	}
	if bad {
		return fmt.Errorf("%w: v2 controller status found configuration or reachability problems", errs.ErrGeneric)
	}
	return nil
}

// preflightMachine performs the client-side gates that must pass before any
// shell/exec: PQ-capable ssh, version floor, known_hosts pin, effective KEX.
func preflightMachine(o *v2Options, reg *controllerv2.Registry, machine string) (controllerv2.Anchor, error) {
	a, err := reg.SelectAnchor(machine)
	if err != nil {
		return controllerv2.Anchor{}, fmt.Errorf("v2 controller: machine %q: %w", machine, err)
	}
	info, err := controllerv2.PreflightClientFull(o.sshPath)
	if err != nil {
		return controllerv2.Anchor{}, err
	}
	if err := controllerv2.CheckVersionFloor(info.Version, a.MinOpenSSH); err != nil {
		return controllerv2.Anchor{}, err
	}
	if err := controllerv2.VerifyKnownHostsPin(o.knownHosts, a.HostKeyAlias(), a.HostKeyFP); err != nil {
		return controllerv2.Anchor{}, err
	}
	if err := controllerv2.CheckEffectiveClientConfig(o.sshPath, a, o.knownHosts); err != nil {
		return controllerv2.Anchor{}, err
	}
	fmt.Fprintf(os.Stderr, "v2 controller: ssh=%s (%s) machine=%s kex=%s\n",
		info.Path, info.Version, machine, strings.Join(a.AllowedKEX, ","))
	return a, nil
}

func newV2Session(o *v2Options) *controllerv2.Session {
	return &controllerv2.Session{
		SSHPath:        o.sshPath,
		KnownHostsPath: o.knownHosts,
		Stdin:          os.Stdin,
		Stdout:         os.Stdout,
		Stderr:         os.Stderr,
		ConnectTimeout: o.timeout,
	}
}

func runV2ControllerShell(args []string) error {
	fs := flag.NewFlagSet("v2 controller shell", flag.ContinueOnError)
	var o v2Options
	addV2Flags(fs, &o)
	if err := fs.Parse(args); err != nil {
		return err
	}
	rest := fs.Args()
	if len(rest) != 1 {
		return fmt.Errorf("%w: v2 controller shell <machine>", errs.ErrUsage)
	}
	if err := o.resolve(); err != nil {
		return err
	}
	reg, err := loadV2Registry(&o)
	if err != nil {
		return err
	}
	a, err := preflightMachine(&o, reg, rest[0])
	if err != nil {
		return err
	}
	return newV2Session(&o).Shell(context.Background(), a)
}

func runV2ControllerExec(args []string) error {
	fs := flag.NewFlagSet("v2 controller exec", flag.ContinueOnError)
	var o v2Options
	addV2Flags(fs, &o)
	if err := fs.Parse(args); err != nil {
		return err
	}
	rest := fs.Args()
	if len(rest) < 2 {
		return fmt.Errorf("%w: v2 controller exec <machine> [--] <command...>", errs.ErrUsage)
	}
	machine := rest[0]
	cmdParts := rest[1:]
	if len(cmdParts) > 0 && cmdParts[0] == "--" {
		cmdParts = cmdParts[1:]
	}
	if len(cmdParts) == 0 {
		return fmt.Errorf("%w: v2 controller exec <machine> [--] <command...>", errs.ErrUsage)
	}
	if err := o.resolve(); err != nil {
		return err
	}
	reg, err := loadV2Registry(&o)
	if err != nil {
		return err
	}
	a, err := preflightMachine(&o, reg, machine)
	if err != nil {
		return err
	}
	// The command is a single remote argument; no local shell is involved.
	return newV2Session(&o).Exec(context.Background(), a, strings.Join(cmdParts, " "))
}

// v2ErrorSummary renders a classified error for status lines without leaking
// multi-line ssh stderr.
func v2ErrorSummary(err error) string {
	var re *controllerv2.RunError
	if errors.As(err, &re) {
		return "[" + string(re.Category) + "] " + re.Hint
	}
	return err.Error()
}

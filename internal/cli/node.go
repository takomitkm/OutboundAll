package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/takomitkm/outboundall/internal/config"
	"github.com/takomitkm/outboundall/internal/crypto"
	"github.com/takomitkm/outboundall/internal/errs"
	"github.com/takomitkm/outboundall/internal/identity"
	"github.com/takomitkm/outboundall/internal/lockfile"
	"github.com/takomitkm/outboundall/internal/openssh"
	"github.com/takomitkm/outboundall/internal/platform"
	"github.com/takomitkm/outboundall/internal/relay"
	"github.com/takomitkm/outboundall/internal/supervisor"
)

// nodePaths resolves the node data layout (docs/CONFIG_SCHEMA.md §1).
type nodePaths struct {
	Data      string
	Config    string
	Identity  string
	Keys      string
	Logs      string
	State     string
	OpenSSH   string
	SSHDLog   string
	TunnelLog string
}

func nodeLayout() nodePaths {
	data := platform.DataDir("node")
	return nodePaths{
		Data:      data,
		Config:    filepath.Join(data, "config.json"),
		Identity:  filepath.Join(data, "identity.json"),
		Keys:      filepath.Join(data, "keys"),
		Logs:      filepath.Join(data, "logs"),
		State:     filepath.Join(data, "state"),
		OpenSSH:   filepath.Join(data, "openssh"),
		SSHDLog:   filepath.Join(data, "logs", "sshd.log"),
		TunnelLog: filepath.Join(data, "logs"),
	}
}

// credentialDoc is the enrollment credential the node consumes (CONFIG_SCHEMA §5).
type credentialDoc struct {
	CredentialVersion    int    `json:"credential_version"`
	NodeName             string `json:"node_name"`
	PrivateKeyOpenSSHB64 string `json:"private_key_openssh_b64"`
	PrivateKeyOpenSSH    string `json:"private_key_openssh,omitempty"`
	ManagerPubkey        string `json:"manager_pubkey"`
	ExpiresAt            string `json:"expires_at"`
	PortsSSH             int    `json:"ports_ssh,omitempty"`
	PortsApp             int    `json:"ports_app,omitempty"`
	BridgePubkey         string `json:"bridge_pubkey,omitempty"`
	RelayAddress         string `json:"relay_address,omitempty"`
	RelayPort            int    `json:"relay_port,omitempty"`
	RelayUser            string `json:"relay_user,omitempty"`
}

func runNodeImpl(args []string) error {
	if len(args) == 0 {
		return usage()
	}
	// --data-dir may appear anywhere before the verb; autostart entries use it
	// to pin the layout, since a Run key cannot carry OUTBOUNDALL_DATA_DIR.
	dir, rest, derr := takeDataDir(args)
	if derr != nil {
		return fmt.Errorf("%w: %v", errs.ErrUsage, derr)
	}
	if dir != "" {
		_ = os.Setenv("OUTBOUNDALL_DATA_DIR", dir)
		args = rest
	}
	if len(args) == 0 {
		return usage()
	}
	np := nodeLayout()
	switch args[0] {
	case "install":
		return nodeInstall(np, args[1:])
	case "run":
		return nodeRun(np, args[1:])
	case "status":
		return nodeStatus(np)
	case "stop":
		return nodeStop(np)
	case "uninstall":
		return nodeUninstall(np)
	case "logs":
		return nodeLogs(np, args[1:])
	case "keys":
		return nodeSyncKeys(np, args[1:])
	case "up":
		return nodeUp(np, args[1:])
	default:
		return fmt.Errorf("%w: unknown node subcommand %q", errs.ErrUsage, args[0])
	}
}

// takeDataDir extracts a leading or trailing --data-dir/--data-dir=DIR from the
// node argument list and returns the remaining arguments. The flag exists so
// autostart entries can point node run at a non-default data directory without
// a cmd.exe wrapper or a machine-wide environment variable.
func takeDataDir(args []string) (string, []string, error) {
	var dir string
	kept := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--data-dir":
			if i+1 >= len(args) {
				return "", nil, fmt.Errorf("--data-dir needs a directory")
			}
			dir = args[i+1]
			i++
		case strings.HasPrefix(args[i], "--data-dir="):
			dir = strings.TrimPrefix(args[i], "--data-dir=")
			if dir == "" {
				return "", nil, fmt.Errorf("--data-dir needs a directory")
			}
		default:
			kept = append(kept, args[i])
		}
	}
	return dir, kept, nil
}

func nodeInstall(np nodePaths, args []string) error {
	fs := flag.NewFlagSet("node install", flag.ContinueOnError)
	mode := fs.String("mode", "persistent", "persistent | temporary")
	credPath := fs.String("credential", "", "enrollment credential file (or @b64 literal)")
	relayStr := fs.String("relay", "user@10.101.54.192:18322", "user@host:port")
	name := fs.String("name", "", "node name (defaults to credential's node_name)")
	opensshSrc := fs.String("openssh-zip", "", "local OpenSSH-Win64.zip path (Windows; skips download)")
	baseURL := fs.String("base-url", "", "relay base URL for one-command enrollment")
	inviteID := fs.String("invite", "", "invitation id")
	token := fs.String("token", "", "one-time invitation token")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *mode != "persistent" && *mode != "temporary" {
		return fmt.Errorf("%w: --mode must be persistent or temporary", errs.ErrUsage)
	}

	// 1) data dirs must exist before key generation
	for _, d := range []string{np.Data, np.Keys, np.Logs, np.State, np.OpenSSH} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}

	// 2) portable OpenSSH (Windows needs it; unix uses system binaries). This
	//    package also provides ssh-keygen for the host key.
	sshExe, sshdExe := "", ""
	if runtimeIsWindows() {
		zip := *opensshSrc
		if zip == "" {
			zip = filepath.Join(np.OpenSSH, "OpenSSH-Win64.zip")
		}
		if err := openssh.EnsureWindowsPackage(np.OpenSSH, zip, nil); err != nil {
			return fmt.Errorf("openssh package: %w", err)
		}
		sshExe = filepath.Join(np.OpenSSH, "OpenSSH-Win64", "ssh.exe")
		sshdExe = filepath.Join(np.OpenSSH, "OpenSSH-Win64", "sshd.exe")
	} else {
		sshExe = "/usr/bin/ssh"
		sshdExe = "/usr/sbin/sshd"
		if _, err := os.Stat(sshdExe); err != nil {
			for _, cand := range []string{"/usr/sbin/sshd", "/usr/bin/sshd"} {
				if _, e := os.Stat(cand); e == nil {
					sshdExe = cand
					break
				}
			}
		}
	}

	// 3) local keys: host key + tunnel key (private keys never leave this machine)
	hostKey := filepath.Join(np.Keys, "host_ed25519")
	tunnelKey := filepath.Join(np.Keys, "tunnel.key")
	if err := ensureHostKey(sshdExe, hostKey); err != nil {
		return err
	}
	tunnelPubLine := ""
	if raw, err := os.ReadFile(tunnelKey); err == nil && len(raw) > 0 {
		tunnelPubLine = pubOf(tunnelKey, sshExe)
	} else {
		kp, kerr := crypto.Generate("OutboundAll-node")
		if kerr != nil {
			return kerr
		}
		if err := os.WriteFile(tunnelKey, []byte(kp.Private), 0o600); err != nil {
			return err
		}
		if err := platform.HardenFile(tunnelKey); err != nil {
			return err
		}
		tunnelPubLine = kp.Public.Line()
	}
	if err := supervisor.HardenKeys(np.Data); err != nil {
		return err
	}

	// 4) enrollment: HTTP invite (one-command) or legacy credential (compat)
	var cred *credentialDoc
	if *credPath != "" {
		var err error
		cred, err = loadCredential(*credPath)
		if err != nil {
			return err
		}
	} else if *baseURL != "" && *inviteID != "" && *token != "" {
		var err error
		cred, err = enrollOverHTTP(*baseURL, *inviteID, *token, *name, tunnelPubLine)
		if err != nil {
			return err
		}
	} else {
		return fmt.Errorf("%w: node install needs --credential, or --base-url/--invite/--token", errs.ErrUsage)
	}
	nodeName := *name
	if nodeName == "" {
		nodeName = cred.NodeName
	}
	if nodeName == "" {
		return fmt.Errorf("%w: node name missing (pass --name)", errs.ErrUsage)
	}
	relayAddr, relayPort, relayUser := parseRelay(*relayStr, cred)

	// 5) legacy forced-command enrollment (only when a credential key is present)
	if cred.PrivateKeyOpenSSHB64 != "" || cred.PrivateKeyOpenSSH != "" {
		credKey := filepath.Join(np.State, "cred-use.key")
		raw := []byte(cred.PrivateKeyOpenSSH)
		if cred.PrivateKeyOpenSSHB64 != "" {
			decoded, derr := base64.StdEncoding.DecodeString(cred.PrivateKeyOpenSSHB64)
			if derr != nil {
				return fmt.Errorf("credential key: %w", derr)
			}
			raw = decoded
		}
		if err := os.WriteFile(credKey, raw, 0o600); err != nil {
			return err
		}
		platform.HardenFile(credKey)
		enrollCmd := exec.Command(sshExe, "-p", itoaPort(relayPort), "-i", credKey,
			"-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new",
			"-o", "ConnectTimeout=10",
			relayUserOf(*relayStr, cred)+"@"+relayAddr,
			"enroll "+tunnelPubLine)
		if out, eerr := enrollCmd.CombinedOutput(); eerr != nil {
			os.Remove(credKey)
			return fmt.Errorf("enroll: %v: %s", eerr, strings.TrimSpace(string(out)))
		}
		os.Remove(credKey)
		fmt.Println("ENROLL     = tunnel pubkey bound to " + nodeName)
	}

	// 6) node authorized_keys: legacy manager key, enrollment-time bridge key,
	//    plus synced controller keys
	nodeAK := filepath.Join(np.Keys, "authorized_keys")
	if cred.BridgePubkey != "" {
		if err := ensureBridgeKey(np, cred.BridgePubkey); err != nil {
			return err
		}
	}
	if cred.ManagerPubkey != "" && !fileContains(nodeAK, cred.ManagerPubkey) {
		line := "no-agent-forwarding,no-X11-forwarding,no-pty " + cred.ManagerPubkey + " " + relay.ControllerMarker + "\n"
		if err := os.WriteFile(nodeAK, []byte(line), 0o600); err != nil {
			return err
		}
		if err := platform.HardenFile(nodeAK); err != nil {
			return err
		}
	}

	// 7) config with per-user local sshd port
	cfg := config.Defaults()
	cfg.Node.Name = nodeName
	cfg.Node.Mode = *mode
	cfg.Node.Relay = config.RelayAddr{Address: relayAddr, Port: relayPort, User: relayUser}
	cfg.Node.SSHD.OpenSSHDir = np.OpenSSH
	cfg.Node.SSHD.HostKey = rel(np.Data, hostKey)
	cfg.Node.SSHD.AuthorizedKeys = rel(np.Data, nodeAK)
	cfg.Node.SSHD.Log = rel(np.Data, np.SSHDLog)
	cfg.Node.SSHD.PidFile = rel(np.Data, "state", "sshd.pid")
	localPort, err := allocateLocalPort(cfg)
	if err != nil {
		return err
	}
	cfg.Node.SSHD.Listen = "127.0.0.1:" + itoaPort(localPort)
	for i := range cfg.Node.Channels {
		if cfg.Node.Channels[i].Name == "ssh" {
			cfg.Node.Channels[i].Local = cfg.Node.SSHD.Listen
		}
	}
	if err := applyEnrolledPorts(cfg, cred); err != nil {
		return err
	}
	cfgPath := np.Config
	if err := config.Save(cfgPath, cfg); err != nil {
		return err
	}
	if err := writeSSHDDConfig(np, cfg); err != nil {
		return err
	}

	// 8) identity (hardware facts, including the Windows user name)
	if err := writeIdentity(np.Identity); err != nil {
		return err
	}

	fmt.Println("MODE       = " + *mode)
	fmt.Println("CONFIG     = " + cfgPath)
	fmt.Println("SSH-EXE    = " + sshExe)
	fmt.Println("KEYS       = " + np.Keys)
	fmt.Println("TUNNEL-PUB = " + tunnelPubLine)
	if *mode == "persistent" {
		if err := autostartEnsure(np, nodeName); err != nil {
			return err
		}
		fmt.Println("AUTOSTART  = registered (user scope)")
	} else {
		fmt.Println("AUTOSTART  = none (temporary)")
		fmt.Println("RUN        = OutboundAll node run   (foreground; Ctrl+C tears everything down)")
	}
	return nil
}

func nodeRun(np nodePaths, args []string) error {
	cfg, err := config.Load(np.Config)
	if err != nil {
		return fmt.Errorf("run: %w (install first)", err)
	}
	lock, err := supervisor.TryAcquireInstanceLock(np.Data)
	if err != nil {
		return fmt.Errorf("another supervisor owns this node: %w", err)
	}
	defer lock.Release()

	// start local sshd as OUR child (-D: foreground process we can watch/kill)
	sshdd, err := startSSHDD(np, cfg)
	if err != nil {
		return err
	}
	defer func() {
		if sshdd != nil && sshdd.Process != nil {
			_ = sshdd.Process.Kill()
		}
	}()

	// tunnel supervisor context: SIGINT/TERM tears down children (temporary contract)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var tunnels []supervisor.Tunnel
	for _, ch := range cfg.Node.Channels {
		if !ch.Enabled {
			continue
		}
		tunnels = append(tunnels, supervisor.Tunnel{
			Name:      ch.Name,
			Remote:    ch.Remote,
			Local:     ch.Local,
			KeyPath:   filepath.Join(np.Data, "keys", "tunnel.key"),
			RelayAddr: cfg.Node.Relay.Address + ":" + itoaPort(cfg.Node.Relay.Port),
			RelayUser: cfg.Node.Relay.User,
		})
	}
	sshExe := "/usr/bin/ssh"
	if runtimeIsWindows() {
		sshExe = filepath.Join(cfg.Node.SSHD.OpenSSHDir, "OpenSSH-Win64", "ssh.exe")
	}
	knownHosts := filepath.Join(np.Data, "known_hosts")
	// remote ports live in cfg.Node.Channels; supervisor.Tunnel carries them
	for i := range tunnels {
		for _, ch := range cfg.Node.Channels {
			if ch.Name == tunnels[i].Name && ch.Enabled {
				tunnels[i].Remote = ch.Remote
				tunnels[i].Local = ch.Local
			}
		}
	}
	// controller-keys sync: best-effort at boot; failures never stop the tunnel.
	go syncKeysLoop(ctx, np, sshExe, knownHosts, cfg)
	// register hardware facts (including the Windows user) so the Relay registry
	// can publish node_user to Controllers via `node-list`.
	go registerIdentityLoop(ctx, np, sshExe, knownHosts, cfg)

	return supervisor.Run(ctx, sshExe, np.TunnelLog, knownHosts, cfg, tunnels)
}

func nodeStatus(np nodePaths) error {
	cfg, err := config.Load(np.Config)
	if err != nil {
		fmt.Println("CONFIG    = missing (not installed)")
		return nil
	}
	fmt.Println("NODE      = " + cfg.Node.Name)
	fmt.Println("MODE      = " + cfg.Node.Mode)
	for _, ch := range cfg.Node.Channels {
		state := "disabled"
		if ch.Enabled {
			if supervisor.ProbeRelay(ch.Remote, 2*time.Second) {
				state = "LISTENING on relay"
			} else {
				state = "tunnel down"
			}
		}
		fmt.Printf("CHANNEL   = %-12s %s -> %s  [%s]\n", ch.Name, ch.Local, ch.Remote, state)
	}
	return nil
}

func nodeStop(np nodePaths) error {
	// stop = kill our recorded pids; the supervisor exits when children die
	pidFile := filepath.Join(np.State, "sshd.pid")
	if raw, err := os.ReadFile(pidFile); err == nil {
		var pid int
		if _, e := fmt.Sscanf(strings.TrimSpace(string(raw)), "%d", &pid); e == nil && pid > 0 {
			if p, e := os.FindProcess(pid); e == nil {
				_ = p.Kill()
			}
		}
	}
	fmt.Println("stop: local sshd killed; tunnel supervisor exits on next tick")
	return nil
}

func nodeUninstall(np nodePaths) error {
	autostartRemove()
	fmt.Println("autostart removed; data kept at " + np.Data + " (delete manually to purge keys)")
	return nil
}

func nodeLogs(np nodePaths, args []string) error {
	name := "node"
	if len(args) > 0 {
		name = args[0]
	}
	raw, err := os.ReadFile(filepath.Join(np.Logs, name+".log"))
	if err != nil {
		return fmt.Errorf("no log %s: %w", name, err)
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	start := 0
	if len(lines) > 40 {
		start = len(lines) - 40
	}
	for _, l := range lines[start:] {
		fmt.Println(l)
	}
	return nil
}

// allocateLocalPort picks a loopback-only sshd port from 19022 upward. A
// process-wide lock file in the shared Windows ProgramData directory keeps two
// users on the same machine from choosing the same not-yet-started port. On
// non-Windows hosts the per-user data directory is used (one node per user is
// still the documented boundary).
func allocateLocalPort(cfg *config.NodeConfig) (int, error) {
	const base, top = 19022, 29122
	if current := portNumberOf(cfg.Node.SSHD.Listen); current >= base && current <= top {
		if freeLoopback(current) {
			return current, nil
		}
	}
	lockPath := localPortLockPath()
	lk, err := lockfile.Acquire(lockPath)
	if err != nil {
		// Cross-user coordination is best-effort without admin rights; never block
		// installation just because the shared lock location is not writable.
		lk = nil
	}
	if lk != nil {
		defer lk.Release()
	}
	for p := base; p <= top; p++ {
		if !freeLoopback(p) {
			continue
		}
		return p, nil
	}
	return 0, fmt.Errorf("no free loopback port in %d-%d", base, top)
}

func localPortLockPath() string {
	if runtimeIsWindows() {
		base := os.Getenv("PROGRAMDATA")
		if base == "" {
			base = filepath.Join(os.Getenv("SystemDrive")+"\\", "ProgramData")
		}
		return filepath.Join(base, "OutboundAll", "local-ports.lock")
	}
	return filepath.Join(platform.DataDir("node"), "state", "local-ports.lock")
}

func portNumberOf(addr string) int {
	i := strings.LastIndex(addr, ":")
	if i < 0 {
		return 0
	}
	n := 0
	for _, c := range addr[i+1:] {
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int(c-'0')
	}
	return n
}

func freeLoopback(port int) bool {
	addr := "127.0.0.1:" + itoaPort(port)
	// A live listener answers a TCP connect. This is required on Windows:
	// Go sets SO_REUSEADDR, so net.Listen can succeed even while another
	// process is already listening (observed in the multi-user E2E: a second
	// user picked 19022 and its sshd then failed to bind).
	if c, err := net.DialTimeout("tcp", addr, 300*time.Millisecond); err == nil {
		c.Close()
		return false
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return false
	}
	ln.Close()
	return true
}

type httpEnrollResponse struct {
	OK           bool   `json:"ok"`
	Node         string `json:"node"`
	RelayAddress string `json:"relay_address"`
	RelayPort    int    `json:"relay_port"`
	RelayUser    string `json:"relay_user"`
	PortsSSH     int    `json:"ports_ssh"`
	PortsApp     int    `json:"ports_app"`
	BridgePubkey string `json:"bridge_pubkey"`
}

// enrollOverHTTP redeems a one-time invitation and binds this node's tunnel
// public key server-side. The token is sent exactly once; no credential file
// or SSH key is needed on the joining machine.
func enrollOverHTTP(baseURL, inviteID, token, requestedName, tunnelPub string) (*credentialDoc, error) {
	base := strings.TrimRight(baseURL, "/")
	payload := map[string]string{
		"token": token, "invite_id": inviteID, "node_name": requestedName,
		"tunnel_pubkey": tunnelPub,
	}
	if id := identityUserName(); id != "" {
		payload["windows_user"] = id
	}
	if h, err := os.Hostname(); err == nil {
		payload["hostname"] = h
	}
	raw, _ := json.Marshal(payload)
	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Post(base+"/api/v1/enroll", "application/json", bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("enroll: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("enroll: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out httpEnrollResponse
	if err := json.Unmarshal(body, &out); err != nil || !out.OK {
		return nil, fmt.Errorf("enroll: bad response: %v", err)
	}
	return &credentialDoc{
		NodeName: out.Node, PortsSSH: out.PortsSSH, PortsApp: out.PortsApp,
		BridgePubkey: out.BridgePubkey,
		RelayAddress: out.RelayAddress, RelayPort: out.RelayPort, RelayUser: out.RelayUser,
	}, nil
}

func identityUserName() string {
	if u := os.Getenv("USERNAME"); u != "" {
		return u
	}
	if u := os.Getenv("USER"); u != "" {
		return u
	}
	return ""
}

// syncKeysLoop refreshes the authoritative controller key set from the relay.
// A failed sync never overwrites the existing authorized_keys file.
func syncKeysLoop(ctx context.Context, np nodePaths, sshExe, knownHosts string, cfg *config.NodeConfig) {
	interval := 60 * time.Second
	run := func() {
		if err := nodeSyncKeysOnce(np, sshExe, knownHosts, cfg); err != nil {
			fmt.Fprintln(os.Stderr, "controller-keys sync failed (keeping current keys):", err)
		}
	}
	run()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			run()
		}
	}
}

// registerIdentityLoop reports node hardware facts (uuid/macs/windows user)
// through the tunnel key's restricted `register` command. The relay stores them
// in the node record so Controller auto-discovery gets the correct node_user.
func registerIdentityLoop(ctx context.Context, np nodePaths, sshExe, knownHosts string, cfg *config.NodeConfig) {
	run := func() {
		facts, err := collectIdentity()
		if err != nil {
			return
		}
		macs := strings.Join(facts.MACs, ",")
		payload, _ := json.Marshal(map[string]string{
			"uuid": facts.UUID, "macs": macs, "user": facts.User, "hostname": facts.Hostname,
		})
		cmd := exec.Command(sshExe,
			"-p", itoaPort(cfg.Node.Relay.Port),
			"-i", filepath.Join(np.Keys, "tunnel.key"),
			"-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new",
			"-o", "UserKnownHostsFile="+knownHosts,
			cfg.Node.Relay.User+"@"+cfg.Node.Relay.Address,
			"register "+string(payload))
		_ = cmd.Run()
	}
	run()
	ticker := time.NewTicker(30 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			run()
		}
	}
}

func nodeSyncKeys(np nodePaths, args []string) error {
	cfg, err := config.Load(np.Config)
	if err != nil {
		return err
	}
	sshExe := "/usr/bin/ssh"
	if runtimeIsWindows() {
		sshExe = filepath.Join(cfg.Node.SSHD.OpenSSHDir, "OpenSSH-Win64", "ssh.exe")
	}
	return nodeSyncKeysOnce(np, sshExe, filepath.Join(np.Data, "known_hosts"), cfg)
}

func nodeSyncKeysOnce(np nodePaths, sshExe, knownHosts string, cfg *config.NodeConfig) error {
	cmd := exec.Command(sshExe,
		"-p", itoaPort(cfg.Node.Relay.Port),
		"-i", filepath.Join(np.Keys, "tunnel.key"),
		"-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new",
		"-o", "UserKnownHostsFile="+knownHosts,
		cfg.Node.Relay.User+"@"+cfg.Node.Relay.Address,
		relay.ControllerKeysCommand,
	)
	out, err := cmd.Output()
	if err != nil {
		return err
	}
	var resp struct {
		OK   bool                  `json:"ok"`
		Keys []relay.ControllerKey `json:"keys"`
	}
	if err := json.Unmarshal(out, &resp); err != nil || !resp.OK {
		return fmt.Errorf("invalid controller-keys response")
	}
	lines := make([]string, 0, len(resp.Keys))
	for _, k := range resp.Keys {
		pub, perr := crypto.ParsePublicKeyLine(k.PublicLine)
		if perr != nil || pub.Fingerprint() != k.Fingerprint {
			return fmt.Errorf("controller key fingerprint mismatch: %s", k.Fingerprint)
		}
		lines = append(lines, "no-agent-forwarding,no-X11-forwarding,no-pty "+k.PublicLine+" "+relay.ControllerMarker)
	}
	akPath := filepath.Join(np.Keys, "authorized_keys")
	raw, rerr := os.ReadFile(akPath)
	if rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
		return rerr
	}
	entries := relay.Parse(string(raw))
	entries = relay.UpsertController(entries, lines)
	tmp := akPath + ".sync-tmp"
	if err := os.WriteFile(tmp, []byte(renderWithTrailingNewline(entries)), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, akPath); err != nil {
		return err
	}
	return platform.HardenFile(akPath)
}

func renderWithTrailingNewline(entries []relay.Entry) string {
	body := relay.Render(entries)
	if !strings.HasSuffix(body, "\n") {
		body += "\n"
	}
	return body
}

// --- helpers -------------------------------------------------------------

func loadCredential(spec string) (*credentialDoc, error) {
	var raw []byte
	if strings.HasPrefix(spec, "@") {
		raw, _ = base64.StdEncoding.DecodeString(spec[1:])
	} else {
		var err error
		raw, err = os.ReadFile(spec)
		if err != nil {
			return nil, fmt.Errorf("credential: %w", err)
		}
	}
	var doc credentialDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("credential json: %w", err)
	}
	if doc.NodeName == "" || (doc.PrivateKeyOpenSSHB64 == "" && doc.PrivateKeyOpenSSH == "") {
		return nil, fmt.Errorf("%w: credential missing node_name/private_key", errs.ErrUsage)
	}
	return &doc, nil
}

func parseRelay(s string, cred *credentialDoc) (addr string, port int, user string) {
	if s == "" {
		s = "user@10.101.54.192:18322"
	}
	var rest string
	user, rest, _ = strings.Cut(s, "@")
	host, portStr, _ := strings.Cut(rest, ":")
	p := 0
	for _, r := range portStr {
		p = p*10 + int(r-'0')
	}
	if cred.RelayAddress != "" {
		host = cred.RelayAddress
	}
	if cred.RelayPort > 0 {
		p = cred.RelayPort
	}
	if cred.RelayUser != "" {
		user = cred.RelayUser
	}
	if p == 0 {
		p = 18322
	}
	return host, p, user
}

func relayUserOf(s string, cred *credentialDoc) string {
	if cred.RelayUser != "" {
		return cred.RelayUser
	}
	if i := strings.Index(s, "@"); i >= 0 {
		return s[:i]
	}
	return "user"
}

// applyEnrolledPorts writes the relay-assigned ports into the channel config.
func applyEnrolledPorts(cfg *config.NodeConfig, cred *credentialDoc) error {
	for i := range cfg.Node.Channels {
		switch cfg.Node.Channels[i].Name {
		case "ssh":
			if cred.PortsSSH > 0 {
				cfg.Node.Channels[i].Remote = "127.0.0.1:" + itoaPort(cred.PortsSSH)
			}
		case "application":
			if cred.PortsApp > 0 {
				cfg.Node.Channels[i].Remote = "127.0.0.1:" + itoaPort(cred.PortsApp)
			}
		}
	}
	return nil
}

func ensureHostKey(sshdExe, hostKey string) error {
	if _, err := os.Stat(hostKey); err == nil {
		return nil
	}
	// ssh-keygen (not sshd -t): portable sshd -t refuses key generation arguments.
	keygen := sshdExe
	if i := strings.LastIndex(sshdExe, "sshd"); i >= 0 {
		keygen = sshdExe[:i] + "ssh-keygen"
	}
	if runtimeIsWindows() {
		// portable package ships ssh-keygen next to sshd
		if i := strings.LastIndex(sshdExe, "sshd"); i >= 0 {
			keygen = sshdExe[:i] + "ssh-keygen"
		}
	} else {
		keygen = "/usr/bin/ssh-keygen"
		if _, err := os.Stat(keygen); err != nil {
			keygen = "/bin/ssh-keygen"
		}
	}
	cmd := exec.Command(keygen, "-q", "-t", "ed25519", "-N", "", "-f", hostKey)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("host keygen: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return platform.HardenFile(hostKey)
}

// pubOf renders the public line via ssh-keygen -y (ssh.exe has no -y; it would
// treat the flag as a connection option and fail with an opaque error).
func pubOf(keyPath, sshExe string) string {
	keygen := sshExe
	if i := strings.LastIndex(sshExe, "ssh"); i >= 0 {
		keygen = sshExe[:i] + "ssh-keygen"
	}
	out, err := exec.Command(keygen, "-y", "-f", keyPath).Output()
	if err != nil {
		return "(unable to render public key)"
	}
	return strings.TrimSpace(string(out))
}

func fileContains(path, needle string) bool {
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	return strings.Contains(string(raw), needle)
}

func writeIdentity(path string) error {
	id, err := collectIdentity()
	if err != nil {
		return err
	}
	raw, _ := json.MarshalIndent(id, "", "  ")
	return os.WriteFile(path, append(raw, '\n'), 0o600)
}

// rel makes p relative to dataDir when possible (config stores portable paths).
func rel(dataDir string, parts ...string) string {
	full := filepath.Join(parts...)
	if r, err := filepath.Rel(dataDir, full); err == nil && !strings.HasPrefix(r, "..") {
		return filepath.ToSlash(r)
	}
	return filepath.ToSlash(full)
}

func collectIdentity() (identity.Facts, error) {
	return identity.Collect()
}

func itoaPort(i int) string {
	if i == 0 {
		return "0"
	}
	var b [12]byte
	pos := len(b)
	for i > 0 {
		pos--
		b[pos] = byte('0' + i%10)
		i /= 10
	}
	return string(b[pos:])
}

func runtimeIsWindows() bool {
	return os.PathSeparator == '\\'
}

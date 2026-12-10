package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/takomitkm/outboundall/internal/controller"
	"github.com/takomitkm/outboundall/internal/crypto"
	"github.com/takomitkm/outboundall/internal/errs"
	"github.com/takomitkm/outboundall/internal/platform"
	"github.com/takomitkm/outboundall/internal/relay"
)

// controllerPaths resolves the controller config layout.
func controllerPaths() (dir, machines string, err error) {
	dir = platform.DataDir("controller")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", err
	}
	return dir, filepath.Join(dir, "machines.json"), nil
}

func runControllerImpl(args []string) error {
	if len(args) == 0 {
		return usage()
	}
	_, machinesPath, err := controllerPaths()
	if err != nil {
		return err
	}
	reg, err := controller.Load(machinesPath)
	if err != nil {
		return err
	}
	sshExe := "ssh"
	ctrlDir := platform.DataDir("controller")

	// Pull out global flags regardless of position. Positional form is kept for
	// backward compatibility with existing scripts/docs.
	userOverride, relaySpec, identityFile, args := extractControllerFlags(args)

	// Auto-discovery: --relay USER@HOST:PORT makes the controller query the
	// Relay's node registry through the caller's normal SSH identity (102 is the
	// single trust source). Discovered nodes are merged into the local cache.
	if relaySpec != "" {
		relayUser, relayAddr, relayPort := parseControllerRelay(relaySpec)
		if err := discoverAndMerge(reg, machinesPath, sshExe, identityFile, relayUser, relayAddr, relayPort); err != nil {
			return err
		}
	}

	// anchor argv builders honor --user and fall back to no -i when the legacy
	// manager key is absent (manager-key-free mode uses B's SSH agent/identity).
	setAnchorUserOverride(userOverride)

	switch args[0] {
	case "init":
		// generate the manager keypair: private stays HERE (controller), public is
		// copied to the relay (manager.pub) so credentials bake it into nodes
		keyPath := filepath.Join(ctrlDir, "keys", "manager.key")
		if _, err := os.Stat(keyPath); err == nil {
			fmt.Println("manager key already present: " + keyPath)
		} else {
			kp, kerr := crypto.Generate("OutboundAll-manager")
			if kerr != nil {
				return kerr
			}
			if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
				return err
			}
			if err := os.WriteFile(keyPath, []byte(kp.Private), 0o600); err != nil {
				return err
			}
			if err := platform.HardenFile(keyPath); err != nil {
				return err
			}
			pubPath := filepath.Join(ctrlDir, "keys", "manager.pub")
			if err := os.WriteFile(pubPath, []byte(kp.Public.Line()+"\n"), 0o644); err != nil {
				return err
			}
			fmt.Println("MANAGER-KEY  = " + keyPath)
			fmt.Println("MANAGER-PUB  = " + pubPath)
			fmt.Println("copy manager.pub to the relay as ~/.OutboundAll/manager.pub (scp)")
		}
		return nil

	case "list":
		names := reg.Names()
		if len(names) == 0 {
			fmt.Println("(no machines registered -- edit " + machinesPath + ")")
			return nil
		}
		fmt.Printf("%-20s %-10s %-8s %s\n", "NAME", "SHELL", "ANCHORS", "DISPLAY/NOTE")
		for _, n := range names {
			m := reg.Machines[n]
			label := m.Display
			if label == "" {
				label = m.Note
			}
			fmt.Printf("%-20s %-10s %-8d %s\n", n, m.Shell, len(m.Anchors), label)
		}
		return nil

	case "anchors":
		if len(args) < 2 {
			return fmt.Errorf("%w: anchors <machine>", errs.ErrUsage)
		}
		if _, ok := reg.Machines[args[1]]; !ok {
			return fmt.Errorf("machine %q not registered", args[1])
		}
		_, trail, _ := controller.Failover(reg, args[1], sshExe, func(a controller.Anchor) []string {
			return anchorArgs(a)
		})
		fmt.Printf("machine %s anchor trail:\n", args[1])
		for i, t := range trail {
			kind := anchorKind(t.Anchor)
			fmt.Printf("  %d. [%s] %s -> %s\n", i+1, kind, anchorLabel(t.Anchor), verdict(t))
		}
		return nil

	case "status":
		names := reg.Names()
		for _, n := range names {
			_, trail, err := controller.Failover(reg, n, sshExe, func(a controller.Anchor) []string {
				return anchorArgs(a)
			})
			state := "DOWN"
			if err == nil {
				state = "UP"
			}
			last := ""
			if len(trail) > 0 {
				last = trail[len(trail)-1].Anchor.Alias
				if last == "" {
					last = "local-port"
				}
			}
			fmt.Printf("%-20s [%s] via %s\n", n, state, last)
		}
		return nil

	case "shell":
		if len(args) < 2 {
			return fmt.Errorf("%w: shell <machine>", errs.ErrUsage)
		}
		machine := args[1]
		rargs, trail, err := controller.Failover(reg, machine, sshExe, func(a controller.Anchor) []string {
			return anchorArgs(a)
		})
		if err != nil {
			printTrail(trail)
			return failoverReport(machine, err)
		}
		shellArgs := []string{"-t"}
		shellArgs = append(shellArgs, rargs...)
		// interactive: attach our stdio; ssh allocates the remote PTY
		cmd := exec.Command(sshExe, shellArgs...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		return cmd.Run()

	case "sftp":
		if len(args) < 2 {
			return fmt.Errorf("%w: sftp <machine>", errs.ErrUsage)
		}
		machine := args[1]
		// Failover probes with ssh (which has no -P), so probe with the ssh
		// argv and derive the sftp argv from the winning anchor afterwards.
		_, trail, err := controller.Failover(reg, machine, sshExe, func(a controller.Anchor) []string {
			return anchorArgs(a)
		})
		if err != nil {
			printTrail(trail)
			return failoverReport(machine, err)
		}
		if len(trail) == 0 {
			return failoverReport(machine, fmt.Errorf("no anchor selected"))
		}
		argv := sftpArgs(trail[len(trail)-1].Anchor)
		// interactive sftp: attach stdio; pure argv, never a shell string.
		cmd := exec.Command("sftp", argv...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		return cmd.Run()

	case "exec":
		if len(args) < 3 {
			return fmt.Errorf("%w: exec <machine> <command...>", errs.ErrUsage)
		}
		machine := args[1]
		rargs, trail, err := controller.Failover(reg, machine, sshExe, func(a controller.Anchor) []string {
			return anchorArgs(a)
		})
		if err != nil {
			printTrail(trail)
			return failoverReport(machine, err)
		}
		m := reg.Machines[machine]
		remote := strings.Join(args[2:], " ")
		if m.Shell == "bash" {
			// script via stdin avoids the cmd->ssh->bash quote nesting (baseline §4.3)
			cmd := exec.Command(sshExe, append(rargs, "bash -s")...)
			cmd.Stdin = strings.NewReader(remote + "\n")
			out, err := cmd.CombinedOutput()
			os.Stdout.Write(out)
			return err
		}
		cmd := exec.Command(sshExe, append(rargs, remote)...)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		return cmd.Run()

	default:
		return fmt.Errorf("%w: unknown controller subcommand %q", errs.ErrUsage, args[0])
	}
}

func anchorKind(a controller.Anchor) string {
	switch {
	case a.Alias != "":
		return "ssh-alias"
	case a.Node != "":
		return "OutboundAll"
	default:
		return "local-port"
	}
}

func anchorLabel(a controller.Anchor) string {
	if a.Alias != "" {
		return a.Alias
	}
	if a.Node != "" {
		return a.Node + " via " + a.RelayAddr
	}
	return fmt.Sprintf("127.0.0.1:%d", a.LocalPort)
}

func verdict(t controller.ProbeResult) string {
	if t.OK {
		return "OK (" + t.Detail + ")"
	}
	return "fail (" + t.Detail + ")"
}

// anchorArgs maps an anchor to the ssh argument vector addressing it.
// ssh-alias anchors reference the user's own ~/.ssh/config (never migrated).
// OutboundAll anchors ProxyJump through the relay and land on the node loopback port
// with the controller manager key (the only key allowed a node shell).
func anchorArgs(a controller.Anchor) []string {
	if a.Alias != "" {
		return []string{a.Alias}
	}
	if a.Node != "" && a.RelayAddr != "" {
		jump := jumpTarget(a)
		// co-located controller+relay: the controller IS on the relay, so the node's
		// loopback port is directly reachable -- no jump hop, no relay credentials
		// needed (evidence: 2026-11-15 E2E; jumping to 127.0.0.1:22 fails because
		// the relay user has no self-referential key in its own authorized_keys).
		if strings.HasPrefix(a.RelayAddr, "127.0.0.1") {
			jump = ""
		}
		// -i applies to the FINAL host (the node); a jump hop would use the default
		// identity/agent, so IdentitiesOnly must stay off (evidence: 2026-11-15 E2E).
		// The node tunnel is loopback-only and manager-key authenticated, so a fresh
		// per-install host key is accepted into a controller-owned known_hosts file
		// (evidence: 2026-11-15 E2E -- node regenerates its host key each install).
		args := []string{}
		args = managerKeyArgs(args)
		args = append(args, "-o", "StrictHostKeyChecking=accept-new", "-o", "UserKnownHostsFile="+controllerKnownHosts())
		if jump != "" {
			args = append(args, "-J", jump)
		}
		if a.RemotePort > 0 {
			args = append(args, "-p", fmt.Sprint(a.RemotePort))
		}
		user := finalUser(a)
		if user == "" {
			user = "user"
		}
		return append(args, user+"@127.0.0.1")
	}
	return nil
}

// sftpArgs maps an anchor to the sftp argument vector addressing it. Mirrors
// anchorArgs but uses sftp's uppercase -P for the port (-p means preserve times
// in sftp, and ssh has no -P). Alias anchors pass through unchanged: their
// connection options live in the user's ~/.ssh/config.
func sftpArgs(a controller.Anchor) []string {
	if a.Alias != "" {
		return []string{a.Alias}
	}
	if a.Node != "" && a.RelayAddr != "" {
		jump := jumpTarget(a)
		if strings.HasPrefix(a.RelayAddr, "127.0.0.1") {
			jump = ""
		}
		args := []string{}
		args = managerKeyArgs(args)
		args = append(args, "-o", "StrictHostKeyChecking=accept-new", "-o", "UserKnownHostsFile="+controllerKnownHosts())
		if jump != "" {
			args = append(args, "-J", jump)
		}
		if a.RemotePort > 0 {
			args = append(args, "-P", fmt.Sprint(a.RemotePort))
		}
		user := finalUser(a)
		if user == "" {
			user = "user"
		}
		return append(args, user+"@127.0.0.1")
	}
	return nil
}

func jumpTarget(a controller.Anchor) string {
	user := a.RelayUser
	if user == "" {
		user = "user"
	}
	host, port := splitHostPort(a.RelayAddr)
	if port == "" {
		port = "22"
	}
	return user + "@" + host + ":" + port
}

func managerKeyPath() string {
	return filepath.Join(platform.DataDir("controller"), "keys", "manager.key")
}

// controllerKnownHosts is a controller-owned known_hosts file. Loopback node
// tunnels regenerate their host key on each install; accepting new keys here (and
// not poisoning the user's shared ~/.ssh/known_hosts) keeps the manager-key
// authentication on a private loopback channel intact (evidence: 2026-11-15 E2E).
func controllerKnownHosts() string {
	dir := platform.DataDir("controller")
	os.MkdirAll(dir, 0o700)
	p := filepath.Join(dir, "known_hosts")
	// Create (if missing) then CLOSE: a leaked handle makes Windows refuse to
	// delete the file (CI: TempDir cleanup "known_hosts ... used by another
	// process"). We only need the file to exist for StrictHostKeyChecking.
	if f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND, 0o600); err == nil {
		f.Close()
	}
	return p
}

func splitHostPort(addr string) (string, string) {
	i := strings.LastIndex(addr, ":")
	if i < 0 {
		return addr, "22"
	}
	return addr[:i], addr[i+1:]
}

// printTrail renders the ordered probe trail on failure (spec §4.2).
func printTrail(trail []controller.ProbeResult) {
	for i, t := range trail {
		kind := anchorKind(t.Anchor)
		fmt.Printf("  %d. [%s] %s -> %s\n", i+1, kind, anchorLabel(t.Anchor), verdict(t))
	}
}

func failoverReport(machine string, err error) error {
	fmt.Fprintf(os.Stderr, "machine %s: %v\n", machine, err)
	return fmt.Errorf("%w: all anchors failed (see trail above)", errs.ErrGeneric)
}

// --- auto-discovery and two-phase user separation -------------------------

var (
	anchorUserOverride string
)

func setAnchorUserOverride(u string) { anchorUserOverride = strings.TrimSpace(u) }

// extractControllerFlags removes --user/--relay (and --user=... forms) from
// the argument list. They may appear before or after the subcommand.
func extractControllerFlags(args []string) (user, relay, identity string, rest []string) {
	rest = make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--user" && i+1 < len(args):
			user = args[i+1]
			i++
		case strings.HasPrefix(a, "--user="):
			user = strings.TrimPrefix(a, "--user=")
		case a == "--relay" && i+1 < len(args):
			relay = args[i+1]
			i++
		case strings.HasPrefix(a, "--relay="):
			relay = strings.TrimPrefix(a, "--relay=")
		case a == "--identity" && i+1 < len(args):
			identity = args[i+1]
			i++
		case strings.HasPrefix(a, "--identity="):
			identity = strings.TrimPrefix(a, "--identity=")
		default:
			rest = append(rest, a)
		}
	}
	return user, relay, identity, rest
}

func parseControllerRelay(spec string) (user, addr string, port int) {
	user, addr, _ = strings.Cut(spec, "@")
	addr, portText, _ := strings.Cut(addr, ":")
	port = 0
	if portText != "" {
		for _, r := range portText {
			if r < '0' || r > '9' {
				return user, addr, 22
			}
			port = port*10 + int(r-'0')
		}
	}
	if port == 0 {
		port = 22
	}
	if user == "" {
		user = "user"
	}
	return user, addr, port
}

type discoveredNode struct {
	Name       string `json:"name"`
	State      string `json:"state"`
	RelayAddr  string `json:"relay_addr"`
	RelayPort  int    `json:"relay_port"`
	RelayUser  string `json:"relay_user"`
	RemotePort int    `json:"remote_port"`
	NodeUser   string `json:"node_user"`
}

func discoverAndMerge(reg *controller.Registry, machinesPath, sshExe, identityFile, relayUser, relayAddr string, relayPort int) error {
	addr := relayAddr + ":" + fmt.Sprint(relayPort)
	args := []string{"-p", fmt.Sprint(relayPort), "-o", "BatchMode=yes", "-o", "ConnectTimeout=10"}
	if identityFile != "" {
		args = append(args, "-o", "IdentitiesOnly=yes", "-i", identityFile)
	}
	args = append(args, relayUser+"@"+relayAddr, relay.NodeListCommand)
	out, err := exec.Command(sshExe, args...).Output()
	if err != nil {
		return fmt.Errorf("node discovery via %s failed: %w (check your 102 SSH identity)", addr, err)
	}
	var resp struct {
		OK    bool             `json:"ok"`
		Nodes []discoveredNode `json:"nodes"`
	}
	if err := json.Unmarshal(out, &resp); err != nil || !resp.OK {
		return fmt.Errorf("node discovery: invalid response from relay")
	}
	for _, n := range resp.Nodes {
		if n.State != "active" || n.Name == "" {
			continue
		}
		m := reg.Machines[n.Name]
		anchor := controller.Anchor{
			Node: n.Name, RelayAddr: addr, RelayPort: n.RelayPort,
			RelayUser: n.RelayUser, NodeUser: n.NodeUser, RemotePort: n.RemotePort,
		}
		found := false
		for i := range m.Anchors {
			if m.Anchors[i].Node == n.Name && m.Anchors[i].RemotePort == n.RemotePort {
				m.Anchors[i] = anchor
				found = true
				break
			}
		}
		if !found {
			m.Anchors = append(m.Anchors, anchor)
		}
		if m.Display == "" {
			m.Display = n.Name
		}
		reg.Machines[n.Name] = m
	}
	return reg.Save(machinesPath)
}

// managerKeyArgs adds -i only when the legacy manager key exists. With no
// manager key, the caller's SSH agent/identity authenticates the node hop.
func managerKeyArgs(args []string) []string {
	if _, err := os.Stat(managerKeyPath()); err == nil {
		return append(args, "-i", managerKeyPath())
	}
	return args
}

func finalUser(a controller.Anchor) string {
	if anchorUserOverride != "" {
		return anchorUserOverride
	}
	if a.NodeUser != "" {
		return a.NodeUser
	}
	return a.RelayUser
}

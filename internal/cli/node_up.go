// node_up.go -- the one-command, no-irm node startup for a shared Windows
// machine. It enrolls (first run), starts the node in the background, waits for
// the tunnel, authorizes the relay bridge key, then prints the single command
// a classmate can paste on any computer (password embedded).
package cli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"flag"

	"github.com/takomitkm/outboundall/internal/config"
	"github.com/takomitkm/outboundall/internal/errs"
	"github.com/takomitkm/outboundall/internal/lockfile"
	"github.com/takomitkm/outboundall/internal/platform"
	"github.com/takomitkm/outboundall/internal/relay"
)

type nodeUpConfig struct {
	RelayBase string `json:"relay_base"`
	Invite    string `json:"invite"`
	Token     string `json:"token"`
	Name      string `json:"name"`
	DataDir   string `json:"data_dir"`
	Mode      string `json:"mode"`
}

func nodeUpConfigPath(explicit string) string {
	if explicit != "" {
		return explicit
	}
	if exe, err := os.Executable(); err == nil {
		if p := filepath.Join(filepath.Dir(exe), "outboundall.json"); fileExists(p) {
			return p
		}
	}
	return ""
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func nodeUp(np nodePaths, args []string) error {
	fs := flag.NewFlagSet("node up", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "local outboundall.json (default: next to the exe)")
	relayBase := fs.String("relay", "", "relay base URL (overrides config)")
	invite := fs.String("invite", "", "invitation id (overrides config)")
	token := fs.String("token", "", "invitation token (overrides config)")
	name := fs.String("name", "", "node name (overrides config)")
	dataDir := fs.String("data-dir", "", "node data directory (overrides config)")
	noPause := fs.Bool("no-pause", false, "do not wait for Enter after printing the classmate command")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg := nodeUpConfig{Mode: "persistent"}
	path := nodeUpConfigPath(*cfgPath)
	if path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return fmt.Errorf("config %s: %w", path, err)
		}
	}
	if *relayBase != "" {
		cfg.RelayBase = *relayBase
	}
	if *invite != "" {
		cfg.Invite = *invite
	}
	if *token != "" {
		cfg.Token = *token
	}
	if *name != "" {
		cfg.Name = *name
	}
	if *dataDir != "" {
		cfg.DataDir = *dataDir
	}
	if cfg.Mode == "" {
		cfg.Mode = "persistent"
	}
	if cfg.DataDir != "" {
		_ = os.Setenv("OUTBOUNDALL_DATA_DIR", cfg.DataDir)
		np = nodeLayout()
	}

	// 1) install once (HTTP invite, no credential file)
	if !fileExists(np.Config) {
		if cfg.RelayBase == "" || cfg.Invite == "" || cfg.Token == "" {
			return fmt.Errorf("%w: first run needs relay_base/invite/token in %s (or --relay/--invite/--token)", errs.ErrUsage, pathLabel(path))
		}
		fmt.Println("first run: enrolling with the invitation ...")
		if err := nodeInstall(np, []string{
			"--mode", cfg.Mode,
			"--base-url", cfg.RelayBase,
			"--invite", cfg.Invite,
			"--token", cfg.Token,
			"--name", cfg.Name,
		}); err != nil {
			return err
		}
	}

	cfgDoc, err := config.Load(np.Config)
	if err != nil {
		return fmt.Errorf("load node config: %w", err)
	}
	// Keep the login autostart entry in sync with this data directory. Older
	// builds wrote just `node run`; a Run key cannot carry OUTBOUNDALL_DATA_DIR,
	// so a shared data dir (D:\outboundall\data) would not come back after reboot.
	if cfg.Mode != "temporary" && cfgDoc.Node.Name != "" {
		if aerr := autostartEnsure(np, cfgDoc.Node.Name); aerr != nil {
			fmt.Println("warning: autostart not updated: " + aerr.Error())
		}
	}
	sshExe := "/usr/bin/ssh"
	if runtimeIsWindows() {
		sshExe = filepath.Join(cfgDoc.Node.SSHD.OpenSSHDir, "OpenSSH-Win64", "ssh.exe")
	}
	knownHosts := filepath.Join(np.Data, "known_hosts")

	// 2) if the tunnel is already up, do not spawn a second supervisor (a
	//    detached child can keep an SSH session's handles open and hang the
	//    caller when `node up` is invoked remotely).
	tunnelAlreadyUp := tunnelUp(sshExe, knownHosts, cfgDoc, 8*time.Second)
	if !tunnelAlreadyUp && !nodeAppearsRunning(np) {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		logPath := filepath.Join(np.Logs, "node-up.log")
		_ = os.MkdirAll(np.Logs, 0o700)
		logFile, lerr := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if lerr != nil {
			return lerr
		}
		cmd := exec.Command(exe, "node", "run")
		cmd.Env = append(os.Environ(), "OUTBOUNDALL_DATA_DIR="+np.Data)
		cmd.Stdout, cmd.Stderr = logFile, logFile
		if derr := detachProcess(cmd); derr != nil {
			logFile.Close()
			return fmt.Errorf("start node: %w", derr)
		}
		logFile.Close()
		fmt.Println("node started in the background")
	}

	// 3) wait for the tunnel
	if !tunnelAlreadyUp {
		if err := waitTunnel(sshExe, knownHosts, cfgDoc, 90*time.Second); err != nil {
			return err
		}
	}

	// 4) authorize the relay bridge key on this node, then print the command
	info, err := fetchBridgeInfo(sshExe, knownHosts, cfgDoc)
	if err != nil {
		return err
	}
	if err := ensureBridgeKey(np, info.PubKey); err != nil {
		return err
	}

	fmt.Println()
	cmdLine := bridgeCommand(info)
	fmt.Println("CONNECTED. Give this ONE line to your classmates (password is inside):")
	fmt.Println()
	fmt.Println(cmdLine)
	if copyToClipboard(cmdLine) {
		fmt.Println()
		fmt.Println("(the line above is now in the Windows clipboard — paste it anywhere)")
	} else {
		fmt.Println()
		fmt.Println("(clipboard unavailable; copy the line above manually)")
	}
	fmt.Println()
	fmt.Println("Plain fallback (it will ask for the password above):")
	fmt.Println(fmt.Sprintf("ssh -p %d %s@%s connect %s", info.Port, info.User, info.Host, info.Node))
	fmt.Println()
	fmt.Println("The node keeps running; multiple classmates can connect at the same time.")
	pauseBeforeExit(*noPause)
	return nil
}

// pauseBeforeExit keeps the Terminal window open so the printed/copied command
// is not lost when node up was launched from a shortcut or a fresh console.
func pauseBeforeExit(noPause bool) {
	if noPause || !runtimeIsWindows() {
		return
	}
	fmt.Println()
	fmt.Println("Press Enter to close this window (the node keeps running in the background)...")
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
}

func pathLabel(p string) string {
	if p == "" {
		return "outboundall.json next to the exe"
	}
	return p
}

func nodeAppearsRunning(np nodePaths) bool {
	// A live supervisor holds state/supervisor.lock. Try to grab it briefly.
	lk, err := lockfile.TryAcquire(filepath.Join(np.Data, "state", "supervisor.lock"))
	if err != nil {
		return true
	}
	_ = lk.Release()
	return false
}

// tunnelUp is a short read-only probe used to keep `node up` idempotent.
func tunnelUp(sshExe, knownHosts string, cfg *config.NodeConfig, timeout time.Duration) bool {
	_deadline := time.Now().Add(timeout)
	for time.Now().Before(_deadline) {
		np := nodeLayout()
		cmd := exec.Command(sshExe,
			"-p", itoaPort(cfg.Node.Relay.Port),
			"-i", tunnelKeyPath(np),
			"-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new",
			"-o", "UserKnownHostsFile="+knownHosts,
			"-o", "ConnectTimeout=3",
			cfg.Node.Relay.User+"@"+cfg.Node.Relay.Address,
			"check",
		)
		if out, err := outputWithTimeout(cmd, 6*time.Second); err == nil && strings.Contains(string(out), `"ok":true`) {
			return true
		}
		time.Sleep(2 * time.Second)
	}
	return false
}

func waitTunnel(sshExe, knownHosts string, cfg *config.NodeConfig, timeout time.Duration) error {
	np := nodeLayout()
	deadline := time.Now().Add(timeout)
	for {
		cmd := exec.Command(sshExe,
			"-p", itoaPort(cfg.Node.Relay.Port),
			"-i", tunnelKeyPath(np),
			"-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new",
			"-o", "UserKnownHostsFile="+knownHosts,
			"-o", "ConnectTimeout=5",
			cfg.Node.Relay.User+"@"+cfg.Node.Relay.Address,
			"check",
		)
		out, err := outputWithTimeout(cmd, 12*time.Second)
		if err == nil && strings.Contains(string(out), `"ok":true`) {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("tunnel did not come up within %s (run: OutboundAll node logs)", timeout)
		}
		time.Sleep(3 * time.Second)
	}
}

func tunnelKeyPath(np nodePaths) string { return filepath.Join(np.Keys, "tunnel.key") }

// outputWithTimeout runs cmd and returns its stdout, killing it if it has not
// finished by timeout. A Windows ssh client can sit in key exchange forever
// when a NAT path drops a handshake packet; without this, `node up` would hang
// instead of reporting that the tunnel could not be verified.
func outputWithTimeout(cmd *exec.Cmd, timeout time.Duration) ([]byte, error) {
	var buf bytes.Buffer
	cmd.Stdout = &buf
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return buf.Bytes(), err
	case <-time.After(timeout):
		_ = cmd.Process.Kill()
		<-done
		return buf.Bytes(), fmt.Errorf("ssh did not answer within %s", timeout)
	}
}

func fetchBridgeInfo(sshExe, knownHosts string, cfg *config.NodeConfig) (relay.BridgeInfo, error) {
	np := nodeLayout()
	cmd := exec.Command(sshExe,
		"-p", itoaPort(cfg.Node.Relay.Port),
		"-i", tunnelKeyPath(np),
		"-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new",
		"-o", "UserKnownHostsFile="+knownHosts,
		"-o", "ConnectTimeout=10",
		cfg.Node.Relay.User+"@"+cfg.Node.Relay.Address,
		"bridge-info",
	)
	out, err := outputWithTimeout(cmd, 15*time.Second)
	if err != nil {
		return relay.BridgeInfo{}, fmt.Errorf("bridge-info: %w", err)
	}
	var info relay.BridgeInfo
	if err := json.Unmarshal(out, &info); err != nil {
		return relay.BridgeInfo{}, fmt.Errorf("bridge-info: %w", err)
	}
	if info.Host == "" || info.Port == 0 || info.User == "" || info.Password == "" || info.PubKey == "" {
		return relay.BridgeInfo{}, fmt.Errorf("bridge-info: relay did not return a complete bridge entry")
	}
	return info, nil
}

// ensureBridgeKey replaces the managed OutboundAll-bridge line atomically.
func ensureBridgeKey(np nodePaths, pubKey string) error {
	akPath := filepath.Join(np.Keys, "authorized_keys")
	raw, err := os.ReadFile(akPath)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	lines := strings.Split(string(raw), "\n")
	kept := make([]string, 0, len(lines)+1)
	for _, ln := range lines {
		if strings.Contains(ln, "OutboundAll-bridge") {
			continue
		}
		if strings.TrimSpace(ln) == "" {
			continue
		}
		kept = append(kept, ln)
	}
	kept = append(kept, relay.BridgePubKeyLine(pubKey))
	tmp, err := os.CreateTemp(filepath.Dir(akPath), "authorized_keys.bridge-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.WriteString(strings.Join(kept, "\n") + "\n"); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, akPath); err != nil {
		return err
	}
	return platform.HardenFile(akPath)
}

// bridgeCommand renders the paste-on-any-Windows command. The password is
// placed in a temporary askpass .cmd, which is the only way built-in OpenSSH
// accepts a non-interactive password on Windows.
func bridgeCommand(info relay.BridgeInfo) string {
	pw := strings.ReplaceAll(info.Password, "'", "''")
	target := fmt.Sprintf("%s@%s", info.User, info.Host)
	return fmt.Sprintf(
		`powershell -NoProfile -Command "$p='%s';$f=\"$env:TEMP\oa-ap.cmd\";\"@echo $p\"|Set-Content -Encoding ascii $f;$env:SSH_ASKPASS=$f;$env:SSH_ASKPASS_REQUIRE='force';ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no -o StrictHostKeyChecking=accept-new -p %d %s 'connect %s'"`,
		pw, info.Port, target, info.Node)
}

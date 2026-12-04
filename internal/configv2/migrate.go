package configv2

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/takomitkm/outboundall/internal/config"
	"github.com/takomitkm/outboundall/internal/platform"
)

// MigrationResult reports what the migration did.
type MigrationResult struct {
	Source      string // v1 config path
	Target      string // v2 config path
	Backup      string // v1 backup path (empty if source was not a v1 file)
	NodeName    string
	TailnetPort string // derived tailnet listen address ":<port>"
	SSHDPort    string // derived loopback sshd port
}

// MigrateV1ToV2 converts a v1 node config (relay topology) into a v2 config
// (tailnet/bridge topology).
//
// Rules (docs/01-V2-ARCHITECTURE.md §9):
//   - writes a NEW v2 config atomically with a backup of the source kept
//   - never copies relay keys, tunnel keys, or credentials into v2
//   - picks the tailnet port from the v1 ssh channel's remote port ONLY as a
//     non-conflicting suggestion; the operator must confirm, since relay
//     remote ports are meaningless once the relay is gone
//   - keeps sshd loopback port from the v1 ssh channel local port when valid
func MigrateV1ToV2(v1Path, v2Path, dataDir string, tailnetPort int, controlURL string, confirm func(r *MigrationResult) bool) (*MigrationResult, error) {
	if tailnetPort < 1 || tailnetPort > 65535 {
		return nil, fmt.Errorf("tailnet port out of range: %d", tailnetPort)
	}

	v1, err := config.Load(v1Path)
	if err != nil {
		return nil, fmt.Errorf("load v1 config: %w", err)
	}

	// Derive the sshd loopback port from the v1 ssh channel local port.
	sshdPort := ""
	for _, ch := range v1.Node.Channels {
		if ch.Name == "ssh" && ch.Enabled {
			if addr, ok := splitHostPort(ch.Local); ok && addr == "127.0.0.1" {
				sshdPort = addr + ":" + portOf(ch.Local)
			}
		}
	}
	if sshdPort == "" {
		sshdPort = "127.0.0.1:19022"
	}

	cfg := Defaults(dataDir)
	if controlURL == "" {
		return nil, fmt.Errorf("control_url is required for v2 migration (v1 relay topology has no equivalent)")
	}
	cfg.Node.Tailnet.ControlURL = controlURL
	cfg.Node.Name = v1.Node.Name
	if cfg.Node.Name == "" {
		cfg.Node.Name = "node"
	}
	cfg.Node.Tailnet.ListenAddr = fmt.Sprintf(":%d", tailnetPort)
	cfg.Node.SSHD.Listen = sshdPort

	res := &MigrationResult{
		Source:      v1Path,
		Target:      v2Path,
		NodeName:    cfg.Node.Name,
		TailnetPort: fmt.Sprintf(":%d", tailnetPort),
		SSHDPort:    sshdPort,
	}

	// Confirmation hook lets CLI/automation show the plan before writing.
	if confirm != nil && !confirm(res) {
		return res, ErrMigrationDeclined
	}

	// Atomic write of v2 config.
	if err := Save(v2Path, cfg); err != nil {
		return nil, fmt.Errorf("write v2 config: %w", err)
	}

	// Backup the v1 file (never destroy v1 state).
	if err := backupV1(v1Path); err != nil {
		return res, fmt.Errorf("backup v1 config (v2 written): %w", err)
	}
	res.Backup = v1Path + ".v1-backup"
	return res, nil
}

var ErrMigrationDeclined = fmt.Errorf("migration declined by confirmation callback")

// backupV1 copies the v1 config to <path>.v1-backup (0600, same dir).
func backupV1(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	backup := path + ".v1-backup"
	tmp, err := os.CreateTemp(filepath.Dir(path), ".v1-backup-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := platform.HardenFile(tmpName); err != nil {
		return err
	}
	return os.Rename(tmpName, backup)
}

// MigrationPlan renders a JSON-safe plan for the confirm callback / CLI.
type MigrationPlan struct {
	ConfigVersion int      `json:"config_version"`
	FromV1        bool     `json:"from_v1"`
	NodeName      string   `json:"node_name"`
	TailnetListen string   `json:"tailnet_listen"`
	SSHDListen    string   `json:"sshd_listen"`
	StateDir      string   `json:"state_dir"`
	Notes         []string `json:"notes"`
}

// PlanV1ToV2 builds the migration plan without writing anything.
func PlanV1ToV2(v1Path, dataDir string, tailnetPort int) (*MigrationPlan, error) {
	v1, err := config.Load(v1Path)
	if err != nil {
		return nil, fmt.Errorf("load v1 config: %w", err)
	}
	sshdPort := "127.0.0.1:19022"
	for _, ch := range v1.Node.Channels {
		if ch.Name == "ssh" && ch.Enabled {
			if addr, ok := splitHostPort(ch.Local); ok && addr == "127.0.0.1" {
				sshdPort = addr + ":" + portOf(ch.Local)
			}
		}
	}
	return &MigrationPlan{
		ConfigVersion: Version,
		FromV1:        true,
		NodeName:      v1.Node.Name,
		TailnetListen: fmt.Sprintf(":%d", tailnetPort),
		SSHDListen:    sshdPort,
		StateDir:      filepath.Join(dataDir, "v2", "tsnet-state"),
		Notes: []string{
			"no relay keys, tunnel keys, or credentials are copied into v2",
			"tailnet port must be confirmed by the operator (v1 remote ports are relay-scoped)",
			"v1 config is preserved as <path>.v1-backup",
		},
	}, nil
}

func splitHostPort(addr string) (host string, ok bool) {
	const prefix = "127.0.0.1:"
	if addr[:len(prefix)] == prefix {
		return "127.0.0.1", true
	}
	return "", false
}

func portOf(addr string) string {
	const prefix = "127.0.0.1:"
	if len(addr) > len(prefix) {
		return addr[len(prefix):]
	}
	return ""
}

// EncodePlan marshals a plan for display (no secrets involved).
func EncodePlan(p *MigrationPlan) string {
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return fmt.Sprintf("%v", p)
	}
	return string(b)
}

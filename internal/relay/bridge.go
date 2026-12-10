// bridge.go -- the password-authenticated jump path.
//
// A classmate pastes one command containing a password. That logs into the
// relay's `oabridge` account (a shell-less forced command) which then bridges
// the session to the selected node's loopback sshd using a relay-held key.
// The classmate never receives a key file; the node never accepts passwords.
package relay

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// BridgeNode is one node reachable through the password bridge.
type BridgeNode struct {
	Port int    `json:"port"`
	User string `json:"user"`
}

// BridgeMap is the world-readable node->port map consumed by the oabridge
// forced command. It contains no secrets (ports and Windows usernames only).
type BridgeMap struct {
	Nodes map[string]BridgeNode `json:"nodes"`
}

// BridgeConfig is the public-facing bridge entry stored in the relay registry.
type BridgeConfig struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	User     string `json:"user"`
	Password string `json:"password,omitempty"`
	KeyPath  string `json:"key_path,omitempty"`
	PubPath  string `json:"pub_path,omitempty"`
	MapPath  string `json:"map_path,omitempty"`
}

// BuildBridgeMap derives the reachable node map from the registry.
func BuildBridgeMap(r *Registry) BridgeMap {
	m := BridgeMap{Nodes: map[string]BridgeNode{}}
	for name, n := range r.Nodes {
		if n == nil || n.State != "active" || n.Ports.SSH <= 0 {
			continue
		}
		user := n.Hardware.User
		if user == "" {
			user = r.AdvertiseUser
		}
		m.Nodes[name] = BridgeNode{Port: n.Ports.SSH, User: user}
	}
	return m
}

// WriteBridgeMap writes the map atomically so the oabridge helper always sees
// a complete file.
func WriteBridgeMap(path string, r *Registry) error {
	raw, err := json.MarshalIndent(BuildBridgeMap(r), "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(name, 0o644); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// LoadBridgeMap reads the map (missing file -> empty map).
func LoadBridgeMap(path string) (*BridgeMap, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return &BridgeMap{Nodes: map[string]BridgeNode{}}, nil
		}
		return nil, err
	}
	var m BridgeMap
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("bridge map %s: %w", path, err)
	}
	if m.Nodes == nil {
		m.Nodes = map[string]BridgeNode{}
	}
	return &m, nil
}

// ParseBridgeCommand understands `connect <node>` (the only accepted request).
func ParseBridgeCommand(original string) (string, error) {
	fields := strings.Fields(strings.TrimSpace(original))
	if len(fields) != 2 || fields[0] != "connect" {
		return "", fmt.Errorf("expected: connect <node>")
	}
	name := fields[1]
	if name == "" || len(name) > 64 {
		return "", fmt.Errorf("bad node name")
	}
	for _, c := range name {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			continue
		}
		return "", fmt.Errorf("bad node name")
	}
	if strings.Contains(name, "..") {
		return "", fmt.Errorf("bad node name")
	}
	return name, nil
}

// BridgeTarget resolves the node the forced command must bridge to.
func (h *Helper) BridgeTarget(node string, mapPath string) (BridgeNode, error) {
	m, err := LoadBridgeMap(mapPath)
	if err != nil {
		return BridgeNode{}, err
	}
	t, ok := m.Nodes[node]
	if !ok || t.Port <= 0 {
		return BridgeNode{}, fmt.Errorf("node %q is not reachable through the bridge", node)
	}
	return t, nil
}

// BridgeInfo is what a node fetches (over its tunnel key) to print the
// classmate command: the public bridge entry and the bridge public key.
type BridgeInfo struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	User     string `json:"user"`
	Password string `json:"password"`
	Node     string `json:"node"`
	PubKey   string `json:"bridge_pubkey"`
}

// BridgeInfoFor returns the bridge data scoped to one node.
func (h *Helper) BridgeInfoFor(node string) (BridgeInfo, error) {
	r, err := h.Store.Load()
	if err != nil {
		return BridgeInfo{}, err
	}
	b := r.Bridge
	if b.Host == "" || b.Port == 0 || b.User == "" {
		return BridgeInfo{}, fmt.Errorf("bridge is not configured on this relay")
	}
	pub := ""
	if b.PubPath != "" {
		if raw, rerr := os.ReadFile(b.PubPath); rerr == nil {
			pub = strings.TrimSpace(string(raw))
		}
	}
	if pub == "" {
		return BridgeInfo{}, fmt.Errorf("bridge public key is missing")
	}
	return BridgeInfo{
		Host: b.Host, Port: b.Port, User: b.User, Password: b.Password,
		Node: node, PubKey: pub,
	}, nil
}

// BridgePubKeyLine is the node-side authorization line for the relay bridge
// key: interactive shells allowed (PTY needs no options), but no agent/X11.
func BridgePubKeyLine(pub string) string {
	return "no-agent-forwarding,no-X11-forwarding " + strings.TrimSpace(pub) + " OutboundAll-bridge"
}

// SortedBridgeNodes is used for stable diagnostics.
func SortedBridgeNodes(m *BridgeMap) []string {
	out := make([]string, 0, len(m.Nodes))
	for k := range m.Nodes {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

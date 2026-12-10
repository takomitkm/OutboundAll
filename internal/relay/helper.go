// helper.go -- the forced-command entry a Relay SSH session runs (one process per
// connection). Two trust domains:
//
//	tunnel keys    command="<helper> tunnel --port <sshPort>"   (AK line written at enroll)
//	credentials    command="<helper> enroll --credential <id>"  (AK line written at issue)
//
// The port / credential id are baked into the caller's OWN authorized_keys line, so a
// client cannot claim another node's identity (docs/SECURITY_MODEL.md §1).
// SSH_ORIGINAL_COMMAND carries the actual request; anything else is denied.
package relay

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/takomitkm/outboundall/internal/crypto"
)

var (
	ErrUnknownCaller   = errors.New("relay: no node matches this port")
	ErrDenied          = errors.New("relay: denied")
	ErrBadOriginal     = errors.New("relay: SSH_ORIGINAL_COMMAND not understood")
	ErrPayloadTooLarge = errors.New("relay: payload too large")
)

// Helper carries the injected dependencies so the whole dispatch is unit-testable.
type Helper struct {
	Store      *Store
	AKPath     string
	AuditPath  string // JSONL lifecycle trail (empty disables audit, e.g. unit tests)
	OpenSSHZip string // whitelisted file served by `get openssh`
	Now        func() time.Time
	HelperPath string // the binary path baked into authorized_keys (falls back to os.Args[0])
	// AppProbe maps an app port to a probe answer ("ok"/"down") -- injected so tests
	// never need a live service. Production wires TcpProbe(127.0.0.1:port).
	AppProbe func(appPort int) bool
}

var registerSanitize = regexp.MustCompile(`[^\w .:@\-]`)

// TunnelCommand handles a node-key connection bound to ssh `port`.
func (h *Helper) TunnelCommand(port int, original string) (string, int) {
	original = strings.TrimSpace(original)
	switch {
	case original == "check":
		return h.check(port)
	case strings.HasPrefix(original, "register "):
		return h.register(port, strings.TrimPrefix(original, "register "))
	case original == ControllerKeysCommand:
		// Node tunnel keys are bound to a forced command that cannot request a
		// shell; exposing the read-only authoritative key set is safe here and
		// avoids turning every Node into a B-device registry.
		return h.controllerKeys()
	case original == "get openssh":
		return h.serveFile(h.OpenSSHZip)
	case original == "bridge-info":
		return h.bridgeInfo(port)
	default:
		return "DENY: unknown request\n", 1
	}
}

// ServiceCommand handles a controller connection authenticated with a normal
// SSH user key. It is deliberately a READ-ONLY discovery surface: no node
// registration, no credential issuance, no remote command execution.
func (h *Helper) ServiceCommand(original string) (string, int) {
	original = strings.TrimSpace(original)
	switch {
	case original == ControllerKeysCommand:
		return h.controllerKeys()
	case original == NodeListCommand:
		return h.nodeList()
	default:
		return "DENY: unknown service request\n", 1
	}
}

func (h *Helper) controllerKeys() (string, int) {
	r, err := h.Store.Load()
	if err != nil {
		return "DENY: registry unavailable\n", 1
	}
	seen := map[string]bool{}
	keys := make([]ControllerKey, 0, len(r.ControllerKeys))
	for _, k := range r.ControllerKeys {
		if k == nil || k.Source == "admin-removed" || seen[k.Fingerprint] {
			continue
		}
		seen[k.Fingerprint] = true
		keys = append(keys, *k)
	}
	if len(keys) == 0 {
		raw, _ := os.ReadFile(h.AKPath)
		keys = append(keys, ControllerPublicKeys(string(raw))...)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].Fingerprint < keys[j].Fingerprint })
	resp := struct {
		OK    bool            `json:"ok"`
		Keys  []ControllerKey `json:"keys"`
		Next  string          `json:"next_sync"`
		Notes string          `json:"notes,omitempty"`
	}{true, keys, "60s", "authoritative controller keys from relay SSH user keys"}
	b, _ := json.Marshal(resp)
	return string(b) + "\n", 0
}

func (h *Helper) nodeList() (string, int) {
	r, err := h.Store.Load()
	if err != nil {
		return "DENY: registry unavailable\n", 1
	}
	names := make([]string, 0, len(r.Nodes))
	for name := range r.Nodes {
		names = append(names, name)
	}
	sort.Strings(names)
	type nodeView struct {
		Name       string `json:"name"`
		State      string `json:"state"`
		RelayAddr  string `json:"relay_addr"`
		RelayPort  int    `json:"relay_port"`
		RelayUser  string `json:"relay_user"`
		RemotePort int    `json:"remote_port"`
		NodeUser   string `json:"node_user,omitempty"`
	}
	nodes := make([]nodeView, 0, len(names))
	for _, name := range names {
		n := r.Nodes[name]
		if n == nil || n.State != "active" {
			continue
		}
		u := n.Hardware.User
		if u == "" {
			u = r.AdvertiseUser
		}
		nodes = append(nodes, nodeView{
			Name: name, State: n.State,
			RelayAddr: advertiseAddress(r), RelayPort: advertisePortOf(r),
			RelayUser: r.AdvertiseUser, RemotePort: n.Ports.SSH, NodeUser: u,
		})
	}
	resp := struct {
		OK    bool       `json:"ok"`
		Nodes []nodeView `json:"nodes"`
	}{true, nodes}
	b, _ := json.Marshal(resp)
	return string(b) + "\n", 0
}

func advertiseAddress(r *Registry) string {
	if r == nil || r.Advertise == "" {
		return "10.101.54.192"
	}
	a := r.Advertise
	if i := strings.LastIndex(a, ":"); i >= 0 {
		numeric := true
		for _, c := range a[i+1:] {
			if c < '0' || c > '9' {
				numeric = false
				break
			}
		}
		if numeric {
			a = a[:i]
		}
	}
	return a
}

func advertisePortOf(r *Registry) int {
	if r == nil || r.Advertise == "" {
		return 18322
	}
	a := r.Advertise
	if i := strings.LastIndex(a, ":"); i >= 0 {
		p := 0
		for _, c := range a[i+1:] {
			if c < '0' || c > '9' {
				return 18322
			}
			p = p*10 + int(c-'0')
		}
		if p > 0 {
			return p
		}
	}
	return 18322
}

// CreateInvitation stores a high-entropy one-time token as SHA-256 and returns
// the plaintext only once, for the administrator to hand to a new Node.
func (s *Store) CreateInvitation(ttl time.Duration, maxUses int, nodePrefix string) (string, string, error) {
	token, err := newInviteToken()
	if err != nil {
		return "", "", err
	}
	if maxUses <= 0 {
		maxUses = 1
	}
	id := "invite-" + randHex(8)
	now := time.Now().UTC()
	err = s.WithLock(func(r *Registry) error {
		r.Invitations[id] = &Invitation{
			ID: id, TokenHash: hashToken(token), CreatedAt: now.Format(time.RFC3339),
			ExpiresAt: now.Add(ttl).Format(time.RFC3339), MaxUses: maxUses, NodePrefix: nodePrefix,
		}
		return nil
	})
	if err != nil {
		return "", "", err
	}
	return id, token, nil
}

// ServiceKeyLine renders the restricted authorized_keys line for a dedicated
// OutboundAll service identity. It lives under the SAME relay account (no root
// required to create it) but is locked to the read-only helper: no shell, no
// port forwarding, no pty, no agent forwarding, no X11, no user-rc.
func ServiceKeyLine(helperPath string, pub crypto.AuthorizedKey) string {
	return fmt.Sprintf("restrict,command=%s,no-port-forwarding,no-pty,no-user-rc,no-agent-forwarding,no-X11-forwarding %s OutboundAll-service",
		AKOptionValue(ShellQuote(helperPath)+" relay-helper service"),
		pub.Type+" "+b64Body(pub))
}

// ClassmateKeyLine renders the jump-only identity a classmate uses. It can
// open TCP forwards (ProxyJump) to the relay loopback node ports, but the
// forced command denies any shell: `restrict` alone does NOT stop command
// execution (real-E2E finding), so command= is mandatory here.
func ClassmateKeyLine(helperPath string, permitPorts []int, pub crypto.AuthorizedKey) string {
	opts := "restrict,port-forwarding,command=" + AKOptionValue(ShellQuote(helperPath)+" relay-helper deny") + ",no-pty,no-user-rc,no-agent-forwarding,no-X11-forwarding"
	for _, p := range permitPorts {
		opts += fmt.Sprintf(",permitopen=\"127.0.0.1:%d\"", p)
	}
	return opts + " " + pub.Type + " " + b64Body(pub) + " OutboundAll-classmate"
}

func InviteKeyLine(helperPath, inviteID string, pub crypto.AuthorizedKey) string {
	return fmt.Sprintf("restrict,command=%s,no-port-forwarding,no-pty,no-user-rc %s OutboundAll-invite-%s",
		AKOptionValue(ShellQuote(helperPath)+" relay-helper --invite "+inviteID+" redeem"),
		pub.Type+" "+b64Body(pub), inviteID)
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func newInviteToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// ControllerPublicKeys derives the authorized controller set from the relay's
// authorized_keys. Only plain, unrestricted ssh-ed25519 key lines with a
// non-OutboundAll comment qualify. Restricted/forced-command keys, node tunnel
// keys and credential keys are excluded by construction.
func ControllerPublicKeys(akContent string) []ControllerKey {
	seen := map[string]ControllerKey{}
	for _, line := range strings.Split(akContent, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.Contains(line, ",") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || strings.HasPrefix(fields[0], "command=") || strings.HasPrefix(fields[0], "restrict") {
			continue
		}
		if strings.ContainsAny(fields[0], "\"'") {
			continue
		}
		pub, err := crypto.ParsePublicKeyLine(line)
		if err != nil {
			continue
		}
		comment := strings.TrimSpace(pub.Comment)
		if strings.HasPrefix(comment, "OutboundAll-node-") || strings.HasPrefix(comment, "OutboundAll-credential-") {
			continue
		}
		if strings.Contains(line, "permitlisten=") || strings.Contains(line, "no-port-forwarding") {
			continue
		}
		fp := pub.Fingerprint()
		if _, exists := seen[fp]; exists {
			continue
		}
		seen[fp] = ControllerKey{Fingerprint: fp, PublicLine: pub.Type + " " + base64.StdEncoding.EncodeToString(pub.Blob), Comment: comment, Source: "authorized_keys"}
	}
	out := make([]ControllerKey, 0, len(seen))
	for _, k := range seen {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Fingerprint < out[j].Fingerprint })
	return out
}

// ServiceKeyAuthorized reports whether an SSH public key line belongs to the
// controller-authorized set (the caller's key was accepted by relay sshd).
func ServiceKeyAuthorized(akContent, publicLine string) bool {
	pub, err := crypto.ParsePublicKeyLine(strings.TrimSpace(publicLine))
	if err != nil {
		return false
	}
	fp := pub.Fingerprint()
	for _, k := range ControllerPublicKeys(akContent) {
		if k.Fingerprint == fp {
			return true
		}
	}
	return false
}

// EnrollCommand handles a credential connection: `enroll <pubkey-line>`.
func (h *Helper) EnrollCommand(credID, original string) (string, int) {
	original = strings.TrimSpace(original)
	if !strings.HasPrefix(original, "enroll ") {
		return "DENY: enroll expects a public key\n", 1
	}
	pubText := strings.TrimSpace(strings.TrimPrefix(original, "enroll "))
	if len(pubText) > 2000 {
		return "DENY: payload too large\n", 1
	}
	pub, err := crypto.ParsePublicKeyLine(pubText)
	if err != nil {
		return fmt.Sprintf("DENY: %v\n", err), 1
	}
	fp := pub.Fingerprint()
	usedAt := h.Now().UTC().Format(time.RFC3339)
	helperPath := h.HelperPath
	if helperPath == "" && len(os.Args) > 0 {
		helperPath = os.Args[0]
	}
	var out string
	nodeName := ""
	err = h.Store.WithLock(func(r *Registry) error {
		cred, ok := r.Credentials[credID]
		if !ok {
			return fmt.Errorf("%w: unknown credential", ErrCredentialBad)
		}
		if cred.UsedAt != "" {
			return fmt.Errorf("%w: %s", ErrCredentialUsed, credID)
		}
		exp, perr := time.Parse(time.RFC3339, cred.ExpiresAt)
		if perr != nil || h.Now().UTC().After(exp) {
			return fmt.Errorf("%w: %s", ErrCredentialExpiry, cred.ExpiresAt)
		}
		node, ok := r.Nodes[cred.Node]
		if !ok {
			return fmt.Errorf("%w: %s (dangling credential)", ErrNodeMissing, cred.Node)
		}
		nodeName = cred.Node
		// P1 (2026-11-15 security fix): a revoked node must NOT be resurrected by
		// a still-unused enrollment credential. The old flow checked only the
		// credential itself and then wrote node.State = "active", which bypassed
		// `relay revoke` entirely. Both guards are required:
		//   (a) terminal revoked state; and
		//   (b) the credential must be the node's CURRENT one (a superseded
		//       credential from an earlier issue must never re-activate it).
		if node.State == "revoked" {
			return fmt.Errorf("%w: %s is revoked", ErrCredentialBad, cred.Node)
		}
		if node.CredentialID != "" && node.CredentialID != credID {
			return fmt.Errorf("%w: credential %s is not current for node %s", ErrCredentialBad, credID, cred.Node)
		}
		// bind the submitted public key to THIS credential's node only
		node.TunnelKeyFP = fp
		node.State = "active"
		cred.UsedAt = usedAt
		cred.PubKeyFP = fp

		raw, rerr := os.ReadFile(h.AKPath)
		if rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return rerr
		}
		entries := Parse(string(raw))
		line := NodeLine(helperPath, node.Ports, pub, cred.Node)
		entries, _ = UpsertNode(entries, cred.Node, line)
		entries, _ = RemoveCredential(entries, credID) // one-shot: credential retires here
		if werr := WriteWithBackup(h.AKPath, Render(entries)); werr != nil {
			return werr
		}
		if r.NodeForwardAK != "" {
			fwd := NodeForwardLine(helperPath, node.Ports, pub, cred.Node)
			if ferr := UpsertForwardNode(r.NodeForwardAK, cred.Node, fwd); ferr != nil {
				return ferr
			}
		}
		out = fmt.Sprintf("ENROLL-OK node=%s ports=%d,%d\n", cred.Node, node.Ports.App, node.Ports.SSH)
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrCredentialUsed) || errors.Is(err, ErrCredentialExpiry) || errors.Is(err, ErrCredentialBad) {
			return fmt.Sprintf("DENY: %v\n", err), 1
		}
		return fmt.Sprintf("ENROLL-FAILED: %v\n", err), 1
	}
	if h.AuditPath != "" {
		if aerr := AppendAudit(h.AuditPath, AuditEvent{
			At:     usedAt,
			Event:  "node.enroll",
			Node:   nodeName,
			Detail: "credential=" + credID,
		}); aerr != nil {
			// The registry/AK transaction already committed and the credential is
			// spent. Returning failure here would make the client retry a used
			// credential and never learn its ports -- keep the successful result
			// and surface the audit loss as a warning line instead.
			out += fmt.Sprintf("WARN: audit append failed: %v\n", aerr)
		}
	}
	return out, 0
}

// helperPathFromArgs recovers the helper binary path from the process argv
// (the forced command runs `<path> enroll --credential <id>`).
func (h *Helper) helperPathFromArgs() string {
	if len(os.Args) > 0 {
		return os.Args[0]
	}
	return "OutboundAll"
}

type credentialIssueDoc struct {
	Version      int    `json:"credential_version"`
	PrivateKey   string `json:"private_key_openssh"`
	PortsSSH     int    `json:"ports_ssh"`
	PortsApp     int    `json:"ports_app"`
	RelayAddress string `json:"relay_address,omitempty"`
	RelayPort    int    `json:"relay_port,omitempty"`
	RelayUser    string `json:"relay_user,omitempty"`
	ExpiresAt    string `json:"expires_at"`
}

func issueCredentialForKey(kp crypto.KeyPair, relayAddr, relayUser string, relayPort int, ports relayPorts, exp time.Time) string {
	doc := credentialIssueDoc{
		Version: 1, PrivateKey: string(kp.Private),
		PortsSSH: ports.SSH, PortsApp: ports.App,
		RelayAddress: relayAddr, RelayPort: relayPort, RelayUser: relayUser,
		ExpiresAt: exp.UTC().Format(time.RFC3339),
	}
	raw, _ := json.Marshal(doc)
	return base64.StdEncoding.EncodeToString(raw)
}

type relayPorts struct {
	SSH int
	App int
}

func relayPortFromAdvertise(r *Registry) int {
	return advertisePortOf(r)
}

// RedeemInvite consumes a short-lived invitation and issues an enrollment
// credential for one submitted node public key. It is exposed only through a
// forced-command key carrying the INVITE ID in its comment; the token itself
// travels in SSH_ORIGINAL_COMMAND and is never persisted in plaintext.
func (h *Helper) RedeemInvite(inviteID, original string) (string, int) {
	original = strings.TrimSpace(original)
	if !strings.HasPrefix(original, "redeem ") {
		return "DENY: redeem expects a token\n", 1
	}
	parts := strings.Fields(original)
	if len(parts) < 2 || len(parts) > 3 {
		return "DENY: redeem expects <token> [node-name]\n", 1
	}
	token := parts[1]
	requested := ""
	if len(parts) == 3 {
		requested = sanitizeNodeName(parts[2])
		if requested == "" {
			return "DENY: bad node name\n", 1
		}
	}
	kp, err := crypto.Generate("OutboundAll-credential")
	if err != nil {
		return "DENY: keygen failed\n", 1
	}
	credID := "cred-" + randHex(6)
	now := h.Now().UTC()
	exp := now.Add(15 * time.Minute)
	tokenHash := hashToken(token)
	credB64 := ""
	var nodeName string
	err = h.Store.WithLock(func(r *Registry) error {
		inv := r.Invitations[inviteID]
		if inv == nil || inv.Revoked || inv.TokenHash != tokenHash {
			return fmt.Errorf("%w: unknown invitation", ErrInviteBad)
		}
		expAt, perr := time.Parse(time.RFC3339, inv.ExpiresAt)
		if perr != nil || now.After(expAt) {
			return fmt.Errorf("%w: expired", ErrInviteBad)
		}
		if inv.MaxUses <= 0 || inv.Uses >= inv.MaxUses {
			return fmt.Errorf("%w: already spent", ErrInviteBad)
		}
		nodeName = requested
		if nodeName == "" {
			nodeName = sanitizeNodeName(inv.NodePrefix + "-" + randHex(4))
		}
		if nodeName == "" {
			nodeName = "node-" + randHex(6)
		}
		if _, exists := r.Nodes[nodeName]; exists && r.Nodes[nodeName].State != "revoked" {
			return fmt.Errorf("%w: node already exists", ErrInviteBad)
		}
		ports, aerr := AllocatePair(r, UsedPorts(r), nil)
		if aerr != nil {
			return aerr
		}
		n := r.Nodes[nodeName]
		if n == nil {
			n = &NodeRecord{Ports: ports, RegisteredAt: now.Format(time.RFC3339)}
			r.Nodes[nodeName] = n
		} else {
			n.Ports = ports
			n.RegisteredAt = now.Format(time.RFC3339)
		}
		n.State = "pending"
		n.CredentialID = credID
		r.Credentials[credID] = &Credential{
			Node: nodeName, PubKeyFP: kp.Public.Fingerprint(),
			ExpiresAt: exp.Format(time.RFC3339), CreatedAt: now.Format(time.RFC3339),
		}
		inv.Uses++

		raw, rerr := os.ReadFile(h.AKPath)
		if rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return rerr
		}
		entries := Parse(string(raw))
		entries = append(entries, Entry{Raw: CredentialLine(h.helperPathFromArgs(), credID, kp.Public), Kind: "credential", Name: credID})
		if werr := WriteWithBackup(h.AKPath, Render(entries)); werr != nil {
			return werr
		}
		credB64 = issueCredentialForKey(kp, advertiseAddress(r), r.AdvertiseUser, relayPortFromAdvertise(r),
			relayPorts{SSH: n.Ports.SSH, App: n.Ports.App}, exp)
		return nil
	})
	if err != nil {
		return fmt.Sprintf("DENY: %v\n", err), 1
	}
	if h.AuditPath != "" {
		_ = AppendAudit(h.AuditPath, AuditEvent{
			At: now.Format(time.RFC3339), Event: "invite.redeem", Node: nodeName,
			Detail: "invite=" + inviteID + " credential=" + credID,
		})
	}
	return "CREDENTIAL-B64=" + credB64 + "\n", 0
}

var nodeNameRe = regexp.MustCompile(`[^a-zA-Z0-9-]`)

func randHex(n int) string {
	const hex = "0123456789abcdef"
	b := make([]byte, n)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = hex[int(b[i])%16]
	}
	return string(b)
}

func sanitizeNodeName(s string) string {
	s = strings.TrimSpace(strings.ToLower(nodeNameRe.ReplaceAllString(strings.TrimSpace(strings.ToLower(s)), "-")))
	for strings.Contains(s, "--") {
		s = strings.ReplaceAll(s, "--", "-")
	}
	s = strings.Trim(s, "-")
	if len(s) > 48 {
		s = s[:48]
	}
	return s
}

// bridgeInfo lets a node fetch the public bridge entry (host/port/user/
// password/bridge pubkey) over its own tunnel key, so `node up` can print the
// classmate command without any local secret.
func (h *Helper) bridgeInfo(port int) (string, int) {
	var node string
	err := h.Store.WithLock(func(r *Registry) error {
		n := nodeOf(r, port)
		if n == nil {
			return ErrUnknownCaller
		}
		for name, x := range r.Nodes {
			if x == n {
				node = name
				break
			}
		}
		return nil
	})
	if err != nil {
		return "DENY: unknown caller\n", 1
	}
	info, err := h.BridgeInfoFor(node)
	if err != nil {
		return "DENY: " + err.Error() + "\n", 1
	}
	raw, _ := json.Marshal(info)
	return string(raw) + "\n", 0
}

func (h *Helper) check(port int) (string, int) {
	var resp string
	err := h.Store.WithLock(func(r *Registry) error {
		for name, n := range r.Nodes {
			if n.Ports.SSH == port && n.State != "revoked" {
				n.LastCheck = h.Now().UTC().Format(time.RFC3339)
				appUp := false
				if h.AppProbe != nil && n.Ports.App > 0 {
					appUp = h.AppProbe(n.Ports.App)
				}
				b, _ := json.Marshal(struct {
					OK         bool   `json:"ok"`
					Node       string `json:"node"`
					SSH        int    `json:"ssh"`
					App        int    `json:"app"`
					AppService bool   `json:"app_service"`
				}{true, name, n.Ports.SSH, n.Ports.App, appUp})
				resp = string(b)
				return nil
			}
		}
		return ErrUnknownCaller
	})
	if err != nil {
		return fmt.Sprintf(`{"ok":false,"reason":"unknown-caller","port":%d}`+"\n", port), 1
	}
	return resp + "\n", 0
}

func nodeOf(r *Registry, port int) *NodeRecord {
	for _, n := range r.Nodes {
		if n.Ports.SSH == port && n.State != "revoked" {
			return n
		}
	}
	return nil
}

func (h *Helper) register(port int, payload string) (string, int) {
	payload = strings.TrimSpace(payload)
	if !strings.HasPrefix(payload, "{") || !strings.HasSuffix(payload, "}") {
		return `{"ok":false,"reason":"bad-payload"}` + "\n", 1
	}
	if len(payload) > 2000 {
		return `{"ok":false,"reason":"payload-too-large"}` + "\n", 1
	}
	// the legacy wire form carries macs as ONE string; keep that shape
	var facts struct {
		UUID string `json:"uuid"`
		MACs string `json:"macs"`
		User string `json:"user"`
	}
	if err := json.Unmarshal([]byte(payload), &facts); err != nil {
		return `{"ok":false,"reason":"bad-json"}` + "\n", 1
	}
	var out string
	err := h.Store.WithLock(func(r *Registry) error {
		node := nodeOf(r, port)
		if node == nil {
			return ErrUnknownCaller
		}
		node.Hardware = Hardware{
			UUID:     sanitizeField(facts.UUID),
			MACs:     []string{sanitizeField(facts.MACs)},
			User:     sanitizeField(facts.User),
			Hostname: node.Hardware.Hostname,
		}
		node.LastCheck = h.Now().UTC().Format(time.RFC3339)
		out = `{"ok":true}`
		return nil
	})
	if err != nil {
		return fmt.Sprintf(`{"ok":false,"reason":"%v"}`+"\n", err), 1
	}
	return out + "\n", 0
}

func sanitizeField(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 200 {
		s = s[:200]
	}
	return registerSanitize.ReplaceAllString(s, "")
}

func (h *Helper) serveFile(path string) (string, int) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "DENY: file not staged\n", 1
	}
	os.Stdout.Write(raw) // binary passthrough: the caller redirects raw bytes
	return "", 0
}

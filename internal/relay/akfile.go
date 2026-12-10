// akfile.go -- structured authorized_keys maintenance.
//
// Contract (docs/SECURITY_MODEL.md §3):
//   - parse into entries (OutboundAll-managed lines are recognised, everything else is
//     preserved byte-for-byte)
//   - mutate ONLY the target node's line
//   - atomic write (tmp+rename) with a timestamped backup, all under the caller's lock
//   - never wipe the file on a parse failure: abort instead
package relay

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/takomitkm/outboundall/internal/crypto"
)

// OutboundAll-node-<name> / OutboundAll-credential-<id> markers live at end of comment.
const ControllerMarker = "OutboundAll-controller"

var (
	nodeMarkerRe       = regexp.MustCompile(`OutboundAll-node-([a-z0-9-]+)$`)
	credentialMarkerRe = regexp.MustCompile(`OutboundAll-credential-([a-z0-9-]+)$`)
	controllerMarkerRe = regexp.MustCompile(`OutboundAll-controller$`)
)

// Entry is one authorized_keys line.
type Entry struct {
	Raw   string
	Kind  string // "node" | "credential" | "controller" | "other"
	Name  string // node name or credential id (OutboundAll lines only)
	Ports []int  // permitlisten ports (node lines)
	KeyFP string // SHA256 fingerprint of the key body (OutboundAll lines)
}

// parseAKLine parses an authorized_keys line that MAY carry an options prefix
// ("restrict,command=\"...\" ssh-ed25519 AAAA... comment"): the key type is located
// by scanning fields, and the base64 body is validated down to its embedded type.
func parseAKLine(line string) (crypto.AuthorizedKey, bool) {
	fields := strings.Fields(line)
	idx := -1
	for i, f := range fields {
		if f == "ssh-ed25519" {
			idx = i
			break
		}
	}
	if idx < 0 || idx+1 >= len(fields) {
		return crypto.AuthorizedKey{}, false
	}
	blob, err := base64.StdEncoding.DecodeString(fields[idx+1])
	if err != nil {
		return crypto.AuthorizedKey{}, false
	}
	// wire blob opens with: uint32(11) || "ssh-ed25519"
	if len(blob) < 15 || !strings.HasPrefix(string(blob), "\x00\x00\x00\x0bssh-ed25519") {
		return crypto.AuthorizedKey{}, false
	}
	return crypto.AuthorizedKey{
		Type:    "ssh-ed25519",
		Blob:    blob,
		Comment: strings.Join(fields[idx+2:], " "),
	}, true
}

// Parse splits authorized_keys content into entries. Comment-only and empty lines
// are preserved as "other" entries so rendering is lossless for foreign content.
func Parse(content string) []Entry {
	var out []Entry
	for _, line := range strings.Split(content, "\n") {
		e := Entry{Raw: strings.TrimRight(line, "\r"), Kind: "other"}
		trimmed := strings.TrimSpace(e.Raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			out = append(out, e)
			continue
		}
		kp, ok := parseAKLine(trimmed)
		if !ok {
			out = append(out, e)
			continue
		}
		e.KeyFP = kp.Fingerprint()
		if m := nodeMarkerRe.FindStringSubmatch(kp.Comment); m != nil {
			e.Kind, e.Name = "node", m[1]
			e.Ports = permitListens(trimmed)
		} else if m := credentialMarkerRe.FindStringSubmatch(kp.Comment); m != nil {
			e.Kind, e.Name = "credential", m[1]
		} else if controllerMarkerRe.MatchString(kp.Comment) {
			e.Kind, e.Name = "controller", e.KeyFP
		}
		out = append(out, e)
	}
	return out
}

// PermitListens extracts the numeric ports from permitlisten="127.0.0.1:P" options
// (exported for the legacy migration path).
func PermitListens(line string) []int { return permitListens(line) }

func permitListens(line string) []int {
	var out []int
	for _, m := range regexp.MustCompile(`permitlisten="127\.0\.0\.1:(\d+)"`).FindAllStringSubmatch(line, -1) {
		var p int
		for _, r := range m[1] {
			p = p*10 + int(r-'0')
		}
		out = append(out, p)
	}
	return out
}

// Render serialises entries back to authorized_keys content (LF endings).
func Render(entries []Entry) string {
	var b strings.Builder
	for _, e := range entries {
		b.WriteString(e.Raw)
		b.WriteString("\n")
	}
	return b.String()
}

// ShellQuote returns s as one POSIX shell word (single quotes; an embedded
// single quote becomes '\”). Forced commands are executed by the user's login
// shell, so an unquoted helper path containing spaces/shell metacharacters would
// be split or interpreted -- evidence: review finding P2 (2026-11-15).
// Windows cmd.exe does not understand single quotes; helper paths on Windows
// relays must therefore avoid spaces (documented in RELAY_MANUAL).
func ShellQuote(s string) string {
	if s == "" {
		return "''"
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// AKOptionValue quotes s as an authorized_keys option value. Inside command="..."
// OpenSSH only recognises \" and \\ as escapes; CR/LF/NUL would break the line
// and are rejected by returning an empty, safe placeholder.
func AKOptionValue(s string) string {
	if strings.ContainsAny(s, "\r\n\x00") {
		return "false"
	}
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	return `"` + r.Replace(s) + `"`
}

// NodeLine renders the canonical restricted line for a node.
// The 127.0.0.1 literal is a security boundary (PITFALLS B1): never localise it.
func NodeLine(helperPath string, ports Ports, pub crypto.AuthorizedKey, name string) string {
	opts := fmt.Sprintf(
		"restrict,command=%s,port-forwarding,permitlisten=\"127.0.0.1:%d\",permitlisten=\"127.0.0.1:%d\",permitopen=\"127.0.0.1:1\"",
		AKOptionValue(helperCommand(helperPath, ports.SSH)), ports.SSH, ports.App)
	return opts + " " + pub.Line()[:strings.LastIndex(pub.Line(), " ")+1] + "OutboundAll-node-" + name
}

// NodeForwardLine is the forwarding-only variant written to a dedicated
// node-forward authorized_keys file: same tunnel/check helper, but the helper
// is executed through sudo as the real relay account (the forwarding account
// itself has no registry access).
func NodeForwardLine(helperPath string, ports Ports, pub crypto.AuthorizedKey, name string) string {
	cmd := "sudo -u user " + ShellQuote(helperPath) + " relay-helper --port " + fmt.Sprint(ports.SSH) + " tunnel"
	opts := fmt.Sprintf(
		"restrict,command=%s,port-forwarding,permitlisten=\"127.0.0.1:%d\",permitlisten=\"127.0.0.1:%d\",permitopen=\"127.0.0.1:1\"",
		AKOptionValue(cmd), ports.SSH, ports.App)
	return opts + " " + pub.Type + " " + b64Body(pub) + " OutboundAll-node-" + name
}

// ConvertNodeLine rebuilds an existing OutboundAll-node-* line for the
// forwarding-only AK file (sudo helper + permitlisten), preserving key/ports.
func ConvertNodeLine(raw, name string) (string, bool) {
	pub, ok := parseAKLine(strings.TrimSpace(raw))
	if !ok {
		return "", false
	}
	ports := permitListens(raw)
	p := Ports{}
	if len(ports) >= 2 {
		p.SSH, p.App = ports[0], ports[1]
	} else if len(ports) == 1 {
		p.SSH = ports[0]
	}
	if p.SSH == 0 {
		return "", false
	}
	return NodeForwardLine("/usr/local/bin/outboundall", p, pub, name), true
}

// PublicKeyLine is a parsed public key body (type + base64 body + comment).
type PublicKeyLine struct {
	Type    string
	Body    string
	Comment string
}

// LineFromParts renders an authorized_keys key part from pre-parsed fields.
func LineFromParts(p PublicKeyLine) string {
	if p.Comment == "" {
		return p.Type + " " + p.Body
	}
	return p.Type + " " + p.Body + " " + p.Comment
}

// NodeLineRaw is NodeLine for keys that arrive pre-parsed (migration path).
func NodeLineRaw(helperPath string, ports Ports, pub PublicKeyLine, name string) string {
	opts := fmt.Sprintf(
		"restrict,command=%s,port-forwarding,permitlisten=\"127.0.0.1:%d\",permitlisten=\"127.0.0.1:%d\",permitopen=\"127.0.0.1:1\"",
		AKOptionValue(helperCommand(helperPath, ports.SSH)), ports.SSH, ports.App)
	return opts + " " + LineFromParts(pub) + " OutboundAll-node-" + name
}

// CredentialLine renders the enrollment-credential restricted line (no forwarding at all).
func CredentialLine(helperPath string, credID string, pub crypto.AuthorizedKey) string {
	return fmt.Sprintf("restrict,command=%s,no-port-forwarding,no-pty,no-user-rc %s",
		AKOptionValue(helperCommandEnroll(helperPath, credID)), pub.Type+" "+b64Body(pub)+" OutboundAll-credential-"+credID)
}

func helperCommand(helperPath string, port int) string {
	return ShellQuote(helperPath) + " relay-helper --port " + fmt.Sprint(port) + " tunnel"
}

func helperCommandEnroll(helperPath, credID string) string {
	return ShellQuote(helperPath) + " relay-helper --credential " + credID + " enroll"
}

func b64Body(pub crypto.AuthorizedKey) string {
	parts := strings.Fields(pub.Line())
	if len(parts) >= 2 {
		return parts[1]
	}
	return ""
}

// UpsertNode replaces (or appends) the OutboundAll-node-<name> line, preserving all others.
func UpsertNode(entries []Entry, name, newLine string) ([]Entry, bool) {
	out := make([]Entry, 0, len(entries)+1)
	replaced := false
	for _, e := range entries {
		if e.Kind == "node" && e.Name == name {
			out = append(out, Entry{Raw: newLine, Kind: "node", Name: name})
			replaced = true
			continue
		}
		out = append(out, e)
	}
	if !replaced {
		out = append(out, Entry{Raw: newLine, Kind: "node", Name: name})
	}
	return out, replaced
}

// RemoveNode deletes the OutboundAll-node-<name> line; reports whether it existed.
func RemoveNode(entries []Entry, name string) ([]Entry, bool) {
	out := make([]Entry, 0, len(entries))
	removed := false
	for _, e := range entries {
		if e.Kind == "node" && e.Name == name {
			removed = true
			continue
		}
		out = append(out, e)
	}
	return out, removed
}

// ControllerLine renders one node-side controller authorization line.
func ControllerLine(pub crypto.AuthorizedKey) string {
	return "no-agent-forwarding,no-X11-forwarding,no-pty " + pub.Type + " " + b64Body(pub) + " " + ControllerMarker
}

// UpsertController replaces all controller-marked lines with the authoritative set.
func UpsertController(entries []Entry, lines []string) []Entry {
	out := make([]Entry, 0, len(entries)+len(lines))
	for _, e := range entries {
		if e.Kind == "controller" {
			continue
		}
		out = append(out, e)
	}
	for _, line := range lines {
		pub, ok := parseAKLine(line)
		if !ok {
			continue
		}
		out = append(out, Entry{Raw: line, Kind: "controller", Name: pub.Fingerprint(), KeyFP: pub.Fingerprint()})
	}
	return out
}

// RemoveCredential deletes a OutboundAll-credential-<id> line.
func RemoveCredential(entries []Entry, credID string) ([]Entry, bool) {
	out := make([]Entry, 0, len(entries))
	removed := false
	for _, e := range entries {
		if e.Kind == "credential" && e.Name == credID {
			removed = true
			continue
		}
		out = append(out, e)
	}
	return out, removed
}

// WriteWithBackup atomically replaces path with content, keeping a timestamped copy
// of the previous content beside it. The file is hardened 0600-equivalent afterwards
// (unix chmod; Windows inherits the creator's hardened tmp file).
func WriteWithBackup(path, content string) error {
	if raw, err := os.ReadFile(path); err == nil {
		bak := path + ".bak-" + time.Now().Format("20060102-150405")
		if err := os.WriteFile(bak, raw, 0o600); err != nil {
			return fmt.Errorf("ak backup: %w", err)
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.WriteString(content); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

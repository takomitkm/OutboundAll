// http.go -- the one-command onboarding surface. This is deliberately a very
// small, token-gated HTTP API. It is NOT a general registration endpoint:
// every mutation requires a high-entropy single-use token whose SHA-256 is the
// only thing persisted, and the token expires quickly.
//
// The relay administrator exposes this server through a TLS reverse proxy at
// https://<host>/install.ps1?token=... . The server itself binds loopback by
// default so no public listener is opened by OutboundAll itself.
package relay

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/takomitkm/outboundall/internal/crypto"
)

// HTTPServer serves the invite installer and the one-shot enrollment exchange.
type HTTPServer struct {
	Store      *Store
	AKPath     string
	HelperPath string
	InstallPS1 []byte // installer script served at /install.ps1
	Now        func() time.Time
	// LivePorts returns ports currently bound on the relay (ss -ltn equivalent).
	LivePorts func() []int
	// PublicBaseURL, when set, is injected verbatim into install.ps1 instead of
	// deriving scheme://Host from the request. Needed when a plain-TCP port
	// mapping fronts the server (no TLS/X-Forwarded-Proto), where the derived
	// URL would default to https and break enrollment.
	PublicBaseURL string
}

type enrollRequest struct {
	Token       string `json:"token"`
	InviteID    string `json:"invite_id"`
	NodeName    string `json:"node_name,omitempty"`
	TunnelPub   string `json:"tunnel_pubkey"`
	WindowsUser string `json:"windows_user,omitempty"`
	Hostname    string `json:"hostname,omitempty"`
}

type enrollResponse struct {
	OK           bool   `json:"ok"`
	Node         string `json:"node"`
	RelayAddress string `json:"relay_address"`
	RelayPort    int    `json:"relay_port"`
	RelayUser    string `json:"relay_user"`
	PortsSSH     int    `json:"ports_ssh"`
	PortsApp     int    `json:"ports_app"`
	BridgePubkey string `json:"bridge_pubkey,omitempty"`
	ExpiresAt    string `json:"expires_at,omitempty"`
}

// NewHTTPMux returns the handler for the invite server. All routes are
// explicit; anything else is 404.
func (s *HTTPServer) NewHTTPMux() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("/install.ps1", s.handleInstall)
	mux.HandleFunc("/api/v1/enroll", s.handleEnroll)
	return mux
}

func (s *HTTPServer) handleInstall(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimSpace(r.URL.Query().Get("token"))
	inviteID := strings.TrimSpace(r.URL.Query().Get("invite"))
	if token == "" || inviteID == "" {
		http.Error(w, "missing token or invite", http.StatusBadRequest)
		return
	}
	if !s.inviteUsable(inviteID, token) {
		http.Error(w, "invitation invalid, expired or spent", http.StatusForbidden)
		return
	}
	if len(s.InstallPS1) == 0 {
		http.Error(w, "installer not staged", http.StatusNotFound)
		return
	}
	// `irm <url> | iex` gives the script no access to its own URL, so the
	// server injects the token/invite/base URL into the script it serves.
	// TLS is normally terminated by a reverse proxy, so r.TLS is nil even for
	// an https:// public URL. Honour X-Forwarded-Proto (set by the proxy) and
	// default to https so a one-time token is never sent over plaintext. Only
	// a direct loopback request without the header is allowed to use http.
	script := string(s.InstallPS1)
	base := strings.TrimRight(s.PublicBaseURL, "/")
	if base == "" {
		scheme := "https"
		if fwd := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]); fwd == "http" || fwd == "https" {
			scheme = fwd
		} else if r.TLS == nil && isLoopbackHost(r.Host) {
			scheme = "http"
		}
		base = scheme + "://" + r.Host
	}
	script = strings.ReplaceAll(script, "__BASE_URL__", base)
	script = strings.ReplaceAll(script, "__TOKEN__", token)
	script = strings.ReplaceAll(script, "__INVITE__", inviteID)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	io.WriteString(w, script)
}

func isLoopbackHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

func (s *HTTPServer) inviteUsable(inviteID, token string) bool {
	r, err := s.Store.Load()
	if err != nil {
		return false
	}
	inv := r.Invitations[inviteID]
	if inv == nil || inv.Revoked || inv.TokenHash != hashToken(token) || inv.Uses >= inv.MaxUses {
		return false
	}
	now := s.now()
	exp, err := time.Parse(time.RFC3339, inv.ExpiresAt)
	return err == nil && now.Before(exp)
}

func (s *HTTPServer) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *HTTPServer) handleEnroll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var req enrollRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	req.Token = strings.TrimSpace(req.Token)
	req.InviteID = strings.TrimSpace(req.InviteID)
	req.TunnelPub = strings.TrimSpace(req.TunnelPub)
	if req.Token == "" || req.InviteID == "" || req.TunnelPub == "" {
		http.Error(w, "missing token/invite/tunnel pubkey", http.StatusBadRequest)
		return
	}
	pub, err := crypto.ParsePublicKeyLine(req.TunnelPub)
	if err != nil {
		http.Error(w, "bad tunnel public key: "+err.Error(), http.StatusBadRequest)
		return
	}
	fp := pub.Fingerprint()
	now := s.now()
	resp := enrollResponse{}
	credID := "cred-" + randHex(6)
	err = s.Store.WithLock(func(reg *Registry) error {
		inv := reg.Invitations[req.InviteID]
		if inv == nil || inv.Revoked || inv.TokenHash != hashToken(req.Token) {
			return fmt.Errorf("%w: unknown invitation", ErrInviteBad)
		}
		exp, perr := time.Parse(time.RFC3339, inv.ExpiresAt)
		if perr != nil || !now.Before(exp) {
			return fmt.Errorf("%w: expired", ErrInviteBad)
		}
		if inv.MaxUses <= 0 || inv.Uses >= inv.MaxUses {
			return fmt.Errorf("%w: already spent", ErrInviteBad)
		}
		name := sanitizeNodeName(req.NodeName)
		if name == "" {
			name = sanitizeNodeName(inv.NodePrefix + "-" + randHex(4))
		}
		if name == "" {
			name = "node-" + randHex(6)
		}
		if n, exists := reg.Nodes[name]; exists && n.State != "revoked" {
			return fmt.Errorf("%w: node already exists", ErrInviteBad)
		}
		live := []int{}
		if s.LivePorts != nil {
			live = s.LivePorts()
		}
		ports, aerr := AllocatePair(reg, UsedPorts(reg), live)
		if aerr != nil {
			return aerr
		}
		n := reg.Nodes[name]
		if n == nil {
			n = &NodeRecord{Ports: ports, RegisteredAt: now.Format(time.RFC3339)}
			reg.Nodes[name] = n
		} else {
			n.Ports = ports
			n.RegisteredAt = now.Format(time.RFC3339)
		}
		if n.State == "" || n.State == "pending" {
			n.State = "active"
		}
		n.TunnelKeyFP = fp
		n.CredentialID = credID
		n.Hardware = Hardware{
			User:     sanitizeField(req.WindowsUser),
			Hostname: sanitizeField(req.Hostname),
		}
		inv.Uses++

		raw, rerr := os.ReadFile(s.AKPath)
		if rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return rerr
		}
		entries := Parse(string(raw))
		helper := s.HelperPath
		if helper == "" {
			helper = "OutboundAll"
		}
		entries, _ = UpsertNode(entries, name, NodeLine(helper, ports, pub, name))
		if werr := WriteWithBackup(s.AKPath, Render(entries)); werr != nil {
			return werr
		}
		if reg.NodeForwardAK != "" {
			fwd := NodeForwardLine(helper, ports, pub, name)
			if ferr := UpsertForwardNode(reg.NodeForwardAK, name, fwd); ferr != nil {
				return ferr
			}
		}
		bridgePub := ""
		if reg.Bridge.PubPath != "" {
			if rawPub, perr := os.ReadFile(reg.Bridge.PubPath); perr == nil {
				bridgePub = strings.TrimSpace(string(rawPub))
			}
		}
		resp = enrollResponse{
			OK: true, Node: name,
			RelayAddress: advertiseAddress(reg), RelayPort: advertisePortOf(reg), RelayUser: reg.AdvertiseUser,
			PortsSSH: ports.SSH, PortsApp: ports.App, BridgePubkey: bridgePub,
		}
		if resp.RelayUser == "" {
			resp.RelayUser = "user"
		}
		return nil
	})
	if err != nil {
		http.Error(w, "enroll denied: "+err.Error(), http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(resp)
}

// Serve listens on addr and serves the invite API. Callers must put TLS in
// front when tokens travel over an untrusted network.
func (s *HTTPServer) Serve(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	return http.Serve(ln, s.NewHTTPMux())
}

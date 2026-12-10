package control

import (
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

// AdminOptions configures the authenticated admin surface. An empty Token
// disables the surface entirely (every request gets 503) so enrollment can
// run without exposing invite creation.
type AdminOptions struct {
	Token       string
	PersistPath string
}

// NewControlMux mounts the enrollment endpoint and the authenticated admin
// invite endpoint.
func NewControlMux(svc *Service, issuer KeyIssuer, enroll EnrollOptions, admin AdminOptions) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/enroll", NewEnrollHandler(svc, issuer, enroll))
	mux.HandleFunc("/admin/invite", adminInviteHandler(svc, admin))
	mux.HandleFunc("/policy", policyHandler(svc, admin.PersistPath))
	mux.HandleFunc("/admin/policy", adminPolicyHandler(svc, admin))
	return mux
}

func adminInviteHandler(svc *Service, opts AdminOptions) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if opts.Token == "" {
			writeErr(w, http.StatusServiceUnavailable, "admin surface disabled")
			return
		}
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if !adminTokenOK(r.Header.Get("Authorization"), opts.Token) {
			writeErr(w, http.StatusUnauthorized, "invalid admin credential")
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 4<<10))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "bad request body")
			return
		}
		var req struct {
			UserID string `json:"user_id"`
		}
		if err := json.Unmarshal(body, &req); err != nil || strings.TrimSpace(req.UserID) == "" {
			writeErr(w, http.StatusBadRequest, "user_id required")
			return
		}
		inv, err := svc.CreateInvite(req.UserID)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid user")
			return
		}
		if opts.PersistPath != "" {
			if err := svc.Save(opts.PersistPath); err != nil {
				writeErr(w, http.StatusInternalServerError, "store unavailable")
				return
			}
		}
		out := struct {
			InviteID  string `json:"invite_id"`
			NodeName  string `json:"node_name"`
			Token     string `json:"token"`
			ExpiresAt string `json:"expires_at"`
			OneLine   string `json:"one_line"`
		}{
			InviteID: inv.ID, NodeName: inv.NodeName, Token: inv.Token,
			ExpiresAt: inv.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z"),
			OneLine:   "irm https://" + r.Host + "/install.ps1?token=" + inv.Token + " | iex",
		}
		_ = json.NewEncoder(w).Encode(out)
	}
}

// adminTokenOK compares the bearer token in constant time and never logs it.
func adminTokenOK(header, want string) bool {
	const prefix = "Bearer "
	if !strings.HasPrefix(header, prefix) {
		return false
	}
	got := header[len(prefix):]
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

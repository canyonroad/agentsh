package api

import (
	"encoding/json"
	"net/http"
	"runtime"
	"strings"

	"github.com/go-chi/chi/v5"
)

const shimVerifySuffix = "/shim-verify"

// isShimVerifyPath identifies the token-authenticated shim credential
// endpoint. The handler validates the per-session token itself, so the normal
// API-key middleware must not require an agent key for this one route.
func isShimVerifyPath(path string) bool {
	if !strings.HasPrefix(path, "/api/v1/sessions/") || !strings.HasSuffix(path, shimVerifySuffix) {
		return false
	}
	id := strings.TrimSuffix(strings.TrimPrefix(path, "/api/v1/sessions/"), shimVerifySuffix)
	return id != "" && !strings.Contains(id, "/")
}

func (a *App) verifyShimSession(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req struct {
		Token string `json:"token"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid request"})
		return
	}
	sess, ok := a.sessions.Get(id)
	// Accept a bypass credential only when the session's commands are
	// themselves intercepted (seccomp execve, ptrace, or the Windows driver),
	// the same condition wrap-init reports as SafeToBypassShellShim.
	if !ok || !a.shimBypassEligible() || !sess.VerifyShimToken(req.Token) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "invalid shim credential"})
		return
	}
	// Possession of the bearer token is not enough: the request must arrive
	// over a Unix socket whose kernel-reported peer process belongs to this
	// session's process tree (or a session process root). An external launcher
	// replaying the token has no such ancestry.
	cred, hasCred := PeerCredFromContext(r.Context())
	if !hasCred || !sessionProcessDescends(sess, cred.PID) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "invalid shim credential"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// shimBypassEligible reports whether shell-shim bypass credentials may be
// issued or accepted: the in-session shortcut is only safe when commands are
// already under execve interception.
func (a *App) shimBypassEligible() bool {
	if runtime.GOOS == "windows" || a.ptraceTracer != nil {
		return true
	}
	return a.cfg.Sandbox.Seccomp.Execve.Enabled
}

package api

import (
	"encoding/json"
	"net/http"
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
	if !ok || !sess.VerifyShimToken(req.Token) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "invalid shim credential"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

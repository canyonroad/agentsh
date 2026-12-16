package main

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestInSessionCredentialValid(t *testing.T) {
	verify := func(sessionID, token string) bool {
		return sessionID == "sess-1" && token == "secret"
	}
	verifierCalled := false
	tests := []struct {
		name      string
		marker    string
		token     string
		sessionID string
		verify    func(string, string) bool
		want      bool
	}{
		{name: "valid credential", marker: "1", token: "secret", sessionID: "sess-1", verify: verify, want: true},
		{name: "wrong token", marker: "1", token: "wrong", sessionID: "sess-1", verify: verify, want: false},
		{name: "missing token", marker: "1", token: "", sessionID: "sess-1", verify: verify, want: false},
		{name: "missing session", marker: "1", token: "secret", sessionID: "", verify: verify, want: false},
		{name: "no marker", marker: "", token: "secret", sessionID: "sess-1", verify: verify, want: false},
		{
			name:      "verifier not called without credential",
			marker:    "1",
			token:     "",
			sessionID: "sess-1",
			verify: func(string, string) bool {
				verifierCalled = true
				return true
			},
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := inSessionCredentialValid(tt.marker, tt.token, tt.sessionID, tt.verify); got != tt.want {
				t.Fatalf("inSessionCredentialValid() = %v, want %v", got, tt.want)
			}
		})
	}
	if verifierCalled {
		t.Fatal("verifier was called despite missing token")
	}
}

func TestVerifyInSessionSession_RequiresConfiguredUnixSocket(t *testing.T) {
	// A caller-controlled AGENTSH_SERVER returning 204 must not authorize the
	// shortcut: without an operator-configured verify socket it is denied.
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/sessions/sess-1/shim-verify", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	t.Setenv("AGENTSH_SERVER", srv.URL)

	if verifyInSessionSession("", "sess-1", "secret") {
		t.Fatal("empty verify socket must deny even with a 204 HTTP server configured via AGENTSH_SERVER")
	}
}

func TestVerifyInSessionSession_UsesUnixSocket(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix socket verify is not supported on Windows")
	}
	base := os.TempDir()
	if runtime.GOOS == "darwin" {
		base = "/tmp"
	}
	dir, err := os.MkdirTemp(base, "shimv")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "v.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/sessions/sess-1/shim-verify", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
			return
		}
		var req struct {
			Token string `json:"token"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Token != "secret" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	t.Cleanup(func() { _ = srv.Close() })

	if !verifyInSessionSession(sock, "sess-1", "secret") {
		t.Fatal("verifyInSessionSession rejected a valid 204 over the operator socket")
	}
	if verifyInSessionSession(sock, "sess-1", "wrong") {
		t.Fatal("verifyInSessionSession accepted a non-204 response")
	}
	if verifyInSessionSession(sock, "missing", "secret") {
		t.Fatal("verifyInSessionSession accepted an unknown session path")
	}
}

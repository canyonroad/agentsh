package main

import (
	"net/http"
	"net/http/httptest"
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

func TestVerifyInSessionSession(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/sessions/sess-1/shim-verify", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("Content-Type = %q", r.Header.Get("Content-Type"))
		}
		w.WriteHeader(http.StatusNoContent)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	t.Setenv("AGENTSH_SERVER", srv.URL)

	if !verifyInSessionSession("sess-1", "secret") {
		t.Fatal("verifyInSessionSession rejected a valid response")
	}
	if verifyInSessionSession("missing", "secret") {
		t.Fatal("verifyInSessionSession accepted a non-204 response")
	}
}

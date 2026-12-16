package api

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/agentsh/agentsh/internal/auth"
	"github.com/agentsh/agentsh/internal/config"
	"github.com/agentsh/agentsh/internal/events"
	"github.com/agentsh/agentsh/internal/session"
	"github.com/agentsh/agentsh/internal/store/composite"
)

func newShimVerifyTestApp(t *testing.T) (*App, *session.Manager, *session.Session) {
	t.Helper()
	return newShimVerifyTestAppWithExecve(t, true)
}

func newShimVerifyTestAppWithExecve(t *testing.T, execveEnabled bool) (*App, *session.Manager, *session.Session) {
	t.Helper()
	dir := t.TempDir()
	keysPath := filepath.Join(dir, "keys.yaml")
	if err := os.WriteFile(keysPath, []byte("- id: agent\n  key: sk-agent\n  role: agent\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	apiKeyAuth, err := auth.LoadAPIKeys(keysPath, "X-API-Key")
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Sandbox.Seccomp.Execve.Enabled = execveEnabled
	cfg.Auth.Type = "api_key"
	cfg.Auth.APIKey.KeysFile = keysPath
	cfg.Auth.APIKey.HeaderName = "X-API-Key"
	cfg.Health.Path = "/health"
	cfg.Health.ReadinessPath = "/ready"
	sessions := session.NewManager(10)
	workspace := filepath.Join(dir, "ws")
	if err := os.MkdirAll(workspace, 0o755); err != nil {
		t.Fatal(err)
	}
	sess, err := sessions.Create(workspace, "default")
	if err != nil {
		t.Fatal(err)
	}
	app := NewApp(cfg, sessions, composite.New(nil, nil), nil, events.NewBroker(), apiKeyAuth, nil, nil, nil, nil, nil, nil)
	return app, sessions, sess
}

func TestShimVerifyAcceptsSessionTokenWithoutAPIKey(t *testing.T) {
	app, _, sess := newShimVerifyTestApp(t)
	body := bytes.NewBufferString(`{"token":"` + sess.ShimToken() + `"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/sessions/"+sess.ID+"/shim-verify", body)
	rr := httptest.NewRecorder()
	app.Router().ServeHTTP(rr, req)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("valid shim credential status = %d, want %d (body=%s)", rr.Code, http.StatusNoContent, rr.Body.String())
	}
}

func TestShimVerifyGetStillRequiresAPIKey(t *testing.T) {
	app, _, sess := newShimVerifyTestApp(t)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/sessions/"+sess.ID+"/shim-verify", nil)
	rr := httptest.NewRecorder()
	app.Router().ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("GET without API key status = %d, want %d", rr.Code, http.StatusUnauthorized)
	}
}

func TestShimVerifyRejectsWrongToken(t *testing.T) {
	app, _, sess := newShimVerifyTestApp(t)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/sessions/"+sess.ID+"/shim-verify", bytes.NewBufferString(`{"token":"wrong"}`))
	rr := httptest.NewRecorder()
	app.Router().ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("wrong shim credential status = %d, want %d", rr.Code, http.StatusForbidden)
	}
}

func TestShimVerifyRejectsUnknownSession(t *testing.T) {
	app, _, _ := newShimVerifyTestApp(t)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/sessions/does-not-exist/shim-verify", bytes.NewBufferString(`{"token":"wrong"}`))
	rr := httptest.NewRecorder()
	app.Router().ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("unknown session status = %d, want %d", rr.Code, http.StatusForbidden)
	}
}

func TestShimVerifyRejectsWhenExecveEnforcementDisabled(t *testing.T) {
	app, _, sess := newShimVerifyTestAppWithExecve(t, false)
	body := bytes.NewBufferString(`{"token":"` + sess.ShimToken() + `"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/sessions/"+sess.ID+"/shim-verify", body)
	rr := httptest.NewRecorder()
	app.Router().ServeHTTP(rr, req)
	want := http.StatusForbidden
	if runtime.GOOS == "windows" {
		// The Windows driver wrap always reports SafeToBypassShellShim: true.
		want = http.StatusNoContent
	}
	if rr.Code != want {
		t.Fatalf("status = %d, want %d when bypass is not safe (body=%s)", rr.Code, want, rr.Body.String())
	}
}

func TestShimVerifyAcceptsUnderPtraceEvenWhenExecveDisabled(t *testing.T) {
	app, _, sess := newShimVerifyTestAppWithExecve(t, false)
	app.ptraceTracer = struct{}{}
	body := bytes.NewBufferString(`{"token":"` + sess.ShimToken() + `"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/sessions/"+sess.ID+"/shim-verify", body)
	rr := httptest.NewRecorder()
	app.Router().ServeHTTP(rr, req)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d under ptrace enforcement (body=%s)", rr.Code, http.StatusNoContent, rr.Body.String())
	}
}

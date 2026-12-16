package api

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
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

func postShimVerifyTCP(app *App, sessionID, token string) *httptest.ResponseRecorder {
	body := bytes.NewBufferString(`{"token":"` + token + `"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/sessions/"+sessionID+"/shim-verify", body)
	rr := httptest.NewRecorder()
	app.Router().ServeHTTP(rr, req)
	return rr
}

// startUnixShimVerifyServer serves the app router on a Unix socket with the
// same kernel peer-credential capture the production Unix listener uses.
func startUnixShimVerifyServer(t *testing.T, app *App) *http.Client {
	t.Helper()
	base := os.TempDir()
	if runtime.GOOS == "darwin" {
		base = "/tmp"
	}
	dir, err := os.MkdirTemp(base, "shimapi")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	srv := &http.Server{
		Handler: app.Router(),
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return WithPeerCreds(ctx, c)
		},
	}
	go srv.Serve(ln)
	t.Cleanup(func() { _ = srv.Close() })
	return &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		},
	}}
}

func postShimVerifyUnix(t *testing.T, client *http.Client, sessionID, token string) int {
	t.Helper()
	body := bytes.NewBufferString(`{"token":"` + token + `"}`)
	req, err := http.NewRequest(http.MethodPost, "http://agentsh/api/v1/sessions/"+sessionID+"/shim-verify", body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func TestShimVerifyAcceptsSessionTokenWithoutAPIKey(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("shim caller verification requires Linux SO_PEERCRED")
	}
	app, _, sess := newShimVerifyTestApp(t)
	sess.AddShimRoot(os.Getpid())
	client := startUnixShimVerifyServer(t, app)
	if code := postShimVerifyUnix(t, client, sess.ID, sess.ShimToken()); code != http.StatusNoContent {
		t.Fatalf("valid shim credential over unix socket status = %d, want %d", code, http.StatusNoContent)
	}
}

// A valid token over a plain TCP connection has no kernel peer credentials and
// must not authorize the shortcut.
func TestShimVerifyRejectsTCPWithoutPeerCredentials(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("shim caller verification requires Linux SO_PEERCRED")
	}
	app, _, sess := newShimVerifyTestApp(t)
	sess.AddShimRoot(os.Getpid())
	if rr := postShimVerifyTCP(app, sess.ID, sess.ShimToken()); rr.Code != http.StatusForbidden {
		t.Fatalf("TCP shim-verify status = %d, want %d", rr.Code, http.StatusForbidden)
	}
}

// A replayed token from a process that is not in the session's process tree
// (an external launcher) must be rejected.
func TestShimVerifyRejectsCallerOutsideSessionTree(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("shim caller verification requires Linux SO_PEERCRED")
	}
	app, _, sess := newShimVerifyTestApp(t)
	client := startUnixShimVerifyServer(t, app)

	// Record a live process that is not an ancestor of the test client (the
	// test process is its parent, not its descendant).
	child := exec.Command("sleep", "30")
	if err := child.Start(); err != nil {
		t.Fatalf("start sleep: %v", err)
	}
	defer func() { _ = child.Process.Kill(); _, _ = child.Process.Wait() }()
	sess.AddShimRoot(child.Process.Pid)

	if code := postShimVerifyUnix(t, client, sess.ID, sess.ShimToken()); code != http.StatusForbidden {
		t.Fatalf("replayed token from outside the session tree status = %d, want %d", code, http.StatusForbidden)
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
	if rr := postShimVerifyTCP(app, sess.ID, "wrong"); rr.Code != http.StatusForbidden {
		t.Fatalf("wrong shim credential status = %d, want %d", rr.Code, http.StatusForbidden)
	}
}

func TestShimVerifyRejectsUnknownSession(t *testing.T) {
	app, _, _ := newShimVerifyTestApp(t)
	if rr := postShimVerifyTCP(app, "does-not-exist", "wrong"); rr.Code != http.StatusForbidden {
		t.Fatalf("unknown session status = %d, want %d", rr.Code, http.StatusForbidden)
	}
}

func TestShimVerifyRejectsWhenExecveEnforcementDisabled(t *testing.T) {
	app, _, sess := newShimVerifyTestAppWithExecve(t, false)
	if rr := postShimVerifyTCP(app, sess.ID, sess.ShimToken()); rr.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d when bypass is not safe", rr.Code, http.StatusForbidden)
	}
}

func TestShimVerifyAcceptsUnderPtraceEvenWhenExecveDisabled(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("shim caller verification requires Linux SO_PEERCRED")
	}
	app, _, sess := newShimVerifyTestAppWithExecve(t, false)
	app.ptraceTracer = struct{}{}
	sess.AddShimRoot(os.Getpid())
	client := startUnixShimVerifyServer(t, app)
	if code := postShimVerifyUnix(t, client, sess.ID, sess.ShimToken()); code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d under ptrace enforcement", code, http.StatusNoContent)
	}
}

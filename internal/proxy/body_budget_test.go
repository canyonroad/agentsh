package proxy

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/config"
	"github.com/agentsh/agentsh/internal/policy"
)

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func newTestLLMProxy(t *testing.T, upstreamURL string) *Proxy {
	t.Helper()
	cfg := Config{
		SessionID: "test-budget",
		Proxy: config.ProxyConfig{
			Mode: "embedded",
			Providers: config.ProxyProvidersConfig{
				Anthropic: upstreamURL,
			},
		},
		DLP: config.DefaultDLPConfig(),
	}
	p, err := New(cfg, t.TempDir(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// Close the JSONL storage before t.TempDir cleanup; Windows keeps the
	// file locked while it is open.
	t.Cleanup(func() { _ = p.storage.Close() })
	return p
}

func TestBodyBudget_ChargesCopyFactorAndReleases(t *testing.T) {
	b := newBodyBudget(100)
	lease := b.begin()
	if !lease.acquire(50) {
		t.Fatal("50 bytes within a 100-byte budget was rejected")
	}
	if lease.acquire(1) {
		t.Fatal("acquire past the budget succeeded")
	}
	lease.releaseAll()
	if !lease.acquire(50) {
		t.Fatal("budget was not released by releaseAll")
	}
	lease.releaseAll()
}

// A request body over the aggregate budget is refused mid-read, not after the
// whole body is buffered.
func TestProxy_RequestBodyBudgetRejectsBeforeFullRead(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("upstream reached with an over-budget request body")
	}))
	defer upstream.Close()

	p := newTestLLMProxy(t, upstream.URL)
	p.bodyBudget = newBodyBudget(1000)

	const total = 64 << 10
	body := &countingReader{r: bytes.NewReader(bytes.Repeat([]byte("a"), total))}
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/v1/messages", body)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-api-key", "test-key")
	w := httptest.NewRecorder()
	p.ServeHTTP(w, req)

	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want %d; body=%q", w.Code, http.StatusTooManyRequests, w.Body.String())
	}
	if w.Header().Get("Retry-After") == "" {
		t.Error("missing Retry-After header on budget rejection")
	}
	if body.n >= total {
		t.Fatalf("read the full %d-byte body before rejecting (%d bytes read)", total, body.n)
	}
}

func TestProxy_DeclaredServiceRequestBodyBudgetRejected(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("upstream reached with an over-budget request body")
	}))
	defer upstream.Close()

	p := newTestProxyWithHTTPService(t, upstream.URL, []policy.HTTPServiceRule{
		{Name: "post-issues", Methods: []string{"POST"}, Paths: []string{"/repos/*/*/issues"}, Decision: "allow"},
	})
	p.bodyBudget = newBodyBudget(1000)

	body := bytes.NewReader(bytes.Repeat([]byte("a"), 64<<10))
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/svc/github/repos/a/b/issues", body)
	w := httptest.NewRecorder()
	p.ServeHTTP(w, req)

	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want %d; body=%q", w.Code, http.StatusTooManyRequests, w.Body.String())
	}
}

func TestProxy_BufferBudgetIsSharedAcrossRoutes(t *testing.T) {
	reached := make(chan struct{})
	release := make(chan struct{})
	llmUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		close(reached)
		<-release
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer llmUpstream.Close()
	var allowSvc atomic.Bool
	svcUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !allowSvc.Load() {
			t.Error("declared-service upstream reached while budget is exhausted")
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer svcUpstream.Close()

	p := newTestLLMProxy(t, llmUpstream.URL)
	svcs := []policy.HTTPService{{
		Name: "github", Upstream: svcUpstream.URL, Default: "deny",
		Rules: []policy.HTTPServiceRule{
			{Name: "post-issues", Methods: []string{"POST"}, Paths: []string{"/repos/*/*/issues"}, Decision: "allow"},
		},
	}}
	eng, err := policy.NewEngine(&policy.Policy{HTTPServices: svcs}, true, true)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	p.SetPolicyEngine(eng)
	p.SetHTTPServices(svcs)
	p.bodyBudget = newBodyBudget(5000)

	firstDone := make(chan int, 1)
	go func() {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/v1/messages",
			strings.NewReader(`{"model":"x","messages":[{"role":"user","content":"hi"}]}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("x-api-key", "test-key")
		w := httptest.NewRecorder()
		p.ServeHTTP(w, req)
		firstDone <- w.Code
	}()
	select {
	case <-reached:
	case <-time.After(2 * time.Second):
		t.Fatal("first LLM request did not reach upstream")
	}

	// The in-flight LLM request holds budget; a declared-service request over
	// the remaining budget must be refused.
	body := bytes.NewReader(bytes.Repeat([]byte("a"), 64<<10))
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/svc/github/repos/a/b/issues", body)
	w := httptest.NewRecorder()
	p.ServeHTTP(w, req)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("shared-budget rejection status = %d, want %d; body=%q", w.Code, http.StatusTooManyRequests, w.Body.String())
	}

	close(release)
	select {
	case code := <-firstDone:
		if code != http.StatusOK {
			t.Fatalf("first LLM request status = %d, want 200", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("first LLM request did not finish")
	}

	// Budget is released once the first request ends.
	allowSvc.Store(true)
	req2 := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/svc/github/repos/a/b/issues",
		strings.NewReader(`{"title":"x"}`))
	w2 := httptest.NewRecorder()
	p.ServeHTTP(w2, req2)
	if w2.Code != http.StatusOK {
		t.Fatalf("declared-service request after release status = %d, want 200; body=%q", w2.Code, w2.Body.String())
	}
}

func TestProxy_ResponseBudgetExhaustionAndRelease(t *testing.T) {
	var calls int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		if atomic.AddInt32(&calls, 1) == 1 {
			_, _ = io.WriteString(w, strings.Repeat("x", 600))
			return
		}
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()

	p := newTestLLMProxy(t, upstream.URL)
	p.bodyBudget = newBodyBudget(500)

	do := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/v1/messages",
			strings.NewReader(`{"model":"claude-sonnet-4-20250514","messages":[{"role":"user","content":"hi"}]}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("x-api-key", "test-key")
		w := httptest.NewRecorder()
		p.ServeHTTP(w, req)
		return w
	}

	if w := do(); w.Code != http.StatusBadGateway {
		t.Fatalf("over-budget response status = %d, want 502; body=%q", w.Code, w.Body.String())
	}
	if w := do(); w.Code != http.StatusOK {
		t.Fatalf("request after release status = %d, want 200; body=%q", w.Code, w.Body.String())
	}
}

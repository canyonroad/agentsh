package proxy

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/config"
)

// A response over the buffer cap is refused with 502. The refusal must still
// be audited and must still consume the unknown-usage TPM fallback: otherwise
// an upstream can send huge replies that cost nothing and leave no record.
func TestProxy_OverCapResponseIsAuditedAndCharged(t *testing.T) {
	oversized := strings.Repeat("x", maxBufferedBodyBytes+1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if _, err := io.WriteString(w, oversized); err != nil {
			t.Errorf("write oversized body: %v", err)
		}
	}))
	defer upstream.Close()

	storageDir := t.TempDir()
	const sessionID = "test-bodycap"
	cfg := Config{
		SessionID: sessionID,
		Proxy: config.ProxyConfig{
			Mode: "embedded",
			Port: 0,
			Providers: config.ProxyProvidersConfig{
				Anthropic: upstream.URL,
			},
			RateLimits: config.LLMRateLimitsConfig{
				Enabled:         true,
				TokensPerMinute: 6000,
				// Smaller than tpmFallbackTokenCharge, so one charge depletes it.
				TokenBurst: 100,
			},
		},
		DLP: config.DefaultDLPConfig(),
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	proxy, err := New(cfg, storageDir, logger)
	if err != nil {
		t.Fatalf("failed to create proxy: %v", err)
	}
	ctx := context.Background()
	if err := proxy.Start(ctx); err != nil {
		t.Fatalf("failed to start proxy: %v", err)
	}
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		proxy.Stop(shutdownCtx)
	}()
	time.Sleep(10 * time.Millisecond)

	proxyURL := "http://" + proxy.Addr().String()
	makeRequest := func() *http.Response {
		req, err := http.NewRequest("POST", proxyURL+"/v1/messages",
			strings.NewReader(`{"model":"claude-sonnet-4-20250514","messages":[{"role":"user","content":"hi"}]}`))
		if err != nil {
			t.Fatalf("build request: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("x-api-key", "test-key")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("request failed: %v", err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp
	}

	if resp := makeRequest(); resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("over-cap response status = %d, want 502", resp.StatusCode)
	}

	logPath := filepath.Join(storageDir, sessionID, "llm-requests.jsonl")
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read response log: %v", err)
	}
	if !strings.Contains(string(logged), `"status":502`) {
		t.Errorf("response log does not record the refused response:\n%s", logged)
	}

	// The fallback charge is larger than the burst, so a charged refusal
	// exhausts the budget and the next request is rate limited.
	if resp := makeRequest(); resp.StatusCode != http.StatusTooManyRequests {
		t.Errorf("next request status = %d, want 429 (refusal was not charged)", resp.StatusCode)
	}
}

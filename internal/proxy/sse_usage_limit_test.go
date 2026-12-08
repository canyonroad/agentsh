package proxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/agentsh/agentsh/internal/config"
	"github.com/agentsh/agentsh/internal/mcpregistry"
)

type sseHashResponseWriter struct {
	header http.Header
	hash   hash.Hash
	status int
	n      int
}

func (w *sseHashResponseWriter) Header() http.Header    { return w.header }
func (w *sseHashResponseWriter) WriteHeader(status int) { w.status = status }
func (w *sseHashResponseWriter) Write(p []byte) (int, error) {
	n, err := w.hash.Write(p)
	w.n += n
	return n, err
}

func TestProxy_SSEUsagePastCaptureCap(t *testing.T) {
	paddingEvent := "data: {\"type\":\"ping\",\"padding\":\"" + strings.Repeat("x", 8192) + "\"}\n\n"
	prefix := strings.Repeat(paddingEvent, maxBufferedBodyBytes/len(paddingEvent)+1)

	for _, dialect := range []Dialect{DialectAnthropic, DialectOpenAI} {
		for _, intercepted := range []bool{false, true} {
			for _, multiline := range []bool{false, true} {
				name := fmt.Sprintf("%s/intercepted_%t/multiline_%t", dialect, intercepted, multiline)
				t.Run(name, func(t *testing.T) {
					padding := prefix
					if !intercepted && !multiline {
						// Oversized events must not hide usage in the next event.
						padding = "data: {\"padding\":\"" + strings.Repeat("x", maxBufferedBodyBytes) + "\"}\n\n"
					}
					path := "/v1/messages"
					start := "event: message_start\n" +
						`data: {"type":"message_start","message":{"usage":{"input_tokens":123,"output_tokens":0}}}` + "\n\n"
					tail := "event: message_delta\n" +
						`data: {"type":"message_delta","usage":{"output_tokens":4567}}` + "\n\n"
					if dialect == DialectOpenAI {
						path = "/v1/chat/completions"
						start = `data: {"choices":[{"index":0,"delta":{"content":"Hello"}}]}` + "\n\n"
						tail = `data: {"choices":[],"usage":{"prompt_tokens":123,"completion_tokens":4567}}` + "\n\n" +
							"data: [DONE]\n\n"
					}
					if multiline {
						tail = strings.Replace(tail, `,"usage":`, ",\ndata: \"usage\":", 1)
					}

					upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						w.Header().Set("Content-Type", "text/event-stream")
						_, _ = io.WriteString(w, start)
						_, _ = io.WriteString(w, padding)
						_, _ = io.WriteString(w, tail)
					}))
					defer upstream.Close()

					cfg := Config{
						SessionID: "sse-usage-cap",
						Proxy: config.ProxyConfig{
							Providers: config.ProxyProvidersConfig{
								Anthropic: upstream.URL,
								OpenAI:    upstream.URL,
							},
							RateLimits: config.LLMRateLimitsConfig{
								Enabled: true, TokensPerMinute: 1, TokenBurst: 10000,
							},
						},
						MCP: config.SandboxMCPConfig{EnforcePolicy: intercepted},
						DLP: config.DefaultDLPConfig(),
					}
					logger := slog.New(slog.NewTextHandler(io.Discard, nil))
					proxy, err := New(cfg, t.TempDir(), logger)
					if err != nil {
						t.Fatal(err)
					}
					defer proxy.storage.Close()
					if intercepted {
						proxy.SetRegistry(mcpregistry.NewRegistry())
					}

					client := &sseHashResponseWriter{header: make(http.Header), hash: sha256.New()}
					req := httptest.NewRequest(http.MethodPost, "http://proxy"+path,
						strings.NewReader(`{"model":"test-model","messages":[{"role":"user","content":"hi"}],"stream":true}`))
					req.Header.Set("Content-Type", "application/json")
					if dialect == DialectAnthropic {
						req.Header.Set("x-api-key", "test-key")
					} else {
						req.Header.Set("Authorization", "Bearer sk-test-key")
					}
					proxy.ServeHTTP(client, req)

					if client.status != http.StatusOK {
						t.Fatalf("response status = %d, want 200", client.status)
					}
					expectedHash := sha256.New()
					_, _ = io.WriteString(expectedHash, start)
					_, _ = io.WriteString(expectedHash, padding)
					_, _ = io.WriteString(expectedHash, tail)
					if client.n != len(start)+len(padding)+len(tail) || !bytes.Equal(client.hash.Sum(nil), expectedHash.Sum(nil)) {
						t.Error("client output is not byte-identical to the input stream")
					}

					// A low refill rate makes the exact post-response charge observable.
					remaining := proxy.llmRateLimiter.tpmLimit.Tokens()
					wantRemaining := float64(10000 - 123 - 4567)
					if remaining < wantRemaining || remaining > wantRemaining+1 {
						t.Errorf("remaining token budget = %.3f, want %.3f (plus <1 refill token)", remaining, wantRemaining)
					}
					entries, err := proxy.storage.ReadLogEntries()
					if err != nil || len(entries) != 2 {
						t.Fatalf("log entries = %d, error = %v; want 2, nil", len(entries), err)
					}
					var response ResponseLogEntry
					if err := json.Unmarshal(entries[1], &response); err != nil {
						t.Fatal(err)
					}
					if response.Usage.InputTokens != 123 || response.Usage.OutputTokens != 4567 {
						t.Errorf("logged usage = %+v, want 123 input + 4567 output", response.Usage)
					}
					if response.Response.BodySize != maxBufferedBodyBytes {
						t.Errorf("captured %d bytes, want cap %d", response.Response.BodySize, maxBufferedBodyBytes)
					}
					if response.Response.BodyHash != HashBody([]byte((start + padding)[:maxBufferedBodyBytes])) {
						t.Error("logging capture is not the capped input prefix")
					}
				})
			}
		}
	}
}

func TestSSEInterceptor_MalformedUsageDoesNotBypassPolicy(t *testing.T) {
	for _, dialect := range []Dialect{DialectAnthropic, DialectOpenAI} {
		t.Run(string(dialect), func(t *testing.T) {
			input := strings.Replace(buildAnthropicSSE("get_weather", "tool_1"),
				`"type":"content_block_start","index":1,`,
				`"type":"content_block_start","index":1,"usage":{"input_tokens":"invalid"},`, 1)
			if dialect == DialectOpenAI {
				input = strings.Replace(buildOpenAISingleToolSSE("get_weather", "tool_1"),
					`{"id":"chatcmpl-abc",`,
					`{"id":"chatcmpl-abc","usage":{"prompt_tokens":"invalid"},`, 1)
			}
			registry := mcpregistry.NewRegistry()
			registry.Register("weather-server", "stdio", "", []mcpregistry.ToolInfo{{Name: "get_weather", Hash: "abc123"}})
			policy := newTestPolicy(config.MCPToolRule{Server: "*", Tool: "get_weather"})
			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			interceptor := NewSSEInterceptor(registry, policy, dialect, "session", "request", nil, logger, nil, nil, nil)
			var client bytes.Buffer
			interceptor.Stream(strings.NewReader(input), &client)
			if !strings.Contains(client.String(), "blocked by policy") || strings.Contains(client.String(), `"name":"get_weather"`) {
				t.Error("malformed usage bypassed tool call blocking")
			}
		})
	}
}

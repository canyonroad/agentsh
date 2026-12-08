package proxy

import (
	"bytes"
	"crypto/sha256"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/agentsh/agentsh/internal/config"
	"github.com/agentsh/agentsh/internal/mcpregistry"
)

func TestSSEInterceptor_CapsBufferedOutput(t *testing.T) {
	for _, dialect := range []Dialect{DialectAnthropic, DialectOpenAI} {
		t.Run(string(dialect), func(t *testing.T) {
			registry := mcpregistry.NewRegistry()
			registry.Register("weather-server", "stdio", "", []mcpregistry.ToolInfo{
				{Name: "get_weather", Hash: "abc123"},
			})
			policy := newTestPolicy(config.MCPToolRule{Server: "*", Tool: "get_weather"})
			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			newInterceptor := func() *SSEInterceptor {
				return NewSSEInterceptor(registry, policy, dialect, "session", "request", nil, logger, nil, nil, nil)
			}

			tail := buildAnthropicSSE("get_weather", "tool_1")
			if dialect == DialectOpenAI {
				tail = buildOpenAISingleToolSSE("get_weather", "tool_1")
			}
			var expectedTail bytes.Buffer
			newInterceptor().Stream(strings.NewReader(tail), &expectedTail)
			if !strings.Contains(expectedTail.String(), "blocked by policy") {
				t.Fatal("test tail must exercise a policy rewrite")
			}

			// Many small events cross the cap mid-line before the rewritten tail.
			event := "data: {\"type\":\"ping\",\"padding\":\"" + strings.Repeat("x", 256) + "\"}\n\n"
			prefix := strings.Repeat(event, maxBufferedBodyBytes/len(event)+10)
			expectedHash := sha256.New()
			_, _ = io.WriteString(expectedHash, prefix)
			_, _ = expectedHash.Write(expectedTail.Bytes())

			client := &countingResponseWriter{}
			clientHash := sha256.New()
			interceptor := newInterceptor()
			captured := interceptor.Stream(
				io.MultiReader(strings.NewReader(prefix), strings.NewReader(tail)),
				io.MultiWriter(client, clientHash),
			)

			if len(captured) != maxBufferedBodyBytes || interceptor.buf.Len() != maxBufferedBodyBytes {
				t.Fatalf("captured %d bytes (buffer %d), want %d", len(captured), interceptor.buf.Len(), maxBufferedBodyBytes)
			}
			if interceptor.buf.Cap() > 2*maxBufferedBodyBytes {
				t.Fatalf("capture allocation grew beyond the bounded buffer: %d", interceptor.buf.Cap())
			}
			if !bytes.Equal(captured, []byte(prefix[:maxBufferedBodyBytes])) {
				t.Error("capture is not the bounded output prefix")
			}
			if want := len(prefix) + expectedTail.Len(); client.n != want {
				t.Errorf("client received %d bytes, want %d", client.n, want)
			}
			if !bytes.Equal(clientHash.Sum(nil), expectedHash.Sum(nil)) {
				t.Error("client output changed or policy rewrite was truncated after the capture cap")
			}
		})
	}
}

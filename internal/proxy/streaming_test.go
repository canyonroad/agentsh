package proxy

import (
	"bufio"
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/config"
	"github.com/agentsh/agentsh/internal/mcpinspect"
	"github.com/agentsh/agentsh/internal/mcpregistry"
)

func TestIsSSEResponse(t *testing.T) {
	tests := []struct {
		name        string
		contentType string
		want        bool
	}{
		{
			name:        "SSE response",
			contentType: "text/event-stream",
			want:        true,
		},
		{
			name:        "SSE with charset",
			contentType: "text/event-stream; charset=utf-8",
			want:        true,
		},
		{
			name:        "JSON response",
			contentType: "application/json",
			want:        false,
		},
		{
			name:        "Empty content type",
			contentType: "",
			want:        false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := &http.Response{
				Header: make(http.Header),
			}
			resp.Header.Set("Content-Type", tt.contentType)

			got := IsSSEResponse(resp)
			if got != tt.want {
				t.Errorf("IsSSEResponse() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestStreamingResponseWriter(t *testing.T) {
	rec := httptest.NewRecorder()
	sw := newStreamingResponseWriter(rec)

	// Write header
	sw.Header().Set("Content-Type", "text/event-stream")
	sw.WriteHeader(http.StatusOK)

	// Write some chunks
	chunks := []string{
		"data: chunk1\n\n",
		"data: chunk2\n\n",
		"data: chunk3\n\n",
	}

	for _, chunk := range chunks {
		n, err := sw.Write([]byte(chunk))
		if err != nil {
			t.Fatalf("Write error: %v", err)
		}
		if n != len(chunk) {
			t.Errorf("Write() = %d, want %d", n, len(chunk))
		}
	}

	// Check status
	if sw.Status() != http.StatusOK {
		t.Errorf("Status() = %d, want %d", sw.Status(), http.StatusOK)
	}

	// Check buffered data
	expectedData := strings.Join(chunks, "")
	if string(sw.Data()) != expectedData {
		t.Errorf("Data() = %q, want %q", string(sw.Data()), expectedData)
	}

	// Check recorder received all data
	if rec.Body.String() != expectedData {
		t.Errorf("Recorder body = %q, want %q", rec.Body.String(), expectedData)
	}
}

// countingResponseWriter counts bytes that reach the client without buffering them.
type countingResponseWriter struct{ n int }

func (c *countingResponseWriter) Header() http.Header { return http.Header{} }

func (c *countingResponseWriter) WriteHeader(int) {}

func (c *countingResponseWriter) Write(p []byte) (int, error) {
	c.n += len(p)
	return len(p), nil
}

// TestStreamingResponseWriterCapsBufferedBody pins the #468 cap: SSE output
// still reaches the client in full while the log buffer stops at the cap.
func TestStreamingResponseWriterCapsBufferedBody(t *testing.T) {
	cw := &countingResponseWriter{}
	sw := newStreamingResponseWriter(cw)

	chunk := bytes.Repeat([]byte("x"), 1<<20)
	written := 0
	for written <= maxBufferedBodyBytes {
		n, err := sw.Write(chunk)
		if err != nil {
			t.Fatalf("Write error: %v", err)
		}
		written += n
	}

	if got := len(sw.Data()); got != maxBufferedBodyBytes {
		t.Fatalf("buffered %d bytes, want %d", got, maxBufferedBodyBytes)
	}
	if cw.n != written {
		t.Fatalf("client received %d bytes, want %d", cw.n, written)
	}
}

func TestSSEProxyTransport_SSEResponse(t *testing.T) {
	// Create an SSE server
	sseServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)

		// Send some SSE events
		flusher := w.(http.Flusher)
		events := []string{
			"event: message\ndata: {\"text\": \"Hello\"}\n\n",
			"event: message\ndata: {\"text\": \"World\"}\n\n",
		}

		for _, event := range events {
			w.Write([]byte(event))
			flusher.Flush()
			time.Sleep(10 * time.Millisecond)
		}
	}))
	defer sseServer.Close()

	// Track if callback was called
	var callbackResp *http.Response
	var callbackBody []byte

	rec := httptest.NewRecorder()
	transport := newSSEProxyTransport(
		http.DefaultTransport,
		rec,
		DialectAnthropic,
		func(resp *http.Response, body []byte, usage Usage) {
			callbackResp = resp
			callbackBody = body
		},
	)

	// Make request through transport
	req, _ := http.NewRequest("POST", sseServer.URL+"/v1/messages", nil)
	resp, err := transport.RoundTrip(req)

	// Should return nil response and errSSEHandled
	if resp != nil {
		t.Errorf("Expected nil response for SSE, got %v", resp)
	}
	if err != errSSEHandled {
		t.Errorf("Expected errSSEHandled, got %v", err)
	}

	// Check callback was called
	if callbackResp == nil {
		t.Fatal("Callback was not called")
	}
	if callbackResp.StatusCode != http.StatusOK {
		t.Errorf("Callback response status = %d, want %d", callbackResp.StatusCode, http.StatusOK)
	}

	// Check body was captured
	expectedBody := "event: message\ndata: {\"text\": \"Hello\"}\n\nevent: message\ndata: {\"text\": \"World\"}\n\n"
	if string(callbackBody) != expectedBody {
		t.Errorf("Callback body = %q, want %q", string(callbackBody), expectedBody)
	}

	// Check recorder received the streamed response
	if rec.Header().Get("Content-Type") != "text/event-stream" {
		t.Errorf("Recorder Content-Type = %q, want text/event-stream", rec.Header().Get("Content-Type"))
	}
	if rec.Body.String() != expectedBody {
		t.Errorf("Recorder body = %q, want %q", rec.Body.String(), expectedBody)
	}
}

func TestSSEProxyTransport_NonSSEResponse(t *testing.T) {
	// Create a regular JSON server
	jsonServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"result": "ok"}`))
	}))
	defer jsonServer.Close()

	var callbackCalled bool
	rec := httptest.NewRecorder()
	transport := newSSEProxyTransport(
		http.DefaultTransport,
		rec,
		DialectAnthropic,
		func(resp *http.Response, body []byte, usage Usage) {
			callbackCalled = true
		},
	)

	// Make request through transport
	req, _ := http.NewRequest("POST", jsonServer.URL+"/v1/messages", nil)
	resp, err := transport.RoundTrip(req)

	// Should return normal response for non-SSE
	if err != nil {
		t.Errorf("Unexpected error: %v", err)
	}
	if resp == nil {
		t.Fatal("Expected response for non-SSE")
	}
	if resp.StatusCode != http.StatusOK {
		t.Errorf("Response status = %d, want %d", resp.StatusCode, http.StatusOK)
	}

	// Callback should NOT be called for non-SSE
	if callbackCalled {
		t.Error("Callback should not be called for non-SSE responses")
	}

	// Read body
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != `{"result": "ok"}` {
		t.Errorf("Response body = %q, want %q", string(body), `{"result": "ok"}`)
	}
}

func TestSSEProxyTransport_StreamingBehavior(t *testing.T) {
	// Create a slow SSE server to verify streaming behavior
	chunkSent := make(chan struct{})
	sseServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)

		flusher := w.(http.Flusher)

		// Send first chunk
		w.Write([]byte("data: first\n\n"))
		flusher.Flush()
		close(chunkSent)

		// Wait a bit then send second chunk
		time.Sleep(50 * time.Millisecond)
		w.Write([]byte("data: second\n\n"))
		flusher.Flush()
	}))
	defer sseServer.Close()

	// Use a pipe-based writer to verify streaming
	pr, pw := io.Pipe()
	defer pr.Close()
	defer pw.Close()

	// Custom response writer using pipe
	pipeWriter := &pipeResponseWriter{
		header: make(http.Header),
		pw:     pw,
	}

	go func() {
		transport := newSSEProxyTransport(
			http.DefaultTransport,
			pipeWriter,
			DialectAnthropic,
			nil,
		)

		req, _ := http.NewRequest("POST", sseServer.URL+"/v1/messages", nil)
		transport.RoundTrip(req)
	}()

	// Wait for first chunk to be sent
	select {
	case <-chunkSent:
	case <-time.After(time.Second):
		t.Fatal("Timed out waiting for first chunk")
	}

	// Read from pipe - should get first chunk immediately without waiting for stream to complete
	scanner := bufio.NewScanner(pr)
	if !scanner.Scan() {
		t.Fatal("Expected to read first line")
	}
	firstLine := scanner.Text()
	if firstLine != "data: first" {
		t.Errorf("First line = %q, want %q", firstLine, "data: first")
	}
}

// pipeResponseWriter implements http.ResponseWriter for pipe-based testing
type pipeResponseWriter struct {
	header     http.Header
	statusCode int
	pw         *io.PipeWriter
}

func (p *pipeResponseWriter) Header() http.Header {
	return p.header
}

func (p *pipeResponseWriter) WriteHeader(statusCode int) {
	p.statusCode = statusCode
}

func (p *pipeResponseWriter) Write(data []byte) (int, error) {
	return p.pw.Write(data)
}

func (p *pipeResponseWriter) Flush() {
	// Pipe is unbuffered, so no explicit flush needed
}

func TestSSEProxyTransport_LargeStream(t *testing.T) {
	// Test handling of large SSE streams
	var totalEvents int
	sseServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)

		flusher := w.(http.Flusher)

		// Send many events
		for i := 0; i < 100; i++ {
			w.Write([]byte("data: event\n\n"))
			flusher.Flush()
			totalEvents++
		}
	}))
	defer sseServer.Close()

	var callbackBody []byte
	rec := httptest.NewRecorder()
	transport := newSSEProxyTransport(
		http.DefaultTransport,
		rec,
		DialectAnthropic,
		func(resp *http.Response, body []byte, usage Usage) {
			callbackBody = body
		},
	)

	req, _ := http.NewRequest("POST", sseServer.URL+"/v1/messages", nil)
	_, err := transport.RoundTrip(req)

	if err != errSSEHandled {
		t.Errorf("Expected errSSEHandled, got %v", err)
	}

	// Verify all events were captured
	eventCount := bytes.Count(callbackBody, []byte("data: event\n\n"))
	if eventCount != 100 {
		t.Errorf("Captured %d events, want 100", eventCount)
	}

	// Verify recorder got same events
	recEventCount := bytes.Count(rec.Body.Bytes(), []byte("data: event\n\n"))
	if recEventCount != 100 {
		t.Errorf("Recorder got %d events, want 100", recEventCount)
	}
}

func TestSSEProxyTransport_WithInterceptor(t *testing.T) {
	// Build a realistic Anthropic SSE stream with a blocked tool_use.
	sseInput := buildAnthropicSSE("get_weather", "toolu_01A09q90qw90lq917835lq9")

	// Create an SSE server that returns the stream.
	sseServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)

		flusher := w.(http.Flusher)
		// Write line-by-line to simulate realistic streaming.
		for _, line := range strings.Split(sseInput, "\n") {
			w.Write([]byte(line + "\n"))
			flusher.Flush()
		}
	}))
	defer sseServer.Close()

	// Registry: get_weather from "weather-server"
	reg := mcpregistry.NewRegistry()
	reg.Register("weather-server", "stdio", "", []mcpregistry.ToolInfo{
		{Name: "get_weather", Hash: "abc123"},
	})

	// Policy: denylist blocking get_weather
	policy := mcpinspect.NewPolicyEvaluator(config.SandboxMCPConfig{
		EnforcePolicy: true,
		ToolPolicy:    "denylist",
		DeniedTools:   []config.MCPToolRule{{Server: "*", Tool: "get_weather"}},
	})

	// Collect event callbacks.
	var events []mcpinspect.MCPToolCallInterceptedEvent
	onEvent := func(evt mcpinspect.MCPToolCallInterceptedEvent) {
		events = append(events, evt)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	// Track callback body.
	var callbackBody []byte
	rec := httptest.NewRecorder()
	transport := newSSEProxyTransport(
		http.DefaultTransport,
		rec,
		DialectAnthropic,
		func(resp *http.Response, body []byte, usage Usage) {
			callbackBody = body
		},
	)

	// Configure the interceptor on the transport.
	transport.SetInterceptor(reg, policy, DialectAnthropic, "sess_1", "req_1", onEvent, logger, nil, nil, nil)

	// Make request through transport.
	req, _ := http.NewRequest("POST", sseServer.URL+"/v1/messages", nil)
	_, err := transport.RoundTrip(req)

	if err != errSSEHandled {
		t.Fatalf("Expected errSSEHandled, got %v", err)
	}

	clientOutput := rec.Body.String()

	// 1. The blocked tool_use content_block_start must NOT appear in client output.
	if strings.Contains(clientOutput, `"type":"tool_use"`) {
		t.Error("blocked tool_use should be suppressed from client output")
	}

	// 2. The replacement text should appear.
	if !strings.Contains(clientOutput, "[agentsh] Tool 'get_weather' blocked by policy") {
		t.Error("replacement text should appear in client output")
	}

	// 3. The original text block should pass through.
	if !strings.Contains(clientOutput, "Let me check the weather.") {
		t.Error("original text block should pass through")
	}

	// 4. The callback body should also have the replacement (not the original tool_use).
	if callbackBody == nil {
		t.Fatal("callback was not called")
	}
	callbackStr := string(callbackBody)
	if strings.Contains(callbackStr, `"type":"tool_use"`) {
		t.Error("callback body should not contain blocked tool_use")
	}
	if !strings.Contains(callbackStr, "[agentsh] Tool 'get_weather' blocked by policy") {
		t.Error("callback body should contain replacement text")
	}

	// 5. An intercept event should have been fired.
	if len(events) != 1 {
		t.Fatalf("expected 1 intercept event, got %d", len(events))
	}
	if events[0].Action != "block" {
		t.Errorf("expected action=block, got %q", events[0].Action)
	}
	if events[0].ToolName != "get_weather" {
		t.Errorf("expected tool=get_weather, got %q", events[0].ToolName)
	}

	// 6. Verify headers were forwarded.
	if rec.Header().Get("Content-Type") != "text/event-stream" {
		t.Errorf("Content-Type = %q, want text/event-stream", rec.Header().Get("Content-Type"))
	}
}

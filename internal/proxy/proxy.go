package proxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/agentsh/agentsh/internal/config"
	"github.com/agentsh/agentsh/internal/mcpinspect"
	"github.com/agentsh/agentsh/internal/mcpregistry"
	"github.com/agentsh/agentsh/internal/policy"
)

// tpmFallbackTokenCharge is the conservative token charge applied when TPM
// limiting is enabled but the response contains no parseable usage data.
// This prevents fail-open bypass by providers/stream modes that omit usage.
const tpmFallbackTokenCharge = 200

// maxBufferedBodyBytes caps every request/response body the proxy buffers in
// memory (LLM and declared-service paths, and the SSE log accumulator). A
// multi-GB body from the agent or a compromised upstream would otherwise OOM
// the supervisor process-wide. Bodies above the cap are refused instead of
// read in full.
const maxBufferedBodyBytes = 32 << 20

// errBodyTooLarge reports a body that exceeded maxBufferedBodyBytes.
var errBodyTooLarge = fmt.Errorf("body exceeds %d bytes", maxBufferedBodyBytes)

// readBodyLimited reads r in full, up to maxBufferedBodyBytes.
func readBodyLimited(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxBufferedBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > maxBufferedBodyBytes {
		return nil, errBodyTooLarge
	}
	return b, nil
}

// Config holds the proxy configuration using config package types.
type Config struct {
	// SessionID is the current session ID (set by agentsh).
	SessionID string

	// Proxy contains proxy mode and upstream settings.
	Proxy config.ProxyConfig

	// DLP is the DLP configuration.
	DLP config.DLPConfig

	// Storage is the storage configuration.
	Storage config.LLMStorageConfig

	// MCP is the MCP security policy configuration.
	MCP config.SandboxMCPConfig
}

// Proxy is an HTTP proxy that intercepts LLM API requests.
type Proxy struct {
	cfg             Config
	detector        *DialectDetector
	rewriter        *RequestRewriter
	dlp             *DLPProcessor
	storage         *Storage
	logger          *slog.Logger
	isCustomOpenAI  bool
	chatGPTUpstream *url.URL
	registry        *mcpregistry.Registry
	// policy is immutable after construction — set once in New(), never changed.
	policy *mcpinspect.PolicyEvaluator
	// onInterceptEvent is called for each MCP tool call intercept event.
	// Set via SetEventCallback; the API layer uses it to persist events.
	onInterceptEvent func(mcpinspect.MCPToolCallInterceptedEvent)
	// sessionAnalyzer detects cross-server attack patterns. When non-nil,
	// tool calls are checked against cross-server rules before regular policy.
	sessionAnalyzer *mcpinspect.SessionAnalyzer
	// rateLimiter applies per-server rate limits to MCP tool calls.
	rateLimiter *mcpinspect.RateLimiterRegistry
	// llmRateLimiter enforces RPM and TPM limits on LLM API calls.
	llmRateLimiter *LLMRateLimiter
	// bodyBudget bounds aggregate buffered body memory across in-flight LLM
	// and declared-service requests, independent of TPM.
	bodyBudget *bodyBudget
	// hookRegistry dispatches pre/post hooks for credential
	// substitution, leak detection, and other per-request extensions.
	hookRegistry *Registry

	server   *http.Server
	listener net.Listener
	// listenerAddr is the bound address of listener as a string. Captured
	// once in Start so EnvVars can build base URLs without racing Stop.
	listenerAddr string
	// httpServices holds the declared http_services from policy. Used by
	// EnvVars to emit one <NAME>_API_URL env var per entry. Replaced whole
	// by SetHTTPServices — never appended in place.
	httpServices []policy.HTTPService
	// policyEngine is wired by SetPolicyEngine during startup and is the
	// source of truth for http_services dispatch in ServeHTTP. Reads are
	// serialized with mu so dispatch cannot race with a late configure.
	policyEngine *policy.Engine
	// httpSvcTransport is the RoundTripper used to forward declared-service
	// requests to their upstreams. nil means use http.DefaultTransport.
	// Tests inject a fake via SetHTTPServiceTransportForTest.
	httpSvcTransport http.RoundTripper
	// httpSvcApprovals gates the `approve` decision in the declared-service
	// forwarding path. When nil, approve falls through to a 501 (operator
	// hasn't wired a real manager yet). Wired in production from app.go via
	// SetHTTPServiceApprovals. Tests install a fake via SetApprovalsForTest.
	httpSvcApprovals HTTPServiceApprovalsManager
	mu               sync.Mutex
}

// New creates a new LLM proxy.
func New(cfg Config, storagePath string, logger *slog.Logger) (*Proxy, error) {
	if logger == nil {
		logger = slog.Default()
	}

	// Run retention cleanup asynchronously if configured.
	// storagePath is the base sessions directory used by NewStorage, for example
	// ~/.agentsh/sessions.
	if storagePath != "" && (cfg.Storage.Retention.MaxAgeDays > 0 || cfg.Storage.Retention.MaxSizeMB > 0) {
		retentionCfg := RetentionConfig{
			MaxAgeDays: cfg.Storage.Retention.MaxAgeDays,
			MaxSizeMB:  cfg.Storage.Retention.MaxSizeMB,
			Eviction:   cfg.Storage.Retention.Eviction,
		}
		go RunRetention(storagePath, retentionCfg, cfg.SessionID, logger)
	}

	// Build dialect configs with any overrides from ProxyConfig.Providers
	configs := DefaultDialectConfigs()
	if cfg.Proxy.Providers.Anthropic != "" {
		if u, err := parseURL(cfg.Proxy.Providers.Anthropic); err == nil {
			configs[DialectAnthropic].Upstream = u
		}
	}
	if cfg.Proxy.Providers.OpenAI != "" {
		if u, err := parseURL(cfg.Proxy.Providers.OpenAI); err == nil {
			configs[DialectOpenAI].Upstream = u
		}
	}

	// Parse ChatGPT upstream for fallback
	chatGPTURL, _ := parseURL(chatGPTUpstream)

	detector := NewDialectDetector(configs)
	rewriter := NewRequestRewriter(detector)
	dlp := NewDLPProcessor(cfg.DLP)
	storage, err := NewStorage(storagePath, cfg.SessionID, cfg.Storage.StoreBodies)
	if err != nil {
		return nil, fmt.Errorf("create storage: %w", err)
	}

	llmRL := NewLLMRateLimiter(cfg.Proxy.RateLimits)

	return &Proxy{
		cfg:             cfg,
		detector:        detector,
		rewriter:        rewriter,
		dlp:             dlp,
		storage:         storage,
		logger:          logger,
		isCustomOpenAI:  cfg.Proxy.Providers.IsCustomOpenAI(),
		chatGPTUpstream: chatGPTURL,
		policy:          newPolicyEvaluator(cfg.MCP),
		rateLimiter:     newRateLimiter(cfg.MCP),
		llmRateLimiter:  llmRL,
		bodyBudget:      newBodyBudget(maxAggregateBufferedBytes),
		hookRegistry:    NewRegistry(),
	}, nil
}

// newPolicyEvaluator creates a PolicyEvaluator if policy enforcement is enabled.
func newPolicyEvaluator(mcpCfg config.SandboxMCPConfig) *mcpinspect.PolicyEvaluator {
	if !mcpCfg.EnforcePolicy {
		return nil
	}
	return mcpinspect.NewPolicyEvaluator(mcpCfg)
}

func newRateLimiter(mcpCfg config.SandboxMCPConfig) *mcpinspect.RateLimiterRegistry {
	if !mcpCfg.RateLimits.Enabled {
		return nil
	}
	return mcpinspect.NewRateLimiterRegistry(mcpCfg.RateLimits)
}

func (p *Proxy) versionPinCfg() *config.MCPVersionPinningConfig {
	if !p.cfg.MCP.VersionPinning.Enabled {
		return nil
	}
	return &p.cfg.MCP.VersionPinning
}

// hasInterception returns true if any MCP interception control is active
// (policy, rate limiter, or version pinning). Used to determine whether to
// run the interception pipeline, even when EnforcePolicy is false.
func (p *Proxy) hasInterception() bool {
	return p.policy != nil || p.rateLimiter != nil || p.versionPinCfg() != nil
}

// SetRegistry sets the MCP tool registry on the proxy. It is safe for
// concurrent use and is called once the shim has finished discovering tools.
func (p *Proxy) SetRegistry(r *mcpregistry.Registry) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.registry = r
}

// HookRegistry returns the proxy's hook registry. Callers use this to
// register Hook implementations that participate in the request pipeline.
func (p *Proxy) HookRegistry() *Registry {
	return p.hookRegistry
}

// SetEventCallback sets a callback that is invoked for each MCP tool call
// intercept event. It is safe for concurrent use.
func (p *Proxy) SetEventCallback(fn func(mcpinspect.MCPToolCallInterceptedEvent)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.onInterceptEvent = fn
}

// getEventCallback returns the current event callback in a thread-safe manner.
func (p *Proxy) getEventCallback() func(mcpinspect.MCPToolCallInterceptedEvent) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.onInterceptEvent
}

// SetSessionAnalyzer sets the cross-server analyzer on the proxy. It is safe
// for concurrent use and is called once the analyzer has been created.
func (p *Proxy) SetSessionAnalyzer(analyzer *mcpinspect.SessionAnalyzer) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sessionAnalyzer = analyzer
}

// getSessionAnalyzer returns the current session analyzer in a thread-safe manner.
func (p *Proxy) getSessionAnalyzer() *mcpinspect.SessionAnalyzer {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.sessionAnalyzer
}

// getUpstreamForRequest returns the appropriate upstream URL for the request.
// For OpenAI dialect with default URL, it checks if this is a ChatGPT OAuth
// token and routes to ChatGPT backend if so.
func (p *Proxy) getUpstreamForRequest(r *http.Request, dialect Dialect) *url.URL {
	if dialect == DialectOpenAI && !p.isCustomOpenAI && IsChatGPTToken(r) {
		return p.chatGPTUpstream
	}
	return p.detector.GetUpstream(dialect)
}

// Start starts the proxy server.
func (p *Proxy) Start(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	addr := fmt.Sprintf("127.0.0.1:%d", p.cfg.Proxy.Port)
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	p.listener = listener
	p.listenerAddr = listener.Addr().String()

	p.server = &http.Server{
		Handler:      p,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 5 * time.Minute, // Long timeout for streaming responses
		IdleTimeout:  60 * time.Second,
	}

	go func() {
		if err := p.server.Serve(listener); err != nil && err != http.ErrServerClosed {
			p.logger.Error("proxy server error", "error", err)
		}
	}()

	p.logger.Info("proxy started", "addr", listener.Addr().String())
	return nil
}

// Stop stops the proxy server.
func (p *Proxy) Stop(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.server != nil {
		if err := p.server.Shutdown(ctx); err != nil {
			return fmt.Errorf("shutdown: %w", err)
		}
	}

	if err := p.storage.Close(); err != nil {
		return fmt.Errorf("close storage: %w", err)
	}

	p.logger.Info("proxy stopped")
	return nil
}

// Addr returns the proxy's listening address.
func (p *Proxy) Addr() net.Addr {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.listener == nil {
		return nil
	}
	return p.listener.Addr()
}

// ServeHTTP implements http.Handler.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	requestID := generateRequestID()
	startTime := time.Now()

	// Declared HTTP service dispatch — check before LLM dialect detection.
	if name, rest, ok := p.declaredService(r.URL.Path); ok {
		p.serveDeclaredService(w, r, name, rest, requestID, startTime)
		return
	} else if name != "" {
		// Path starts with /svc/<name>/ but the service is not declared.
		// Return a dedicated 404 instead of falling through to dialect
		// detection, so operators aren't confused by "unknown LLM dialect".
		http.Error(w, "no such service", http.StatusNotFound)
		return
	}

	// Detect dialect
	dialect := p.detector.Detect(r)
	if dialect == DialectUnknown {
		p.logger.Warn("unknown dialect", "path", r.URL.Path, "request_id", requestID)
		http.Error(w, "unknown LLM dialect", http.StatusBadRequest)
		return
	}

	// Extract session ID from header or use configured one
	sessionID := r.Header.Get("X-Session-ID")
	if sessionID == "" {
		sessionID = p.cfg.SessionID
	}

	// Check RPM rate limit before processing the request
	if !p.llmRateLimiter.AllowRequest() {
		p.logger.Warn("LLM API rate limited (RPM)", "request_id", requestID, "session_id", sessionID)
		w.Header().Set("Retry-After", "5")
		http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
		return
	}

	// Check TPM budget — block if token budget is depleted from previous responses
	if !p.llmRateLimiter.TokenBudgetAvailable() {
		p.logger.Warn("LLM API rate limited (TPM)", "request_id", requestID, "session_id", sessionID)
		w.Header().Set("Retry-After", "10")
		http.Error(w, "token budget exceeded", http.StatusTooManyRequests)
		return
	}

	// Acquire an in-flight slot to bound concurrent requests when TPM is
	// enabled. This prevents bulk overspend from requests that pass the
	// pre-check before post-response token accounting occurs.
	// Non-blocking: reject immediately if concurrency cap is reached.
	if l := p.llmRateLimiter; l.inFlightEnabled() {
		if acquired := l.AcquireInFlight(); acquired {
			defer l.ReleaseInFlight()
		} else {
			p.logger.Warn("LLM API rate limited (concurrency)", "request_id", requestID, "session_id", sessionID)
			w.Header().Set("Retry-After", "1")
			http.Error(w, "too many concurrent requests", http.StatusTooManyRequests)
			return
		}
	}

	p.logger.Debug("proxying request",
		"request_id", requestID,
		"dialect", dialect,
		"path", r.URL.Path,
		"session_id", sessionID,
	)

	// Read and process request body
	budget := p.bodyBudget.begin()
	defer budget.releaseAll()

	var reqBody []byte
	var dlpResult *DLPResult
	if r.Body != nil {
		body, err := budget.readLimited(r.Body)
		if err != nil {
			p.logger.Error("read request body", "error", err, "request_id", requestID)
			if errors.Is(err, errBodyTooLarge) {
				http.Error(w, err.Error(), http.StatusRequestEntityTooLarge)
				return
			}
			if errors.Is(err, errBufferBudgetExceeded) {
				w.Header().Set("Retry-After", "1")
				http.Error(w, err.Error(), http.StatusTooManyRequests)
				return
			}
			http.Error(w, "failed to read request body", http.StatusInternalServerError)
			return
		}
		r.Body.Close()

		// Apply DLP
		dlpResult = p.dlp.Process(body, dialect)
		reqBody = dlpResult.ProcessedData

		// Replace body with processed version
		r.Body = io.NopCloser(bytes.NewReader(reqBody))
		r.ContentLength = int64(len(reqBody))
	}

	// reqCtx is declared here so the ModifyResponse closure captures it.
	var reqCtx *RequestContext

	// Apply pre-hooks (leak guard, credential substitution).
	if p.hookRegistry != nil {
		reqCtx = &RequestContext{
			RequestID:   requestID,
			SessionID:   sessionID,
			ServiceName: "",
			StartTime:   startTime,
			Attrs:       make(map[string]any),
		}
		if err := p.hookRegistry.ApplyPreHooks("", r, reqCtx); err != nil {
			var abortErr *HookAbortError
			if errors.As(err, &abortErr) {
				code := abortErr.StatusCode
				if code < 400 || code > 599 {
					code = http.StatusBadGateway
				}
				http.Error(w, abortErr.Message, code)
			} else {
				p.logger.Error("pre-hook failed", "error", err, "request_id", requestID)
				http.Error(w, "hook error", http.StatusBadGateway)
			}
			return
		}
		// Update reqBody to reflect any substitution by hooks.
		if r.Body != nil {
			hookBody, readErr := budget.readLimited(r.Body)
			switch {
			case readErr == nil:
				reqBody = hookBody
				r.Body = io.NopCloser(bytes.NewReader(reqBody))
				r.ContentLength = int64(len(reqBody))
			case errors.Is(readErr, errBodyTooLarge):
				http.Error(w, readErr.Error(), http.StatusRequestEntityTooLarge)
				return
			case errors.Is(readErr, errBufferBudgetExceeded):
				w.Header().Set("Retry-After", "1")
				http.Error(w, readErr.Error(), http.StatusTooManyRequests)
				return
			}
		}
	}

	// Get upstream URL (may route to ChatGPT for OAuth tokens)
	upstream := p.getUpstreamForRequest(r, dialect)

	// Rewrite request for upstream
	outReq, err := p.rewriter.Rewrite(r, dialect, upstream)
	if err != nil {
		p.logger.Error("rewrite request", "error", err, "request_id", requestID)
		http.Error(w, "failed to rewrite request", http.StatusInternalServerError)
		return
	}

	// Log request before proxying
	p.logRequest(requestID, sessionID, dialect, outReq, reqBody, dlpResult)

	// Create SSE-aware transport that handles streaming responses.
	// When MCP policy is enabled, the transport uses an SSEInterceptor
	// for real-time tool call blocking.
	sseTransport := newSSEProxyTransport(
		http.DefaultTransport,
		w,
		dialect,
		func(resp *http.Response, body []byte, usage Usage) {
			// Usage is extracted from the full stream, not the capped log body.
			p.logResponseWithUsage(requestID, sessionID, resp, body, startTime, usage)
		},
	)

	// Configure real-time MCP interception if any control is active.
	if reg := p.getRegistry(); reg != nil && p.hasInterception() {
		sseTransport.SetInterceptor(
			reg, p.policy, dialect,
			sessionID, requestID,
			p.getEventCallback(),
			p.logger,
			p.getSessionAnalyzer(),
			p.rateLimiter,
			p.versionPinCfg(),
		)
	}

	// Create reverse proxy for this request
	proxy := &httputil.ReverseProxy{
		Director: func(req *http.Request) {
			req.URL.Scheme = upstream.Scheme
			req.URL.Host = upstream.Host
			req.Host = upstream.Host
		},
		Transport: sseTransport,
		ModifyResponse: func(resp *http.Response) error {
			// Read body for both logging and MCP interception.
			var respBody []byte
			if resp.Body != nil {
				body, err := budget.readLimited(resp.Body)
				if err != nil {
					p.logger.Error("read response body", "error", err, "request_id", requestID)
					// Record the refusal before answering 502: the client never
					// sees this response, so nothing downstream would audit it
					// or charge its tokens.
					p.logRejectedResponse(requestID, sessionID, resp, startTime)
					// Returning the error makes ReverseProxy answer 502 instead
					// of forwarding a truncated body.
					return err
				}
				respBody = body
			}

			// Apply post-hooks (credential scrubbing).
			if p.hookRegistry != nil && reqCtx != nil {
				// Put body back so hooks can read/modify it.
				resp.Body = io.NopCloser(bytes.NewReader(respBody))
				resp.ContentLength = int64(len(respBody))
				if hookErr := p.hookRegistry.ApplyPostHooks(reqCtx.ServiceName, resp, reqCtx); hookErr != nil {
					p.logger.Warn("post-hook error", "error", hookErr, "request_id", requestID)
				}
				// Re-read body in case a hook replaced it.
				if resp.Body != nil {
					hookBody, readErr := budget.readLimited(resp.Body)
					if readErr == nil {
						respBody = hookBody
						resp.Body = io.NopCloser(bytes.NewReader(respBody))
						resp.ContentLength = int64(len(respBody))
					} else {
						p.logger.Warn("post-hook response body not buffered", "error", readErr, "request_id", requestID)
					}
				}
			}

			// MCP tool call interception (non-SSE only; SSE handled by SSEInterceptor).
			if reg := p.getRegistry(); reg != nil && p.hasInterception() && resp.StatusCode == http.StatusOK {
				result := interceptMCPToolCalls(respBody, dialect, reg, p.policy, requestID, sessionID, p.getSessionAnalyzer(), p.rateLimiter, p.versionPinCfg())
				for _, ev := range result.Events {
					p.logger.Info("mcp tool call intercepted",
						"tool", ev.ToolName, "action", ev.Action,
						"server", ev.ServerID, "request_id", requestID)
				}
				if cb := p.getEventCallback(); cb != nil {
					for _, ev := range result.Events {
						cb(ev)
					}
				}
				if result.HasBlocked && result.RewrittenBody != nil {
					respBody = result.RewrittenBody
				}
			}

			// Put body back for client.
			resp.Body = io.NopCloser(bytes.NewReader(respBody))
			resp.ContentLength = int64(len(respBody))
			resp.Header.Set("Content-Length", fmt.Sprintf("%d", len(respBody)))

			// Log response with the (possibly rewritten) body.
			p.logResponseDirect(requestID, sessionID, dialect, resp, respBody, startTime)
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			// Don't log errSSEHandled - it's expected when SSE was handled directly
			if errors.Is(err, errSSEHandled) {
				return
			}
			p.logger.Error("proxy error", "error", err, "request_id", requestID)
			http.Error(w, "proxy error", http.StatusBadGateway)
		},
	}

	// Proxy the request
	proxy.ServeHTTP(w, outReq)
}

// logRequest logs the outgoing request to storage.
func (p *Proxy) logRequest(requestID, sessionID string, dialect Dialect, r *http.Request, body []byte, dlpResult *DLPResult) {
	entry := &RequestLogEntry{
		ID:        requestID,
		SessionID: sessionID,
		Timestamp: time.Now().UTC(),
		Dialect:   dialect,
		Request: RequestInfo{
			Method:   r.Method,
			Path:     r.URL.Path,
			Headers:  sanitizeHeaders(r.Header),
			BodySize: len(body),
			BodyHash: HashBody(body),
		},
	}

	if dlpResult != nil && len(dlpResult.Redactions) > 0 {
		entry.DLP = &DLPInfo{
			Redactions: dlpResult.Redactions,
		}
	}

	if err := p.storage.LogRequest(entry); err != nil {
		p.logger.Error("log request", "error", err, "request_id", requestID)
	}

	// Store full body if enabled
	if err := p.storage.StoreRequestBody(requestID, body); err != nil {
		p.logger.Error("store request body", "error", err, "request_id", requestID)
	}
}

// logResponse logs the response to storage.
func (p *Proxy) logResponse(requestID, sessionID string, dialect Dialect, resp *http.Response, startTime time.Time, dlpResult *DLPResult) {
	// Read response body for usage extraction
	// We must buffer it to put it back for the client
	var respBody []byte
	if resp.Body != nil {
		body, err := readBodyLimited(resp.Body)
		if err != nil {
			p.logger.Error("read response body", "error", err, "request_id", requestID)
		} else {
			respBody = body
			// Put the body back for the client
			resp.Body = io.NopCloser(bytes.NewReader(body))
		}
	}

	p.logResponseDirect(requestID, sessionID, dialect, resp, respBody, startTime)
}

// logRejectedResponse audits a response the proxy refused to buffer and
// answered with 502 instead. Without it an over-cap reply leaves no response
// event and no token charge, so a provider could send huge bodies and never
// consume the TPM budget. The body is not stored: it was never read.
func (p *Proxy) logRejectedResponse(requestID, sessionID string, resp *http.Response, startTime time.Time) {
	rejected := &http.Response{
		StatusCode: http.StatusBadGateway,
		Header:     resp.Header,
	}
	p.logResponseWithUsage(requestID, sessionID, rejected, nil, startTime, Usage{})
}

// logResponseDirect extracts usage and logs a fully buffered response.
func (p *Proxy) logResponseDirect(requestID, sessionID string, dialect Dialect, resp *http.Response, respBody []byte, startTime time.Time) {
	// Extract token usage from the response.
	// Use Content-Type to detect SSE streams rather than body prefix heuristics.
	var usage Usage
	if IsSSEResponse(resp) {
		usage = ExtractSSEUsage(respBody, dialect)
	} else {
		usage = ExtractUsage(respBody, dialect)
	}
	p.logResponseWithUsage(requestID, sessionID, resp, respBody, startTime, usage)
}

func (p *Proxy) logResponseWithUsage(requestID, sessionID string, resp *http.Response, respBody []byte, startTime time.Time, usage Usage) {
	// Consume tokens from the TPM budget for rate limiting.
	// When TPM is enabled but usage is absent/unparseable, apply a
	// conservative fallback charge to prevent fail-open bypass.
	totalTokens := usage.InputTokens + usage.OutputTokens
	if totalTokens > 0 {
		p.llmRateLimiter.ConsumeTokens(totalTokens)
	} else if p.llmRateLimiter.TPMEnabled() && !usage.HasUsage {
		p.llmRateLimiter.ConsumeTokens(tpmFallbackTokenCharge)
	}

	entry := &ResponseLogEntry{
		RequestID:  requestID,
		SessionID:  sessionID,
		Timestamp:  time.Now().UTC(),
		DurationMs: time.Since(startTime).Milliseconds(),
		Response: ResponseInfo{
			Status:   resp.StatusCode,
			Headers:  sanitizeHeaders(resp.Header),
			BodySize: len(respBody),
			BodyHash: HashBody(respBody),
		},
		Usage: usage,
	}

	// Log usage to structured logger for observability
	if usage.InputTokens > 0 || usage.OutputTokens > 0 {
		p.logger.Debug("response with usage",
			"request_id", requestID,
			"input_tokens", usage.InputTokens,
			"output_tokens", usage.OutputTokens,
		)
	}

	if err := p.storage.LogResponse(entry); err != nil {
		p.logger.Error("log response", "error", err, "request_id", requestID)
	}

	// Store full body if enabled
	if err := p.storage.StoreResponseBody(requestID, respBody); err != nil {
		p.logger.Error("store response body", "error", err, "request_id", requestID)
	}
}

// sanitizeHeaders removes sensitive headers from logging.
func sanitizeHeaders(h http.Header) map[string][]string {
	result := make(map[string][]string)
	for k, v := range h {
		lk := http.CanonicalHeaderKey(k)
		switch lk {
		case "Authorization", "X-Api-Key", "Api-Key":
			result[k] = []string{"[REDACTED]"}
		default:
			result[k] = v
		}
	}
	return result
}

func generateRequestID() string {
	b := make([]byte, 8)
	rand.Read(b)
	return "req_" + hex.EncodeToString(b)
}

func parseURL(s string) (*url.URL, error) {
	return url.Parse(s)
}

// SetHTTPServices stores the declared HTTP services for env var injection.
// Called once during proxy startup in app.go. Thread-safe. The slice is
// stored as-is — SetHTTPServices replaces it whole on each call and
// EnvVars snapshots it under lock, so no in-place mutation is safe.
func (p *Proxy) SetHTTPServices(svcs []policy.HTTPService) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.httpServices = svcs
}

// setAddrForTest lets tests populate the listener address without
// actually binding a socket. Unexported to keep it out of the public API.
func (p *Proxy) setAddrForTest(addr string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.listenerAddr = addr
}

// EnvVars returns the environment variables to set for the agent process.
// In addition to the LLM base URLs, this includes one <NAME>_API_URL entry
// per declared http_services entry, each pointing at /svc/<name> on the
// proxy listener so cooperating child processes can route through the
// gateway via a base URL override.
func (p *Proxy) EnvVars() map[string]string {
	p.mu.Lock()
	addr := p.listenerAddr
	svcs := p.httpServices
	p.mu.Unlock()

	if addr == "" {
		return nil
	}

	baseURL := "http://" + addr
	env := map[string]string{
		"ANTHROPIC_BASE_URL": baseURL,
		"OPENAI_BASE_URL":    baseURL,
		// Session ID is passed so agent can include it in headers
		// for correlation when using external proxy
		"AGENTSH_SESSION_ID": p.cfg.SessionID,
	}
	for _, svc := range svcs {
		name := svc.ExposeAs
		if name == "" {
			name = strings.ToUpper(svc.Name) + "_API_URL"
		}
		env[name] = baseURL + "/svc/" + svc.Name
	}
	return env
}

// ProxyStatus contains the complete status of the proxy.
type ProxyStatus struct {
	State                  string   `json:"state"`
	Address                string   `json:"address"`
	Mode                   string   `json:"mode"`
	DLPMode                string   `json:"dlp_mode"`
	ActivePatterns         int      `json:"active_patterns"`
	PatternNames           []string `json:"pattern_names,omitempty"`
	TotalRequests          int      `json:"total_requests"`
	RequestsWithRedactions int      `json:"requests_with_redactions"`
	TotalInputTokens       int      `json:"total_input_tokens"`
	TotalOutputTokens      int      `json:"total_output_tokens"`
}

// Stats returns the current proxy status including usage statistics.
func (p *Proxy) Stats() (ProxyStatus, error) {
	status := ProxyStatus{
		Mode:           "embedded",
		DLPMode:        p.dlp.Mode(),
		ActivePatterns: p.dlp.PatternCount(),
		PatternNames:   p.dlp.PatternNames(),
	}

	p.mu.Lock()
	if p.listener != nil {
		status.State = "running"
		status.Address = p.listener.Addr().String()
	} else {
		status.State = "stopped"
		status.Address = ""
	}
	p.mu.Unlock()

	// Get stats from storage
	stats, err := p.storage.GetStats()
	if err != nil {
		return status, err
	}

	status.TotalRequests = stats.TotalRequests
	status.RequestsWithRedactions = stats.RequestsWithRedactions
	status.TotalInputTokens = stats.TotalInputTokens
	status.TotalOutputTokens = stats.TotalOutputTokens

	return status, nil
}

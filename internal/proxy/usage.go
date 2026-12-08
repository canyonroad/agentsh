// internal/proxy/usage.go
package proxy

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
)

// Usage represents normalized token usage from LLM responses.
// Different providers use different field names, but we normalize to
// input_tokens and output_tokens for consistent logging and cost attribution.
type Usage struct {
	InputTokens  int  `json:"input_tokens"`
	OutputTokens int  `json:"output_tokens"`
	HasUsage     bool `json:"-"` // true when the response contained a parseable usage field
}

// anthropicUsage represents the usage format in Anthropic API responses.
// Anthropic uses "input_tokens" and "output_tokens".
type anthropicUsage struct {
	Usage struct {
		InputTokens  int `json:"input_tokens"`
		OutputTokens int `json:"output_tokens"`
	} `json:"usage"`
}

// openAIUsage represents the usage format in OpenAI API responses.
// OpenAI uses "prompt_tokens" and "completion_tokens".
type openAIUsage struct {
	Usage struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
		TotalTokens      int `json:"total_tokens"`
	} `json:"usage"`
}

// ExtractUsage extracts token usage from an LLM response body.
// It normalizes the provider-specific field names to the standard
// InputTokens and OutputTokens fields.
//
// For Anthropic responses:
//
//	{"usage": {"input_tokens": 150, "output_tokens": 892}}
//
// For OpenAI/ChatGPT responses:
//
//	{"usage": {"prompt_tokens": 150, "completion_tokens": 892, "total_tokens": 1042}}
//
// Returns zero Usage if the body is empty, invalid JSON, or the dialect is unknown.
func ExtractUsage(body []byte, dialect Dialect) Usage {
	if len(body) == 0 {
		return Usage{}
	}

	switch dialect {
	case DialectAnthropic:
		return extractAnthropicUsage(body)
	case DialectOpenAI:
		return extractOpenAIUsage(body)
	default:
		return Usage{}
	}
}

// extractAnthropicUsage parses usage from Anthropic API responses.
func extractAnthropicUsage(body []byte) Usage {
	var resp anthropicUsage
	if err := json.Unmarshal(body, &resp); err != nil {
		return Usage{}
	}
	// Detect presence: if both tokens are zero, check whether the "usage"
	// object contains expected token fields (not just the "usage" key).
	hasUsage := resp.Usage.InputTokens > 0 || resp.Usage.OutputTokens > 0
	if !hasUsage {
		hasUsage = usageHasTokenFields(body, DialectAnthropic)
	}
	return Usage{
		InputTokens:  resp.Usage.InputTokens,
		OutputTokens: resp.Usage.OutputTokens,
		HasUsage:     hasUsage,
	}
}

// extractOpenAIUsage parses usage from OpenAI/ChatGPT API responses.
func extractOpenAIUsage(body []byte) Usage {
	var resp openAIUsage
	if err := json.Unmarshal(body, &resp); err != nil {
		return Usage{}
	}
	hasUsage := resp.Usage.PromptTokens > 0 || resp.Usage.CompletionTokens > 0
	if !hasUsage {
		hasUsage = usageHasTokenFields(body, DialectOpenAI)
	}
	return Usage{
		InputTokens:  resp.Usage.PromptTokens,
		OutputTokens: resp.Usage.CompletionTokens,
		HasUsage:     hasUsage,
	}
}

// usageHasTokenFields checks whether the "usage" object in body contains
// all expected token fields with valid numeric values for the given dialect.
// Requires both fields (e.g. input_tokens AND output_tokens for Anthropic)
// with numeric values to prevent partial, null, or malformed usage objects
// from suppressing fallback charges.
func usageHasTokenFields(body []byte, dialect Dialect) bool {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return false
	}
	usageRaw, ok := raw["usage"]
	if !ok {
		return false
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(usageRaw, &fields); err != nil {
		return false
	}
	switch dialect {
	case DialectAnthropic:
		return isNonNegativeInt(fields["input_tokens"]) && isNonNegativeInt(fields["output_tokens"])
	case DialectOpenAI:
		return isNonNegativeInt(fields["prompt_tokens"]) && isNonNegativeInt(fields["completion_tokens"])
	default:
		return false
	}
}

// isNonNegativeInt returns true if raw is a valid non-negative JSON integer.
// Rejects null, strings, booleans, negative numbers, and decimals/exponents
// that would coerce to zero when decoded into a Go int field.
func isNonNegativeInt(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	if s == "" {
		return false
	}
	n, err := strconv.Atoi(s)
	return err == nil && n >= 0
}

// sseEvent is a minimal structure for extracting usage from SSE event data lines.
// Anthropic SSE streams embed usage in message_start (input_tokens) and
// message_delta (output_tokens) events.
type sseEvent struct {
	Type    string          `json:"type"`
	Message json.RawMessage `json:"message"`
	Usage   json.RawMessage `json:"usage"`
}

// openAISSEChunk represents the final chunk in an OpenAI SSE stream that
// contains aggregated usage. Raw usage keeps malformed accounting fields from
// preventing MCP policy evaluation in chunks that also contain tool calls.
type openAISSEChunk struct {
	Usage json.RawMessage `json:"usage,omitempty"`
}

// ExtractSSEUsage extracts token usage from an SSE event stream body.
// It scans each "data:" line for usage information.
func ExtractSSEUsage(body []byte, dialect Dialect) Usage {
	extractor := sseUsageExtractor{dialect: dialect}
	_, _ = extractor.Write(body)
	extractor.finish()
	return extractor.usage
}

// extractSSEDataPayload extracts the JSON payload from an SSE data line.
// Handles both "data: {...}" (with space) and "data:{...}" (without space).
// Returns nil if the line is not a data line.
func extractSSEDataPayload(line []byte) []byte {
	line = bytes.TrimSpace(line)
	if bytes.HasPrefix(line, []byte("data: ")) {
		return line[6:]
	}
	if bytes.HasPrefix(line, []byte("data:")) {
		return line[5:]
	}
	return nil
}

// sseUsageExtractor keeps only the current event, independently of log capture.
// Interception supplies already-decoded single-line events; multiline events
// and unintercepted streams use the same framing and usage aggregation.
// shortcut: individual events over 32 MiB lose usage; upgrade when providers emit larger events.
type sseUsageExtractor struct {
	dialect Dialect
	usage   Usage
	line    []byte
	data    []byte

	dataLines    int
	discardLine  bool
	discardEvent bool
	parsed       bool
	anthropic    sseEvent
	openAI       openAISSEChunk
}

func (s *sseUsageExtractor) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		fragment, rest, complete := bytes.Cut(p, []byte("\n"))
		if !s.discardLine {
			if len(s.line)+len(fragment) > maxBufferedBodyBytes {
				s.discardLine = true
				s.discardEvent = true
				s.line = s.line[:0]
			} else {
				s.line = append(s.line, fragment...)
			}
		}
		if !complete {
			break
		}
		if !s.discardLine {
			s.addLine(s.line)
		}
		s.line = s.line[:0]
		s.discardLine = false
		p = rest
	}
	return n, nil
}

func (s *sseUsageExtractor) addLine(line []byte) {
	line = bytes.TrimRight(line, "\r")
	if len(line) == 0 {
		s.flushEvent()
		return
	}
	if s.discardEvent {
		return
	}
	if payload := extractSSEDataPayload(line); payload != nil {
		// Bound individual events too, so a missing separator cannot grow memory.
		size := len(s.data) + len(payload)
		if s.dataLines > 0 {
			size++
		}
		if size > maxBufferedBodyBytes {
			s.discardEvent = true
			s.data = s.data[:0]
			return
		}
		if s.dataLines > 0 {
			s.data = append(s.data, '\n')
		}
		s.data = append(s.data, payload...)
		s.dataLines++
	}
}

func (s *sseUsageExtractor) flushEvent() {
	if s.dataLines > 0 && !s.discardEvent {
		if s.parsed && s.dataLines == 1 {
			switch s.dialect {
			case DialectAnthropic:
				s.usage.addAnthropicSSEEvent(s.anthropic)
			case DialectOpenAI:
				s.usage.addOpenAISSEChunk(s.openAI, s.data)
			}
		} else {
			s.usage.addSSEEvent(s.data, s.dialect)
		}
	}
	s.data = s.data[:0]
	s.dataLines = 0
	s.parsed = false
	s.discardEvent = false
}

func (s *sseUsageExtractor) finish() {
	if len(s.line) > 0 && !s.discardLine {
		s.addLine(s.line)
	}
	s.line = s.line[:0]
	s.flushEvent()
}

func (total *Usage) addSSEEvent(data []byte, dialect Dialect) {
	switch dialect {
	case DialectAnthropic:
		var ev sseEvent
		if json.Unmarshal(data, &ev) == nil {
			total.addAnthropicSSEEvent(ev)
		}
	case DialectOpenAI:
		var chunk openAISSEChunk
		if json.Unmarshal(data, &chunk) == nil {
			total.addOpenAISSEChunk(chunk, data)
		}
	}
}

// Anthropic delta usage is cumulative, not additive.
func (total *Usage) addAnthropicSSEEvent(ev sseEvent) {
	var usage struct {
		InputTokens  int `json:"input_tokens"`
		OutputTokens int `json:"output_tokens"`
	}
	switch ev.Type {
	case "message_start":
		var message anthropicUsage
		if len(ev.Message) > 0 && json.Unmarshal(ev.Message, &message) != nil {
			return
		}
		total.InputTokens += message.Usage.InputTokens
		total.OutputTokens += message.Usage.OutputTokens
		total.HasUsage = true
	case "message_delta":
		if len(ev.Usage) > 0 && json.Unmarshal(ev.Usage, &usage) != nil {
			return
		}
		if usage.OutputTokens > total.OutputTokens {
			total.OutputTokens = usage.OutputTokens
		}
		if usage.InputTokens > total.InputTokens {
			total.InputTokens = usage.InputTokens
		}
		total.HasUsage = true
	}
}

func (total *Usage) addOpenAISSEChunk(chunk openAISSEChunk, data []byte) {
	var usage struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
	}
	if json.Unmarshal(chunk.Usage, &usage) != nil {
		return
	}
	if usage.PromptTokens > 0 || usage.CompletionTokens > 0 {
		total.InputTokens = usage.PromptTokens
		total.OutputTokens = usage.CompletionTokens
		total.HasUsage = true
	} else if !total.HasUsage && usageHasTokenFields(data, DialectOpenAI) {
		// Usage object present with zero tokens still counts as HasUsage.
		total.HasUsage = true
	}
}

package gagtest

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/peter061112/gag/pkg/gag"
	"github.com/peter061112/gag/pkg/llm"
)

// ScriptedTurn configures one deterministic LLM response turn for FakeLLM.
type ScriptedTurn struct {
	ThinkDeltas     []string
	ContentDeltas   []string
	ToolCalls       []llm.ToolCall
	StructuredJSON  string
	Usage           *llm.CanonicalUsage
	StopReason      llm.StopReason
	Err             error
	FailAfterDeltas int
	Latency         time.Duration
	Handler         func(ctx context.Context, req llm.Request) ScriptedTurn
}

// FakeLLM is a deterministic, zero-network in-memory llm.Provider supporting scripted
// streaming deltas, tool calls, structured JSON (OpenAI & Anthropic), error injection,
// simulated latency, and full outbound request recording (FUN-141 §2.3).
type FakeLLM struct {
	mu           sync.Mutex
	protocol     llm.Protocol
	providerName string
	turns        []ScriptedTurn
	callIdx      int
	requests     []llm.Request
	models       []llm.ModelInfo
}

// NewFakeLLM constructs a FakeLLM pre-loaded with deterministic turns.
func NewFakeLLM(turns ...ScriptedTurn) *FakeLLM {
	return &FakeLLM{
		protocol:     llm.ProtocolOpenAIChat,
		providerName: "fake-openai",
		turns:        slices.Clone(turns),
		models: []llm.ModelInfo{
			{ID: "fake-model", Object: "model", OwnedBy: "gagtest"},
		},
	}
}

// WithProtocol configures the protocol reported by FakeLLM (ProtocolOpenAIChat, ProtocolOpenAIResponses, ProtocolAnthropic).
func (f *FakeLLM) WithProtocol(proto llm.Protocol) *FakeLLM {
	f.mu.Lock()
	f.protocol = proto
	if proto == llm.ProtocolAnthropic && f.providerName == "fake-openai" {
		f.providerName = "fake-anthropic"
	}
	f.mu.Unlock()
	return f
}

// WithProviderName sets the provider name reported by FakeLLM.
func (f *FakeLLM) WithProviderName(name string) *FakeLLM {
	f.mu.Lock()
	f.providerName = name
	f.mu.Unlock()
	return f
}

// Protocol implements runtime protocol auto-detection.
func (f *FakeLLM) Protocol() llm.Protocol {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.protocol
}

// ProviderName implements runtime provider name auto-detection.
func (f *FakeLLM) ProviderName() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.providerName
}

// AppendTurns appends additional scripted turns dynamically.
func (f *FakeLLM) AppendTurns(turns ...ScriptedTurn) {
	f.mu.Lock()
	f.turns = append(f.turns, turns...)
	f.mu.Unlock()
}

// Reset clears recorded requests and resets the turn cursor to 0.
func (f *FakeLLM) Reset() {
	f.mu.Lock()
	f.callIdx = 0
	f.requests = nil
	f.mu.Unlock()
}

// Requests returns a defensive copy of all recorded outbound llm.Requests.
func (f *FakeLLM) Requests() []llm.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.requests)
}

// CallCount returns the total number of Stream invocations recorded.
func (f *FakeLLM) CallCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.requests)
}

// Stream executes the next scripted turn deterministically with zero external network calls.
func (f *FakeLLM) Stream(ctx context.Context, req llm.Request) (<-chan llm.StreamEvent, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	f.mu.Lock()
	f.requests = append(f.requests, req)
	var turn ScriptedTurn
	if len(f.turns) == 0 {
		turn = ScriptedTurn{ContentDeltas: []string{"ok"}}
	} else if f.callIdx < len(f.turns) {
		turn = f.turns[f.callIdx]
		f.callIdx++
	} else {
		turn = f.turns[len(f.turns)-1]
		f.callIdx++
	}
	proto := f.protocol
	f.mu.Unlock()

	if turn.Handler != nil {
		turn = turn.Handler(ctx, req)
	}

	if turn.Err != nil && turn.FailAfterDeltas <= 0 {
		return nil, turn.Err
	}

	out := make(chan llm.StreamEvent, 32)
	go func() {
		defer close(out)

		emit := func(ev llm.StreamEvent) bool {
			if turn.Latency > 0 {
				timer := time.NewTimer(turn.Latency)
				select {
				case <-timer.C:
				case <-ctx.Done():
					timer.Stop()
					return false
				}
			}
			select {
			case out <- ev:
				return true
			case <-ctx.Done():
				return false
			}
		}

		deltasSent := 0
		for _, td := range turn.ThinkDeltas {
			if !emit(llm.StreamEvent{Kind: llm.EventThinkDelta, Delta: td}) {
				return
			}
		}

		for _, cd := range turn.ContentDeltas {
			if !emit(llm.StreamEvent{Kind: llm.EventContentDelta, Delta: cd}) {
				return
			}
			deltasSent++
			if turn.Err != nil && turn.FailAfterDeltas > 0 && deltasSent >= turn.FailAfterDeltas {
				_ = emit(llm.StreamEvent{Kind: llm.EventError, Err: turn.Err})
				return
			}
		}

		if turn.StructuredJSON != "" {
			if proto == llm.ProtocolAnthropic || hasTypedOutputTool(req.Tools) {
				callID := fmt.Sprintf("toolu-typed-%d", len(f.Requests()))
				if !emit(llm.StreamEvent{Kind: llm.EventToolCallStart, ToolCallID: callID, ToolName: gag.TypedOutputToolName}) {
					return
				}
				if !emit(llm.StreamEvent{
					Kind:       llm.EventToolCallDone,
					ToolCallID: callID,
					ToolName:   gag.TypedOutputToolName,
					ToolInput:  json.RawMessage(turn.StructuredJSON),
				}) {
					return
				}
			} else {
				if !emit(llm.StreamEvent{Kind: llm.EventContentDelta, Delta: turn.StructuredJSON}) {
					return
				}
			}
		}

		for i, tc := range turn.ToolCalls {
			id := tc.ID
			if id == "" {
				id = fmt.Sprintf("call-%d", i+1)
			}
			if !emit(llm.StreamEvent{Kind: llm.EventToolCallStart, Index: i, ToolCallID: id, ToolName: tc.Name}) {
				return
			}
			if !emit(llm.StreamEvent{Kind: llm.EventToolCallDone, Index: i, ToolCallID: id, ToolName: tc.Name, ToolInput: llm.NormalizeToolInput(tc.Input)}) {
				return
			}
		}

		usage := turn.Usage
		if usage == nil {
			usage = &llm.CanonicalUsage{
				InputTokens:  100,
				OutputTokens: 25,
				TotalTokens:  125,
				CacheKnown:   true,
				CostKnown:    true,
				CostUSD:      0.0005,
			}
		}
		uCopy := *usage
		if !emit(llm.StreamEvent{Kind: llm.EventUsage, Usage: &uCopy}) {
			return
		}

		stop := turn.StopReason
		if stop == "" {
			if len(turn.ToolCalls) > 0 || (turn.StructuredJSON != "" && (proto == llm.ProtocolAnthropic || hasTypedOutputTool(req.Tools))) {
				stop = llm.StopReasonToolUse
			} else {
				stop = llm.StopReasonEndTurn
			}
		}
		_ = emit(llm.StreamEvent{Kind: llm.EventDone, StopReason: stop})
	}()

	return out, nil
}

// CountTokens returns a deterministic local token estimate.
func (f *FakeLLM) CountTokens(_ context.Context, req llm.Request) (int64, error) {
	return llm.EstimateTokens(req, "cl100k"), nil
}

// ListModels returns FakeLLM's configured model metadata.
func (f *FakeLLM) ListModels(_ context.Context) ([]llm.ModelInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.models), nil
}

// Embed returns deterministic unit vectors for each input string.
func (f *FakeLLM) Embed(_ context.Context, req llm.EmbedRequest) (*llm.EmbedResponse, error) {
	embs := make([][]float64, len(req.Input))
	for i := range req.Input {
		embs[i] = []float64{1.0, 0.0, float64(i + 1) * 0.1}
	}
	return &llm.EmbedResponse{
		Model:      req.Model,
		Embeddings: embs,
	}, nil
}

func hasTypedOutputTool(ts []llm.ToolDefinition) bool {
	for _, t := range ts {
		if t.Name == gag.TypedOutputToolName {
			return true
		}
	}
	return false
}

// WireCaptureServer runs an ephemeral loopback httptest.Server speaking real OpenAI
// or Anthropic SSE wire framing so tests can assert exact outbound JSON wire fields
// (strict json_schema / tool_choice) with zero external network access.
type WireCaptureServer struct {
	Server   *httptest.Server
	Client   *llm.Client
	Protocol llm.Protocol

	mu       sync.Mutex
	bodies   []map[string]any
	rawBody  [][]byte
	turns    []ScriptedTurn
	callIdx  int
}

// NewWireCaptureServer creates a loopback wire-capturing OpenAI or Anthropic mock server + llm.Client.
func NewWireCaptureServer(t testing.TB, proto llm.Protocol, turns ...ScriptedTurn) *WireCaptureServer {
	t.Helper()
	w := &WireCaptureServer{
		Protocol: proto,
		turns:    slices.Clone(turns),
	}
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var parsed map[string]any
		_ = json.Unmarshal(raw, &parsed)

		w.mu.Lock()
		w.bodies = append(w.bodies, parsed)
		w.rawBody = append(w.rawBody, raw)
		var turn ScriptedTurn
		if len(w.turns) == 0 {
			turn = ScriptedTurn{ContentDeltas: []string{"{}"}}
		} else if w.callIdx < len(w.turns) {
			turn = w.turns[w.callIdx]
			w.callIdx++
		} else {
			turn = w.turns[len(w.turns)-1]
			w.callIdx++
		}
		w.mu.Unlock()

		rw.Header().Set("Content-Type", "text/event-stream")
		rw.WriteHeader(http.StatusOK)

		if proto == llm.ProtocolAnthropic {
			writeAnthropicSSE(rw, turn)
			return
		}
		writeOpenAIChatSSE(rw, turn)
	}))
	t.Cleanup(srv.Close)

	client, err := llm.NewClient(llm.Config{
		Protocol: proto,
		BaseURL:  srv.URL,
		AuthMode: llm.AuthNone,
	})
	if err != nil {
		t.Fatalf("gagtest: create wire capture llm client: %v", err)
	}
	w.Server = srv
	w.Client = client
	return w
}

// CapturedBodies returns all decoded JSON request bodies captured by this server.
func (w *WireCaptureServer) CapturedBodies() []map[string]any {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.bodies)
}

func writeOpenAIChatSSE(w http.ResponseWriter, turn ScriptedTurn) {
	if len(turn.ToolCalls) > 0 {
		for i, tc := range turn.ToolCalls {
			id := tc.ID
			if id == "" {
				id = fmt.Sprintf("call_%d", i+1)
			}
			chunk := map[string]any{
				"choices": []map[string]any{{
					"index": 0,
					"delta": map[string]any{
						"tool_calls": []map[string]any{{
							"index": i,
							"id":    id,
							"type":  "function",
							"function": map[string]any{
								"name":      tc.Name,
								"arguments": string(llm.NormalizeToolInput(tc.Input)),
							},
						}},
					},
				}},
			}
			b, _ := json.Marshal(chunk)
			_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
		}
		fin := map[string]any{
			"choices": []map[string]any{{"index": 0, "delta": map[string]any{}, "finish_reason": "tool_calls"}},
			"usage":   map[string]any{"prompt_tokens": 50, "completion_tokens": 15, "total_tokens": 65},
		}
		b, _ := json.Marshal(fin)
		_, _ = fmt.Fprintf(w, "data: %s\n\ndata: [DONE]\n\n", b)
		return
	}

	text := strings.Join(turn.ContentDeltas, "")
	if turn.StructuredJSON != "" {
		text = turn.StructuredJSON
	}
	chunk := map[string]any{
		"choices": []map[string]any{{
			"index":         0,
			"delta":         map[string]any{"content": text},
			"finish_reason": "stop",
		}},
		"usage": map[string]any{"prompt_tokens": 40, "completion_tokens": 12, "total_tokens": 52},
	}
	b, _ := json.Marshal(chunk)
	_, _ = fmt.Fprintf(w, "data: %s\n\ndata: [DONE]\n\n", b)
}

func writeAnthropicSSE(w http.ResponseWriter, turn ScriptedTurn) {
	_, _ = fmt.Fprint(w, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":45,\"output_tokens\":1}}}\n\n")
	if turn.StructuredJSON != "" {
		startEv := map[string]any{
			"type":  "content_block_start",
			"index": 0,
			"content_block": map[string]any{
				"type": "tool_use",
				"id":   "toolu_typed_1",
				"name": gag.TypedOutputToolName,
			},
		}
		sb, _ := json.Marshal(startEv)
		_, _ = fmt.Fprintf(w, "event: content_block_start\ndata: %s\n\n", sb)

		deltaEv := map[string]any{
			"type":  "content_block_delta",
			"index": 0,
			"delta": map[string]any{
				"type":         "input_json_delta",
				"partial_json": turn.StructuredJSON,
			},
		}
		db, _ := json.Marshal(deltaEv)
		_, _ = fmt.Fprintf(w, "event: content_block_delta\ndata: %s\n\n", db)
		_, _ = fmt.Fprint(w, "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n")
		_, _ = fmt.Fprint(w, "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":20}}\n\n")
		_, _ = fmt.Fprint(w, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
		return
	}

	text := strings.Join(turn.ContentDeltas, "")
	_, _ = fmt.Fprint(w, "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n")
	deltaEv := map[string]any{
		"type":  "content_block_delta",
		"index": 0,
		"delta": map[string]any{"type": "text_delta", "text": text},
	}
	db, _ := json.Marshal(deltaEv)
	_, _ = fmt.Fprintf(w, "event: content_block_delta\ndata: %s\n\n", db)
	_, _ = fmt.Fprint(w, "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n")
	_, _ = fmt.Fprint(w, "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":10}}\n\n")
	_, _ = fmt.Fprint(w, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
}

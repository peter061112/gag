package llm_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/peter061112/gag/pkg/llm"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
)

// --- Synthetic media & credential helpers (assembled from short fragments for leak-audit cleanliness) ---

func makeValidPNG(t *testing.T) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 2, 2))
	img.Set(0, 0, color.RGBA{R: 255, G: 0, B: 0, A: 255})
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	return buf.Bytes()
}

func makeValidJPEG(t *testing.T) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 2, 2))
	img.Set(0, 0, color.RGBA{R: 0, G: 255, B: 0, A: 255})
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: 85}); err != nil {
		t.Fatalf("encode jpeg: %v", err)
	}
	return buf.Bytes()
}

func makeValidGIF(t *testing.T) []byte {
	t.Helper()
	img := image.NewPaletted(image.Rect(0, 0, 2, 2), color.Palette{color.Black, color.White})
	var buf bytes.Buffer
	if err := gif.Encode(&buf, img, nil); err != nil {
		t.Fatalf("encode gif: %v", err)
	}
	return buf.Bytes()
}

func makeValidWebP() []byte {
	// Minimal valid RIFF/WEBP container with VP8L lossless 1x1 header.
	chunk := []byte{'V', 'P', '8', 'L', 0x05, 0x00, 0x00, 0x00, 0x2f, 0x00, 0x00, 0x00, 0x00, 0x00}
	out := make([]byte, 12+len(chunk))
	copy(out[0:4], "RIFF")
	binary.LittleEndian.PutUint32(out[4:8], uint32(4+len(chunk)))
	copy(out[8:12], "WEBP")
	copy(out[12:], chunk)
	return out
}

func makeValidPDF() []byte {
	return []byte("%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n")
}

func synthLeakTestKey() string {
	return "sk-proj-" + "SyntheticKey" + "Alpha0123456" + "789Beta"
}

func synthLeakTestPAT() string {
	return "ghp_" + "SyntheticPat" + "0123456789Ab" + "CdEfGhIj"
}

func i64Ptr(v int64) *int64   { return &v }
func f64Ptr(v float64) *float64 { return &v }
func intPtr(v int) *int       { return &v }

// TC-GAG-PROTO-001: OpenAI Chat Completions, Responses API, /v1/responses/compact, and fragmented tool call streaming.
func TestOpenAIChatAndResponsesStreaming(t *testing.T) {
	var (
		mu              sync.Mutex
		chatCaptured    map[string]any
		respCaptured    map[string]any
		compactCaptured map[string]any
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var decoded map[string]any
		_ = json.Unmarshal(body, &decoded)

		w.Header().Set("X-Oneapi-Request-Id", "gw-req-001")
		w.Header().Set("X-Request-Id", "up-req-001")

		switch r.URL.Path {
		case "/v1/chat/completions":
			mu.Lock()
			chatCaptured = decoded
			mu.Unlock()
			w.Header().Set("Content-Type", "text/event-stream")
			flusher := w.(http.Flusher)
			chunks := []string{
				`{"choices":[{"index":0,"delta":{"reasoning_content":"step 1"}}]}`,
				`{"choices":[{"index":0,"delta":{"content":"Hello "}}]}`,
				`{"choices":[{"index":0,"delta":{"content":"world"}}]}`,
				`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"read_file","arguments":"{\"path\":"}}]}}]}`,
				`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"main.go\"}"}}]}}]}`,
				`{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`,
				`{"choices":[],"usage":{"prompt_tokens":120,"completion_tokens":35,"total_tokens":155,"prompt_tokens_details":{"cached_tokens":40},"completion_tokens_details":{"reasoning_tokens":12}}}`,
			}
			for _, c := range chunks {
				fmt.Fprintf(w, "data: %s\n\n", c)
				flusher.Flush()
			}
			fmt.Fprint(w, "data: [DONE]\n\n")
			flusher.Flush()

		case "/v1/responses":
			mu.Lock()
			respCaptured = decoded
			mu.Unlock()
			w.Header().Set("Content-Type", "text/event-stream")
			flusher := w.(http.Flusher)
			events := []struct{ ev, data string }{
				{"response.reasoning_summary_text.delta", `{"type":"response.reasoning_summary_text.delta","output_index":0,"delta":"plan"}`},
				{"response.output_text.delta", `{"type":"response.output_text.delta","output_index":0,"delta":"Done"}`},
				{"response.output_item.added", `{"type":"response.output_item.added","output_index":1,"item":{"id":"item_1","type":"function_call","call_id":"call_r1","name":"search"}}`},
				{"response.function_call_arguments.delta", `{"type":"response.function_call_arguments.delta","output_index":1,"item_id":"item_1","delta":"{\"q\":"}`},
				{"response.function_call_arguments.delta", `{"type":"response.function_call_arguments.delta","output_index":1,"item_id":"item_1","delta":"\"gag\"}"}`},
				{"response.function_call_arguments.done", `{"type":"response.function_call_arguments.done","output_index":1,"item_id":"item_1","arguments":"{\"q\":\"gag\"}"}`},
				{"response.completed", `{"type":"response.completed","response":{"status":"completed","usage":{"input_tokens":200,"output_tokens":50,"total_tokens":250,"input_tokens_details":{"cached_tokens":80},"output_tokens_details":{"reasoning_tokens":15}}}}`},
			}
			for _, e := range events {
				fmt.Fprintf(w, "event: %s\ndata: %s\n\n", e.ev, e.data)
				flusher.Flush()
			}

		case "/v1/responses/compact":
			mu.Lock()
			compactCaptured = decoded
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"id":"cmp_1","output":[{"type":"message","role":"assistant","content":"summary"}],"usage":{"input_tokens":500,"output_tokens":60,"total_tokens":560,"input_tokens_details":{"cached_tokens":100}}}`)

		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// 1. Test Chat Completions
	chatClient, err := llm.NewClient(llm.Config{
		Protocol: llm.ProtocolOpenAIChat,
		BaseURL:  srv.URL,
		APIKey:   "test-bearer-val",
	})
	if err != nil {
		t.Fatalf("NewClient chat: %v", err)
	}
	ch, err := chatClient.Stream(context.Background(), llm.Request{
		Model:                "gpt-test",
		SystemBlocks:         []llm.SystemBlock{{Text: "You are concise."}},
		PromptCacheKey:       "sess-cache-key-1",
		PromptCacheRetention: "24h",
		MaxOutputTokens:      512,
		ResponseSchema:       json.RawMessage(`{"type":"object"}`),
		Tools: []llm.ToolDefinition{
			{Name: "read_file", Description: "Read a file", Schema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}}}`)},
		},
		Messages: []llm.Message{
			{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "read main.go"}}},
		},
	})
	if err != nil {
		t.Fatalf("chat Stream: %v", err)
	}
	res, err := llm.CollectStream(context.Background(), ch)
	if err != nil {
		t.Fatalf("chat CollectStream: %v", err)
	}
	if res.Text != "Hello world" || res.Thinking != "step 1" {
		t.Fatalf("unexpected chat output: text=%q think=%q", res.Text, res.Thinking)
	}
	if len(res.ToolCalls) != 1 || res.ToolCalls[0].ID != "call_1" || string(res.ToolCalls[0].Input) != `{"path":"main.go"}` {
		t.Fatalf("unexpected chat tool calls: %+v", res.ToolCalls)
	}
	if res.StopReason != llm.StopReasonToolUse || res.GatewayRequestID != "gw-req-001" || res.UpstreamRequestID != "up-req-001" {
		t.Fatalf("unexpected metadata: stop=%q gw=%q up=%q", res.StopReason, res.GatewayRequestID, res.UpstreamRequestID)
	}
	if res.Usage == nil || res.Usage.InputTokens != 120 || res.Usage.CacheReadTokens != 40 || !res.Usage.CacheKnown || res.Usage.ReasoningTokens != 12 {
		t.Fatalf("unexpected chat usage: %+v", res.Usage)
	}

	mu.Lock()
	if chatCaptured["stream"] != true {
		t.Fatalf("chat missing stream:true")
	}
	so, _ := chatCaptured["stream_options"].(map[string]any)
	if so == nil || so["include_usage"] != true {
		t.Fatalf("chat missing stream_options.include_usage:true, got %+v", chatCaptured["stream_options"])
	}
	if chatCaptured["prompt_cache_key"] != "sess-cache-key-1" {
		t.Fatalf("chat missing prompt_cache_key")
	}
	mu.Unlock()

	// 2. Test Responses API + tool_search + deferred namespace
	respClient, err := llm.NewClient(llm.Config{
		Protocol: llm.ProtocolOpenAIResponses,
		BaseURL:  srv.URL,
		APIKey:   "test-bearer-val",
	})
	if err != nil {
		t.Fatalf("NewClient responses: %v", err)
	}
	ch2, err := respClient.Stream(context.Background(), llm.Request{
		Model:                "gpt-resp-test",
		SystemBlocks:         []llm.SystemBlock{{Text: "System prompt"}},
		Effort:               spi.EffortHigh,
		PromptCacheKey:       "resp-cache-1",
		PromptCacheRetention: "24h",
		ToolSearch:           true,
		MaxOutputTokens:      1024,
		ResponseSchema:       json.RawMessage(`{"type":"object"}`),
		Tools: []llm.ToolDefinition{
			{Name: "search", Description: "Search code", DeferLoad: true, Namespace: "code_ns"},
		},
		Messages: []llm.Message{
			{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "find gag"}}},
		},
	})
	if err != nil {
		t.Fatalf("responses Stream: %v", err)
	}
	res2, err := llm.CollectStream(context.Background(), ch2)
	if err != nil {
		t.Fatalf("responses CollectStream: %v", err)
	}
	if res2.Thinking != "plan" || res2.Text != "Done" || len(res2.ToolCalls) != 1 || string(res2.ToolCalls[0].Input) != `{"q":"gag"}` {
		t.Fatalf("unexpected responses result: %+v", res2)
	}
	if res2.Usage == nil || res2.Usage.InputTokens != 200 || res2.Usage.CacheReadTokens != 80 || !res2.Usage.CacheKnown {
		t.Fatalf("unexpected responses usage: %+v", res2.Usage)
	}

	mu.Lock()
	if respCaptured["prompt_cache_key"] != "resp-cache-1" || respCaptured["prompt_cache_retention"] != "24h" {
		t.Fatalf("responses cache fields missing: %+v", respCaptured)
	}
	toolsRaw, _ := respCaptured["tools"].([]any)
	foundToolSearch := false
	foundDeferNS := false
	for _, tr := range toolsRaw {
		tm, _ := tr.(map[string]any)
		if tm["type"] == "tool_search" {
			foundToolSearch = true
		}
		if tm["defer_loading"] == true && tm["namespace"] == "code_ns" {
			foundDeferNS = true
		}
	}
	mu.Unlock()
	if !foundToolSearch || !foundDeferNS {
		t.Fatalf("expected tool_search=%v and defer_loading/namespace=%v", foundToolSearch, foundDeferNS)
	}

	// 3. Test /v1/responses/compact
	cmpResp, err := respClient.Compact(context.Background(), llm.CompactRequest{
		Model:              "gpt-resp-test",
		PreviousResponseID: "resp_prev_1",
		Instructions:       "compact context",
		Messages:           []llm.Message{{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "hi"}}}},
	})
	if err != nil {
		t.Fatalf("Compact: %v", err)
	}
	if cmpResp.ID != "cmp_1" || cmpResp.Usage.InputTokens != 500 || cmpResp.Usage.CacheReadTokens != 100 {
		t.Fatalf("unexpected compact resp: %+v", cmpResp)
	}
	mu.Lock()
	if compactCaptured["previous_response_id"] != "resp_prev_1" {
		t.Fatalf("compact request missing previous_response_id")
	}
	mu.Unlock()
}

// TC-GAG-PROTO-002: Anthropic /v1/messages (x-api-key & Bearer, cache_control 5m/1h, defer_loading + tool_reference, output_config.effort), /v1/models, /v1/embeddings.
func TestAnthropicMessagesAndDiscoveryEmbeddings(t *testing.T) {
	var (
		mu         sync.Mutex
		headersLog []http.Header
		bodiesLog  []map[string]any
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Oneapi-Request-Id", "gw-ant-002")
		w.Header().Set("X-Request-Id", "up-ant-002")

		switch r.URL.Path {
		case "/v1/messages":
			body, _ := io.ReadAll(r.Body)
			var decoded map[string]any
			_ = json.Unmarshal(body, &decoded)
			mu.Lock()
			headersLog = append(headersLog, r.Header.Clone())
			bodiesLog = append(bodiesLog, decoded)
			mu.Unlock()

			w.Header().Set("Content-Type", "text/event-stream")
			flusher := w.(http.Flusher)
			frames := []struct{ ev, data string }{
				{"message_start", `{"type":"message_start","message":{"usage":{"input_tokens":100,"output_tokens":0,"cache_read_input_tokens":300,"cache_creation_input_tokens":50}}}`},
				{"content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":""}}`},
				{"content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"deep thought"}}`},
				{"content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"sig_part_1_"}}`},
				{"content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"sig_part_2"}}`},
				{"content_block_stop", `{"type":"content_block_stop","index":0}`},
				{"content_block_start", `{"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}`},
				{"content_block_delta", `{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"Answer!"}}`},
				{"content_block_stop", `{"type":"content_block_stop","index":1}`},
				{"content_block_start", `{"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"toolu_1","name":"lookup","input":{}}}`},
				{"content_block_delta", `{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"{\"id\":42}"}}`},
				{"content_block_stop", `{"type":"content_block_stop","index":2}`},
				{"ping", `{"type":"ping"}`},
				{"message_delta", `{"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":45}}`},
				{"message_stop", `{"type":"message_stop"}`},
			}
			for _, f := range frames {
				fmt.Fprintf(w, "event: %s\ndata: %s\n\n", f.ev, f.data)
				flusher.Flush()
			}

		case "/v1/models":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"data":[{"id":"claude-test-4","object":"model","owned_by":"anthropic","created":1700000000},{"id":"embed-test-1","object":"model","owned_by":"openai","created":1700000001}]}`)

		case "/v1/embeddings":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"model":"embed-test-1","data":[{"index":1,"embedding":[0.3,0.4]},{"index":0,"embedding":[0.1,0.2]}],"usage":{"prompt_tokens":14,"total_tokens":14}}`)

		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Auth mode 1: x-api-key
	antKeyClient, err := llm.NewClient(llm.Config{
		Protocol: llm.ProtocolAnthropic,
		BaseURL:  srv.URL,
		APIKey:   "ant-key-value",
		AuthMode: llm.AuthXAPIKey,
	})
	if err != nil {
		t.Fatalf("NewClient anthropic x-api-key: %v", err)
	}

	req := llm.Request{
		Model:  "claude-test-4",
		Effort: spi.EffortHigh,
		SystemBlocks: []llm.SystemBlock{
			{Text: "Zone 1", CacheControl: &llm.CacheControl{Type: "ephemeral", TTL: "1h"}},
			{Text: "Zone 2", CacheControl: &llm.CacheControl{Type: "ephemeral", TTL: "5m"}},
		},
		Tools: []llm.ToolDefinition{
			{Name: "lookup", Description: "Lookup", DeferLoad: true, CacheControl: &llm.CacheControl{Type: "ephemeral", TTL: "5m"}},
		},
		Messages: []llm.Message{
			{Role: "user", Content: []llm.ContentPart{
				{Kind: llm.PartKindToolResult, ToolCallID: "toolu_0", ToolResultParts: []llm.ContentPart{
					{Kind: llm.PartKindToolReference, ToolRefName: "lookup"},
				}},
				{Kind: llm.PartKindText, Text: "Go"},
			}},
		},
	}

	ch, err := antKeyClient.Stream(context.Background(), req)
	if err != nil {
		t.Fatalf("anthropic Stream: %v", err)
	}
	res, err := llm.CollectStream(context.Background(), ch)
	if err != nil {
		t.Fatalf("anthropic CollectStream: %v", err)
	}
	if res.Thinking != "deep thought" || res.ThinkingSignature != "sig_part_1_sig_part_2" || res.Text != "Answer!" {
		t.Fatalf("unexpected anthropic result: %+v", res)
	}
	if len(res.ToolCalls) != 1 || string(res.ToolCalls[0].Input) != `{"id":42}` {
		t.Fatalf("unexpected anthropic tool calls: %+v", res.ToolCalls)
	}
	// Anthropic inclusive InputTokens = 100 + 300 + 50 = 450
	if res.Usage == nil || res.Usage.InputTokens != 450 || res.Usage.CacheReadTokens != 300 || res.Usage.CacheWriteTokens != 50 || !res.Usage.CacheKnown {
		t.Fatalf("unexpected anthropic usage: %+v", res.Usage)
	}

	// Auth mode 2: Bearer
	antBearerClient, err := llm.NewClient(llm.Config{
		Protocol: llm.ProtocolAnthropic,
		BaseURL:  srv.URL,
		APIKey:   "bearer-val",
		AuthMode: llm.AuthBearer,
	})
	if err != nil {
		t.Fatalf("NewClient anthropic bearer: %v", err)
	}
	ch2, err := antBearerClient.Stream(context.Background(), req)
	if err != nil {
		t.Fatalf("anthropic bearer Stream: %v", err)
	}
	if _, err := llm.CollectStream(context.Background(), ch2); err != nil {
		t.Fatalf("anthropic bearer CollectStream: %v", err)
	}

	mu.Lock()
	if len(headersLog) != 2 {
		t.Fatalf("expected 2 anthropic requests, got %d", len(headersLog))
	}
	if headersLog[0].Get("anthropic-version") != "2023-06-01" || headersLog[0].Get("x-api-key") != "ant-key-value" {
		t.Fatalf("first anthropic headers invalid: %+v", headersLog[0])
	}
	if headersLog[1].Get("anthropic-version") != "2023-06-01" || headersLog[1].Get("Authorization") != "Bearer bearer-val" {
		t.Fatalf("second anthropic headers invalid: %+v", headersLog[1])
	}
	body0 := bodiesLog[0]
	outCfg, _ := body0["output_config"].(map[string]any)
	if outCfg == nil || outCfg["effort"] != "high" {
		t.Fatalf("expected output_config.effort=high, got %+v", body0["output_config"])
	}
	rawBody0, _ := json.Marshal(body0)
	rawStr := string(rawBody0)
	if !strings.Contains(rawStr, `"ttl":"1h"`) || !strings.Contains(rawStr, `"ttl":"5m"`) || !strings.Contains(rawStr, `"defer_loading":true`) || !strings.Contains(rawStr, `"type":"tool_reference"`) {
		t.Fatalf("missing cache_control/defer_loading/tool_reference in payload: %s", rawStr)
	}
	mu.Unlock()

	// Discovery: GET /v1/models
	models, err := antKeyClient.ListModels(context.Background())
	if err != nil || len(models) != 2 || models[0].ID != "claude-test-4" {
		t.Fatalf("ListModels failed: models=%+v err=%v", models, err)
	}

	// Embeddings: POST /v1/embeddings (verifies index ordering [0, 1])
	emb, err := antKeyClient.Embed(context.Background(), llm.EmbedRequest{
		Model:          "embed-test-1",
		Input:          []string{"first", "second"},
		Dimensions:     2,
		EncodingFormat: "float",
	})
	if err != nil {
		t.Fatalf("Embed failed: %v", err)
	}
	if len(emb.Embeddings) != 2 || emb.Embeddings[0][0] != 0.1 || emb.Embeddings[1][0] != 0.3 || emb.Usage.InputTokens != 14 {
		t.Fatalf("unexpected embed response: %+v", emb)
	}
}

// TC-GAG-PROTO-003: DeepSeek Anthropic empty thinking ("thinking":""), tool_use.input={}, and OpenAI multi-turn reasoning_content round-trip.
func TestDeepSeekWireQuirksAndReasoningRoundtrip(t *testing.T) {
	var (
		mu            sync.Mutex
		antRawPayload string
		oaiRawPayload string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		switch r.URL.Path {
		case "/v1/messages":
			mu.Lock()
			antRawPayload = string(raw)
			mu.Unlock()
			fmt.Fprint(w, "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"ok\"}}\n\n")
			fmt.Fprint(w, "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":2}}\n\n")
			fmt.Fprint(w, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
		case "/v1/chat/completions":
			mu.Lock()
			oaiRawPayload = string(raw)
			mu.Unlock()
			fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\n")
			fmt.Fprint(w, "data: [DONE]\n\n")
		}
	}))
	defer srv.Close()

	// 1. DeepSeek Anthropic: empty thinking MUST serialize `"thinking":""`, argless tool_use.input MUST be `{}`
	antClient, err := llm.NewClient(llm.Config{
		ProviderName: "deepseek",
		Protocol:     llm.ProtocolAnthropic,
		BaseURL:      srv.URL,
		APIKey:       "ds-key",
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	ch, err := antClient.Stream(context.Background(), llm.Request{
		Model: "deepseek-reasoner",
		Messages: []llm.Message{
			{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "ping"}}},
			{Role: "assistant", Content: []llm.ContentPart{
				{Kind: llm.PartKindThinking, Thinking: "", ThinkingSignature: "sig_abc"},
				{Kind: llm.PartKindToolUse, ToolCallID: "call_no_args", ToolName: "get_time", ToolInput: nil},
			}},
			{Role: "user", Content: []llm.ContentPart{
				{Kind: llm.PartKindToolResult, ToolCallID: "call_no_args", ToolResultContent: "12:00"},
			}},
		},
	})
	if err != nil {
		t.Fatalf("ant stream: %v", err)
	}
	if _, err := llm.CollectStream(context.Background(), ch); err != nil {
		t.Fatalf("ant collect: %v", err)
	}

	mu.Lock()
	if !strings.Contains(antRawPayload, `"thinking":""`) {
		t.Fatalf("DeepSeek Anthropic payload MUST contain explicit \"thinking\":\"\", got: %s", antRawPayload)
	}
	if !strings.Contains(antRawPayload, `"input":{}`) {
		t.Fatalf("arg-less tool_use.input MUST normalize to {}, got: %s", antRawPayload)
	}
	mu.Unlock()

	// 2. OpenAI multi-turn tool call history preserves reasoning_content and NEVER emits invalid "thinking":""
	oaiClient, err := llm.NewClient(llm.Config{
		ProviderName: "deepseek",
		Protocol:     llm.ProtocolOpenAIChat,
		BaseURL:      srv.URL,
		APIKey:       "ds-key",
		Capabilities: llm.ModelCapabilities{
			RequireReasoningRoundtripWithTools: true,
		},
	})
	if err != nil {
		t.Fatalf("NewClient oai: %v", err)
	}
	ch2, err := oaiClient.Stream(context.Background(), llm.Request{
		Model: "deepseek-reasoner",
		Messages: []llm.Message{
			{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "check status"}}},
			{Role: "assistant", Content: []llm.ContentPart{
				{Kind: llm.PartKindThinking, Thinking: "need to inspect disk first"},
				{Kind: llm.PartKindToolUse, ToolCallID: "call_df", ToolName: "disk_free", ToolInput: json.RawMessage("null")},
			}},
			{Role: "tool", Content: []llm.ContentPart{
				{Kind: llm.PartKindToolResult, ToolCallID: "call_df", ToolResultContent: "50% free"},
			}},
		},
	})
	if err != nil {
		t.Fatalf("oai stream: %v", err)
	}
	if _, err := llm.CollectStream(context.Background(), ch2); err != nil {
		t.Fatalf("oai collect: %v", err)
	}

	mu.Lock()
	if !strings.Contains(oaiRawPayload, `"reasoning_content":"need to inspect disk first"`) {
		t.Fatalf("OpenAI assistant turn missing preserved reasoning_content: %s", oaiRawPayload)
	}
	if strings.Contains(oaiRawPayload, `"thinking":""`) {
		t.Fatalf("OpenAI payload must NOT emit invalid \"thinking\":\"\" key: %s", oaiRawPayload)
	}
	if !strings.Contains(oaiRawPayload, `"arguments":"{}"`) {
		t.Fatalf("OpenAI arg-less tool_calls arguments must normalize to \"{}\": %s", oaiRawPayload)
	}
	mu.Unlock()
}

// TC-GAG-PROTO-004: EffortNone explicit disabled/none and sampling param stripping when thinking active.
func TestEffortMappingAndSamplingParamStripping(t *testing.T) {
	var (
		mu       sync.Mutex
		captured = make(map[string]map[string]any)
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		tag := r.Header.Get("X-Test-Case")
		mu.Lock()
		captured[tag] = m
		mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		if r.URL.Path == "/v1/messages" {
			fmt.Fprint(w, "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"ok\"}}\n\n")
			fmt.Fprint(w, "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"}}\n\n")
			fmt.Fprint(w, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
		} else {
			fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\n")
			fmt.Fprint(w, "data: [DONE]\n\n")
		}
	}))
	defer srv.Close()

	caps := llm.ModelCapabilities{
		IgnoreSamplingParamsWhenThinking: true,
	}

	oaiClient, _ := llm.NewClient(llm.Config{Protocol: llm.ProtocolOpenAIChat, BaseURL: srv.URL, Capabilities: caps})
	antClient, _ := llm.NewClient(llm.Config{Protocol: llm.ProtocolAnthropic, BaseURL: srv.URL, Capabilities: caps})

	runCase := func(c *llm.Client, tag string, effort spi.EffortLevel) {
		ch, err := c.Stream(context.Background(), llm.Request{
			Model:        "m-test",
			Effort:       effort,
			Temperature:  f64Ptr(0.7),
			TopP:         f64Ptr(0.9),
			TopK:         intPtr(40),
			ExtraHeaders: map[string]string{"X-Test-Case": tag},
			Messages:     []llm.Message{{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "hi"}}}},
		})
		if err != nil {
			t.Fatalf("%s stream: %v", tag, err)
		}
		if _, err := llm.CollectStream(context.Background(), ch); err != nil {
			t.Fatalf("%s collect: %v", tag, err)
		}
	}

	runCase(oaiClient, "oai-none", spi.EffortNone)
	runCase(oaiClient, "oai-xhigh", spi.EffortXHigh)
	runCase(antClient, "ant-none", spi.EffortNone)
	runCase(antClient, "ant-ultra", spi.EffortUltra)

	mu.Lock()
	defer mu.Unlock()

	// EffortNone keeps sampling params AND explicitly sends none/disabled.
	if captured["oai-none"]["reasoning_effort"] != "none" {
		t.Fatalf("oai-none must explicitly emit reasoning_effort=none: %+v", captured["oai-none"])
	}
	if _, ok := captured["oai-none"]["temperature"]; !ok {
		t.Fatalf("oai-none should retain temperature")
	}
	antNoneThink, _ := captured["ant-none"]["thinking"].(map[string]any)
	if antNoneThink == nil || antNoneThink["type"] != "disabled" {
		t.Fatalf("ant-none must explicitly emit thinking.type=disabled: %+v", captured["ant-none"])
	}
	if _, ok := captured["ant-none"]["temperature"]; !ok {
		t.Fatalf("ant-none should retain temperature")
	}

	// Thinking active -> strips temperature, top_p, top_k on BOTH protocols.
	for _, tag := range []string{"oai-xhigh", "ant-ultra"} {
		for _, param := range []string{"temperature", "top_p", "top_k"} {
			if _, exists := captured[tag][param]; exists {
				t.Fatalf("%s must strip %s when thinking active: %+v", tag, param, captured[tag])
			}
		}
	}
	if captured["oai-xhigh"]["reasoning_effort"] != "xhigh" {
		t.Fatalf("oai-xhigh expected reasoning_effort=xhigh, got %v", captured["oai-xhigh"]["reasoning_effort"])
	}
	antUltraThink, _ := captured["ant-ultra"]["thinking"].(map[string]any)
	if antUltraThink == nil || antUltraThink["type"] != "adaptive" {
		t.Fatalf("ant-ultra expected adaptive thinking, got %+v", captured["ant-ultra"])
	}
}

// TC-GAG-PROTO-005: Forged extension, truncated image, and oversized PNG rejected BEFORE any HTTP request (count == 0).
func TestMultimodalMagicByteAndSizeGuard(t *testing.T) {
	var reqCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqCount.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	validPNG := makeValidPNG(t)
	client, err := llm.NewClient(llm.Config{
		Protocol: llm.ProtocolOpenAIChat,
		BaseURL:  srv.URL,
		Capabilities: llm.ModelCapabilities{
			MaxImageBytes: 32, // deliberately smaller than validPNG (~70+ bytes)
		},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	// 1. Forged PNG MIME with plain text bytes
	_, err = client.Stream(context.Background(), llm.Request{
		Model: "m-vision",
		Messages: []llm.Message{{Role: "user", Content: []llm.ContentPart{
			{Kind: llm.PartKindImage, MediaType: "image/png", Data: []byte("this is definitely not a png")},
		}}},
	})
	if !errors.Is(err, llm.ErrInvalidMedia) {
		t.Fatalf("expected ErrInvalidMedia for forged image, got %v", err)
	}

	// 2. Truncated/corrupted PNG bytes (with larger max size so size guard doesn't fire first)
	largeClient, _ := llm.NewClient(llm.Config{
		Protocol: llm.ProtocolAnthropic,
		BaseURL:  srv.URL,
	})
	truncatedPNG := validPNG[:len(validPNG)-10]
	_, err = largeClient.Stream(context.Background(), llm.Request{
		Model: "m-vision",
		Messages: []llm.Message{{Role: "user", Content: []llm.ContentPart{
			{Kind: llm.PartKindImage, MediaType: "image/png", Data: truncatedPNG},
		}}},
	})
	if !errors.Is(err, llm.ErrInvalidMedia) {
		t.Fatalf("expected ErrInvalidMedia for truncated PNG, got %v", err)
	}

	// 3. Oversized valid PNG
	_, err = client.Stream(context.Background(), llm.Request{
		Model: "m-vision",
		Messages: []llm.Message{{Role: "user", Content: []llm.ContentPart{
			{Kind: llm.PartKindImage, MediaType: "image/png", Data: validPNG},
		}}},
	})
	if !errors.Is(err, llm.ErrMediaTooLarge) {
		t.Fatalf("expected ErrMediaTooLarge for oversized PNG, got %v", err)
	}

	if got := reqCount.Load(); got != 0 {
		t.Fatalf("expected 0 outbound HTTP requests for rejected media, got %d", got)
	}
}

// TC-GAG-PROTO-006: CanonicalUsage normalization (Anthropic split vs OpenAI inclusive) and CacheKnown nil vs explicit 0.
func TestCanonicalUsageNormalizationAndCacheKnown(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	pricing := llm.ModelPricing{
		InputPerMillion:      3.0,
		OutputPerMillion:     15.0,
		CacheReadPerMillion:  0.3,
		CacheWritePerMillion: 3.75,
		Known:                true,
	}

	// 1. Anthropic split: raw=100, cache_read=400, cache_write=50 -> InputTokens=550, CacheKnown=true
	uAnt := llm.NormalizeAnthropicUsage(100, 200, i64Ptr(400), i64Ptr(50), now, pricing, 200000)
	if uAnt.InputTokens != 550 || uAnt.CacheReadTokens != 400 || uAnt.CacheWriteTokens != 50 || !uAnt.CacheKnown || uAnt.TotalTokens != 750 || !uAnt.CostKnown {
		t.Fatalf("anthropic split usage mismatch: %+v", uAnt)
	}

	// 2. OpenAI inclusive: prompt=550, cached=400 -> InputTokens=550, CacheKnown=true
	uOAI := llm.NormalizeOpenAIUsage(550, 200, 750, i64Ptr(400), nil, i64Ptr(30), now, pricing, 200000)
	if uOAI.InputTokens != 550 || uOAI.CacheReadTokens != 400 || !uOAI.CacheKnown || uOAI.ReasoningTokens != 30 {
		t.Fatalf("openai inclusive usage mismatch: %+v", uOAI)
	}

	// 3. Missing cache field (nil) -> CacheKnown=false
	uNil := llm.NormalizeOpenAIUsage(300, 100, 400, nil, nil, nil, now, llm.ModelPricing{}, 0)
	if uNil.CacheKnown || uNil.CacheReadTokens != 0 || uNil.CostKnown {
		t.Fatalf("expected CacheKnown=false for nil cache fields: %+v", uNil)
	}

	// 4. Explicit zero cache field (0) -> CacheKnown=true
	uZero := llm.NormalizeAnthropicUsage(300, 100, i64Ptr(0), i64Ptr(0), now, llm.ModelPricing{}, 0)
	if !uZero.CacheKnown || uZero.CacheReadTokens != 0 || uZero.InputTokens != 300 {
		t.Fatalf("expected CacheKnown=true for explicit zero cache fields: %+v", uZero)
	}
}

// TC-GAG-PROTO-007: Idle watchdog timeout (no goroutine leak), pre-first-token 503 + Retry-After recovery, post-first-token no retry, context cancel.
func TestStreamIdleWatchdogRetryAndCancellation(t *testing.T) {
	// Subtest 1: Mid-stream idle stall triggers watchdog within timeout with no goroutine leak.
	t.Run("idle_watchdog", func(t *testing.T) {
		release := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			flusher := w.(http.Flusher)
			fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"start\"}}]}\n\n")
			flusher.Flush()
			select {
			case <-r.Context().Done():
			case <-release:
			}
		}))
		defer srv.Close()
		defer close(release)

		reg := telemetry.NewRegistry()
		dm, _ := llm.NewDriverMetrics(reg)
		beforeG := runtime.NumGoroutine()

		client, _ := llm.NewClient(llm.Config{
			Protocol:      llm.ProtocolOpenAIChat,
			BaseURL:       srv.URL,
			IdleTimeout:   60 * time.Millisecond,
			MaxRetries:    -1,
			DriverMetrics: dm,
		})
		ch, err := client.Stream(context.Background(), llm.Request{
			Model:    "m-stall",
			Messages: []llm.Message{{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "go"}}}},
		})
		if err != nil {
			t.Fatalf("Stream: %v", err)
		}
		start := time.Now()
		_, err = llm.CollectStream(context.Background(), ch)
		elapsed := time.Since(start)
		if !errors.Is(err, llm.ErrStreamIdleTimeout) {
			t.Fatalf("expected ErrStreamIdleTimeout, got %v", err)
		}
		if elapsed > 1*time.Second {
			t.Fatalf("watchdog took too long: %v", elapsed)
		}
		if dm.IdleTimeoutsTotal.Value("openai") != 1 {
			t.Fatalf("expected idle timeout counter = 1, got %v", dm.IdleTimeoutsTotal.Value("openai"))
		}
		// Give transport connection teardown a brief tick and verify goroutines stay bounded.
		time.Sleep(20 * time.Millisecond)
		if afterG := runtime.NumGoroutine(); afterG > beforeG+6 {
			t.Fatalf("suspected goroutine leak: before=%d after=%d", beforeG, afterG)
		}
	})

	// Subtest 2: Pre-first-token 503 with Retry-After recovers after 2 retries.
	t.Run("pre_first_token_503_retry", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := attempts.Add(1)
			if n <= 2 {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(http.StatusServiceUnavailable)
				fmt.Fprint(w, `{"error":{"type":"service_unavailable","message":"busy"}}`)
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"recovered\"},\"finish_reason\":\"stop\"}]}\n\n")
			fmt.Fprint(w, "data: [DONE]\n\n")
		}))
		defer srv.Close()

		var slept []time.Duration
		client, _ := llm.NewClient(llm.Config{
			Protocol: llm.ProtocolOpenAIChat,
			BaseURL:  srv.URL,
			Sleep: func(_ context.Context, d time.Duration) error {
				slept = append(slept, d)
				return nil
			},
		})
		ch, err := client.Stream(context.Background(), llm.Request{
			Model:    "m-retry",
			Messages: []llm.Message{{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "hi"}}}},
		})
		if err != nil {
			t.Fatalf("Stream: %v", err)
		}
		res, err := llm.CollectStream(context.Background(), ch)
		if err != nil || res.Text != "recovered" {
			t.Fatalf("expected recovered, got res=%+v err=%v", res, err)
		}
		if attempts.Load() != 3 || len(slept) != 2 || slept[0] != time.Second {
			t.Fatalf("expected 3 attempts honoring Retry-After=1s, got attempts=%d slept=%v", attempts.Load(), slept)
		}
	})

	// Subtest 3: Post-first-token drop NEVER retries.
	t.Run("post_first_token_no_retry", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			w.Header().Set("Content-Type", "text/event-stream")
			flusher := w.(http.Flusher)
			fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"partial\"}}]}\n\n")
			flusher.Flush()
			// Abruptly end without [DONE] or finish_reason.
		}))
		defer srv.Close()

		client, _ := llm.NewClient(llm.Config{
			Protocol:       llm.ProtocolOpenAIChat,
			BaseURL:        srv.URL,
			MaxRetries:     3,
			InitialBackoff: time.Millisecond,
		})
		ch, _ := client.Stream(context.Background(), llm.Request{
			Model:    "m-drop",
			Messages: []llm.Message{{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "hi"}}}},
		})
		res, err := llm.CollectStream(context.Background(), ch)
		if err == nil || !llm.IsPostFirstTokenError(err) {
			t.Fatalf("expected post-first-token error, got %v", err)
		}
		if res.Text != "partial" {
			t.Fatalf("expected partial text preserved, got %q", res.Text)
		}
		if attempts.Load() != 1 {
			t.Fatalf("post-first-token error MUST NOT retry, got %d attempts", attempts.Load())
		}
	})

	// Subtest 4: Context cancellation immediately closes response body.
	t.Run("context_cancel", func(t *testing.T) {
		serverNotified := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			flusher := w.(http.Flusher)
			fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"tick\"}}]}\n\n")
			flusher.Flush()
			<-r.Context().Done()
			close(serverNotified)
		}))
		defer srv.Close()

		client, _ := llm.NewClient(llm.Config{Protocol: llm.ProtocolOpenAIChat, BaseURL: srv.URL, IdleTimeout: 5 * time.Second})
		ctx, cancel := context.WithCancel(context.Background())
		ch, err := client.Stream(ctx, llm.Request{
			Model:    "m-cancel",
			Messages: []llm.Message{{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "hi"}}}},
		})
		if err != nil {
			t.Fatalf("Stream: %v", err)
		}
		ev := <-ch
		if ev.Kind != llm.EventContentDelta || ev.Delta != "tick" {
			t.Fatalf("unexpected first event: %+v", ev)
		}
		cancel()
		select {
		case <-serverNotified:
		case <-time.After(1 * time.Second):
			t.Fatalf("server was not notified of cancellation promptly")
		}
		// Drain remaining channel cleanly.
		for range ch {
		}
	})
}

// TC-GAG-PROTO-008: Valid PNG, JPEG, GIF, WebP encoded faithfully via base64 and data URL on both OpenAI & Anthropic.
func TestMultimodalDualProtocolEncoding(t *testing.T) {
	samples := []struct {
		name string
		mime string
		raw  []byte
	}{
		{"png", "image/png", makeValidPNG(t)},
		{"jpeg", "image/jpeg", makeValidJPEG(t)},
		{"gif", "image/gif", makeValidGIF(t)},
		{"webp", "image/webp", makeValidWebP()},
	}

	var (
		mu         sync.Mutex
		lastOAIBody map[string]any
		lastAntBody map[string]any
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		w.Header().Set("Content-Type", "text/event-stream")
		if r.URL.Path == "/v1/chat/completions" {
			mu.Lock()
			lastOAIBody = m
			mu.Unlock()
			fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
		} else {
			mu.Lock()
			lastAntBody = m
			mu.Unlock()
			fmt.Fprint(w, "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"ok\"}}\n\nevent: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
		}
	}))
	defer srv.Close()

	oaiClient, _ := llm.NewClient(llm.Config{Protocol: llm.ProtocolOpenAIChat, BaseURL: srv.URL})
	antClient, _ := llm.NewClient(llm.Config{Protocol: llm.ProtocolAnthropic, BaseURL: srv.URL})

	for idx, s := range samples {
		var part llm.ContentPart
		if idx%2 == 0 {
			part = llm.ContentPart{Kind: llm.PartKindImage, MediaType: s.mime, Data: s.raw}
		} else {
			part = llm.ContentPart{Kind: llm.PartKindImage, DataURL: "data:" + s.mime + ";base64," + base64.StdEncoding.EncodeToString(s.raw)}
		}
		req := llm.Request{
			Model:    "m-mm",
			Messages: []llm.Message{{Role: "user", Content: []llm.ContentPart{part}}},
		}

		// OpenAI verification
		ch, err := oaiClient.Stream(context.Background(), req)
		if err != nil {
			t.Fatalf("oai %s stream: %v", s.name, err)
		}
		if _, err := llm.CollectStream(context.Background(), ch); err != nil {
			t.Fatalf("oai %s collect: %v", s.name, err)
		}
		mu.Lock()
		msgs := lastOAIBody["messages"].([]any)
		content := msgs[0].(map[string]any)["content"].([]any)
		imgURL := content[0].(map[string]any)["image_url"].(map[string]any)["url"].(string)
		mu.Unlock()
		wantPrefix := "data:" + s.mime + ";base64,"
		if !strings.HasPrefix(imgURL, wantPrefix) {
			t.Fatalf("oai %s bad prefix: %q", s.name, imgURL)
		}
		decodedOAI, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(imgURL, wantPrefix))
		if err != nil || !bytes.Equal(decodedOAI, s.raw) {
			t.Fatalf("oai %s byte fidelity mismatch", s.name)
		}

		// Anthropic verification
		ch2, err := antClient.Stream(context.Background(), req)
		if err != nil {
			t.Fatalf("ant %s stream: %v", s.name, err)
		}
		if _, err := llm.CollectStream(context.Background(), ch2); err != nil {
			t.Fatalf("ant %s collect: %v", s.name, err)
		}
		mu.Lock()
		aMsgs := lastAntBody["messages"].([]any)
		aContent := aMsgs[0].(map[string]any)["content"].([]any)
		src := aContent[0].(map[string]any)["source"].(map[string]any)
		gotMIME := src["media_type"].(string)
		gotB64 := src["data"].(string)
		mu.Unlock()
		if gotMIME != s.mime {
			t.Fatalf("ant %s mime mismatch: got %q want %q", s.name, gotMIME, s.mime)
		}
		decodedAnt, err := base64.StdEncoding.DecodeString(gotB64)
		if err != nil || !bytes.Equal(decodedAnt, s.raw) {
			t.Fatalf("ant %s byte fidelity mismatch", s.name)
		}
	}
}

// TC-GAG-PROTO-009: Anthropic 529 / 408 / pre- & post-first-token in-band SSE error, stop reasons & empty response, 4 usage bounds + negative clamp, frozen StartedAt pricing.
func TestAnthropic529InBandSSEErrorStopReasonsAndUsageBounds(t *testing.T) {
	// 1. Pre-first-token: HTTP 529 -> HTTP 408 -> HTTP 200 in-band SSE overloaded_error -> success!
	t.Run("529_408_inband_sse_recovery", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := attempts.Add(1)
			switch n {
			case 1:
				w.WriteHeader(529)
				fmt.Fprint(w, `{"error":{"type":"overloaded_error","message":"overloaded"}}`)
			case 2:
				w.WriteHeader(http.StatusRequestTimeout)
				fmt.Fprint(w, `{"error":{"type":"timeout","message":"request timeout"}}`)
			case 3:
				w.Header().Set("Content-Type", "text/event-stream")
				fmt.Fprint(w, "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"in-band overload\"}}\n\n")
			default:
				w.Header().Set("Content-Type", "text/event-stream")
				fmt.Fprint(w, "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"recovered\"}}\n\n")
				fmt.Fprint(w, "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"}}\n\n")
				fmt.Fprint(w, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
			}
		}))
		defer srv.Close()

		client, _ := llm.NewClient(llm.Config{
			Protocol:   llm.ProtocolAnthropic,
			BaseURL:    srv.URL,
			MaxRetries: 4,
			Sleep:      func(context.Context, time.Duration) error { return nil },
		})
		ch, err := client.Stream(context.Background(), llm.Request{
			Model:    "claude-test",
			Messages: []llm.Message{{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "go"}}}},
		})
		if err != nil {
			t.Fatalf("Stream: %v", err)
		}
		res, err := llm.CollectStream(context.Background(), ch)
		if err != nil || res.Text != "recovered" || attempts.Load() != 4 {
			t.Fatalf("expected recovery on attempt 4, got res=%+v err=%v attempts=%d", res, err, attempts.Load())
		}
	})

	// 2. Post-first-token in-band SSE error MUST NOT retry!
	t.Run("post_first_token_inband_no_retry", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"hello\"}}\n\n")
			fmt.Fprint(w, "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"mid-stream overload\"}}\n\n")
		}))
		defer srv.Close()

		client, _ := llm.NewClient(llm.Config{
			Protocol:   llm.ProtocolAnthropic,
			BaseURL:    srv.URL,
			MaxRetries: 3,
			Sleep:      func(context.Context, time.Duration) error { return nil },
		})
		ch, _ := client.Stream(context.Background(), llm.Request{
			Model:    "claude-test",
			Messages: []llm.Message{{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "go"}}}},
		})
		_, err := llm.CollectStream(context.Background(), ch)
		var uerr *llm.UpstreamError
		if !errors.As(err, &uerr) || !uerr.InBandSSE || !uerr.AfterFirstToken || uerr.IsRetryable() {
			t.Fatalf("expected non-retryable post-first-token in-band error, got %v", err)
		}
		if attempts.Load() != 1 {
			t.Fatalf("expected 1 attempt, got %d", attempts.Load())
		}
	})

	// 3. Stop reasons (max_tokens/length, content_filter/refusal, pause_turn) + empty_response
	t.Run("stop_reasons_and_empty_response", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mode := r.Header.Get("X-Mode")
			w.Header().Set("Content-Type", "text/event-stream")
			switch mode {
			case "max_tokens":
				fmt.Fprint(w, "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"cut\"}}\n\nevent: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"max_tokens\"}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
			case "refusal":
				fmt.Fprint(w, "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"refusal\"}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
			case "pause_turn":
				fmt.Fprint(w, "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"pausing\"}}\n\nevent: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"pause_turn\"}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
			case "empty":
				fmt.Fprint(w, "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
			}
		}))
		defer srv.Close()

		client, _ := llm.NewClient(llm.Config{Protocol: llm.ProtocolAnthropic, BaseURL: srv.URL, MaxRetries: -1})
		call := func(mode string) (*llm.CollectedResponse, error) {
			ch, err := client.Stream(context.Background(), llm.Request{
				Model:        "claude-test",
				ExtraHeaders: map[string]string{"X-Mode": mode},
				Messages:     []llm.Message{{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "go"}}}},
			})
			if err != nil {
				return nil, err
			}
			return llm.CollectStream(context.Background(), ch)
		}

		if r, err := call("max_tokens"); err != nil || r.StopReason != llm.StopReasonMaxTokens {
			t.Fatalf("max_tokens failed: r=%+v err=%v", r, err)
		}
		if r, err := call("refusal"); err != nil || r.StopReason != llm.StopReasonContentFilter || r.RawStopReason != "refusal" {
			t.Fatalf("refusal failed: r=%+v err=%v", r, err)
		}
		if r, err := call("pause_turn"); err != nil || r.StopReason != llm.StopReasonPauseTurn {
			t.Fatalf("pause_turn failed: r=%+v err=%v", r, err)
		}
		if _, err := call("empty"); !errors.Is(err, llm.ErrEmptyResponse) {
			t.Fatalf("expected ErrEmptyResponse, got %v", err)
		}
		if llm.NormalizeStopReason("length") != llm.StopReasonMaxTokens || llm.NormalizeStopReason("content_filter") != llm.StopReasonContentFilter {
			t.Fatalf("NormalizeStopReason OpenAI variants failed")
		}
	})

	// 4. All 4 usage bounds + negative guard + frozen pricing during hot-update
	t.Run("usage_bounds_and_frozen_pricing", func(t *testing.T) {
		var mu sync.Mutex
		currentPrice := llm.ModelPricing{InputPerMillion: 2.0, OutputPerMillion: 10.0, Known: true}
		var observedAnomalies []string

		inFlight := make(chan struct{})
		proceed := make(chan struct{})

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			flusher := w.(http.Flusher)
			fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ok\"}}]}\n\n")
			flusher.Flush()
			close(inFlight)
			<-proceed
			fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n")
			fmt.Fprint(w, "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":1000000,\"completion_tokens\":500000,\"total_tokens\":1500000}}\n\n")
			fmt.Fprint(w, "data: [DONE]\n\n")
		}))
		defer srv.Close()

		reg := telemetry.NewRegistry()
		dm, _ := llm.NewDriverMetrics(reg)

		client, _ := llm.NewClient(llm.Config{
			Protocol:      llm.ProtocolOpenAIChat,
			BaseURL:       srv.URL,
			DriverMetrics: dm,
			PricingLookup: func(string, time.Time) llm.ModelPricing {
				mu.Lock()
				defer mu.Unlock()
				return currentPrice
			},
			OnUsageAnomaly: func(_ string, anomalies []string, _ llm.CanonicalUsage) {
				observedAnomalies = append(observedAnomalies, anomalies...)
			},
		})

		ch, err := client.Stream(context.Background(), llm.Request{
			Model:    "m-price",
			Messages: []llm.Message{{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "go"}}}},
		})
		if err != nil {
			t.Fatalf("Stream: %v", err)
		}
		<-inFlight
		// Hot-update catalog price 10x higher while request is in flight!
		mu.Lock()
		currentPrice = llm.ModelPricing{InputPerMillion: 20.0, OutputPerMillion: 100.0, Known: true}
		mu.Unlock()
		close(proceed)

		res, err := llm.CollectStream(context.Background(), ch)
		if err != nil || res.Usage == nil {
			t.Fatalf("CollectStream: res=%+v err=%v", res, err)
		}
		// Frozen pricing at StartedAt: 1M * $2 + 0.5M * $10 = $7.00 (NOT $70.00!)
		if res.Usage.CostUSD < 6.99 || res.Usage.CostUSD > 7.01 {
			t.Fatalf("expected frozen CostUSD=7.0, got %.4f", res.Usage.CostUSD)
		}

		// Check all 4 bounds + negative clamping directly.
		u1 := llm.CanonicalUsage{InputTokens: 40_000_000, OutputTokens: 5_000_000}
		a1 := llm.GuardUsage(&u1, 0)
		if u1.InputTokens != llm.MaxValidInputTokens || u1.OutputTokens != llm.MaxValidOutputTokens || len(a1) != 2 {
			t.Fatalf("32M/4M bounds failed: u=%+v anomalies=%v", u1, a1)
		}

		u2 := llm.CanonicalUsage{InputTokens: 100, CacheReadTokens: 150, CacheWriteTokens: 50, OutputTokens: 10}
		a2 := llm.GuardUsage(&u2, 0)
		if u2.CacheReadTokens+u2.CacheWriteTokens > u2.InputTokens || len(a2) == 0 {
			t.Fatalf("Cached > Input bound failed: u=%+v anomalies=%v", u2, a2)
		}

		u3 := llm.CanonicalUsage{InputTokens: 250_000, OutputTokens: 500}
		a3 := llm.GuardUsage(&u3, 128_000)
		if u3.InputTokens != 128_000 || len(a3) == 0 {
			t.Fatalf("ContextLimit bound failed: u=%+v anomalies=%v", u3, a3)
		}

		u4 := llm.CanonicalUsage{InputTokens: -50, OutputTokens: -10, CacheReadTokens: -5}
		a4 := llm.GuardUsage(&u4, 0)
		if u4.InputTokens != 0 || u4.OutputTokens != 0 || u4.CacheReadTokens != 0 || len(a4) == 0 {
			t.Fatalf("negative clamp failed: u=%+v anomalies=%v", u4, a4)
		}
	})
}

// recordingRoundTripper simulates FUN-150 VCR cassette recording & offline replay via WithTransportWrapper.
type recordingRoundTripper struct {
	inner     http.RoundTripper
	replay    bool
	mu        sync.Mutex
	cassettes map[string]struct {
		status  int
		headers http.Header
		body    []byte
	}
}

func (r *recordingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	key := req.Method + " " + req.URL.Path
	r.mu.Lock()
	isReplay := r.replay
	entry, ok := r.cassettes[key]
	r.mu.Unlock()
	if isReplay {
		if !ok {
			return nil, fmt.Errorf("cassette miss for %s", key)
		}
		return &http.Response{
			StatusCode: entry.status,
			Header:     entry.headers.Clone(),
			Body:       io.NopCloser(bytes.NewReader(entry.body)),
			Request:    req,
		}, nil
	}
	resp, err := r.inner.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	bodyBytes, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	if r.cassettes == nil {
		r.cassettes = make(map[string]struct {
			status  int
			headers http.Header
			body    []byte
		})
	}
	r.cassettes[key] = struct {
		status  int
		headers http.Header
		body    []byte
	}{status: resp.StatusCode, headers: resp.Header.Clone(), body: bodyBytes}
	r.mu.Unlock()
	resp.Body = io.NopCloser(bytes.NewReader(bodyBytes))
	return resp, nil
}

// TC-GAG-PROTO-010: Valid & forged PDF on dual protocols, count_tokens 200 vs 404/501 fallback, egress redaction, W3C traceparent + metrics, VCR RoundTripper record & offline replay.
func TestPDFDocumentCountTokensEgressRedactionTraceAndRoundTripper(t *testing.T) {
	var (
		mu              sync.Mutex
		capturedBodies  []string
		capturedTrace   string
		countStatusMode = http.StatusOK
		countHits       atomic.Int32
	)
	secretKey := synthLeakTestKey()
	secretPAT := synthLeakTestPAT()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		capturedBodies = append(capturedBodies, string(raw))
		if tp := r.Header.Get("traceparent"); tp != "" {
			capturedTrace = tp
		}
		mode := countStatusMode
		mu.Unlock()

		w.Header().Set("X-Oneapi-Request-Id", "gw-010")
		w.Header().Set("X-Request-Id", "up-010")

		switch r.URL.Path {
		case "/v1/messages/count_tokens":
			countHits.Add(1)
			if mode != http.StatusOK {
				w.WriteHeader(mode)
				fmt.Fprint(w, `{"error":{"type":"not_found","message":"unsupported"}}`)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"input_tokens":321}`)

		case "/v1/messages":
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":50,\"output_tokens\":0}}}\n\n")
			fmt.Fprint(w, "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"pdf ok\"}}\n\n")
			fmt.Fprint(w, "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":10}}\n\n")
			fmt.Fprint(w, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")

		case "/v1/chat/completions":
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"oai pdf ok\"},\"finish_reason\":\"stop\"}]}\n\n")
			fmt.Fprint(w, "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":60,\"completion_tokens\":8,\"total_tokens\":68}}\n\n")
			fmt.Fprint(w, "data: [DONE]\n\n")
		}
	}))

	reg := telemetry.NewRegistry()
	stdMetrics, err := telemetry.NewStandardMetrics(reg)
	if err != nil {
		t.Fatalf("NewStandardMetrics: %v", err)
	}
	drvMetrics, err := llm.NewDriverMetrics(reg)
	if err != nil {
		t.Fatalf("NewDriverMetrics: %v", err)
	}
	spanExp := &telemetry.MemSpanExporter{}
	tracer := telemetry.NewTracer(telemetry.TracerConfig{Exporter: spanExp})

	vcr := &recordingRoundTripper{}
	var fallbackNotified bool

	antClient, err := llm.NewClient(llm.Config{
		Protocol:      llm.ProtocolAnthropic,
		BaseURL:       srv.URL,
		APIKey:        "test-ant-key",
		Capabilities:  llm.ModelCapabilities{InputModalities: []string{"text", "image", "pdf"}, TokenizerFamily: "claude"},
		Metrics:       stdMetrics,
		DriverMetrics: drvMetrics,
		Tracer:        tracer,
		Redactor:      redactor.New(),
		OnCountTokensFallback: func(_ string, status int, est int64) {
			if (status == 404 || status == 501) && est > 0 {
				fallbackNotified = true
			}
		},
	}, llm.WithTransportWrapper(func(rt http.RoundTripper) http.RoundTripper {
		vcr.inner = rt
		return vcr
	}))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	// 1. Forged PDF rejected before network
	_, err = antClient.Stream(context.Background(), llm.Request{
		Model: "claude-pdf",
		Messages: []llm.Message{{Role: "user", Content: []llm.ContentPart{
			{Kind: llm.PartKindDocument, MediaType: "application/pdf", Data: []byte("NOT_A_PDF_HEADER")},
		}}},
	})
	if !errors.Is(err, llm.ErrInvalidMedia) {
		t.Fatalf("expected ErrInvalidMedia for forged PDF, got %v", err)
	}

	// 2. Valid PDF + embedded credentials in user text & tool output -> egress redacted + traceparent + VCR record
	pdfBytes := makeValidPDF()
	origReq := llm.Request{
		Model: "claude-pdf",
		Messages: []llm.Message{
			{Role: "user", Content: []llm.ContentPart{
				{Kind: llm.PartKindText, Text: "My key is " + secretKey},
				{Kind: llm.PartKindDocument, MediaType: "application/pdf", Filename: "spec.pdf", Data: pdfBytes},
				{Kind: llm.PartKindToolResult, ToolCallID: "t1", ToolResultContent: "token=" + secretPAT},
			}},
		},
	}
	ch, err := antClient.Stream(context.Background(), origReq)
	if err != nil {
		t.Fatalf("ant PDF stream: %v", err)
	}
	res, err := llm.CollectStream(context.Background(), ch)
	if err != nil || res.Text != "pdf ok" {
		t.Fatalf("ant PDF collect failed: res=%+v err=%v", res, err)
	}
	// Caller original request must NOT be mutated!
	if !strings.Contains(origReq.Messages[0].Content[0].Text, secretKey) {
		t.Fatalf("caller request was mutated by egress redactor")
	}

	mu.Lock()
	sentAnt := capturedBodies[len(capturedBodies)-1]
	gotTrace := capturedTrace
	mu.Unlock()
	if strings.Contains(sentAnt, secretKey) || strings.Contains(sentAnt, secretPAT) {
		t.Fatalf("egress redaction leaked raw credential to upstream: %s", sentAnt)
	}
	if !strings.Contains(sentAnt, "[REDACTED:") || !strings.Contains(sentAnt, `"type":"document"`) || !strings.Contains(sentAnt, base64.StdEncoding.EncodeToString(pdfBytes)) {
		t.Fatalf("missing redacted placeholder or valid PDF document encoding: %s", sentAnt)
	}
	if _, err := telemetry.ParseTraceParent(gotTrace); err != nil {
		t.Fatalf("invalid outbound W3C traceparent %q: %v", gotTrace, err)
	}
	// Verify span recorded gateway & upstream request IDs!
	spans := spanExp.Spans()
	if len(spans) == 0 {
		t.Fatalf("expected recorded trace span")
	}
	foundGW, foundUP := false, false
	for _, a := range spans[len(spans)-1].Attributes {
		if a.Key == "llm.gateway.request_id" && a.Str == "gw-010" {
			foundGW = true
		}
		if a.Key == "llm.upstream.request_id" && a.Str == "up-010" {
			foundUP = true
		}
	}
	if !foundGW || !foundUP {
		t.Fatalf("span missing gateway/upstream request IDs: %+v", spans[len(spans)-1].Attributes)
	}

	// 3. OpenAI PDF encoding check + modality rejection
	oaiClient, _ := llm.NewClient(llm.Config{
		Protocol:     llm.ProtocolOpenAIChat,
		BaseURL:      srv.URL,
		Capabilities: llm.ModelCapabilities{InputModalities: []string{"text", "pdf"}},
	})
	chOAI, err := oaiClient.Stream(context.Background(), origReq)
	if err != nil {
		t.Fatalf("oai PDF stream: %v", err)
	}
	if _, err := llm.CollectStream(context.Background(), chOAI); err != nil {
		t.Fatalf("oai PDF collect: %v", err)
	}
	mu.Lock()
	sentOAI := capturedBodies[len(capturedBodies)-1]
	mu.Unlock()
	if !strings.Contains(sentOAI, `"type":"file"`) || !strings.Contains(sentOAI, "data:application/pdf;base64,") {
		t.Fatalf("OpenAI PDF encoding missing file payload: %s", sentOAI)
	}
	// Model without "pdf" modality rejects PDF before network!
	noPDFClient, _ := llm.NewClient(llm.Config{
		Protocol:     llm.ProtocolOpenAIChat,
		BaseURL:      srv.URL,
		Capabilities: llm.ModelCapabilities{InputModalities: []string{"text", "image"}},
	})
	if _, err := noPDFClient.Stream(context.Background(), origReq); !errors.Is(err, llm.ErrInvalidMedia) {
		t.Fatalf("expected ErrInvalidMedia when pdf modality unsupported, got %v", err)
	}

	// 4. count_tokens: 200 exact count vs 404/501 graceful non-fatal fallback + caching
	n200, err := antClient.CountTokens(context.Background(), origReq)
	if err != nil || n200 != 321 {
		t.Fatalf("count_tokens 200 expected 321, got %d err=%v", n200, err)
	}
	mu.Lock()
	countStatusMode = http.StatusNotFound
	mu.Unlock()
	reqFallback := origReq
	reqFallback.Model = "claude-no-count"
	n404, err := antClient.CountTokens(context.Background(), reqFallback)
	if err != nil || n404 <= 0 || !fallbackNotified {
		t.Fatalf("count_tokens 404 should fallback gracefully: n=%d err=%v notified=%v", n404, err, fallbackNotified)
	}
	hitsBefore := countHits.Load()
	nCached, err := antClient.CountTokens(context.Background(), reqFallback)
	if err != nil || nCached != n404 || countHits.Load() != hitsBefore {
		t.Fatalf("subsequent count_tokens after 404 should use cached fallback without HTTP call")
	}
	mu.Lock()
	countStatusMode = http.StatusNotImplemented
	mu.Unlock()
	req501 := origReq
	req501.Model = "claude-501"
	if n501, err := antClient.CountTokens(context.Background(), req501); err != nil || n501 <= 0 {
		t.Fatalf("count_tokens 501 should fallback gracefully: n=%d err=%v", n501, err)
	}

	// 5. Offline VCR replay: shut down httptest.Server completely and replay from cassette!
	srv.Close()
	vcr.mu.Lock()
	vcr.replay = true
	vcr.mu.Unlock()

	chReplay, err := antClient.Stream(context.Background(), origReq)
	if err != nil {
		t.Fatalf("VCR replay stream: %v", err)
	}
	resReplay, err := llm.CollectStream(context.Background(), chReplay)
	if err != nil || resReplay.Text != "pdf ok" {
		t.Fatalf("VCR offline replay failed: res=%+v err=%v", resReplay, err)
	}
	if stdMetrics.LLMTTFTSeconds.SeriesCount() == 0 {
		t.Fatalf("expected TTFT histogram recorded")
	}
}

// Additional coverage test for options, helpers, token estimator families, Retry-After HTTP-date, and error paths.
func TestLLMHelpersOptionsAndEdgeCases(t *testing.T) {
	// ParseRetryAfter delta-seconds & HTTP-date
	now := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	if d, ok := llm.ParseRetryAfter("2.5", now); !ok || d != 2500*time.Millisecond {
		t.Fatalf("ParseRetryAfter seconds failed: %v %v", d, ok)
	}
	httpDate := now.Add(5 * time.Second).Format(http.TimeFormat)
	if d, ok := llm.ParseRetryAfter(httpDate, now); !ok || d != 5*time.Second {
		t.Fatalf("ParseRetryAfter HTTP-date failed: %v %v", d, ok)
	}
	if _, ok := llm.ParseRetryAfter("invalid", now); ok {
		t.Fatalf("expected invalid Retry-After false")
	}

	// ClassifyFaultLayer
	gwHdr := http.Header{"X-Oneapi-Request-Id": []string{"gw-1"}}
	if got := llm.ClassifyFaultLayer(http.StatusBadGateway, gwHdr, nil); got != telemetry.UpstreamLayerGateway {
		t.Fatalf("expected gateway fault layer, got %q", got)
	}
	if got := llm.ClassifyFaultLayer(http.StatusProxyAuthRequired, http.Header{}, nil); got != telemetry.UpstreamLayerEgressProxy {
		t.Fatalf("expected egress-proxy layer, got %q", got)
	}
	if got := llm.ClassifyFaultLayer(0, nil, errors.New("dial tcp 127.0.0.1:11434: refused")); got != telemetry.UpstreamLayerLocalProxy {
		t.Fatalf("expected local-proxy layer, got %q", got)
	}

	// EstimateTokens across tokenizer families & part kinds
	req := llm.Request{
		Model:        "test",
		SystemBlocks: []llm.SystemBlock{{Text: "系统提示 System prompt"}},
		Tools:        []llm.ToolDefinition{{Name: "run", Description: "desc", Schema: json.RawMessage(`{"type":"object"}`)}},
		Messages: []llm.Message{
			{Role: "assistant", ReasoningContent: "reasoning", Content: []llm.ContentPart{
				{Kind: llm.PartKindThinking, Thinking: "思考过程"},
				{Kind: llm.PartKindToolUse, ToolCallID: "c1", ToolName: "run", ToolInput: json.RawMessage(`{"k":"v"}`)},
			}},
			{Role: "user", Content: []llm.ContentPart{
				{Kind: llm.PartKindToolResult, ToolCallID: "c1", ToolResultParts: []llm.ContentPart{
					{Kind: llm.PartKindToolReference, ToolRefName: "run"},
				}},
				{Kind: llm.PartKindImage, Data: makeValidPNG(t)},
				{Kind: llm.PartKindDocument, Data: makeValidPDF()},
			}},
		},
	}
	for _, fam := range []string{"o200k_base", "cl100k_base", "claude", "deepseek", "llama", "default"} {
		if n := llm.EstimateTokens(req, fam); n < 1000 {
			t.Fatalf("EstimateTokens(%q) unexpectedly small: %d", fam, n)
		}
	}

	// Client validation & functional options
	if _, err := llm.NewClient(llm.Config{}); err == nil {
		t.Fatalf("expected error for empty BaseURL")
	}
	if _, err := llm.NewClient(llm.Config{BaseURL: "https://example.com", Protocol: "unknown"}); err == nil {
		t.Fatalf("expected error for unknown protocol")
	}

	signerCalled := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Signed") != "yes" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"signed\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
	}))
	defer srv.Close()

	c, err := llm.NewClient(
		llm.Config{BaseURL: srv.URL, BodyOverrides: map[string]any{"custom_top": map[string]any{"a": 1}}},
		llm.WithTransport(srv.Client().Transport),
		llm.WithHTTPClient(srv.Client()),
		llm.WithRedactor(redactor.New()),
		llm.WithMetrics(nil, nil),
		llm.WithTracer(telemetry.NoopTracer()),
		llm.WithIdleTimeout(2*time.Second),
		llm.WithRetryPolicy(1, time.Millisecond, 5*time.Millisecond),
		llm.WithPricingLookup(func(string, time.Time) llm.ModelPricing { return llm.ModelPricing{Known: true, InputPerMillion: 1} }),
		llm.WithRequestSigner(func(_ context.Context, r *http.Request) error {
			signerCalled = true
			r.Header.Set("X-Signed", "yes")
			return nil
		}),
	)
	if err != nil {
		t.Fatalf("NewClient with options: %v", err)
	}
	if c.Protocol() != llm.ProtocolOpenAIChat || c.ProviderName() != "openai" {
		t.Fatalf("unexpected protocol/provider: %s %s", c.Protocol(), c.ProviderName())
	}
	ch, err := c.Stream(context.Background(), llm.Request{
		Model:         "m1",
		BodyOverrides: map[string]any{"custom_top": map[string]any{"b": 2}},
		Messages:      []llm.Message{{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "hi"}}}},
	})
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	res, err := llm.CollectStream(context.Background(), ch)
	if err != nil || res.Text != "signed" || !signerCalled {
		t.Fatalf("signed stream failed: res=%+v err=%v signer=%v", res, err, signerCalled)
	}
	// OpenAI CountTokens uses local estimator cleanly.
	if n, err := c.CountTokens(context.Background(), req); err != nil || n <= 0 {
		t.Fatalf("OpenAI CountTokens failed: n=%d err=%v", n, err)
	}
}

// TestLLMCoverageDeepPaths covers remaining wire branches, error formatting, media edge cases,
// Responses API input/error variants, Anthropic edge cases, redaction JSON walking, and backoff/SSE details.
func TestLLMCoverageDeepPaths(t *testing.T) {
	// 1. UpstreamError formatting, Unwrap, ExtractRetryAfter, IsRetryableStatus/InBand, ParseRetryAfter edge cases.
	uerr := &llm.UpstreamError{
		StatusCode:        529,
		Provider:          "anthropic",
		ErrorType:         "overloaded_error",
		Message:           "busy",
		RetryAfter:        3 * time.Second,
		InBandSSE:         true,
		AfterFirstToken:   true,
		Retryable:         true,
		GatewayRequestID:  "gw-9",
		UpstreamRequestID: "up-9",
	}
	msg := uerr.Error()
	for _, want := range []string{"anthropic", "529", "overloaded_error", "in_band_sse=true", "after_first_token=true", "gw-9", "up-9", "busy"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("UpstreamError.Error() missing %q: %s", want, msg)
		}
	}
	if uerr.IsRetryable() {
		t.Fatalf("post-first-token error must not be retryable")
	}
	if !errors.Is(uerr, llm.ErrPostFirstTokenFail) {
		t.Fatalf("Unwrap should match ErrPostFirstTokenFail")
	}
	if llm.ExtractRetryAfter(uerr) != 3*time.Second || llm.ExtractRetryAfter(errors.New("plain")) != 0 {
		t.Fatalf("ExtractRetryAfter mismatch")
	}
	causeErr := &llm.UpstreamError{Provider: "openai", Cause: io.EOF}
	if !strings.Contains(causeErr.Error(), "EOF") || !errors.Is(causeErr, io.EOF) {
		t.Fatalf("UpstreamError cause mismatch")
	}
	plainUerr := &llm.UpstreamError{Provider: "openai"}
	if plainUerr.Unwrap() != nil || llm.IsPostFirstTokenError(errors.New("no")) {
		t.Fatalf("plain UpstreamError unwrap mismatch")
	}
	if llm.IsRetryableStatus(http.StatusBadRequest) || !llm.IsRetryableStatus(http.StatusTooManyRequests) {
		t.Fatalf("IsRetryableStatus mismatch")
	}
	if llm.IsRetryableInBandErrorType("invalid_request_error") || !llm.IsRetryableInBandErrorType("rate_limit_error") {
		t.Fatalf("IsRetryableInBandErrorType mismatch")
	}
	if _, ok := llm.ParseRetryAfter("", time.Now()); ok {
		t.Fatalf("empty Retry-After should be false")
	}
	if _, ok := llm.ParseRetryAfter("-5", time.Now()); ok {
		t.Fatalf("negative Retry-After should be false")
	}
	pastDate := time.Now().UTC().Add(-time.Minute).Format(http.TimeFormat)
	if _, ok := llm.ParseRetryAfter(pastDate, time.Time{}); ok {
		t.Fatalf("past HTTP-date Retry-After should be false")
	}
	if llm.NormalizeStopReason("stop_sequence") != llm.StopReasonStopSequence || llm.NormalizeStopReason("custom_end") != llm.StopReason("custom_end") {
		t.Fatalf("NormalizeStopReason mismatch")
	}

	// 2. Media edge cases (corrupt/truncated JPEG, GIF, WebP, bad data URLs, image/jpg alias, PDF data URL & errors).
	if _, err := llm.DetectImageMIME([]byte("short")); !errors.Is(err, llm.ErrInvalidMedia) {
		t.Fatalf("short image must fail")
	}
	validJPEG := makeValidJPEG(t)
	if _, err := llm.DetectImageMIME(validJPEG[:len(validJPEG)-4]); !errors.Is(err, llm.ErrInvalidMedia) {
		t.Fatalf("truncated JPEG must fail")
	}
	if _, err := llm.DetectImageMIME([]byte{0xff, 0xd8, 0xff, 0x00, 0x01, 0x02, 0x03, 0x04}); !errors.Is(err, llm.ErrInvalidMedia) {
		t.Fatalf("corrupt JPEG header must fail")
	}
	validGIF := makeValidGIF(t)
	if _, err := llm.DetectImageMIME(validGIF[:len(validGIF)-1]); !errors.Is(err, llm.ErrInvalidMedia) {
		t.Fatalf("truncated GIF must fail")
	}
	if _, err := llm.DetectImageMIME([]byte("GIF89aXXXX")); !errors.Is(err, llm.ErrInvalidMedia) {
		t.Fatalf("corrupt GIF header must fail")
	}
	if _, err := llm.DetectImageMIME([]byte("RIFF\x10\x00\x00\x00WEBPshort")); !errors.Is(err, llm.ErrInvalidMedia) {
		t.Fatalf("short WebP must fail")
	}
	badWebPSize := makeValidWebP()
	binary.LittleEndian.PutUint32(badWebPSize[4:8], 99999)
	if _, err := llm.DetectImageMIME(badWebPSize); !errors.Is(err, llm.ErrInvalidMedia) {
		t.Fatalf("truncated WebP RIFF size must fail")
	}
	badWebPFourCC := makeValidWebP()
	copy(badWebPFourCC[12:16], "XXXX")
	if _, err := llm.DetectImageMIME(badWebPFourCC); !errors.Is(err, llm.ErrInvalidMedia) {
		t.Fatalf("bad WebP fourCC must fail")
	}
	// Data URL error cases & image/jpg alias
	if mime, _, err := llm.DecodeAndValidateImage(llm.ContentPart{
		Kind:      llm.PartKindImage,
		MediaType: "image/jpg",
		DataURL:   "data:image/jpeg;base64," + base64.StdEncoding.EncodeToString(validJPEG),
	}, 0); err != nil || mime != "image/jpeg" {
		t.Fatalf("image/jpg alias failed: mime=%q err=%v", mime, err)
	}
	for _, badPart := range []llm.ContentPart{
		{Kind: llm.PartKindImage},
		{Kind: llm.PartKindImage, DataURL: "http://not-data-url"},
		{Kind: llm.PartKindImage, DataURL: "data:image/png"},
		{Kind: llm.PartKindImage, DataURL: "data:image/png,plain"},
		{Kind: llm.PartKindImage, DataURL: "data:image/png;base64,!!!not-b64!!!"},
		{Kind: llm.PartKindImage, MediaType: "image/png", DataURL: "data:image/jpeg;base64," + base64.StdEncoding.EncodeToString(validJPEG)},
		{Kind: llm.PartKindImage, MediaType: "image/gif", Data: validJPEG},
	} {
		if _, _, err := llm.DecodeAndValidateImage(badPart, 0); !errors.Is(err, llm.ErrInvalidMedia) {
			t.Fatalf("expected ErrInvalidMedia for %+v, got %v", badPart, err)
		}
	}
	// PDF edge cases
	validPDF := makeValidPDF()
	if _, err := llm.DecodeAndValidatePDF(llm.ContentPart{
		Kind:    llm.PartKindDocument,
		DataURL: "data:application/pdf;base64," + base64.StdEncoding.EncodeToString(validPDF),
	}, llm.ModelCapabilities{}); err != nil {
		t.Fatalf("valid PDF data URL failed: %v", err)
	}
	if _, err := llm.DecodeAndValidatePDF(llm.ContentPart{Kind: llm.PartKindDocument, Data: []byte("%PDF-X12345")}, llm.ModelCapabilities{}); !errors.Is(err, llm.ErrInvalidMedia) {
		t.Fatalf("bad PDF version byte must fail")
	}
	if _, err := llm.DecodeAndValidatePDF(llm.ContentPart{Kind: llm.PartKindDocument}, llm.ModelCapabilities{}); !errors.Is(err, llm.ErrInvalidMedia) {
		t.Fatalf("empty PDF must fail")
	}
	if _, err := llm.DecodeAndValidatePDF(llm.ContentPart{Kind: llm.PartKindDocument, MediaType: "text/plain", Data: validPDF}, llm.ModelCapabilities{}); !errors.Is(err, llm.ErrInvalidMedia) {
		t.Fatalf("non-pdf MIME must fail")
	}
	if _, err := llm.DecodeAndValidatePDF(llm.ContentPart{Kind: llm.PartKindDocument, Data: validPDF}, llm.ModelCapabilities{MaxPDFBytes: 4}); !errors.Is(err, llm.ErrMediaTooLarge) {
		t.Fatalf("oversized PDF must fail")
	}

	// 3. Usage edge cases (negative Anthropic input/cache, OpenAI cacheWrite + reasoning clamp, nil GuardUsage).
	llm.GuardUsage(nil, 0)
	uNegAnt := llm.NormalizeAnthropicUsage(-10, -5, i64Ptr(-3), i64Ptr(-2), time.Now(), llm.ModelPricing{}, 0)
	if uNegAnt.InputTokens != 0 || uNegAnt.OutputTokens != 0 || !uNegAnt.Clamped {
		t.Fatalf("negative Anthropic clamp failed: %+v", uNegAnt)
	}
	uCW := llm.NormalizeOpenAIUsage(100, 20, 120, i64Ptr(10), i64Ptr(15), i64Ptr(99), time.Now(), llm.ModelPricing{Known: true, InputPerMillion: 1}, 0)
	if uCW.CacheWriteTokens != 15 || uCW.ReasoningTokens != 20 {
		t.Fatalf("OpenAI cacheWrite / reasoning clamp failed: %+v", uCW)
	}

	// 4. Effort custom EffortWireMap & disabled spec & IsThinkingActive unknown.
	customCaps := llm.ModelCapabilities{
		EffortWireMap: map[spi.EffortLevel]llm.EffortWireSpec{
			spi.EffortMedium: {ReasoningEffort: "none", ThinkingType: "disabled"},
		},
	}
	if llm.IsThinkingActive(spi.EffortMedium, customCaps) {
		t.Fatalf("custom disabled effort should not be active")
	}
	if llm.IsThinkingActive(spi.EffortLevel("unknown"), llm.ModelCapabilities{}) {
		t.Fatalf("unknown effort should not be active")
	}

	// 5. Egress redaction on JSON tool_input (nested object, array, invalid JSON) & CloneRequest with Capabilities + slices.
	secret := synthLeakTestKey()
	reqWithSecrets := llm.Request{
		Model: "m",
		Capabilities: &llm.ModelCapabilities{
			InputModalities: []string{"text", "pdf"},
			EffortWireMap:   map[spi.EffortLevel]llm.EffortWireSpec{spi.EffortHigh: {ReasoningEffort: "high"}},
		},
		BodyOverrides: map[string]any{"arr": []any{"x", map[string]any{"k": "v"}}},
		Metadata:      map[string]string{"trace": "1"},
		Messages: []llm.Message{
			{
				Role:             "assistant",
				ReasoningContent: "leaked " + secret,
				Content: []llm.ContentPart{
					{Kind: llm.PartKindThinking, Thinking: "thought " + secret},
					{Kind: llm.PartKindToolUse, ToolCallID: "t1", ToolName: "f", ToolInput: json.RawMessage(fmt.Sprintf(`{"nested":{"key":%q},"list":[%q]}`, secret, secret))},
					{Kind: llm.PartKindToolUse, ToolCallID: "t2", ToolName: "f2", ToolInput: json.RawMessage(`not-json ` + secret)},
				},
			},
		},
	}
	redReq, hits := llm.RedactEgressRequest(reqWithSecrets, redactor.New())
	if hits < 4 || strings.Contains(string(redReq.Messages[0].Content[1].ToolInput), secret) {
		t.Fatalf("expected nested JSON tool_input redaction, hits=%d input=%s", hits, string(redReq.Messages[0].Content[1].ToolInput))
	}
	if _, zeroHits := llm.RedactEgressRequest(reqWithSecrets, nil); zeroHits != 0 {
		t.Fatalf("nil redactor must return 0 hits")
	}

	// 6. Responses API rich input items (assistant, thinking, image, PDF, tool_use, tool_result with ToolResultParts) +
	//    incomplete/failed/empty/output_item.done/SSE-comments + defaultSleep + DriverMetrics duplicate error + usage anomaly metrics!
	var mode atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/responses":
			m := mode.Add(1)
			w.Header().Set("Content-Type", "text/event-stream")
			switch m {
			case 1:
				// SSE comment + output_item.done + response.incomplete(max_output_tokens) + out-of-bounds usage anomaly!
				fmt.Fprint(w, ": keepalive comment\n\n")
				fmt.Fprint(w, "event: response.output_item.done\ndata: {\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"id\":\"i1\",\"type\":\"function_call\",\"call_id\":\"c1\",\"name\":\"do\",\"arguments\":\"\"}}\n\n")
				fmt.Fprint(w, "event: response.incomplete\ndata: {\"type\":\"response.incomplete\",\"response\":{\"status\":\"incomplete\",\"incomplete_details\":{\"reason\":\"max_output_tokens\"},\"usage\":{\"input_tokens\":50000000,\"output_tokens\":10,\"total_tokens\":50000010}}}\n\n")
			case 2:
				// response.failed retryable pre-first-token, then case 3 recovers!
				fmt.Fprint(w, "event: response.failed\ndata: {\"type\":\"response.failed\",\"response\":{\"error\":{\"type\":\"server_error\",\"message\":\"transient\"}}}\n\n")
			case 3:
				// Completed empty -> ErrEmptyResponse
				fmt.Fprint(w, "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\"}}\n\n")
			case 4:
				// Raw non-JSON event: error
				fmt.Fprint(w, "event: error\ndata: raw-error-line\n\n")
			}
		case "/v1/chat/completions":
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
		case "/v1/messages":
			w.Header().Set("Content-Type", "text/event-stream")
			// Message with message_delta updating input/cache usage and truncated EOF
			if r.Header.Get("X-EOF") == "1" {
				fmt.Fprint(w, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":10}}}\n\n")
				return
			}
			fmt.Fprint(w, "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"thinking\",\"thinking\":\"init-t\",\"signature\":\"s0\"}}\n\n")
			fmt.Fprint(w, "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"text\",\"text\":\"hi\"}}\n\n")
			fmt.Fprint(w, "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"input_tokens\":12,\"output_tokens\":5,\"cache_read_input_tokens\":3,\"cache_creation_input_tokens\":2}}\n\n")
			fmt.Fprint(w, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
		case "/v1/messages/count_tokens", "/v1/models", "/v1/embeddings", "/v1/responses/compact":
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprint(w, `{"error":{"code":500,"message":"boom"}}`)
		}
	}))
	defer srv.Close()

	reg := telemetry.NewRegistry()
	stdM, _ := telemetry.NewStandardMetrics(reg)
	drvM, err := llm.NewDriverMetrics(reg)
	if err != nil {
		t.Fatalf("NewDriverMetrics: %v", err)
	}
	if _, err := llm.NewDriverMetrics(reg); err == nil {
		t.Fatalf("duplicate NewDriverMetrics must fail")
	}
	if dmNil, err := llm.NewDriverMetrics(nil); dmNil != nil || err != nil {
		t.Fatalf("NewDriverMetrics(nil) mismatch")
	}

	var anomalySeen bool
	respClient, _ := llm.NewClient(llm.Config{
		Protocol:       llm.ProtocolOpenAIResponses,
		BaseURL:        srv.URL,
		Metrics:        stdM,
		DriverMetrics:  drvM,
		MaxRetries:     1,
		InitialBackoff: time.Millisecond,
		MaxBackoff:     2 * time.Millisecond,
		OnUsageAnomaly: func(string, []string, llm.CanonicalUsage) { anomalySeen = true },
	})
	richReq := llm.Request{
		Model:       "gpt-resp",
		Effort:      spi.EffortNone,
		Temperature: f64Ptr(0.5),
		TopP:        f64Ptr(0.8),
		Capabilities: &llm.ModelCapabilities{
			InputModalities: []string{"text", "image", "pdf"},
		},
		Messages: []llm.Message{
			{Role: "assistant", Content: []llm.ContentPart{
				{Kind: llm.PartKindThinking, Thinking: "plan"},
				{Kind: llm.PartKindText, Text: "calling tool"},
				{Kind: llm.PartKindToolUse, ToolCallID: "c0", ToolName: "run", ToolInput: json.RawMessage(`{}`)},
			}},
			{Role: "user", Content: []llm.ContentPart{
				{Kind: llm.PartKindToolResult, ToolCallID: "c0", ToolResultParts: []llm.ContentPart{{Kind: llm.PartKindText, Text: "done"}}},
				{Kind: llm.PartKindImage, Data: makeValidPNG(t)},
				{Kind: llm.PartKindDocument, Data: validPDF},
			}},
		},
	}
	ch1, err := respClient.Stream(context.Background(), richReq)
	if err != nil {
		t.Fatalf("rich responses stream: %v", err)
	}
	res1, err := llm.CollectStream(context.Background(), ch1)
	if err != nil || res1.StopReason != llm.StopReasonMaxTokens || !anomalySeen || len(res1.ToolCalls) != 1 {
		t.Fatalf("responses case 1 failed: res=%+v err=%v anomaly=%v", res1, err, anomalySeen)
	}
	// Case 2 -> retry via defaultSleep -> Case 3 ErrEmptyResponse
	ch2, _ := respClient.Stream(context.Background(), llm.Request{
		Model:    "gpt-resp",
		Messages: []llm.Message{{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "go"}}}},
	})
	if _, err := llm.CollectStream(context.Background(), ch2); !errors.Is(err, llm.ErrEmptyResponse) {
		t.Fatalf("expected ErrEmptyResponse after retry, got %v", err)
	}
	// Case 4 -> raw non-JSON SSE error
	ch4, _ := respClient.Stream(context.Background(), llm.Request{
		Model:    "gpt-resp",
		Messages: []llm.Message{{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "go"}}}},
	})
	if _, err := llm.CollectStream(context.Background(), ch4); err == nil {
		t.Fatalf("expected raw SSE error")
	}

	// OpenAI chat with tool message containing ToolResultParts & user message with inline tool_result
	chatClient, _ := llm.NewClient(llm.Config{Protocol: llm.ProtocolOpenAIChat, BaseURL: srv.URL, MaxRetries: -1})
	chChat, err := chatClient.Stream(context.Background(), llm.Request{
		Model: "gpt-chat",
		Messages: []llm.Message{
			{Role: "tool", Content: []llm.ContentPart{{Kind: llm.PartKindToolResult, ToolCallID: "t1", ToolResultParts: []llm.ContentPart{{Kind: llm.PartKindText, Text: "out1"}}}}},
			{Role: "user", Content: []llm.ContentPart{
				{Kind: llm.PartKindToolResult, ToolCallID: "t2", ToolResultParts: []llm.ContentPart{{Kind: llm.PartKindText, Text: "out2"}}},
				{Kind: llm.PartKindText, Text: "next"},
			}},
		},
	})
	if err != nil {
		t.Fatalf("chat tool_result parts stream: %v", err)
	}
	if _, err := llm.CollectStream(context.Background(), chChat); err != nil {
		t.Fatalf("chat collect: %v", err)
	}

	// Anthropic message_delta usage update, message-level CacheControl, IsError tool_result, EOF error, HTTP 500 on endpoints
	antClient, _ := llm.NewClient(llm.Config{
		Protocol:     llm.ProtocolAnthropic,
		BaseURL:      srv.URL,
		MaxRetries:   -1,
		Capabilities: llm.ModelCapabilities{MaxOutput: 2048},
	})
	chAnt, err := antClient.Stream(context.Background(), llm.Request{
		Model: "claude-x",
		Messages: []llm.Message{
			{
				Role:         "user",
				CacheControl: &llm.CacheControl{Type: "ephemeral"},
				Content: []llm.ContentPart{
					{Kind: llm.PartKindToolResult, ToolCallID: "t1", ToolResultContent: "err", IsError: true},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("ant stream: %v", err)
	}
	resAnt, err := llm.CollectStream(context.Background(), chAnt)
	if err != nil || resAnt.Thinking != "init-t" || resAnt.Usage == nil || resAnt.Usage.InputTokens != 17 {
		t.Fatalf("ant delta usage mismatch: res=%+v err=%v", resAnt, err)
	}
	chEOF, _ := antClient.Stream(context.Background(), llm.Request{
		Model:        "claude-x",
		ExtraHeaders: map[string]string{"X-EOF": "1"},
		Messages:     []llm.Message{{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "hi"}}}},
	})
	if _, err := llm.CollectStream(context.Background(), chEOF); err == nil {
		t.Fatalf("expected EOF error without message_stop")
	}

	// HTTP 500 error paths & validation errors on CountTokens, ListModels, Embed, Compact, Stream
	if _, err := antClient.CountTokens(context.Background(), llm.Request{Model: "claude-x", Messages: []llm.Message{{Role: "user"}}}); err == nil {
		t.Fatalf("expected 500 error from count_tokens")
	}
	if _, err := antClient.CountTokens(context.Background(), llm.Request{}); err == nil {
		t.Fatalf("expected validation error for empty model in CountTokens")
	}
	if _, err := antClient.ListModels(context.Background()); err == nil {
		t.Fatalf("expected 500 error from ListModels")
	}
	if _, err := antClient.Embed(context.Background(), llm.EmbedRequest{Model: "e", Input: []string{"a"}}); err == nil {
		t.Fatalf("expected 500 error from Embed")
	}
	if _, err := antClient.Embed(context.Background(), llm.EmbedRequest{}); err == nil {
		t.Fatalf("expected validation error from Embed")
	}
	if _, err := respClient.Compact(context.Background(), llm.CompactRequest{Model: "m"}); err == nil {
		t.Fatalf("expected 500 error from Compact")
	}
	if _, err := respClient.Compact(context.Background(), llm.CompactRequest{}); err == nil {
		t.Fatalf("expected validation error from Compact")
	}
	if _, err := respClient.Stream(context.Background(), llm.Request{}); err == nil {
		t.Fatalf("expected validation error for empty model in Stream")
	}
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := respClient.Stream(canceledCtx, llm.Request{Model: "m"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from Stream")
	}
}

func TestModelCapabilitiesEffectiveMaxOutputCap(t *testing.T) {
	caps := llm.ModelCapabilities{
		ContextLimit:     1000000,
		MaxOutput:        393216,
		DefaultMaxOutput: 65536,
		EffortMaxOutput: map[spi.EffortLevel]int{
			spi.EffortNone:  8192,
			spi.EffortHigh:  65536,
			spi.EffortMax:   131072,
			spi.EffortUltra: 500000, // exceeds MaxOutput -> must clamp to 393216
		},
	}
	for _, tc := range []struct {
		effort   spi.EffortLevel
		override int64
		want     int64
	}{
		{spi.EffortNone, 0, 8192},
		{spi.EffortHigh, 0, 65536},
		{spi.EffortMax, 0, 131072},
		{spi.EffortUltra, 0, 393216},
		{spi.EffortLow, 0, 65536}, // falls back to DefaultMaxOutput
		{"", 0, 65536},
		{spi.EffortHigh, 200000, 200000},
		{spi.EffortHigh, 900000, 393216},
	} {
		if got := caps.EffectiveMaxOutputCap(tc.effort, tc.override); got != tc.want {
			t.Fatalf("EffectiveMaxOutputCap(%q, %d) = %d, want %d", tc.effort, tc.override, got, tc.want)
		}
	}
	var bare llm.ModelCapabilities
	if got := bare.EffectiveMaxOutputCap(spi.EffortHigh, 0); got != 0 {
		t.Fatalf("expected 0 on bare capabilities, got %d", got)
	}
	if got := bare.EffectiveMaxOutputCap(spi.EffortHigh, 4096); got != 4096 {
		t.Fatalf("expected override 4096 on bare capabilities, got %d", got)
	}
}

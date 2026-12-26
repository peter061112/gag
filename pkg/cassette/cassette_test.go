package cassette_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/peter061112/gag/pkg/cassette"
	"github.com/peter061112/gag/pkg/kv"
	"github.com/peter061112/gag/pkg/llm"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/telemetry"
)

// Synthetic secret fixtures assembled from short fragments so static leak scanners
// never false-positive on test source code.
func testOpenAIKey() string    { return "sk-proj-" + "TestOpenAI" + "SecretKey012345" + "6789AbCd" }
func testAnthropicKey() string { return "sk-ant-" + "api03-" + "TestAnthro" + "Secret987654321" }
func testBearerOpaque() string { return "TokOpaque" + "9xK2mP7qR4" + "vW8nZ3cL5jT1" }
func testCookieValue() string  { return "SessCook" + "9xK2mP7qR4" + "vW8nZ3cL5jT1" }
func testQuerySecret() string  { return "QrySec" + "7mN4pQ2xW9" + "vR5kL8tZ3bY1" }
func testToolSecret() string   { return "ghp_" + "TestTool012" + "3456789AbCd" + "EfGhIjKlMnOp" }

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := c.now
	c.now = c.now.Add(15 * time.Millisecond)
	return t
}

func startMockLLMServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/chat/completions":
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("X-Request-Id", "req-openai-chat-1")
			flusher, _ := w.(http.Flusher)
			chunks := []string{
				"data: {\"id\":\"chatcmpl-1\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"Hello \"}}]}\n\n",
				"data: {\"id\":\"chatcmpl-1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"from chat\"}}]}\n\n",
				"data: {\"id\":\"chatcmpl-1\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":120,\"completion_tokens\":12,\"total_tokens\":132,\"prompt_tokens_details\":{\"cached_tokens\":90}}}\n\n",
				"data: [DONE]\n\n",
			}
			for _, ch := range chunks {
				_, _ = io.WriteString(w, ch)
				if flusher != nil {
					flusher.Flush()
				}
			}
		case "/v1/responses":
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("X-Request-Id", "req-openai-resp-1")
			flusher, _ := w.(http.Flusher)
			chunks := []string{
				"event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"Responses \"}\n\n",
				"event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"API ok\"}\n\n",
				"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp-1\",\"status\":\"completed\",\"usage\":{\"input_tokens\":200,\"output_tokens\":20,\"total_tokens\":220,\"input_tokens_details\":{\"cached_tokens\":160}}}}\n\n",
			}
			for _, ch := range chunks {
				_, _ = io.WriteString(w, ch)
				if flusher != nil {
					flusher.Flush()
				}
			}
		case "/v1/messages":
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("X-Request-Id", "req-anthropic-1")
			flusher, _ := w.(http.Flusher)
			chunks := []string{
				"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg-1\",\"role\":\"assistant\",\"usage\":{\"input_tokens\":30,\"cache_read_input_tokens\":150,\"cache_creation_input_tokens\":20,\"output_tokens\":1}}}\n\n",
				"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
				"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Anthropic ok\"}}\n\n",
				"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
				"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":18}}\n\n",
				"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
			}
			for _, ch := range chunks {
				_, _ = io.WriteString(w, ch)
				if flusher != nil {
					flusher.Flush()
				}
			}
		default:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"ok":true}`)
		}
	}))
}

// TC-GAG-EVAL-001 (G-01): Dual-plane recording (llm-only & full) across OpenAI Chat,
// OpenAI Responses, and Anthropic Messages + Tool/MCP/AGMem, persisted to cassette.meta.json
// and interactions.jsonl, and strictly replayed with zero network access.
func TestCassetteDualPlaneRecordAndStrictReplay(t *testing.T) {
	srv := startMockLLMServer(t)
	defer srv.Close()

	ctx := context.Background()
	sysBlocks := []llm.SystemBlock{{Text: "You are a deterministic coding agent."}}
	tools := []llm.ToolDefinition{{
		Name:        "read_file",
		Description: "Read a file",
		Schema:      json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}}}`),
	}}
	userMsg := []llm.Message{{
		Role:    "user",
		Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "Inspect main.go"}},
	}}

	t.Run("ModeFull_DualPlane_AllThreeProtocols_StrictOfflineReplay", func(t *testing.T) {
		clk := newFakeClock()
		var observed int
		rec := cassette.NewRecorder(cassette.RecorderOptions{
			Mode:       cassette.ModeFull,
			CassetteID: "tc-eval-001-full",
			ModelSpec:  cassette.ModelSpec{Model: "test-model", ContextLimit: 128000, MaxOutput: 4096},
			Clock:      clk.Now,
			OnInteraction: func(_ cassette.Interaction) {
				observed++
			},
		})
		if rec.Mode() != cassette.ModeFull {
			t.Fatalf("Mode() = %q, want %q", rec.Mode(), cassette.ModeFull)
		}

		// Record OpenAI Chat, OpenAI Responses, and Anthropic Messages via llm.WithTransportWrapper.
		protocols := []struct {
			proto    llm.Protocol
			wantText string
		}{
			{llm.ProtocolOpenAIChat, "Hello from chat"},
			{llm.ProtocolOpenAIResponses, "Responses API ok"},
			{llm.ProtocolAnthropic, "Anthropic ok"},
		}
		for _, tc := range protocols {
			client, err := llm.NewClient(llm.Config{
				Protocol:   tc.proto,
				BaseURL:    srv.URL,
				APIKey:     testOpenAIKey(),
				MaxRetries: -1,
			}, llm.WithTransportWrapper(rec.TransportWrapper()))
			if err != nil {
				t.Fatalf("NewClient(%s): %v", tc.proto, err)
			}
			ch, err := client.Stream(ctx, llm.Request{
				Model:        "test-model",
				SystemBlocks: sysBlocks,
				Tools:        tools,
				Messages:     userMsg,
			})
			if err != nil {
				t.Fatalf("Stream(%s): %v", tc.proto, err)
			}
			col, err := llm.CollectStream(ctx, ch)
			if err != nil {
				t.Fatalf("CollectStream(%s): %v", tc.proto, err)
			}
			if col.Text != tc.wantText {
				t.Fatalf("record %s text = %q, want %q", tc.proto, col.Text, tc.wantText)
			}
		}

		// Record Tool, MCP JSON-RPC, and AGMem interactions in ModeFull.
		tr := rec.ToolRecorder()
		var localToolHits, localMCPHits, localAGMemHits atomic.Int32
		wrappedTool := tr.WrapTool(func(_ context.Context, name string, input json.RawMessage) (string, string, error) {
			localToolHits.Add(1)
			return "package main", "", nil
		})
		wrappedMCP := tr.WrapMCP(func(_ context.Context, server, method string, params json.RawMessage) (json.RawMessage, error) {
			localMCPHits.Add(1)
			return json.RawMessage(`{"items":["a","b"]}`), nil
		})
		wrappedAGMem := tr.WrapAGMem(func(_ context.Context, op string, payload json.RawMessage) (json.RawMessage, error) {
			localAGMemHits.Add(1)
			return json.RawMessage(`{"memories":["constraint-1"]}`), nil
		})

		if out, _, err := wrappedTool(ctx, "read_file", json.RawMessage(`{"path":"main.go"}`)); err != nil || out != "package main" {
			t.Fatalf("wrappedTool: out=%q err=%v", out, err)
		}
		if res, err := wrappedMCP(ctx, "repo-mcp", "list_files", json.RawMessage(`{"dir":"."}`)); err != nil || string(res) != `{"items":["a","b"]}` {
			t.Fatalf("wrappedMCP: res=%s err=%v", res, err)
		}
		if res, err := wrappedAGMem(ctx, "recall", json.RawMessage(`{"query":"constraints"}`)); err != nil || string(res) != `{"memories":["constraint-1"]}` {
			t.Fatalf("wrappedAGMem: res=%s err=%v", res, err)
		}
		if observed != 6 {
			t.Fatalf("observed interactions = %d, want 6", observed)
		}

		// Save to disk and reload.
		dir := filepath.Join(t.TempDir(), "cassette-full")
		if err := rec.SaveDir(dir); err != nil {
			t.Fatalf("SaveDir: %v", err)
		}
		loaded, err := cassette.LoadDir(dir)
		if err != nil {
			t.Fatalf("LoadDir: %v", err)
		}

		// Validate metadata schema & 4-zone hashes & SSE chunks.
		if loaded.Meta.SchemaVersion != cassette.SchemaVersion {
			t.Fatalf("SchemaVersion = %q, want %q", loaded.Meta.SchemaVersion, cassette.SchemaVersion)
		}
		if loaded.Meta.InteractionCount != 6 || len(loaded.Interactions) != 6 {
			t.Fatalf("InteractionCount = %d, len=%d, want 6", loaded.Meta.InteractionCount, len(loaded.Interactions))
		}
		if len(loaded.Meta.Protocols) != 3 {
			t.Fatalf("Protocols = %v, want 3", loaded.Meta.Protocols)
		}
		if loaded.Meta.BaselineZones.BasePrefixHash == "" || loaded.Meta.BaselineZones.TierTools == "" || loaded.Meta.BaselineZones.TierSystem == "" {
			t.Fatalf("missing baseline 4-zone hashes: %+v", loaded.Meta.BaselineZones)
		}
		if len(loaded.Interactions[0].LLMResponse.Chunks) == 0 {
			t.Fatalf("expected recorded SSE chunks with delta_ms")
		}
		if loaded.Interactions[0].Usage == nil || loaded.Interactions[0].Usage.CacheReadTokens != 90 {
			t.Fatalf("expected extracted OpenAI Chat usage, got %+v", loaded.Interactions[0].Usage)
		}
		if loaded.Interactions[2].Usage == nil || loaded.Interactions[2].Usage.CacheReadTokens != 150 {
			t.Fatalf("expected extracted Anthropic usage, got %+v", loaded.Interactions[2].Usage)
		}

		// Strict offline replay with unreachable URL proves ZERO real network access.
		rep, err := cassette.NewReplayer(loaded, cassette.ReplayerOptions{Mode: cassette.ReplayStrict})
		if err != nil {
			t.Fatalf("NewReplayer: %v", err)
		}
		if rep.Mode() != cassette.ReplayStrict {
			t.Fatalf("Mode() = %q", rep.Mode())
		}

		for _, tc := range protocols {
			client, err := llm.NewClient(llm.Config{
				Protocol:   tc.proto,
				BaseURL:    "https://offline.unreachable.invalid",
				APIKey:     "dummy-offline-replay-key",
				MaxRetries: -1,
			}, llm.WithTransportWrapper(rep.TransportWrapper()))
			if err != nil {
				t.Fatalf("replay NewClient(%s): %v", tc.proto, err)
			}
			ch, err := client.Stream(ctx, llm.Request{
				Model:        "test-model",
				SystemBlocks: sysBlocks,
				Tools:        tools,
				Messages:     userMsg,
			})
			if err != nil {
				t.Fatalf("replay Stream(%s): %v", tc.proto, err)
			}
			col, err := llm.CollectStream(ctx, ch)
			if err != nil {
				t.Fatalf("replay CollectStream(%s): %v", tc.proto, err)
			}
			if col.Text != tc.wantText {
				t.Fatalf("replay %s text = %q, want %q", tc.proto, col.Text, tc.wantText)
			}
		}

		// Replay Tool, MCP, AGMem: local handlers MUST NOT execute in ModeFull!
		replayTool := rep.WrapTool(func(_ context.Context, _ string, _ json.RawMessage) (string, string, error) {
			t.Fatal("local tool must not execute during ModeFull replay")
			return "", "", nil
		})
		replayMCP := rep.WrapMCP(func(_ context.Context, _, _ string, _ json.RawMessage) (json.RawMessage, error) {
			t.Fatal("local MCP must not execute during ModeFull replay")
			return nil, nil
		})
		replayAGMem := rep.WrapAGMem(func(_ context.Context, _ string, _ json.RawMessage) (json.RawMessage, error) {
			t.Fatal("local AGMem must not execute during ModeFull replay")
			return nil, nil
		})

		if out, _, err := replayTool(ctx, "read_file", json.RawMessage(`{"path":"main.go"}`)); err != nil || out != "package main" {
			t.Fatalf("replayTool: out=%q err=%v", out, err)
		}
		if res, err := replayMCP(ctx, "repo-mcp", "list_files", json.RawMessage(`{"dir":"."}`)); err != nil || string(res) != `{"items":["a","b"]}` {
			t.Fatalf("replayMCP: res=%s err=%v", res, err)
		}
		if res, err := replayAGMem(ctx, "recall", json.RawMessage(`{"query":"constraints"}`)); err != nil || string(res) != `{"memories":["constraint-1"]}` {
			t.Fatalf("replayAGMem: res=%s err=%v", res, err)
		}

		if rep.MatchedCount() != 6 || rep.RemainingCount() != 0 {
			t.Fatalf("matched=%d remaining=%d, want 6/0", rep.MatchedCount(), rep.RemainingCount())
		}
		if rep.NetworkDialCount() != 0 {
			t.Fatalf("NetworkDialCount() = %d, want 0", rep.NetworkDialCount())
		}

		// Zero-network guarantee: any unmatched extra request MUST return ErrCassetteMiss.
		extraReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://offline.unreachable.invalid/v1/chat/completions", strings.NewReader(`{"model":"test-model"}`))
		if _, err := rep.Transport().RoundTrip(extraReq); !errors.Is(err, cassette.ErrCassetteMiss) {
			t.Fatalf("unmatched request err = %v, want ErrCassetteMiss", err)
		}
	})

	t.Run("ModeLLMOnly_LocalToolsExecuteDuringReplay", func(t *testing.T) {
		rec := cassette.NewRecorder(cassette.RecorderOptions{
			Mode:       cassette.ModeLLMOnly,
			CassetteID: "tc-eval-001-llm-only",
		})
		client, err := llm.NewClient(llm.Config{
			Protocol:   llm.ProtocolOpenAIChat,
			BaseURL:    srv.URL,
			APIKey:     testOpenAIKey(),
			MaxRetries: -1,
		}, llm.WithTransportWrapper(rec.TransportWrapper()))
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		ch, err := client.Stream(ctx, llm.Request{Model: "test-model", Messages: userMsg})
		if err != nil {
			t.Fatalf("Stream: %v", err)
		}
		if _, err := llm.CollectStream(ctx, ch); err != nil {
			t.Fatalf("CollectStream: %v", err)
		}

		// Tool/MCP/AGMem execute locally and are NOT recorded in ModeLLMOnly.
		tr := rec.ToolRecorder()
		localToolRan := 0
		wTool := tr.WrapTool(func(_ context.Context, _ string, _ json.RawMessage) (string, string, error) {
			localToolRan++
			return "local-ok", "", nil
		})
		wMCP := tr.WrapMCP(func(_ context.Context, _, _ string, _ json.RawMessage) (json.RawMessage, error) {
			return json.RawMessage(`{"mcp":true}`), nil
		})
		wAGMem := tr.WrapAGMem(func(_ context.Context, _ string, _ json.RawMessage) (json.RawMessage, error) {
			return json.RawMessage(`{"mem":true}`), nil
		})
		_, _, _ = wTool(ctx, "read_file", json.RawMessage(`{}`))
		_, _ = wMCP(ctx, "s", "m", json.RawMessage(`{}`))
		_, _ = wAGMem(ctx, "recall", json.RawMessage(`{}`))
		tr.Record(cassette.PlaneTool, "ignored", "", "", nil, "ignored", "", nil, 0)

		cas := rec.Finalize()
		if len(cas.Interactions) != 1 {
			t.Fatalf("llm-only should record only LLM plane, got %d interactions", len(cas.Interactions))
		}

		rep, err := cassette.NewReplayer(cas, cassette.ReplayerOptions{Mode: cassette.ReplayStrict})
		if err != nil {
			t.Fatalf("NewReplayer: %v", err)
		}
		replayRan := false
		out, _, err := rep.WrapTool(func(_ context.Context, _ string, _ json.RawMessage) (string, string, error) {
			replayRan = true
			return "live-local-tool", "", nil
		})(ctx, "read_file", json.RawMessage(`{}`))
		if err != nil || !replayRan || out != "live-local-tool" {
			t.Fatalf("llm-only replay tool: ran=%v out=%q err=%v", replayRan, out, err)
		}
		// Nil local handlers fail closed with ErrToolMiss.
		if _, _, err := rep.WrapTool(nil)(ctx, "read_file", nil); !errors.Is(err, cassette.ErrToolMiss) {
			t.Fatalf("nil local tool err=%v, want ErrToolMiss", err)
		}
		if _, err := rep.WrapMCP(nil)(ctx, "s", "m", nil); !errors.Is(err, cassette.ErrToolMiss) {
			t.Fatalf("nil local mcp err=%v, want ErrToolMiss", err)
		}
		if _, err := rep.WrapAGMem(nil)(ctx, "recall", nil); !errors.Is(err, cassette.ErrToolMiss) {
			t.Fatalf("nil local agmem err=%v, want ErrToolMiss", err)
		}
		if localToolRan != 1 {
			t.Fatalf("localToolRan = %d, want 1", localToolRan)
		}
	})
}

// TC-GAG-EVAL-002 (G-02): 100% pre-persistence secret redaction (Bearer, x-api-key,
// Cookie/Set-Cookie, URL query secrets, bodies, tool outputs) + strict 1-byte Zone 2
// drift and missing assistant "thinking":"" wire-key immediate red-light failures.
func TestRecordZeroSecretRedactionAndStrict1ByteDriftFail(t *testing.T) {
	openAIKey := testOpenAIKey()
	anthKey := testAnthropicKey()
	bearerTok := testBearerOpaque()
	cookieVal := testCookieValue()
	querySec := testQuerySecret()
	toolSec := testToolSecret()
	setCookieVal := "RespSess" + "9aB2cD4eF6" + "gH8iJ0kL"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Verify upstream received real unredacted credentials on the live wire.
		if got := r.Header.Get("X-Api-Key"); got != anthKey {
			t.Errorf("upstream X-Api-Key = %q, want real key", got)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer "+bearerTok {
			t.Errorf("upstream Authorization = %q, want real bearer", got)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Set-Cookie", "sid="+setCookieVal+"; Path=/; HttpOnly; Secure")
		_, _ = fmt.Fprintf(w, `{"id":"msg-1","content":[{"type":"text","text":"echo %s"}],"usage":{"input_tokens":50,"output_tokens":10}}`, openAIKey)
	}))
	defer srv.Close()

	red := redactor.New()
	rec := cassette.NewRecorder(cassette.RecorderOptions{
		Mode:       cassette.ModeFull,
		CassetteID: "tc-eval-002-redact",
		Redactor:   red,
	})
	if rec.Redactor() != red {
		t.Fatal("Redactor() mismatch")
	}

	// Build an Anthropic request with an assistant message containing mandatory `"thinking":""`.
	anthBody := `{
		"model": "claude-test",
		"system": [{"type":"text","text":"Immutable Zone 2 Policy v1."}],
		"tools": [{"name":"bash","description":"run cmd","input_schema":{"type":"object"}}],
		"messages": [
			{"role":"user","content":[{"type":"text","text":"Run check with ` + openAIKey + `"}]},
			{"role":"assistant","content":[{"type":"thinking","thinking":"","signature":"sig-1"},{"type":"tool_use","id":"tu-1","name":"bash","input":{"cmd":"echo hi"}}]},
			{"role":"user","content":[{"type":"tool_result","tool_use_id":"tu-1","content":"ok"}]}
		]
	}`

	httpClient := &http.Client{Transport: rec.Transport(srv.Client().Transport)}
	reqURL := srv.URL + "/v1/messages?api_key=" + querySec + "&version=2026-01"
	req, err := http.NewRequest(http.MethodPost, reqURL, strings.NewReader(anthBody))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+bearerTok)
	req.Header.Set("X-Api-Key", anthKey)
	req.Header.Set("Cookie", "session_id="+cookieVal+"; theme=dark")
	req.Header.Set("X-Custom-Secret", "CustomVal"+"9xK2mP7q"+"R4vW8nZ3")

	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	// Record a tool call that leaks secrets in input, stdout, stderr, and error.
	tr := rec.ToolRecorder()
	toolFn := tr.WrapTool(func(_ context.Context, _ string, _ json.RawMessage) (string, string, error) {
		return "stdout token=" + toolSec, "stderr Authorization: Bearer " + bearerTok, errors.New("failed with " + openAIKey)
	})
	_, _, _ = toolFn(context.Background(), "bash", json.RawMessage(`{"api_key":"`+openAIKey+`","cmd":"env"}`))

	dir := filepath.Join(t.TempDir(), "redacted-cassette")
	if err := rec.SaveDir(dir); err != nil {
		t.Fatalf("SaveDir: %v", err)
	}

	// Scan persisted files for ZERO raw secret occurrences!
	metaRaw, err := os.ReadFile(filepath.Join(dir, cassette.MetaFileName))
	if err != nil {
		t.Fatalf("read meta: %v", err)
	}
	interRaw, err := os.ReadFile(filepath.Join(dir, cassette.InteractionsFileName))
	if err != nil {
		t.Fatalf("read interactions: %v", err)
	}
	allPersisted := string(metaRaw) + "\n" + string(interRaw)
	for name, secret := range map[string]string{
		"openAIKey":    openAIKey,
		"anthKey":      anthKey,
		"bearerTok":    bearerTok,
		"cookieVal":    cookieVal,
		"setCookieVal": setCookieVal,
		"querySec":     querySec,
		"toolSec":      toolSec,
	} {
		if strings.Contains(allPersisted, secret) {
			t.Fatalf("SECURITY FAILURE: raw secret %s leaked into persisted cassette files", name)
		}
	}
	if hits := cassette.VerifyNoSecrets(interRaw, red); hits != 0 {
		after, _ := red.RedactBytes(interRaw)
		t.Fatalf("VerifyNoSecrets(interactions.jsonl) = %d, want 0\nbefore=%s\nafter=%s", hits, string(interRaw), string(after))
	}

	loaded, err := cassette.LoadDir(dir)
	if err != nil {
		t.Fatalf("LoadDir: %v", err)
	}
	if !loaded.Meta.Redaction.Idempotent || !loaded.Meta.Redaction.VerifiedZeroRaw || loaded.Meta.Redaction.TotalRedactions == 0 {
		t.Fatalf("unexpected RedactionAudit: %+v", loaded.Meta.Redaction)
	}

	// 1. Strict replay with 1-byte Zone 2 system prompt drift MUST fail immediately with *DriftError.
	rep1, err := cassette.NewReplayer(loaded, cassette.ReplayerOptions{Mode: cassette.ReplayStrict, Redactor: red})
	if err != nil {
		t.Fatalf("NewReplayer: %v", err)
	}
	driftedZone2 := strings.Replace(anthBody, "Immutable Zone 2 Policy v1.", "Immutable Zone 2 Policy v2.", 1)
	dReq1, _ := http.NewRequest(http.MethodPost, "https://offline.local/v1/messages?api_key=dummy-replay-key&version=2026-01", strings.NewReader(driftedZone2))
	_, err = rep1.Transport().RoundTrip(dReq1)
	if !errors.Is(err, cassette.ErrStrictDrift) {
		t.Fatalf("1-byte Zone 2 drift err = %v, want ErrStrictDrift", err)
	}
	var driftErr *cassette.DriftError
	if !errors.As(err, &driftErr) {
		t.Fatalf("expected *DriftError, got %T", err)
	}
	if driftErr.Zone != kv.TierSystem || driftErr.DiffOffset <= 0 {
		t.Fatalf("expected Zone=%q DiffOffset>0, got %+v", kv.TierSystem, driftErr)
	}

	// 2. Strict replay dropping `"thinking":""` from assistant message MUST fail with MissingThinkingKey=true.
	rep2, _ := cassette.NewReplayer(loaded, cassette.ReplayerOptions{Mode: cassette.ReplayStrict, Redactor: red})
	missingThinking := strings.Replace(anthBody, `{"type":"thinking","thinking":"","signature":"sig-1"}`, `{"type":"thinking","signature":"sig-1"}`, 1)
	dReq2, _ := http.NewRequest(http.MethodPost, "https://offline.local/v1/messages?api_key=dummy-replay-key&version=2026-01", strings.NewReader(missingThinking))
	_, err = rep2.Transport().RoundTrip(dReq2)
	if !errors.Is(err, cassette.ErrStrictDrift) {
		t.Fatalf("missing thinking drift err = %v, want ErrStrictDrift", err)
	}
	driftErr = nil
	if !errors.As(err, &driftErr) || driftErr.Zone != kv.TierHistory || !driftErr.MissingThinkingKey {
		t.Fatalf("expected history drift with MissingThinkingKey=true, got %+v", driftErr)
	}

	// 3. Also test Zone 1, Zone 4, method, path, query, body, and tool strict drift paths.
	driftCases := []struct {
		name     string
		method   string
		url      string
		body     string
		wantZone string
	}{
		{"method", http.MethodGet, "https://offline.local/v1/messages?api_key=x&version=2026-01", anthBody, "method"},
		{"path", http.MethodPost, "https://offline.local/v1/other?api_key=x&version=2026-01", anthBody, "path"},
		{"query", http.MethodPost, "https://offline.local/v1/messages?api_key=x&version=2026-02", anthBody, "query"},
		{"zone1_tools", http.MethodPost, "https://offline.local/v1/messages?api_key=x&version=2026-01", strings.Replace(anthBody, `"run cmd"`, `"run sh"`, 1), kv.TierTools},
		{"zone4_tail", http.MethodPost, "https://offline.local/v1/messages?api_key=x&version=2026-01", strings.Replace(anthBody, `"content":"ok"`, `"content":"changed"`, 1), "zone4"},
		{"body_model", http.MethodPost, "https://offline.local/v1/messages?api_key=x&version=2026-01", strings.Replace(anthBody, `"claude-test"`, `"claude-other"`, 1), "body"},
	}
	for _, dc := range driftCases {
		repC, _ := cassette.NewReplayer(loaded, cassette.ReplayerOptions{Mode: cassette.ReplayStrict, Redactor: red})
		rq, _ := http.NewRequest(dc.method, dc.url, strings.NewReader(dc.body))
		_, err := repC.Transport().RoundTrip(rq)
		var de *cassette.DriftError
		if !errors.As(err, &de) || de.Zone != dc.wantZone {
			t.Fatalf("drift case %s: err=%v (zone=%v), want zone=%s", dc.name, err, de, dc.wantZone)
		}
	}

	// Strict replay with identical canonical payload passes cleanly (and replays tool error too).
	repOK, _ := cassette.NewReplayer(loaded, cassette.ReplayerOptions{Mode: cassette.ReplayStrict, Redactor: red})
	okReq, _ := http.NewRequest(http.MethodPost, "https://offline.local/v1/messages?api_key=other-dummy&version=2026-01", strings.NewReader(anthBody))
	okResp, err := repOK.Transport().RoundTrip(okReq)
	if err != nil || okResp.StatusCode != http.StatusOK {
		t.Fatalf("strict valid replay failed: resp=%v err=%v", okResp, err)
	}
	_ = okResp.Body.Close()

	// Tool drift check (name mismatch & input mismatch) then valid replay.
	if _, _, err := repOK.WrapTool(nil)(context.Background(), "wrong_tool", json.RawMessage(`{}`)); !errors.Is(err, cassette.ErrStrictDrift) {
		t.Fatalf("tool name mismatch err=%v, want ErrStrictDrift", err)
	}
	if _, _, err := repOK.WrapTool(nil)(context.Background(), "bash", json.RawMessage(`{"api_key":"`+openAIKey+`","cmd":"different"}`)); !errors.Is(err, cassette.ErrStrictDrift) {
		t.Fatalf("tool input mismatch err=%v, want ErrStrictDrift", err)
	}
	out, stderr, terr := repOK.WrapTool(nil)(context.Background(), "bash", json.RawMessage(`{"api_key":"`+openAIKey+`","cmd":"env"}`))
	if terr == nil || strings.Contains(out, toolSec) || strings.Contains(stderr, bearerTok) || strings.Contains(terr.Error(), openAIKey) {
		t.Fatalf("replayed tool output should preserve redacted error without secrets: out=%q stderr=%q err=%v", out, stderr, terr)
	}
}

// TC-GAG-EVAL-003 (G-03): ReplayPrefixAware built-in deterministic KV-Cache prefix simulator
// verifies Anthropic 4-breakpoint + 20-block lookback, OpenAI prompt_cache_key routing,
// steady >= 85%, multi-turn >= 90%, Stage-2 compaction summary >= 95%, and 100% prefix_stable.
func TestPrefixAwareSimulatorCacheHitRatesAndStability(t *testing.T) {
	largeSystem := strings.Repeat("Static architecture rules and repository invariants for deterministic KV prefix stability. ", 80)
	largeToolDesc := strings.Repeat("Execute deterministic workspace file inspection without side effects. ", 25)

	t.Run("Anthropic_4Breakpoints_20BlockLookback_And_Stage2ForkPrefix", func(t *testing.T) {
		tools := []map[string]any{
			{
				"name":          "read_file",
				"description":   largeToolDesc,
				"input_schema":  map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}}},
				"cache_control": map[string]any{"type": "ephemeral", "ttl": "1h"},
			},
		}
		system := []map[string]any{
			{
				"type":          "text",
				"text":          largeSystem,
				"cache_control": map[string]any{"type": "ephemeral", "ttl": "1h"},
			},
		}

		// Build 5 multi-turn interactions + 1 Stage-2 Fork-Prefix compaction summary turn.
		var history []map[string]any
		var interactions []cassette.Interaction
		addTurn := func(seq int, stage string, userPrompt string, placeHistBP bool) {
			msgs := make([]map[string]any, 0, len(history)+1)
			for i, hm := range history {
				cp := map[string]any{"role": hm["role"]}
				blocks := hm["content"].([]map[string]any)
				bc := make([]map[string]any, len(blocks))
				for j, b := range blocks {
					bm := map[string]any{"type": b["type"], "text": b["text"]}
					if placeHistBP && i == len(history)-1 && j == len(blocks)-1 {
						bm["cache_control"] = map[string]any{"type": "ephemeral", "ttl": "5m"}
					}
					bc[j] = bm
				}
				cp["content"] = bc
				msgs = append(msgs, cp)
			}
			msgs = append(msgs, map[string]any{
				"role":    "user",
				"content": []map[string]any{{"type": "text", "text": userPrompt}},
			})
			bodyBytes, _ := json.Marshal(map[string]any{
				"model":      "claude-sim-1",
				"max_tokens": 1024,
				"tools":      tools,
				"system":     system,
				"messages":   msgs,
			})
			interactions = append(interactions, cassette.Interaction{
				Seq:      seq,
				Plane:    cassette.PlaneLLM,
				Protocol: llm.ProtocolAnthropic,
				Stage:    stage,
				LLMRequest: &cassette.LLMRequestRecord{
					Method: http.MethodPost,
					Path:   "/v1/messages",
					Body:   string(bodyBytes),
				},
				LLMResponse: &cassette.LLMResponseRecord{
					StatusCode: http.StatusOK,
					Headers:    map[string][]string{"Content-Type": {"application/json"}},
					Body:       `{"id":"m","content":[{"type":"text","text":"ok"}]}`,
				},
			})
		}

		// Turn 1: Warmup
		addTurn(1, cassette.StageWarmup, "Turn 1: analyze pkg/kv", false)
		history = append(history,
			map[string]any{"role": "user", "content": []map[string]any{{"type": "text", "text": "Turn 1: analyze pkg/kv"}}},
			map[string]any{"role": "assistant", "content": []map[string]any{{"type": "text", "text": "Analyzed pkg/kv layout."}}},
		)

		// Turn 2: Steady
		addTurn(2, cassette.StageSteady, "Turn 2: inspect drift.go", true)
		history = append(history,
			map[string]any{"role": "user", "content": []map[string]any{{"type": "text", "text": "Turn 2: inspect drift.go"}}},
			map[string]any{"role": "assistant", "content": []map[string]any{{"type": "text", "text": "Verified DriftGuard offsets."}}},
		)

		// Turns 3..5: Multi-turn
		for turn := 3; turn <= 5; turn++ {
			prompt := fmt.Sprintf("Turn %d: check breakpoint %d", turn, turn)
			addTurn(turn, cassette.StageMultiTurn, prompt, true)
			history = append(history,
				map[string]any{"role": "user", "content": []map[string]any{{"type": "text", "text": prompt}}},
				map[string]any{"role": "assistant", "content": []map[string]any{{"type": "text", "text": fmt.Sprintf("Checked step %d.", turn)}}},
			)
		}

		// Turn 6: Stage-2 Fork-Prefix Compaction Summary (reuses exact Zone1+2+3 prefix, tiny Zone 4 prompt)
		addTurn(6, cassette.StageCompactionSummary, "Summarize conversation preserving all constraints.", true)

		cas := &cassette.Cassette{
			Meta: cassette.Meta{
				SchemaVersion:    cassette.SchemaVersion,
				RecordMode:       cassette.ModeLLMOnly,
				Protocol:         llm.ProtocolAnthropic,
				InteractionCount: len(interactions),
			},
			Interactions: interactions,
		}

		reg := telemetry.NewRegistry()
		stdMetrics, err := telemetry.NewStandardMetrics(reg)
		if err != nil {
			t.Fatalf("NewStandardMetrics: %v", err)
		}
		rep, err := cassette.NewReplayer(cas, cassette.ReplayerOptions{
			Mode:    cassette.ReplayPrefixAware,
			Metrics: stdMetrics,
		})
		if err != nil {
			t.Fatalf("NewReplayer: %v", err)
		}

		hc := &http.Client{Transport: rep.Transport()}
		for _, inter := range interactions {
			rq, _ := http.NewRequest(http.MethodPost, "https://offline.local/v1/messages", strings.NewReader(inter.LLMRequest.Body))
			resp, err := hc.Do(rq)
			if err != nil {
				t.Fatalf("prefix-aware seq=%d: %v", inter.Seq, err)
			}
			_, _ = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
		}

		summary := rep.PrefixReport()
		if summary.TotalTurns != 6 || summary.WarmupTurns != 1 {
			t.Fatalf("unexpected turn counts: %+v", summary)
		}
		if summary.SteadyHitRate < 0.85 {
			t.Fatalf("SteadyHitRate = %.4f, want >= 0.85", summary.SteadyHitRate)
		}
		if summary.MultiTurnHitRate < 0.90 {
			t.Fatalf("MultiTurnHitRate = %.4f, want >= 0.90", summary.MultiTurnHitRate)
		}
		if summary.CompactionSummaryHitRate < 0.95 {
			t.Fatalf("CompactionSummaryHitRate = %.4f, want >= 0.95", summary.CompactionSummaryHitRate)
		}
		if !summary.AllPrefixStable || summary.PrefixStableRate != 1.0 {
			t.Fatalf("expected 100%% prefix_stable, got stable=%v rate=%.4f", summary.AllPrefixStable, summary.PrefixStableRate)
		}
		if summary.Turns[1].LookbackDepth == 0 {
			t.Fatalf("expected Anthropic lookback hit on turn 2, got %+v", summary.Turns[1])
		}
	})

	t.Run("OpenAI_PromptCacheKey_And_UnplannedDriftDetection", func(t *testing.T) {
		reg := telemetry.NewRegistry()
		stdMetrics, _ := telemetry.NewStandardMetrics(reg)
		sim := cassette.NewPrefixCacheSimulator(stdMetrics)

		cacheKey := kv.OpenAIPromptCacheKey("sess-openai-1", 1)
		makeOpenAIBody := func(sys, key string, msgs []map[string]any) []byte {
			all := append([]map[string]any{{"role": "system", "content": sys}}, msgs...)
			b, _ := json.Marshal(map[string]any{
				"model":            "gpt-sim-1",
				"prompt_cache_key": key,
				"tools":            []map[string]any{{"type": "function", "function": map[string]any{"name": "edit", "description": largeToolDesc}}},
				"messages":         all,
			})
			return b
		}

		msgs := []map[string]any{{"role": "user", "content": "step 1"}}
		t1 := sim.EvaluateTurn(llm.ProtocolOpenAIChat, "/v1/chat/completions", makeOpenAIBody(largeSystem, cacheKey, msgs), "", false, "")
		if t1.Stage != cassette.StageWarmup || t1.CacheReadTokens != 0 {
			t.Fatalf("turn 1 unexpected: %+v", t1)
		}

		msgs = append(msgs, map[string]any{"role": "assistant", "content": "done 1"}, map[string]any{"role": "user", "content": "step 2"})
		t2 := sim.EvaluateTurn(llm.ProtocolOpenAIChat, "/v1/chat/completions", makeOpenAIBody(largeSystem, cacheKey, msgs), "", false, "")
		if t2.HitRate < 0.85 || !t2.PrefixStable {
			t.Fatalf("turn 2 expected >=85%% hit & stable, got %+v", t2)
		}

		// Stage-2 Fork-Prefix compaction summary detected automatically from Zone 4 marker.
		forkMsgs := append(append([]map[string]any(nil), msgs...), map[string]any{"role": "assistant", "content": "done 2"}, map[string]any{"role": "user", "content": "fork-prefix compaction_summary now"})
		t3 := sim.EvaluateTurn(llm.ProtocolOpenAIChat, "/v1/chat/completions", makeOpenAIBody(largeSystem, cacheKey, forkMsgs), "", false, "")
		if t3.Stage != cassette.StageCompactionSummary || t3.HitRate < 0.95 || !t3.PrefixStable {
			t.Fatalf("turn 3 compaction summary expected >=95%% & stable, got %+v", t3)
		}

		// Different prompt_cache_key routes to a fresh bucket (cache miss on first turn).
		otherKey := kv.OpenAIPromptCacheKey("sess-openai-other", 1)
		tOther := sim.EvaluateTurn(llm.ProtocolOpenAIChat, "/v1/chat/completions", makeOpenAIBody(largeSystem, otherKey, msgs), "", false, "")
		if tOther.CacheReadTokens != 0 {
			t.Fatalf("different prompt_cache_key should miss cache, got %d", tOther.CacheReadTokens)
		}

		// Planned reset with kv.ResetReasonCompaction keeps PrefixStable=true.
		tPlanned := sim.EvaluateTurn(llm.ProtocolOpenAIChat, "/v1/chat/completions", makeOpenAIBody(largeSystem+" v2", cacheKey, []map[string]any{{"role": "user", "content": "post-compact"}}), cassette.StageSteady, true, kv.ResetReasonCompaction)
		if !tPlanned.PrefixStable || !tPlanned.PlannedReset {
			t.Fatalf("planned reset should remain stable: %+v", tPlanned)
		}

		// Unplanned 1-byte Zone 2 mutation marks PrefixStable=false & increments telemetry counter.
		tDrifted := sim.EvaluateTurn(llm.ProtocolOpenAIChat, "/v1/chat/completions", makeOpenAIBody(largeSystem+" v3", cacheKey, []map[string]any{{"role": "user", "content": "drift"}}), cassette.StageSteady, false, "")
		if tDrifted.PrefixStable || tDrifted.DriftedTier != kv.TierSystem {
			t.Fatalf("expected unplanned system drift, got %+v", tDrifted)
		}
		if got := stdMetrics.PrefixDriftTotal.Value(kv.TierSystem); got != 1 {
			t.Fatalf("PrefixDriftTotal{system} = %v, want 1", got)
		}
		if sim.Summary().AllPrefixStable {
			t.Fatal("summary should report AllPrefixStable=false after unplanned drift")
		}
	})
}

// TC-GAG-EVAL-004 (G-04): ReplaySemanticLoose handles 4 concurrent subagents, multi-turn Steer,
// 120 tiny SSE chunks in fast-forward (delta_ms=0) mode, randomized goroutine arrival order,
// refreshed Zone 4 volatile fields, and passes cleanly under -race.
func TestSemanticLooseConcurrentSubagentAndSteerReplay(t *testing.T) {
	// Mock server emitting 120 tiny SSE chunks per request with unique subagent payloads.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var reqObj map[string]any
		_ = json.Unmarshal(body, &reqObj)
		tag := "unknown"
		if msgs, ok := reqObj["messages"].([]any); ok && len(msgs) > 0 {
			last := fmt.Sprint(msgs[len(msgs)-1])
			for i := 1; i <= 4; i++ {
				tok := fmt.Sprintf("subagent-%d", i)
				if strings.Contains(last, tok) {
					tag = tok
					break
				}
			}
			if strings.Contains(last, "steer-turn") {
				tag = "steer-turn"
			}
		}

		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		for i := 0; i < 120; i++ {
			piece := fmt.Sprintf("%s:%03d;", tag, i)
			chunk := fmt.Sprintf("data: {\"id\":\"c\",\"choices\":[{\"index\":0,\"delta\":{\"content\":%q}}]}\n\n", piece)
			_, _ = io.WriteString(w, chunk)
			if flusher != nil {
				flusher.Flush()
			}
		}
		_, _ = io.WriteString(w, "data: {\"id\":\"c\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
	}))
	defer srv.Close()

	clk := newFakeClock()
	rec := cassette.NewRecorder(cassette.RecorderOptions{
		Mode:           cassette.ModeFull,
		CassetteID:     "tc-eval-004-concurrent",
		VolatileFields: []string{"run_id", "temp_dir", "timestamp", "current_time"},
		Clock:          clk.Now,
	})

	ctx := context.Background()
	makeSubagentReq := func(agentID, runID, tempDir, ts string) llm.Request {
		return llm.Request{
			Model:        "test-model",
			SystemBlocks: []llm.SystemBlock{{Text: "Subagent worker instructions."}},
			Tools:        []llm.ToolDefinition{{Name: "grep", Schema: json.RawMessage(`{"type":"object"}`)}},
			Messages: []llm.Message{{
				Role: "user",
				Content: []llm.ContentPart{{
					Kind: llm.PartKindText,
					Text: fmt.Sprintf("<current_time>%s</current_time>\nrun_id=%s temp_dir=%s\nTask for %s", ts, runID, tempDir, agentID),
				}},
			}},
		}
	}

	// Record 4 subagents + 1 live Steer turn + 4 tool calls sequentially.
	recClient, err := llm.NewClient(llm.Config{
		Protocol:   llm.ProtocolOpenAIChat,
		BaseURL:    srv.URL,
		APIKey:     "record-key",
		MaxRetries: -1,
	}, llm.WithTransportWrapper(rec.TransportWrapper()))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	tr := rec.ToolRecorder()
	recTool := tr.WrapTool(func(_ context.Context, name string, input json.RawMessage) (string, string, error) {
		return "tool-out:" + name, "", nil
	})

	expectedTexts := make(map[string]string, 5)
	for i := 1; i <= 4; i++ {
		agentID := fmt.Sprintf("subagent-%d", i)
		ch, err := recClient.Stream(ctx, makeSubagentReq(agentID, fmt.Sprintf("run-rec-%d", i), fmt.Sprintf("/tmp/rec-%d", i), "2026-06-01T10:00:00Z"))
		if err != nil {
			t.Fatalf("record stream %s: %v", agentID, err)
		}
		col, err := llm.CollectStream(ctx, ch)
		if err != nil {
			t.Fatalf("record collect %s: %v", agentID, err)
		}
		expectedTexts[agentID] = col.Text
		_, _, _ = recTool(ctx, "grep", json.RawMessage(fmt.Sprintf(`{"pattern":"%s","run_id":"run-rec-%d"}`, agentID, i)))
	}
	// Steer turn
	chSteer, err := recClient.Stream(ctx, makeSubagentReq("steer-turn", "run-steer-1", "/tmp/steer-1", "2026-06-01T10:05:00Z"))
	if err != nil {
		t.Fatalf("record steer: %v", err)
	}
	colSteer, err := llm.CollectStream(ctx, chSteer)
	if err != nil {
		t.Fatalf("collect steer: %v", err)
	}
	expectedTexts["steer-turn"] = colSteer.Text

	cas := rec.Finalize()

	// Replay 3 times concurrently with randomized arrival order & fresh volatile Zone 4 fields!
	for round := 0; round < 3; round++ {
		ff := true
		rep, err := cassette.NewReplayer(cas, cassette.ReplayerOptions{
			Mode:        cassette.ReplaySemanticLoose,
			FastForward: &ff,
		})
		if err != nil {
			t.Fatalf("round %d NewReplayer: %v", round, err)
		}
		repClient, err := llm.NewClient(llm.Config{
			Protocol:   llm.ProtocolOpenAIChat,
			BaseURL:    "https://offline.unreachable.invalid",
			APIKey:     "replay-key",
			MaxRetries: -1,
		}, llm.WithTransportWrapper(rep.TransportWrapper()))
		if err != nil {
			t.Fatalf("round %d NewClient: %v", round, err)
		}
		repTool := rep.WrapTool(nil)

		tasks := []string{"subagent-1", "subagent-2", "subagent-3", "subagent-4", "steer-turn"}
		rng := rand.New(rand.NewPCG(uint64(round+1), 42))
		rng.Shuffle(len(tasks), func(i, j int) { tasks[i], tasks[j] = tasks[j], tasks[i] })

		var wg sync.WaitGroup
		errCh := make(chan error, len(tasks)*2)
		for idx, taskID := range tasks {
			wg.Add(1)
			go func(order int, id string) {
				defer wg.Done()
				req := makeSubagentReq(
					id,
					fmt.Sprintf("run-replay-%d-%d", round, order),
					fmt.Sprintf("/var/tmp/replay-%d-%d", round, order),
					fmt.Sprintf("2026-12-25T09:%02d:00Z", order),
				)
				ch, err := repClient.Stream(ctx, req)
				if err != nil {
					errCh <- fmt.Errorf("%s stream: %w", id, err)
					return
				}
				col, err := llm.CollectStream(ctx, ch)
				if err != nil {
					errCh <- fmt.Errorf("%s collect: %w", id, err)
					return
				}
				if col.Text != expectedTexts[id] {
					errCh <- fmt.Errorf("%s text mismatch (got len=%d want len=%d)", id, len(col.Text), len(expectedTexts[id]))
					return
				}
				if strings.HasPrefix(id, "subagent-") {
					out, _, terr := repTool(ctx, "grep", json.RawMessage(fmt.Sprintf(`{"pattern":"%s","run_id":"run-replay-%d-%d"}`, id, round, order)))
					if terr != nil || out != "tool-out:grep" {
						errCh <- fmt.Errorf("%s tool replay: out=%q err=%v", id, out, terr)
					}
				}
			}(idx, taskID)
		}
		wg.Wait()
		close(errCh)
		for e := range errCh {
			t.Fatalf("round %d concurrent semantic-loose failure: %v", round, e)
		}
		if rep.RemainingCount() != 0 || rep.NetworkDialCount() != 0 {
			t.Fatalf("round %d remaining=%d dials=%d", round, rep.RemainingCount(), rep.NetworkDialCount())
		}
	}

	// Test timed (non-fast-forward) SSE replay with custom Sleep & mid-stream cancellation.
	ffFalse := false
	var sleptTotal time.Duration
	repTimed, err := cassette.NewReplayer(cas, cassette.ReplayerOptions{
		Mode:        cassette.ReplaySemanticLoose,
		FastForward: &ffFalse,
		Sleep: func(ctx context.Context, d time.Duration) error {
			sleptTotal += d
			return ctx.Err()
		},
	})
	if err != nil {
		t.Fatalf("NewReplayer timed: %v", err)
	}
	timedReqBody, _ := json.Marshal(map[string]any{
		"model": "test-model",
		"tools": []map[string]any{{"type": "function", "function": map[string]any{"name": "grep", "parameters": map[string]any{"type": "object"}}}},
		"messages": []map[string]any{
			{"role": "system", "content": "Subagent worker instructions."},
			{"role": "user", "content": "<current_time>2026-12-25T00:00:00Z</current_time>\nrun_id=r99 temp_dir=/tmp/r99\nTask for subagent-1"},
		},
		"stream":         true,
		"stream_options": map[string]any{"include_usage": true},
	})
	httpReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://offline.local/v1/chat/completions", bytes.NewReader(timedReqBody))
	resp, err := repTimed.Transport().RoundTrip(httpReq)
	if err != nil {
		t.Fatalf("timed RoundTrip: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if sleptTotal <= 0 {
		t.Fatalf("expected non-zero simulated chunk delta sleep, got %v", sleptTotal)
	}
}

func TestCassetteEdgeCasesAndErrorPaths(t *testing.T) {
	// Storage error paths
	var nilCas *cassette.Cassette
	if err := nilCas.SaveDir(t.TempDir()); !errors.Is(err, cassette.ErrInvalidMeta) {
		t.Fatalf("nil cassette SaveDir err=%v", err)
	}
	if err := (&cassette.Cassette{}).SaveDir(""); !errors.Is(err, cassette.ErrInvalidMeta) {
		t.Fatalf("empty dir SaveDir err=%v", err)
	}
	if _, err := cassette.LoadDir(filepath.Join(t.TempDir(), "nonexistent")); err == nil {
		t.Fatal("expected error loading nonexistent dir")
	}

	// Bad schema version & bad record_mode & mismatched interaction count
	badDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(badDir, cassette.MetaFileName), []byte(`{"schema_version":"bad.v0","record_mode":"full"}`), 0o644)
	_ = os.WriteFile(filepath.Join(badDir, cassette.InteractionsFileName), nil, 0o644)
	if _, err := cassette.LoadDir(badDir); !errors.Is(err, cassette.ErrInvalidMeta) {
		t.Fatalf("bad schema err=%v", err)
	}
	_ = os.WriteFile(filepath.Join(badDir, cassette.MetaFileName), []byte(`{"schema_version":"gag.cassette.v1","record_mode":"invalid"}`), 0o644)
	if _, err := cassette.LoadDir(badDir); !errors.Is(err, cassette.ErrInvalidMeta) {
		t.Fatalf("bad mode err=%v", err)
	}
	_ = os.WriteFile(filepath.Join(badDir, cassette.MetaFileName), []byte(`{"schema_version":"gag.cassette.v1","record_mode":"full","interaction_count":2}`), 0o644)
	if _, err := cassette.LoadDir(badDir); !errors.Is(err, cassette.ErrInvalidMeta) {
		t.Fatalf("count mismatch err=%v", err)
	}

	// Replayer constructor error paths
	if _, err := cassette.NewReplayer(nil, cassette.ReplayerOptions{}); !errors.Is(err, cassette.ErrInvalidMeta) {
		t.Fatalf("nil cassette replayer err=%v", err)
	}
	if _, err := cassette.NewReplayer(&cassette.Cassette{}, cassette.ReplayerOptions{Mode: "bogus"}); !errors.Is(err, cassette.ErrInvalidMeta) {
		t.Fatalf("bad mode replayer err=%v", err)
	}

	// Canceled context before RoundTrip
	rep, _ := cassette.NewReplayer(&cassette.Cassette{}, cassette.ReplayerOptions{Mode: cassette.ReplayStrict})
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	creq, _ := http.NewRequestWithContext(cctx, http.MethodPost, "https://offline.local/v1/chat/completions", nil)
	if _, err := rep.Transport().RoundTrip(creq); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled context err=%v, want context.Canceled", err)
	}

	// Semantic-loose miss and prefix-aware miss
	for _, mode := range []cassette.ReplayMode{cassette.ReplayPrefixAware, cassette.ReplaySemanticLoose} {
		rm, _ := cassette.NewReplayer(&cassette.Cassette{Meta: cassette.Meta{RecordMode: cassette.ModeFull}}, cassette.ReplayerOptions{Mode: mode})
		rq, _ := http.NewRequest(http.MethodPost, "https://offline.local/v1/chat/completions", strings.NewReader(`{"model":"m"}`))
		if _, err := rm.Transport().RoundTrip(rq); !errors.Is(err, cassette.ErrCassetteMiss) {
			t.Fatalf("mode %s miss err=%v, want ErrCassetteMiss", mode, err)
		}
		if _, _, err := rm.WrapTool(nil)(context.Background(), "missing", json.RawMessage(`{}`)); !errors.Is(err, cassette.ErrToolMiss) {
			t.Fatalf("mode %s tool miss err=%v, want ErrToolMiss", mode, err)
		}
	}

	// RedactHeaders / RedactQuery / RedactBody edge cases (Basic auth, plain text, empty).
	h := http.Header{
		"Authorization":       {"Basic " + "dXNlcjpwYXNzMTIzNDU2"},
		"Proxy-Authorization": {"OpaqueRawHeaderSecret123456"},
		"X-Normal":            {"hello"},
	}
	redH, n := cassette.RedactHeaders(h, nil)
	if n < 2 || !strings.HasPrefix(redH["Authorization"][0], "Basic [REDACTED:") {
		t.Fatalf("unexpected RedactHeaders result: %v (n=%d)", redH, n)
	}
	if q, qn := cassette.RedactQuery("foo=bar&token="+testQuerySecret(), nil); qn == 0 || strings.Contains(q, testQuerySecret()) {
		t.Fatalf("unexpected RedactQuery: %q (n=%d)", q, qn)
	}
	if b, bn := cassette.RedactBody([]byte("plain text "+testOpenAIKey()), nil); bn == 0 || bytes.Contains(b, []byte(testOpenAIKey())) {
		t.Fatalf("unexpected plain RedactBody: %q (n=%d)", b, bn)
	}

	// DriftError formatting nil-safety and rich error text.
	var nilDrift *cassette.DriftError
	if nilDrift.Error() == "" {
		t.Fatal("nil DriftError.Error() should not be empty")
	}
	fullDrift := &cassette.DriftError{
		Seq:                2,
		Zone:               kv.TierHistory,
		DiffOffset:         42,
		Expected:           `"thinking":""`,
		Actual:             `"signature":"s"`,
		MissingThinkingKey: true,
		Reason:             "missing key",
	}
	if msg := fullDrift.Error(); !strings.Contains(msg, "diff_offset=42") || !strings.Contains(msg, `"thinking":""`) {
		t.Fatalf("unexpected DriftError.Error(): %s", msg)
	}

	// Empty simulator summary & Zone 1 / Zone 3 drift coverage in PrefixCacheSimulator.
	sim := cassette.NewPrefixCacheSimulator(nil)
	if emptySum := sim.Summary(); emptySum.TotalTurns != 0 || !emptySum.AllPrefixStable || emptySum.PrefixStableRate != 1.0 {
		t.Fatalf("unexpected empty simulator summary: %+v", emptySum)
	}
	baseBody := `{"model":"m1","prompt_cache_key":"k1","tools":[{"type":"function","function":{"name":"t1","description":"d1"}}],"messages":[{"role":"system","content":"sys"},{"role":"user","content":"u1"},{"role":"assistant","content":"a1"},{"role":"user","content":"u2"}]}`
	sim.EvaluateTurn(llm.ProtocolOpenAIChat, "/v1/chat/completions", []byte(baseBody), "", false, "")
	// Zone 1 tools drift
	z1Drift := strings.Replace(baseBody, `"d1"`, `"d2"`, 1)
	if tr := sim.EvaluateTurn(llm.ProtocolOpenAIChat, "/v1/chat/completions", []byte(z1Drift), "", false, ""); tr.PrefixStable || tr.DriftedTier != kv.TierTools {
		t.Fatalf("expected tools drift, got %+v", tr)
	}
	// Zone 3 history modified message drift
	z3Mod := strings.Replace(baseBody, `"u1"`, `"uX"`, 1)
	if tr := sim.EvaluateTurn(llm.ProtocolOpenAIChat, "/v1/chat/completions", []byte(z3Mod), "", false, ""); tr.PrefixStable || tr.DriftedTier != kv.TierHistory {
		t.Fatalf("expected history modified drift, got %+v", tr)
	}
	// Zone 3 history truncated drift (shorter history than baseline)
	z3Short := `{"model":"m1","prompt_cache_key":"k1","tools":[{"type":"function","function":{"name":"t1","description":"d1"}}],"messages":[{"role":"system","content":"sys"},{"role":"user","content":"u1"},{"role":"user","content":"u2"}]}`
	if tr := sim.EvaluateTurn(llm.ProtocolOpenAIChat, "/v1/chat/completions", []byte(z3Short), "", false, ""); tr.PrefixStable || tr.DriftedTier != kv.TierHistory {
		t.Fatalf("expected history truncated drift, got %+v", tr)
	}

	// Non-SSE JSON usage extraction for both OpenAI (with reasoning & cached tokens) and Anthropic (with cache read/create).
	usageSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Path, "messages") {
			_, _ = io.WriteString(w, `{"id":"m1","usage":{"input_tokens":10,"output_tokens":5,"cache_read_input_tokens":80,"cache_creation_input_tokens":10}}`)
			return
		}
		_, _ = io.WriteString(w, `{"id":"c1","usage":{"input_tokens":100,"output_tokens":20,"total_tokens":120,"input_tokens_details":{"cached_tokens":75},"output_tokens_details":{"reasoning_tokens":8}}}`)
	}))
	defer usageSrv.Close()

	recUsage := cassette.NewRecorder(cassette.RecorderOptions{Mode: cassette.ModeFull})
	if recUsage.Transport(nil) == nil {
		t.Fatal("Transport(nil) returned nil")
	}
	hcUsage := &http.Client{Transport: recUsage.Transport(usageSrv.Client().Transport)}
	for _, path := range []string{"/v1/messages", "/v1/responses"} {
		rq, _ := http.NewRequest(http.MethodPost, usageSrv.URL+path, strings.NewReader(`{"model":"m","input":"hi"}`))
		rs, err := hcUsage.Do(rq)
		if err != nil {
			t.Fatalf("usageSrv %s: %v", path, err)
		}
		_, _ = io.ReadAll(rs.Body)
		_ = rs.Body.Close()
	}
	// Record MCP & AGMem error cases in ModeFull.
	trErr := recUsage.ToolRecorder()
	_, _ = trErr.WrapMCP(func(_ context.Context, _, _ string, _ json.RawMessage) (json.RawMessage, error) {
		return json.RawMessage(`{"err":1}`), errors.New("mcp boom")
	})(context.Background(), "srv", "fail_op", json.RawMessage(`{"a":1}`))
	_, _ = trErr.WrapAGMem(func(_ context.Context, _ string, _ json.RawMessage) (json.RawMessage, error) {
		return json.RawMessage(`{"err":2}`), errors.New("agmem boom")
	})(context.Background(), "store", json.RawMessage(`{"b":2}`))

	casUsage := recUsage.Finalize()
	if casUsage.Interactions[0].Usage == nil || casUsage.Interactions[0].Usage.CacheReadTokens != 80 {
		t.Fatalf("expected Anthropic non-SSE usage, got %+v", casUsage.Interactions[0].Usage)
	}
	if casUsage.Interactions[1].Usage == nil || casUsage.Interactions[1].Usage.ReasoningTokens != 8 || casUsage.Interactions[1].Usage.CacheReadTokens != 75 {
		t.Fatalf("expected OpenAI Responses non-SSE usage, got %+v", casUsage.Interactions[1].Usage)
	}

	// Out-of-order prefix-aware match + MCP/AGMem error replay + Replayer.Cassette() + defaultContextSleep + stream cancel.
	casUsage.Interactions = append(casUsage.Interactions,
		cassette.Interaction{
			Seq:   98,
			Plane: cassette.PlaneLLM,
			LLMRequest: &cassette.LLMRequestRecord{
				Method: http.MethodPost,
				Path:   "/v1/chat/completions",
				Body:   `{"model":"m"}`,
			},
			LLMResponse: nil, // exercises nil LLMResponse fallback
		},
		cassette.Interaction{
			Seq:   99,
			Plane: cassette.PlaneLLM,
			LLMRequest: &cassette.LLMRequestRecord{
				Method: http.MethodPost,
				Path:   "/v1/chat/completions",
				Body:   `{"model":"m2"}`,
			},
			LLMResponse: &cassette.LLMResponseRecord{
				IsSSE: true,
				Chunks: []cassette.ResponseChunk{
					{Data: "chunk1", DeltaMS: 1},
					{Data: "chunk2", DeltaMS: 500},
				},
			},
		},
	)
	ffFalse := false
	repPA, err := cassette.NewReplayer(casUsage, cassette.ReplayerOptions{
		Mode:        cassette.ReplayPrefixAware,
		FastForward: &ffFalse,
	})
	if err != nil || repPA.Cassette() != casUsage {
		t.Fatalf("NewReplayer PA: err=%v", err)
	}
	// Request /v1/responses BEFORE /v1/messages (out-of-order scan in prefix-aware).
	r1, _ := http.NewRequest(http.MethodPost, "https://offline.local/v1/responses", strings.NewReader(`{"model":"m","input":"hi"}`))
	resp1, err := repPA.Transport().RoundTrip(r1)
	if err != nil {
		t.Fatalf("out-of-order responses: %v", err)
	}
	_ = resp1.Body.Close()

	r2, _ := http.NewRequest(http.MethodPost, "https://offline.local/v1/messages", strings.NewReader(`{"model":"m","input":"hi"}`))
	resp2, err := repPA.Transport().RoundTrip(r2)
	if err != nil {
		t.Fatalf("out-of-order messages: %v", err)
	}
	_ = resp2.Body.Close()

	// Nil LLMResponse fallback
	r3, _ := http.NewRequest(http.MethodPost, "https://offline.local/v1/chat/completions", strings.NewReader(`{"model":"m"}`))
	resp3, err := repPA.Transport().RoundTrip(r3)
	if err != nil || resp3.StatusCode != http.StatusOK {
		t.Fatalf("nil LLMResponse fallback: resp=%v err=%v", resp3, err)
	}
	_ = resp3.Body.Close()

	// Default context sleep + mid-stream cancellation
	ctxCancel, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	r4, _ := http.NewRequestWithContext(ctxCancel, http.MethodPost, "https://offline.local/v1/chat/completions", strings.NewReader(`{"model":"m2"}`))
	resp4, err := repPA.Transport().RoundTrip(r4)
	if err != nil {
		t.Fatalf("chunk stream start: %v", err)
	}
	buf := make([]byte, 6)
	if n, rerr := resp4.Body.Read(buf); rerr != nil || string(buf[:n]) != "chunk1" {
		t.Fatalf("first chunk read: n=%d data=%q err=%v", n, string(buf[:n]), rerr)
	}
	if _, rerr := io.ReadAll(resp4.Body); !errors.Is(rerr, context.DeadlineExceeded) {
		t.Fatalf("expected deadline exceeded during 500ms chunk sleep, got %v", rerr)
	}
	_ = resp4.Body.Close()
	if n, rerr := resp4.Body.Read(buf); n != 0 || rerr != io.EOF {
		t.Fatalf("read after close: n=%d err=%v, want 0/EOF", n, rerr)
	}

	// MCP & AGMem error replays in ModeFull
	if _, merr := repPA.WrapMCP(nil)(context.Background(), "srv", "fail_op", json.RawMessage(`{"a":1}`)); merr == nil || !strings.Contains(merr.Error(), "mcp boom") {
		t.Fatalf("expected mcp boom error, got %v", merr)
	}
	if _, aerr := repPA.WrapAGMem(nil)(context.Background(), "store", json.RawMessage(`{"b":2}`)); aerr == nil || !strings.Contains(aerr.Error(), "agmem boom") {
		t.Fatalf("expected agmem boom error, got %v", aerr)
	}

	// ModeLLMOnly MCP & AGMem pass-through to local handler
	repLLMOnly, _ := cassette.NewReplayer(&cassette.Cassette{Meta: cassette.Meta{RecordMode: cassette.ModeLLMOnly}}, cassette.ReplayerOptions{Mode: cassette.ReplayStrict})
	if res, err := repLLMOnly.WrapMCP(func(_ context.Context, _, _ string, _ json.RawMessage) (json.RawMessage, error) {
		return json.RawMessage(`{"ok":1}`), nil
	})(context.Background(), "s", "m", nil); err != nil || string(res) != `{"ok":1}` {
		t.Fatalf("llm-only MCP pass-through failed: res=%s err=%v", res, err)
	}
	if res, err := repLLMOnly.WrapAGMem(func(_ context.Context, _ string, _ json.RawMessage) (json.RawMessage, error) {
		return json.RawMessage(`{"ok":2}`), nil
	})(context.Background(), "recall", nil); err != nil || string(res) != `{"ok":2}` {
		t.Fatalf("llm-only AGMem pass-through failed: res=%s err=%v", res, err)
	}

	// RedactSSEChunk & VerifyNoSecrets empty inputs
	if s, n := cassette.RedactSSEChunk("", nil); s != "" || n != 0 {
		t.Fatalf("empty RedactSSEChunk: %q %d", s, n)
	}
	if hits := cassette.VerifyNoSecrets(nil, nil); hits != 0 {
		t.Fatalf("empty VerifyNoSecrets: %d", hits)
	}
}

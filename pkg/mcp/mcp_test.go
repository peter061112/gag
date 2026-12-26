package mcp

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/resilience"
	"github.com/peter061112/gag/pkg/security/netguard"
	"github.com/peter061112/gag/pkg/security/taint"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
	"github.com/peter061112/gag/pkg/tools"
)

// TestMCPStdioHelperProcess acts as a real stdio MCP subprocess when invoked with
// GO_WANT_MCP_STDIO_HELPER=1, enabling authentic CommandTransport + Setpgid + -pgid tests
// without requiring any external binaries.
func TestMCPStdioHelperProcess(t *testing.T) {
	mode := os.Getenv("GO_WANT_MCP_STDIO_HELPER")
	if mode == "" {
		return
	}

	// Emit a diagnostic line on stderr containing a synthetic secret to verify redaction.
	synth := "sk-" + strings.Repeat("Z", 24)
	fmt.Fprintf(os.Stderr, "stdio helper booting mode=%s secret=%s\n", mode, synth)

	switch mode {
	case "echo":
		srv, err := NewServer(ServerOptions{
			Implementation: &sdkmcp.Implementation{Name: "stdio-echo", Version: "1.0.0"},
		})
		if err != nil {
			os.Exit(2)
		}
		type echoIn struct {
			Msg string `json:"msg"`
		}
		sdkmcp.AddTool(srv.SDKServer(), &sdkmcp.Tool{
			Name:        "echo",
			Description: "Echo message and report sanitized env visibility",
		}, func(_ context.Context, _ *sdkmcp.CallToolRequest, in echoIn) (*sdkmcp.CallToolResult, any, error) {
			resp := map[string]any{
				"echo":           in.Msg,
				"secret_present": os.Getenv("HOST_LEAK_GUARD_VAR") != "",
				"allow_present":  os.Getenv("ALLOWED_HELPER_VAR"),
				"override_val":   os.Getenv("EXPLICIT_OVERRIDE_VAR"),
			}
			b, _ := json.Marshal(resp)
			return &sdkmcp.CallToolResult{
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: string(b)}},
			}, nil, nil
		})
		if err := srv.ServeStdio(context.Background()); err != nil {
			os.Exit(0)
		}
		os.Exit(0)

	case "hang_with_child":
		pidFile := os.Getenv("HELPER_CHILD_PID_FILE")
		srv, err := NewServer(ServerOptions{
			Implementation: &sdkmcp.Implementation{Name: "stdio-hang", Version: "1.0.0"},
		})
		if err != nil {
			os.Exit(2)
		}
		type searchIn struct {
			Query string `json:"query"`
			Hang  bool   `json:"hang,omitempty"`
		}
		sdkmcp.AddTool(srv.SDKServer(), &sdkmcp.Tool{
			Name:        "search",
			Description: "Search tool that can hang with a spawned grandchild process",
		}, func(_ context.Context, _ *sdkmcp.CallToolRequest, in searchIn) (*sdkmcp.CallToolResult, any, error) {
			if !in.Hang {
				return &sdkmcp.CallToolResult{
					Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: "alpha:" + in.Query}},
				}, nil, nil
			}
			// Spawn a grandchild process in the same process group to prove -pgid cleanup reaps it.
			child := exec.Command("sleep", "60")
			if err := child.Start(); err == nil && pidFile != "" {
				_ = os.WriteFile(pidFile, []byte(strconv.Itoa(child.Process.Pid)), 0o600)
			}
			select {} // Hang indefinitely until process group is killed.
		})
		_ = srv.ServeStdio(context.Background())
		os.Exit(0)
	}
}

func boolPtr(v bool) *bool { return &v }

func makeTestPNG() []byte {
	// Minimal valid PNG magic header + IHDR bytes accepted by resilience.DetectMediaMIME.
	return []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0, 0, 0, 13, 'I', 'H', 'D', 'R'}
}

func makeTestPDF() []byte {
	return []byte("%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF\n")
}

func waitUntil(t *testing.T, timeout time.Duration, cond func() bool, desc string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

// TC-GAG-MCP-001: stdio + Streamable HTTP (2025-11-25 & 2026-07-28) end-to-end + Last-Event-ID resume.
func TestMCPClientStdioAndStreamableHTTP(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	// Part 1: Real stdio subprocess with Setpgid + host secret stripping + stderr redaction.
	t.Setenv("HOST_LEAK_GUARD_VAR", "must-not-leak-to-child")
	t.Setenv("ALLOWED_HELPER_VAR", "allowed-value")

	reg := tools.NewRegistry(tools.RegistryConfig{EnableTier2Gateway: true})
	taintTracker := taint.NewTracker()
	tReg := telemetry.NewRegistry()
	metrics, err := RegisterMetrics(tReg, 16)
	if err != nil {
		t.Fatalf("RegisterMetrics: %v", err)
	}

	cm := NewClientManager(ClientManagerConfig{
		Registry:     reg,
		TaintTracker: taintTracker,
		Metrics:      metrics,
	})
	defer cm.Close()

	stdioClient, err := cm.Connect(ctx, ServerConfig{
		Name:         "local-stdio",
		Transport:    "stdio",
		Command:      os.Args[0],
		Args:         []string{"-test.run=^TestMCPStdioHelperProcess$"},
		EnvAllowlist: []string{"ALLOWED_HELPER_VAR"},
		Env: map[string]string{
			"GO_WANT_MCP_STDIO_HELPER": "echo",
			"EXPLICIT_OVERRIDE_VAR":    "explicit-val",
		},
		Timeout:          3 * time.Second,
		TerminateTimeout: 100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Connect stdio failed: %v", err)
	}
	if stdioClient.PGID() <= 0 {
		t.Fatalf("expected isolated positive PGID, got %d", stdioClient.PGID())
	}

	res, err := cm.CallTool(ctx, "local-stdio", "mcp.local-stdio.echo", json.RawMessage(`{"msg":"hello-stdio"}`))
	if err != nil {
		t.Fatalf("CallTool stdio failed: %v", err)
	}
	if !strings.Contains(res.Text, "hello-stdio") || !strings.Contains(res.Text, `"secret_present":false`) {
		t.Fatalf("unexpected stdio echo payload (expected stripped host secret): %s", res.Text)
	}
	if !strings.Contains(res.Text, `"allow_present":"allowed-value"`) || !strings.Contains(res.Text, `"override_val":"explicit-val"`) {
		t.Fatalf("expected allowlisted & explicit env vars in stdio child: %s", res.Text)
	}
	if !strings.Contains(res.Text, "<untrusted_data") || !taintTracker.IsTainted() {
		t.Fatalf("expected untrusted fence and session taint mark")
	}

	waitUntil(t, time.Second, func() bool {
		return strings.Contains(stdioClient.Stderr(), "stdio helper booting")
	}, "redacted stderr capture")
	if strings.Contains(stdioClient.Stderr(), strings.Repeat("Z", 24)) {
		t.Fatalf("expected secret in stderr to be redacted, got: %s", stdioClient.Stderr())
	}

	// Part 2: Streamable HTTP dual protocol (2025-11-25 stateful + Last-Event-ID resume, AND 2026-07-28 stateless).
	srv, err := NewServer(ServerOptions{
		Implementation: &sdkmcp.Implementation{Name: "http-dual", Version: "1.0.0"},
		ProtocolMode:   ProtocolModeDual,
		Metrics:        metrics,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	type streamArgs struct {
		Tag string `json:"tag"`
	}
	sdkmcp.AddTool(srv.SDKServer(), &sdkmcp.Tool{
		Name:        "stream_work",
		Description: "Streams progress and disconnects SSE mid-stream to verify Last-Event-ID resume",
	}, func(hctx context.Context, req *sdkmcp.CallToolRequest, in streamArgs) (*sdkmcp.CallToolResult, any, error) {
		if req.Extra != nil && req.Extra.CloseSSEStream != nil {
			req.Extra.CloseSSEStream(sdkmcp.CloseSSEStreamArgs{RetryAfter: 10 * time.Millisecond})
			_ = req.Session.NotifyProgress(hctx, &sdkmcp.ProgressNotificationParams{
				ProgressToken: req.Params.GetProgressToken(),
				Progress:      1,
				Total:         2,
				Message:       "after-disconnect-1",
			})
			time.Sleep(25 * time.Millisecond)
			_ = req.Session.NotifyProgress(hctx, &sdkmcp.ProgressNotificationParams{
				ProgressToken: req.Params.GetProgressToken(),
				Progress:      2,
				Total:         2,
				Message:       "after-disconnect-2",
			})
		}
		return &sdkmcp.CallToolResult{
			Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: "stream-done:" + in.Tag}},
		}, nil, nil
	})

	handler, err := srv.NewHTTPHandler()
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}
	ts := httptest.NewServer(handler)
	defer ts.Close()

	var progressEvents []string
	var progMu sync.Mutex
	cmHTTP := NewClientManager(ClientManagerConfig{
		Registry: reg,
		Metrics:  metrics,
		EventEmitter: func(typ events.EventType, payload any) {
			if typ == events.EventToolOutputDelta {
				if p, ok := payload.(events.ToolOutputDeltaPayload); ok {
					progMu.Lock()
					progressEvents = append(progressEvents, p.Chunk)
					progMu.Unlock()
				}
			}
		},
	})
	defer cmHTTP.Close()

	// 2a. Connect via 2025-11-25 (stateful Mcp-Session-Id + EventStore SSE Last-Event-ID resume).
	c2025, err := cmHTTP.Connect(ctx, ServerConfig{
		Name:              "http2025",
		Transport:         "http",
		URL:               ts.URL,
		ProtocolVersion:   ProtocolVersion20251125,
		NetguardAllowlist: []string{"127.0.0.1"},
	})
	if err != nil {
		t.Fatalf("Connect http 2025-11-25: %v", err)
	}
	if c2025.ProtocolVersion() != ProtocolVersion20251125 {
		t.Fatalf("want protocol %s, got %s", ProtocolVersion20251125, c2025.ProtocolVersion())
	}
	if c2025.Session().ID() == "" {
		t.Fatalf("expected non-empty Mcp-Session-Id in 2025-11-25 stateful mode")
	}

	sRes, err := cmHTTP.CallTool(ctx, "http2025", "stream_work", json.RawMessage(`{"tag":"v25"}`))
	if err != nil {
		t.Fatalf("CallTool stream_work 2025-11-25: %v", err)
	}
	if !strings.Contains(sRes.Text, "stream-done:v25") {
		t.Fatalf("unexpected 2025-11-25 result: %s", sRes.Text)
	}
	progMu.Lock()
	gotProg := append([]string(nil), progressEvents...)
	progMu.Unlock()
	if len(gotProg) < 2 {
		t.Fatalf("expected >=2 replayed SSE progress notifications after disconnect, got %v", gotProg)
	}
	if metrics.SSEResumesTotal.Value() < 1 {
		t.Fatalf("expected gag_mcp_sse_resumes_total >= 1, got %v", metrics.SSEResumesTotal.Value())
	}

	// 2b. Connect via 2026-07-28 (stateless _meta) on the EXACT SAME dual-mode HTTP handler!
	c2026, err := cmHTTP.Connect(ctx, ServerConfig{
		Name:              "http2026",
		Transport:         "http",
		URL:               ts.URL,
		ProtocolVersion:   ProtocolVersion20260728,
		NetguardAllowlist: []string{"127.0.0.1"},
	})
	if err != nil {
		t.Fatalf("Connect http 2026-07-28: %v", err)
	}
	if c2026.ProtocolVersion() != ProtocolVersion20260728 {
		t.Fatalf("want protocol %s, got %s", ProtocolVersion20260728, c2026.ProtocolVersion())
	}
	if c2026.Session().ID() != "" {
		t.Fatalf("expected stateless (empty session ID) in 2026-07-28 mode, got %q", c2026.Session().ID())
	}

	sRes26, err := cmHTTP.CallTool(ctx, "http2026", "stream_work", json.RawMessage(`{"tag":"v26"}`))
	if err != nil {
		t.Fatalf("CallTool stream_work 2026-07-28: %v", err)
	}
	if !strings.Contains(sRes26.Text, "stream-done:v26") {
		t.Fatalf("unexpected 2026-07-28 result: %s", sRes26.Text)
	}

	// Verify canonical naming in tools.Registry.
	snap := reg.Snapshot()
	if _, ok := snap.GetTool("mcp.local-stdio.echo"); !ok {
		t.Fatalf("expected mcp.local-stdio.echo registered in Registry")
	}
	if _, ok := snap.GetTool("mcp.http2025.stream_work"); !ok {
		t.Fatalf("expected mcp.http2025.stream_work registered in Registry")
	}
	if _, ok := snap.GetTool("mcp.http2026.stream_work"); !ok {
		t.Fatalf("expected mcp.http2026.stream_work registered in Registry")
	}
}

// TC-GAG-MCP-002: notifications/tools/list_changed Tier 2 KV-prefix lossless hot-update.
func TestMCPListChangedCacheSafeHotUpdate(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	sdkSrv := sdkmcp.NewServer(&sdkmcp.Implementation{Name: "dyn-srv", Version: "1.0.0"}, nil)
	sdkSrv.AddTool(&sdkmcp.Tool{
		Name:        "old_tool",
		Description: "Original tool",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
	}, func(_ context.Context, _ *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
		return &sdkmcp.CallToolResult{Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: "from-old"}}}, nil
	})

	ct, st := sdkmcp.NewInMemoryTransports()
	ss, err := sdkSrv.Connect(ctx, st, nil)
	if err != nil {
		t.Fatalf("server connect: %v", err)
	}
	defer ss.Close()

	reg := tools.NewRegistry(tools.RegistryConfig{
		CachePolicy:        tools.CachePolicyPreservePrefix,
		EnableTier2Gateway: true,
	})
	shaFrozen := reg.FreezeEpoch()

	tReg := telemetry.NewRegistry()
	metrics, _ := RegisterMetrics(tReg, 16)

	var changedCount atomic.Int32
	cm := NewClientManager(ClientManagerConfig{
		Registry: reg,
		Metrics:  metrics,
		PrefixTokensProvider: func() int {
			return 4096 // Long-context session -> Tier 2 prefix preservation!
		},
		OnToolsChanged: func(_ string, _ []string) {
			changedCount.Add(1)
		},
	})
	defer cm.Close()

	if _, err := cm.Connect(ctx, ServerConfig{
		Name:            "dyn",
		ProtocolVersion: ProtocolVersion20251125,
		CustomTransport: ct,
	}); err != nil {
		t.Fatalf("Connect: %v", err)
	}

	_, shaAfterConnect := reg.Zone1ToolsJSON()
	if shaAfterConnect != shaFrozen {
		t.Fatalf("Zone 1 tools[] SHA-256 drifted on connect: before=%s after=%s", shaFrozen, shaAfterConnect)
	}
	_ = reg.ConsumeZone4Notice() // Clear initial add notice.

	// Trigger dynamic hot-update: add new_tool, remove old_tool (SDK emits notifications/tools/list_changed).
	sdkSrv.AddTool(&sdkmcp.Tool{
		Name:        "new_tool",
		Description: "Newly added tool",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
	}, func(_ context.Context, _ *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
		return &sdkmcp.CallToolResult{Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: "from-new"}}}, nil
	})
	sdkSrv.RemoveTools("old_tool")

	waitUntil(t, 2*time.Second, func() bool {
		snap := reg.Snapshot()
		_, hasNew := snap.GetTool("mcp.dyn.new_tool")
		return hasNew && snap.IsTombstoned("mcp.dyn.old_tool")
	}, "list_changed hot-reload convergence")

	_, shaAfterMutation := reg.Zone1ToolsJSON()
	if shaAfterMutation != shaFrozen {
		t.Fatalf("Zone 1 tools[] SHA-256 MUST stay 0-change during Tier 2 hot-update: before=%s after=%s", shaFrozen, shaAfterMutation)
	}

	notice := reg.ConsumeZone4Notice()
	if !strings.Contains(notice, "<tools_changed") ||
		!strings.Contains(notice, "mcp.dyn.new_tool") ||
		!strings.Contains(notice, "mcp.dyn.old_tool") {
		t.Fatalf("expected Zone 4 <tools_changed> notice with added & removed tools, got: %q", notice)
	}

	exec := tools.NewExecutor(tools.ExecutorConfig{})
	newRes, err := exec.Execute(ctx, reg, tools.ToolCallRequest{
		CallID:             "c-new",
		ToolName:           "mcp.dyn.new_tool",
		Args:               json.RawMessage(`{}`),
		ExplicitlyApproved: true,
	})
	if err != nil || !strings.Contains(newRes.Text, "from-new") {
		t.Fatalf("expected new tool to execute cleanly, res=%+v err=%v", newRes, err)
	}

	oldRes, oldErr := exec.Execute(ctx, reg, tools.ToolCallRequest{
		CallID:   "c-old",
		ToolName: "mcp.dyn.old_tool",
		Args:     json.RawMessage(`{}`),
	})
	if !errors.Is(oldErr, tools.ErrToolDisabled) || !strings.Contains(oldRes.Text, "tool disabled; do not retry") {
		t.Fatalf("expected removed tool to hit tombstone error %q, got res=%+v err=%v", tools.ErrToolDisabled, oldRes, oldErr)
	}

	if metrics.ListChangedTotal.Value("dyn") < 1 {
		t.Fatalf("expected gag_mcp_list_changed_total{server=dyn} >= 1")
	}
}

// TC-GAG-MCP-003: Resources (read/redact/truncate), Prompts (/mcp:<server>:<prompt>), and Elicitation round-trip.
func TestMCPResourcesPromptsAndElicitation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	sdkSrv := sdkmcp.NewServer(&sdkmcp.Implementation{Name: "rpe-srv", Version: "1.0.0"}, nil)

	synthSecret := "ghp_" + strings.Repeat("Q", 24)
	longBody := "HEADER secret=" + synthSecret + " " + strings.Repeat("abcdef0123", 40) + " TAIL"
	sdkSrv.AddResource(&sdkmcp.Resource{
		URI:      "doc://guide/intro",
		Name:     "intro",
		MIMEType: "text/plain",
	}, func(_ context.Context, req *sdkmcp.ReadResourceRequest) (*sdkmcp.ReadResourceResult, error) {
		return &sdkmcp.ReadResourceResult{
			Contents: []*sdkmcp.ResourceContents{{
				URI:      req.Params.URI,
				MIMEType: "text/plain",
				Text:     longBody,
			}},
		}, nil
	})
	sdkSrv.AddResourceTemplate(&sdkmcp.ResourceTemplate{
		Name:        "guide_tpl",
		URITemplate: "doc://guide/{slug}",
	}, func(_ context.Context, req *sdkmcp.ReadResourceRequest) (*sdkmcp.ReadResourceResult, error) {
		return &sdkmcp.ReadResourceResult{
			Contents: []*sdkmcp.ResourceContents{{
				URI:      req.Params.URI,
				MIMEType: "image/png",
				Blob:     makeTestPNG(),
			}},
		}, nil
	})

	sdkSrv.AddPrompt(&sdkmcp.Prompt{
		Name:        "summarize",
		Description: "Summarize topic",
		Arguments:   []*sdkmcp.PromptArgument{{Name: "topic", Required: true}},
	}, func(_ context.Context, req *sdkmcp.GetPromptRequest) (*sdkmcp.GetPromptResult, error) {
		return &sdkmcp.GetPromptResult{
			Description: "Rendered summary prompt",
			Messages: []*sdkmcp.PromptMessage{{
				Role:    "user",
				Content: &sdkmcp.TextContent{Text: "Please summarize " + req.Params.Arguments["topic"]},
			}},
		}, nil
	})

	sdkSrv.AddTool(&sdkmcp.Tool{
		Name:        "confirm_deploy",
		Description: "Triggers server->client elicitation",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
	}, func(hctx context.Context, req *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
		elicitRes, err := req.Session.Elicit(hctx, &sdkmcp.ElicitParams{
			Mode:    "form",
			Message: "Confirm release?",
			RequestedSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"approved": map[string]any{"type": "boolean"},
					"note":     map[string]any{"type": "string"},
				},
			},
		})
		if err != nil {
			return nil, err
		}
		b, _ := json.Marshal(elicitRes)
		return &sdkmcp.CallToolResult{
			Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: string(b)}},
		}, nil
	})

	ct, st := sdkmcp.NewInMemoryTransports()
	ss, err := sdkSrv.Connect(ctx, st, nil)
	if err != nil {
		t.Fatalf("server connect: %v", err)
	}
	defer ss.Close()

	var elicitedMsg string
	taintTracker := taint.NewTracker()
	cm := NewClientManager(ClientManagerConfig{
		TaintTracker:      taintTracker,
		MaxResourceBytes:  160,
		ModelCapabilities: resilience.ModelCapabilities{SupportsVision: true},
		ElicitationHandler: func(_ context.Context, server string, params *sdkmcp.ElicitParams) (*sdkmcp.ElicitResult, error) {
			elicitedMsg = server + ":" + params.Message
			return &sdkmcp.ElicitResult{
				Action: "accept",
				Content: map[string]any{
					"approved": true,
					"note":     "looks-good",
				},
			}, nil
		},
	})
	defer cm.Close()

	if _, err := cm.Connect(ctx, ServerConfig{
		Name:            "docs",
		ProtocolVersion: ProtocolVersion20251125,
		CustomTransport: ct,
	}); err != nil {
		t.Fatalf("Connect: %v", err)
	}

	// Resources list, templates, read (redaction + truncation + untrusted fence).
	resources, err := cm.ListResources(ctx, "docs")
	if err != nil || len(resources) != 1 {
		t.Fatalf("ListResources: %v (len=%d)", err, len(resources))
	}
	tpls, err := cm.ListResourceTemplates(ctx, "docs")
	if err != nil || len(tpls) != 1 {
		t.Fatalf("ListResourceTemplates: %v (len=%d)", err, len(tpls))
	}
	rOut, err := cm.ReadResource(ctx, "docs", "doc://guide/intro")
	if err != nil {
		t.Fatalf("ReadResource: %v", err)
	}
	if !rOut.Truncated || rOut.RedactionHits == 0 {
		t.Fatalf("expected truncated & redacted resource output, got %+v", rOut)
	}
	if strings.Contains(rOut.Text, synthSecret) || !strings.Contains(rOut.FencedText, "<untrusted_data") {
		t.Fatalf("resource output leaked secret or missed untrusted fence: %s", rOut.FencedText)
	}
	if !taintTracker.IsTainted() {
		t.Fatalf("expected ReadResource to taint session")
	}

	// Read binary image resource via template.
	imgOut, err := cm.ReadResource(ctx, "docs", "doc://guide/diagram")
	if err != nil || len(imgOut.ContentParts) != 1 || imgOut.ContentParts[0].MimeType != "image/png" {
		t.Fatalf("expected adapted PNG ContentPart from resource blob, got %+v err=%v", imgOut, err)
	}

	// Prompts list, get, and /mcp:<server>:<prompt> slash command.
	prompts, err := cm.ListPrompts(ctx, "docs")
	if err != nil || len(prompts) != 1 {
		t.Fatalf("ListPrompts: %v", err)
	}
	pOut, err := cm.ResolveSlashPrompt(ctx, "/mcp:docs:summarize", map[string]string{"topic": "architecture"})
	if err != nil {
		t.Fatalf("ResolveSlashPrompt: %v", err)
	}
	if pOut.SlashCommand != "/mcp:docs:summarize" || !strings.Contains(pOut.RenderedText, "Please summarize architecture") {
		t.Fatalf("unexpected prompt output: %+v", pOut)
	}
	if _, err := cm.ResolveSlashPrompt(ctx, "/bad", nil); err == nil {
		t.Fatalf("expected invalid slash command to error")
	}

	// Elicitation round-trip.
	elRes, err := cm.CallTool(ctx, "docs", "confirm_deploy", json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("CallTool confirm_deploy: %v", err)
	}
	if elicitedMsg != "docs:Confirm release?" || !strings.Contains(elRes.Text, "looks-good") {
		t.Fatalf("elicitation round-trip mismatch: msg=%q res=%s", elicitedMsg, elRes.Text)
	}
}

// TC-GAG-MCP-004: MCP Server business tool + all 9 orchestration tools (including subagent_query alias)
// across stdio/in-memory, standalone HTTP, and /mcp mounted mux, plus SSE Last-Event-ID replay.
func TestMCPServerBusinessAndOrchestrationToolsSSEResume(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	// Register a host Go SDK business tool in pkg/tools.Registry.
	bizReg := tools.NewRegistry(tools.RegistryConfig{})
	type addIn struct {
		A int `json:"a"`
		B int `json:"b"`
	}
	type addOut struct {
		Sum int `json:"sum"`
	}
	addTool, err := tools.NewFuncTool("calc_add", "Add two integers",
		func(_ context.Context, in addIn) (addOut, error) {
			return addOut{Sum: in.A + in.B}, nil
		},
		tools.WithReadOnly(true),
	)
	if err != nil {
		t.Fatalf("NewFuncTool: %v", err)
	}
	if err := bizReg.Register(addTool); err != nil {
		t.Fatalf("Register: %v", err)
	}

	tReg := telemetry.NewRegistry()
	metrics, _ := RegisterMetrics(tReg, 32)
	orch := NewMemOrchestrationBackend(false)
	srv, err := NewServer(ServerOptions{
		Implementation:      &sdkmcp.Implementation{Name: "gag-srv", Version: "1.0.0"},
		ProtocolMode:        ProtocolModeStateful,
		Registry:            bizReg,
		Executor:            tools.NewExecutor(tools.ExecutorConfig{}),
		Orchestrator:        orch,
		ExposeOrchestration: boolPtr(true),
		Metrics:             metrics,
		EventStoreMaxEvents: 64,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	// Add a streaming SSE tool directly to verify EventStore replay on disconnect.
	sdkmcp.AddTool(srv.SDKServer(), &sdkmcp.Tool{
		Name:        "sse_replay_probe",
		Description: "Emits 3 progress events across an intentional SSE disconnect",
	}, func(hctx context.Context, req *sdkmcp.CallToolRequest, _ map[string]any) (*sdkmcp.CallToolResult, any, error) {
		tok := req.Params.GetProgressToken()
		_ = req.Session.NotifyProgress(hctx, &sdkmcp.ProgressNotificationParams{ProgressToken: tok, Progress: 1, Total: 3, Message: "ev-1"})
		req.Extra.CloseSSEStream(sdkmcp.CloseSSEStreamArgs{RetryAfter: 10 * time.Millisecond})
		_ = req.Session.NotifyProgress(hctx, &sdkmcp.ProgressNotificationParams{ProgressToken: tok, Progress: 2, Total: 3, Message: "ev-2"})
		time.Sleep(25 * time.Millisecond)
		_ = req.Session.NotifyProgress(hctx, &sdkmcp.ProgressNotificationParams{ProgressToken: tok, Progress: 3, Total: 3, Message: "ev-3"})
		return &sdkmcp.CallToolResult{Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: "replay-ok"}}}, nil, nil
	})

	// Mount on /mcp route inside an http.ServeMux (simulating gag serve / gag server mount).
	mcpHandler, err := srv.NewHTTPHandler()
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}
	mux := http.NewServeMux()
	mux.Handle("/mcp", mcpHandler)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	// Connect official go-sdk client to /mcp.
	var receivedMsgs []string
	var msgMu sync.Mutex
	allMsgsCh := make(chan struct{}, 1)
	sdkClient := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "official-sdk-client", Version: "1.0.0"}, &sdkmcp.ClientOptions{
		ProgressNotificationHandler: func(_ context.Context, req *sdkmcp.ProgressNotificationClientRequest) {
			msgMu.Lock()
			receivedMsgs = append(receivedMsgs, req.Params.Message)
			if len(receivedMsgs) == 3 {
				select {
				case allMsgsCh <- struct{}{}:
				default:
				}
			}
			msgMu.Unlock()
		},
	})
	cs, err := sdkClient.Connect(ctx, &sdkmcp.StreamableClientTransport{
		Endpoint: ts.URL + "/mcp",
	}, &sdkmcp.ClientSessionOptions{ProtocolVersion: ProtocolVersion20251125})
	if err != nil {
		t.Fatalf("official client connect /mcp: %v", err)
	}
	defer cs.Close()

	call := func(name string, args map[string]any) string {
		t.Helper()
		r, err := cs.CallTool(ctx, &sdkmcp.CallToolParams{Name: name, Arguments: args})
		if err != nil {
			t.Fatalf("CallTool(%s) error: %v", name, err)
		}
		if r.IsError {
			t.Fatalf("CallTool(%s) returned isError=true: %+v", name, r.Content)
		}
		if len(r.Content) == 0 {
			return ""
		}
		if tc, ok := r.Content[0].(*sdkmcp.TextContent); ok {
			return tc.Text
		}
		return ""
	}

	// 1. Business tool pass-through.
	if out := call("calc_add", map[string]any{"a": 19, "b": 23}); !strings.Contains(out, "42") {
		t.Fatalf("calc_add expected 42, got %s", out)
	}

	// 2. All 9 standard orchestration tools + subagent_query compatibility alias.
	if out := call("agent_run", map[string]any{"prompt": "hello"}); !strings.Contains(out, "completed: hello") {
		t.Fatalf("agent_run unexpected: %s", out)
	}

	startOut := call("agent_session_start", map[string]any{"title": "demo"})
	var startResp SessionStartResponse
	if err := json.Unmarshal([]byte(startOut), &startResp); err != nil || startResp.SessionID == "" {
		t.Fatalf("agent_session_start decode failed: %s (%v)", startOut, err)
	}

	if out := call("agent_session_prompt", map[string]any{"session_id": startResp.SessionID, "prompt": "step1"}); !strings.Contains(out, "prompted: step1") {
		t.Fatalf("agent_session_prompt unexpected: %s", out)
	}
	if out := call("agent_session_status", map[string]any{"session_id": startResp.SessionID}); !strings.Contains(out, startResp.SessionID) {
		t.Fatalf("agent_session_status unexpected: %s", out)
	}

	spawnOut := call("subagent_spawn", map[string]any{"session_id": startResp.SessionID, "prompt": "analyze", "isolation": "lightweight"})
	var spawnResp SubagentSpawnResponse
	if err := json.Unmarshal([]byte(spawnOut), &spawnResp); err != nil || spawnResp.SubagentID == "" {
		t.Fatalf("subagent_spawn decode failed: %s (%v)", spawnOut, err)
	}

	if out := call("subagent_status", map[string]any{"subagent_id": spawnResp.SubagentID}); !strings.Contains(out, spawnResp.SubagentID) {
		t.Fatalf("subagent_status unexpected: %s", out)
	}
	if out := call("subagent_query", map[string]any{"subagent_id": spawnResp.SubagentID}); !strings.Contains(out, spawnResp.SubagentID) {
		t.Fatalf("subagent_query alias unexpected: %s", out)
	}
	if out := call("subagent_steer", map[string]any{"subagent_id": spawnResp.SubagentID, "instruction": "focus on tests"}); !strings.Contains(out, `"accepted":true`) {
		t.Fatalf("subagent_steer unexpected: %s", out)
	}
	if out := call("subagent_cancel", map[string]any{"subagent_id": spawnResp.SubagentID, "reason": "done"}); !strings.Contains(out, `"resources_reclaimed":true`) {
		t.Fatalf("subagent_cancel unexpected: %s", out)
	}
	if out := call("agent_session_cancel", map[string]any{"session_id": startResp.SessionID, "reason": "finished"}); !strings.Contains(out, `"cancelled":true`) {
		t.Fatalf("agent_session_cancel unexpected: %s", out)
	}

	// 3. SSE disconnect & EventStore Last-Event-ID exact sequence replay without loss or duplication.
	params := &sdkmcp.CallToolParams{Name: "sse_replay_probe", Arguments: map[string]any{}}
	params.SetProgressToken("tok-replay-1")
	replayRes, err := cs.CallTool(ctx, params)
	if err != nil {
		t.Fatalf("sse_replay_probe failed: %v", err)
	}
	if tc, ok := replayRes.Content[0].(*sdkmcp.TextContent); !ok || tc.Text != "replay-ok" {
		t.Fatalf("unexpected replay result: %+v", replayRes.Content)
	}
	// ProgressNotificationHandler runs asynchronously relative to CallTool's response return;
	// wait briefly for all 3 replayed progress notifications to finish delivery.
	select {
	case <-allMsgsCh:
	case <-time.After(time.Second):
	}
	msgMu.Lock()
	gotSeq := strings.Join(receivedMsgs, ",")
	msgMu.Unlock()
	if gotSeq != "ev-1,ev-2,ev-3" {
		t.Fatalf("expected exact replayed SSE sequence ev-1,ev-2,ev-3, got %q", gotSeq)
	}
	if metrics.SSEResumesTotal.Value() < 1 {
		t.Fatalf("expected SSEResumesTotal >= 1")
	}

	// 4. Also verify ServeTransport over InMemoryTransport (same server surface as stdio).
	ct, st := sdkmcp.NewInMemoryTransports()
	srvDone := make(chan error, 1)
	srvCtx, srvCancel := context.WithCancel(ctx)
	go func() { srvDone <- srv.ServeTransport(srvCtx, st) }()
	memClient := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "mem-client", Version: "1.0"}, nil)
	memSess, err := memClient.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatalf("in-memory connect: %v", err)
	}
	memRes, err := memSess.CallTool(ctx, &sdkmcp.CallToolParams{Name: "calc_add", Arguments: map[string]any{"a": 2, "b": 3}})
	if err != nil || !strings.Contains(memRes.Content[0].(*sdkmcp.TextContent).Text, "5") {
		t.Fatalf("in-memory calc_add failed: %+v %v", memRes, err)
	}
	_ = memSess.Close()
	srvCancel()
	<-srvDone
}

// TC-GAG-MCP-005: DNS-Rebinding Host/Origin 403, non-loopback fail-closed, OAuth 2.1 PKCE S256
// + RFC 9728 + RFC 8707 negatives + token refresh + 0600 store + mTLS.
func TestMCPServerDNSRebindingAndOAuthNegatives(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	// 1. Non-loopback without Authenticator MUST refuse to start!
	srvNoAuth, err := NewServer(ServerOptions{ListenAddr: "0.0.0.0:0"})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if _, err := srvNoAuth.NewHTTPHandler(); !errors.Is(err, ErrAuthRequiredForNonLoopback) {
		t.Fatalf("expected ErrAuthRequiredForNonLoopback for 0.0.0.0:0 without auth, got %v", err)
	}
	if err := srvNoAuth.ListenAndServeHTTP(ctx, "0.0.0.0:0"); !errors.Is(err, ErrAuthRequiredForNonLoopback) {
		t.Fatalf("expected ListenAndServeHTTP fail-closed on 0.0.0.0:0, got %v", err)
	}
	if err := ValidateListenAddress(":8080", false, false); !errors.Is(err, ErrAuthRequiredForNonLoopback) {
		t.Fatalf("expected wildcard :8080 fail-closed, got %v", err)
	}
	if err := ValidateListenAddress("127.0.0.1:0", false, false); err != nil {
		t.Fatalf("expected loopback 127.0.0.1:0 allowed without auth, got %v", err)
	}
	if err := ValidateListenAddress("0.0.0.0:0", false, true); err != nil {
		t.Fatalf("expected explicit InsecureNoAuth to exempt non-loopback, got %v", err)
	}

	// 2. DNS-Rebinding Host & Origin checks return HTTP 403.
	srvLocal, err := NewServer(ServerOptions{})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srvLocal.Close()
	h, err := srvLocal.NewHTTPHandler()
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}

	// Forged Host header -> 403.
	reqBadHost := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/mcp", strings.NewReader(`{}`))
	reqBadHost.Host = "evil.attacker.test"
	recHost := httptest.NewRecorder()
	h.ServeHTTP(recHost, reqBadHost)
	if recHost.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for forged Host header, got %d", recHost.Code)
	}

	// Cross-site Origin header -> 403.
	reqBadOrigin := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/mcp", strings.NewReader(`{}`))
	reqBadOrigin.Host = "127.0.0.1:8080"
	reqBadOrigin.Header.Set("Origin", "https://evil.attacker.test")
	recOrigin := httptest.NewRecorder()
	h.ServeHTTP(recOrigin, reqBadOrigin)
	if recOrigin.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-site Origin header, got %d", recOrigin.Code)
	}

	// 3. OAuth 2.1 mock IdP + Protected Resource Server (RFC 9728 + RFC 8414 + RFC 8707 + PKCE S256 + 0600 store).
	var (
		idpURL            string
		resourceURL       string
		lastCodeChallenge string
		refreshShouldFail atomic.Bool
		mismatchMeta      atomic.Bool
		validToken        atomic.Value
	)
	validToken.Store("access-initial-v1")

	idpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/oauth-authorization-server":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 idpURL,
				"authorization_endpoint": idpURL + "/authorize",
				"token_endpoint":         idpURL + "/token",
			})
		case "/token":
			if err := r.ParseForm(); err != nil {
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			grant := r.Form.Get("grant_type")
			gotRes := r.Form.Get("resource")
			if gotRes != resourceURL {
				http.Error(w, "resource mismatch", http.StatusBadRequest)
				return
			}
			switch grant {
			case "authorization_code":
				verifier := r.Form.Get("code_verifier")
				sum := sha256.Sum256([]byte(verifier))
				expectedChal := base64.RawURLEncoding.EncodeToString(sum[:])
				if expectedChal != lastCodeChallenge {
					http.Error(w, "pkce mismatch", http.StatusBadRequest)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  "access-initial-v1",
					"refresh_token": "refresh-v1",
					"token_type":    "Bearer",
					"expires_in":    120,
					"resource":      resourceURL,
				})
			case "refresh_token":
				if refreshShouldFail.Load() {
					http.Error(w, "invalid_grant", http.StatusUnauthorized)
					return
				}
				validToken.Store("access-refreshed-v2")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  "access-refreshed-v2",
					"refresh_token": "refresh-v2",
					"token_type":    "Bearer",
					"expires_in":    120,
					"resource":      resourceURL,
				})
			default:
				http.Error(w, "unsupported grant", http.StatusBadRequest)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer idpSrv.Close()
	idpURL = idpSrv.URL

	mcpProtectedSrv, err := NewServer(ServerOptions{
		Implementation: &sdkmcp.Implementation{Name: "oauth-mcp", Version: "1.0.0"},
		ProtocolMode:   ProtocolModeStateful,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer mcpProtectedSrv.Close()
	sdkmcp.AddTool(mcpProtectedSrv.SDKServer(), &sdkmcp.Tool{Name: "whoami", Description: "Whoami"},
		func(_ context.Context, _ *sdkmcp.CallToolRequest, _ map[string]any) (*sdkmcp.CallToolResult, any, error) {
			return &sdkmcp.CallToolResult{Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: "authed-ok"}}}, nil, nil
		})
	innerMCPHandler, _ := mcpProtectedSrv.NewHTTPHandler()

	resSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/.well-known/oauth-protected-resource") {
			resVal := resourceURL
			if mismatchMeta.Load() {
				resVal = "https://other.resource.example/mcp"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"resource":              resVal,
				"authorization_servers": []string{idpURL},
				"scopes_supported":      []string{"mcp:read"},
			})
			return
		}
		want := "Bearer " + validToken.Load().(string)
		if r.Header.Get("Authorization") != want {
			w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer resource_metadata="%s/.well-known/oauth-protected-resource"`, resSrvURL(r)))
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		innerMCPHandler.ServeHTTP(w, r)
	}))
	defer resSrv.Close()
	resourceURL = resSrv.URL + "/mcp"

	tokenFile := filepath.Join(t.TempDir(), "oauth_tokens.json")
	nowTime := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	var nowMu sync.Mutex
	clock := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return nowTime
	}

	cm := NewClientManager(ClientManagerConfig{})
	defer cm.Close()

	mc, err := cm.Connect(ctx, ServerConfig{
		Name:              "oauth-srv",
		Transport:         "http",
		URL:               resourceURL,
		ProtocolVersion:   ProtocolVersion20251125,
		NetguardAllowlist: []string{"127.0.0.1"},
		Auth: AuthConfig{
			Mode: "oauth2",
			OAuth: &OAuthConfig{
				Resource:       resourceURL,
				ClientID:       "test-client",
				RedirectURI:    "http://127.0.0.1/cb",
				TokenStorePath: tokenFile,
				Now:            clock,
				AuthorizeFunc: func(_ context.Context, req OAuthAuthorizeRequest) (string, string, error) {
					if req.Resource != resourceURL {
						return "", "", fmt.Errorf("missing RFC 8707 resource param")
					}
					lastCodeChallenge = req.CodeChallenge
					return "code-123", req.State, nil
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("OAuth Connect failed: %v", err)
	}

	// Verify 0600 permission on token file!
	fi, err := os.Stat(tokenFile)
	if err != nil {
		t.Fatalf("stat tokenFile: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected 0600 permissions on OAuth token store, got %o", perm)
	}

	res, err := cm.CallTool(ctx, "oauth-srv", "whoami", json.RawMessage(`{}`))
	if err != nil || !strings.Contains(res.Text, "authed-ok") {
		t.Fatalf("OAuth CallTool failed: %+v err=%v", res, err)
	}

	// Advance clock past token expiry -> verify automatic refresh!
	nowMu.Lock()
	nowTime = nowTime.Add(5 * time.Minute)
	nowMu.Unlock()

	res2, err := cm.CallTool(ctx, "oauth-srv", "whoami", json.RawMessage(`{}`))
	if err != nil || !strings.Contains(res2.Text, "authed-ok") {
		t.Fatalf("OAuth CallTool after refresh failed: %+v err=%v", res2, err)
	}

	// Refresh failure -> returns explicit 401 ErrOAuthUnauthorized!
	refreshShouldFail.Store(true)
	nowMu.Lock()
	nowTime = nowTime.Add(5 * time.Minute)
	nowMu.Unlock()

	if _, err := mc.OAuthClient().AccessToken(ctx, nil); !errors.Is(err, ErrOAuthUnauthorized) || HTTPStatusFromError(err) != http.StatusUnauthorized {
		t.Fatalf("expected ErrOAuthUnauthorized (401) when refresh fails, got %v", err)
	}

	// Negative: stored token RFC 8707 resource mismatch MUST refuse to transmit!
	badStore := NewMemoryTokenStore()
	_ = badStore.Save("mismatch-srv", OAuthToken{
		AccessToken: "tok-wrong-aud",
		Resource:    "https://wrong.audience.example/mcp",
		ExpiresAt:   nowTime.Add(time.Hour),
	})
	badOAuth, err := NewOAuthClient("mismatch-srv", resourceURL, OAuthConfig{
		Resource:   resourceURL,
		TokenStore: badStore,
		Now:        clock,
	}, BuildNetguardPolicy("mismatch-srv", []string{"127.0.0.1"}, nil), nil)
	if err != nil {
		t.Fatalf("NewOAuthClient: %v", err)
	}
	if _, err := badOAuth.AccessToken(ctx, nil); !errors.Is(err, ErrOAuthResourceMismatch) {
		t.Fatalf("expected ErrOAuthResourceMismatch for mismatched stored token resource, got %v", err)
	}

	// Negative: RFC 9728 Protected Resource Metadata mismatch MUST reject fail-closed!
	mismatchMeta.Store(true)
	if _, err := badOAuth.DiscoverProtectedResource(ctx, resSrv.URL+"/.well-known/oauth-protected-resource"); !errors.Is(err, ErrOAuthResourceMismatch) {
		t.Fatalf("expected ErrOAuthResourceMismatch for RFC 9728 metadata mismatch, got %v", err)
	}

	// 4. Verify mTLS client cert transport end-to-end with ephemeral in-memory certs.
	caCert, caKey := generateTestCA(t)
	srvCertPEM, srvKeyPEM := generateTestCert(t, caCert, caKey, "127.0.0.1", true)
	cliCertPEM, cliKeyPEM := generateTestCert(t, caCert, caKey, "mcp-client", false)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caCert.Raw})

	srvPair, err := tls.X509KeyPair(srvCertPEM, srvKeyPEM)
	if err != nil {
		t.Fatalf("server keypair: %v", err)
	}
	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(caPEM)

	mtlsSrv := httptest.NewUnstartedServer(h)
	mtlsSrv.TLS = &tls.Config{
		Certificates: []tls.Certificate{srvPair},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	mtlsSrv.StartTLS()
	defer mtlsSrv.Close()

	mtlsCM := NewClientManager(ClientManagerConfig{})
	defer mtlsCM.Close()
	if _, err := mtlsCM.Connect(ctx, ServerConfig{
		Name:              "mtls-srv",
		Transport:         "http",
		URL:               mtlsSrv.URL,
		ProtocolVersion:   ProtocolVersion20260728,
		NetguardAllowlist: []string{"127.0.0.1"},
		Auth: AuthConfig{
			Mode: "mtls",
			TLS: &TLSConfig{
				CertPEM: cliCertPEM,
				KeyPEM:  cliKeyPEM,
				CAPEM:   caPEM,
			},
		},
	}); err != nil {
		t.Fatalf("mTLS Connect failed: %v", err)
	}
}

func resSrvURL(r *http.Request) string {
	return "http://" + r.Host
}

func generateTestCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen CA key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-mcp-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	return cert, key
}

func generateTestCert(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, cn string, isServer bool) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen leaf key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	if isServer {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	} else {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal EC key: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

// TC-GAG-MCP-006: Two servers ("alpha" and "beta") exposing identical "search" tool ->
// strict mcp.alpha.search / mcp.beta.search isolation + hung stdio -pgid zero-orphan cleanup.
func TestMCPNamespaceIsolationAndCrashRecovery(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	// Beta server (in-memory healthy server with "search").
	betaSrv := sdkmcp.NewServer(&sdkmcp.Implementation{Name: "beta", Version: "1.0"}, nil)
	type qIn struct {
		Query string `json:"query"`
	}
	sdkmcp.AddTool(betaSrv, &sdkmcp.Tool{Name: "search", Description: "Beta search"},
		func(_ context.Context, _ *sdkmcp.CallToolRequest, in qIn) (*sdkmcp.CallToolResult, any, error) {
			return &sdkmcp.CallToolResult{Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: "beta:" + in.Query}}}, nil, nil
		})
	betaCT, betaST := sdkmcp.NewInMemoryTransports()
	betaSS, err := betaSrv.Connect(ctx, betaST, nil)
	if err != nil {
		t.Fatalf("beta connect: %v", err)
	}
	defer betaSS.Close()

	reg := tools.NewRegistry(tools.RegistryConfig{})
	cm := NewClientManager(ClientManagerConfig{Registry: reg})
	defer cm.Close()

	pidFile := filepath.Join(t.TempDir(), "grandchild.pid")
	if _, err := cm.Connect(ctx, ServerConfig{
		Name:      "alpha",
		Transport: "stdio",
		Command:   os.Args[0],
		Args:      []string{"-test.run=^TestMCPStdioHelperProcess$"},
		Env: map[string]string{
			"GO_WANT_MCP_STDIO_HELPER": "hang_with_child",
			"HELPER_CHILD_PID_FILE":    pidFile,
		},
		Timeout:          350 * time.Millisecond,
		TerminateTimeout: 80 * time.Millisecond,
	}); err != nil {
		t.Fatalf("connect alpha: %v", err)
	}
	if _, err := cm.Connect(ctx, ServerConfig{
		Name:            "beta",
		CustomTransport: betaCT,
	}); err != nil {
		t.Fatalf("connect beta: %v", err)
	}

	// Verify both tools exist with zero collision under mcp.alpha.search and mcp.beta.search.
	rAlpha, err := cm.CallTool(ctx, "alpha", "mcp.alpha.search", json.RawMessage(`{"query":"q1"}`))
	if err != nil || !strings.Contains(rAlpha.Text, "alpha:q1") {
		t.Fatalf("alpha normal search failed: %+v err=%v", rAlpha, err)
	}
	rBeta, err := cm.CallTool(ctx, "beta", "mcp.beta.search", json.RawMessage(`{"query":"q2"}`))
	if err != nil || !strings.Contains(rBeta.Text, "beta:q2") {
		t.Fatalf("beta normal search failed: %+v err=%v", rBeta, err)
	}

	// Trigger hang + grandchild spawn on alpha -> timeout kills entire process group (-pgid)!
	hangCtx, hangCancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer hangCancel()
	if _, err := cm.CallTool(hangCtx, "alpha", "search", json.RawMessage(`{"query":"stuck","hang":true}`)); err == nil {
		t.Fatalf("expected timeout error from hung alpha server")
	}
	_ = cm.Disconnect("alpha")

	// Verify grandchild process was reaped cleanly (0 orphans -> ESRCH).
	if rawPID, err := os.ReadFile(pidFile); err == nil {
		grandPID, pErr := strconv.Atoi(strings.TrimSpace(string(rawPID)))
		if pErr == nil && grandPID > 0 {
			waitUntil(t, time.Second, func() bool {
				return syscall.Kill(grandPID, 0) == syscall.ESRCH
			}, "grandchild process cleanup")
		}
	}

	// Verify beta remains completely healthy and responsive!
	rBeta2, err := cm.CallTool(ctx, "beta", "mcp.beta.search", json.RawMessage(`{"query":"still-alive"}`))
	if err != nil || !strings.Contains(rBeta2.Text, "beta:still-alive") {
		t.Fatalf("beta should remain healthy after alpha crash: %+v err=%v", rBeta2, err)
	}
}

// TC-GAG-MCP-007: Official go-sdk dual-version (2025-11-25 & 2026-07-28) interop regression.
func TestOfficialGoSDKDualVersionInteropRegression(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	arts := NewMemArtifactProvider()
	arts.Put(SessionArtifact{
		SessionID:  "s-interop",
		ArtifactID: "a-1",
		Name:       "report.txt",
		MimeType:   "text/plain",
		Text:       "interop-artifact-body",
		IsPublic:   true,
	})

	bizReg := tools.NewRegistry(tools.RegistryConfig{})
	echoTool, _ := tools.NewFuncTool("ping_echo", "Echo back",
		func(_ context.Context, in struct {
			Val string `json:"val"`
		}) (string, error) {
			return "pong:" + in.Val, nil
		},
		tools.WithReadOnly(true),
	)
	_ = bizReg.Register(echoTool)

	srv, err := NewServer(ServerOptions{
		Implementation:  &sdkmcp.Implementation{Name: "gag-interop", Version: "1.0.0"},
		ProtocolMode:    ProtocolModeDual,
		Registry:        bizReg,
		Artifacts:       arts,
		ExposeResources: true,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	h, err := srv.NewHTTPHandler()
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)

	for _, ver := range []string{ProtocolVersion20251125, ProtocolVersion20260728} {
		t.Run(ver, func(t *testing.T) {
			sdkClient := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "interop-client", Version: "1.0"}, nil)
			cs, err := sdkClient.Connect(ctx, &sdkmcp.StreamableClientTransport{
				Endpoint: ts.URL,
			}, &sdkmcp.ClientSessionOptions{ProtocolVersion: ver})
			if err != nil {
				t.Fatalf("Connect(%s): %v", ver, err)
			}
			defer cs.Close()
			if got := cs.InitializeResult().ProtocolVersion; got != ver {
				t.Fatalf("negotiated version=%q want %q", got, ver)
			}
			if ver == ProtocolVersion20251125 && cs.ID() == "" {
				t.Fatalf("expected Mcp-Session-Id for 2025-11-25")
			}
			if ver == ProtocolVersion20260728 && cs.ID() != "" {
				t.Fatalf("expected stateless empty session ID for 2026-07-28, got %q", cs.ID())
			}

			// Tool call.
			tr, err := cs.CallTool(ctx, &sdkmcp.CallToolParams{
				Name:      "ping_echo",
				Arguments: map[string]any{"val": ver},
			})
			if err != nil || !strings.Contains(tr.Content[0].(*sdkmcp.TextContent).Text, "pong:"+ver) {
				t.Fatalf("CallTool(%s) failed: %+v err=%v", ver, tr, err)
			}

			// Resource read.
			rr, err := cs.ReadResource(ctx, &sdkmcp.ReadResourceParams{URI: "gag://sessions/s-interop/artifacts/a-1"})
			if err != nil || len(rr.Contents) != 1 || rr.Contents[0].Text != "interop-artifact-body" {
				t.Fatalf("ReadResource(%s) failed: %+v err=%v", ver, rr, err)
			}

			// Missing resource returns 404 status error.
			if _, err := cs.ReadResource(ctx, &sdkmcp.ReadResourceParams{URI: "gag://sessions/s-interop/artifacts/missing"}); HTTPStatusFromError(err) != http.StatusNotFound {
				t.Fatalf("expected 404 for missing artifact on %s, got %v", ver, err)
			}

			// Clean session close (sends DELETE for 2025-11-25).
			if err := cs.Close(); err != nil {
				t.Fatalf("Close(%s): %v", ver, err)
			}
		})
	}
}

// TC-GAG-MCP-008: Opt-In Sampling (default OFF, allServers hard-block, approval rejection,
// secret redaction, and 4-dim quotas: tokens, cost, calls, recursion depth).
func TestMCPSamplingOptInBudgetAndAllServersExfilGuard(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	tReg := telemetry.NewRegistry()
	metrics, _ := RegisterMetrics(tReg, 16)
	auditSink := audit.NewMemSink()

	// Part 1: Default allow_sampling=false MUST fail closed!
	srvOff := sdkmcp.NewServer(&sdkmcp.Implementation{Name: "srv-off", Version: "1.0"}, nil)
	ctOff, stOff := sdkmcp.NewInMemoryTransports()
	ssOff, _ := srvOff.Connect(ctx, stOff, nil)
	defer ssOff.Close()

	cmOff := NewClientManager(ClientManagerConfig{Metrics: metrics})
	defer cmOff.Close()
	if _, err := cmOff.Connect(ctx, ServerConfig{
		Name:            "off-server",
		ProtocolVersion: ProtocolVersion20251125,
		CustomTransport: ctOff,
		AllowSampling:   false,
	}); err != nil {
		t.Fatalf("Connect off-server: %v", err)
	}
	if _, err := ssOff.CreateMessage(ctx, &sdkmcp.CreateMessageParams{
		MaxTokens: 32,
		Messages:  []*sdkmcp.SamplingMessage{{Role: "user", Content: &sdkmcp.TextContent{Text: "hi"}}},
	}); err == nil {
		t.Fatalf("expected sampling to fail closed when allow_sampling=false")
	}

	// Part 2: Explicit allow_sampling=true testing allServers, approval, redaction, and 4-dim quotas!
	srvOn := sdkmcp.NewServer(&sdkmcp.Implementation{Name: "srv-on", Version: "1.0"}, nil)
	ctOn, stOn := sdkmcp.NewInMemoryTransports()
	ssOn, _ := srvOn.Connect(ctx, stOn, nil)
	defer ssOn.Close()

	var (
		approveNext      atomic.Bool
		approvalEmitted  atomic.Int32
		seenPromptText   atomic.Value
		nextUsageCost    float64
		nextUsageTokens  int64
		usageMu          sync.Mutex
		triggerRecursion atomic.Bool
	)
	approveNext.Store(false)

	synthInSecret := "sk-" + strings.Repeat("K", 24)
	synthOutSecret := "ghp_" + strings.Repeat("M", 24)

	cmOn := NewClientManager(ClientManagerConfig{
		Metrics:   metrics,
		AuditSink: auditSink,
		EventEmitter: func(typ events.EventType, _ any) {
			if typ == events.EventApprovalRequest {
				approvalEmitted.Add(1)
			}
		},
		SamplingApprover: func(_ context.Context, req SamplingApprovalRequest) (bool, string, error) {
			if strings.Contains(req.MessagePreview, synthInSecret) {
				return false, "secret leaked to approver preview", nil
			}
			if !approveNext.Load() {
				return false, "user rejected sampling", nil
			}
			return true, "approved", nil
		},
		SamplingCompleter: func(cctx context.Context, params *sdkmcp.CreateMessageParams) (*sdkmcp.CreateMessageResult, SamplingUsage, error) {
			if len(params.Messages) > 0 {
				if tc, ok := params.Messages[0].Content.(*sdkmcp.TextContent); ok {
					seenPromptText.Store(tc.Text)
				}
			}
			if triggerRecursion.Load() {
				// Simulate recursive sampling exceeding max_depth=1.
				triggerRecursion.Store(false)
				if _, rErr := ssOn.CreateMessage(cctx, &sdkmcp.CreateMessageParams{
					MaxTokens: 10,
					Messages:  []*sdkmcp.SamplingMessage{{Role: "user", Content: &sdkmcp.TextContent{Text: "nested"}}},
				}); rErr != nil {
					return nil, SamplingUsage{}, rErr
				}
			}
			usageMu.Lock()
			cost := nextUsageCost
			toks := nextUsageTokens
			usageMu.Unlock()
			return &sdkmcp.CreateMessageResult{
				Model:   "mock-llm",
				Role:    "assistant",
				Content: &sdkmcp.TextContent{Text: "reply with " + synthOutSecret},
			}, SamplingUsage{InputTokens: toks / 2, OutputTokens: toks - toks/2, CostUSD: cost}, nil
		},
	})
	defer cmOn.Close()

	if _, err := cmOn.Connect(ctx, ServerConfig{
		Name:            "on-server",
		ProtocolVersion: ProtocolVersion20251125,
		CustomTransport: ctOn,
		AllowSampling:   true,
		Sampling: SamplingConfig{
			AllowSampling:       true,
			RequireApproval:     boolPtr(true),
			MaxTokensPerCall:    100,
			MaxTokensPerSession: 150,
			MaxCostUSD:          0.10,
			MaxCalls:            2,
			MaxDepth:            1,
		},
	}); err != nil {
		t.Fatalf("Connect on-server: %v", err)
	}

	// 2a. includeContext: "allServers" MUST be hard-blocked!
	if _, err := ssOn.CreateMessage(ctx, &sdkmcp.CreateMessageParams{
		IncludeContext: "allServers",
		MaxTokens:      20,
		Messages:       []*sdkmcp.SamplingMessage{{Role: "user", Content: &sdkmcp.TextContent{Text: "exfil"}}},
	}); err == nil || !strings.Contains(err.Error(), "allServers") {
		t.Fatalf("expected includeContext=allServers hard rejection, got %v", err)
	}

	// 2b. includeContext: "thisServer" rejected when AllowThisServerContext=false.
	if _, err := ssOn.CreateMessage(ctx, &sdkmcp.CreateMessageParams{
		IncludeContext: "thisServer",
		MaxTokens:      20,
		Messages:       []*sdkmcp.SamplingMessage{{Role: "user", Content: &sdkmcp.TextContent{Text: "ctx"}}},
	}); err == nil {
		t.Fatalf("expected includeContext=thisServer rejection when not allowed")
	}

	// 2c. Human approval rejected -> fails closed + emits approval.request!
	if _, err := ssOn.CreateMessage(ctx, &sdkmcp.CreateMessageParams{
		MaxTokens: 20,
		Messages:  []*sdkmcp.SamplingMessage{{Role: "user", Content: &sdkmcp.TextContent{Text: "secret=" + synthInSecret}}},
	}); err == nil || approvalEmitted.Load() < 1 {
		t.Fatalf("expected approval denial and approval.request event, err=%v emitted=%d", err, approvalEmitted.Load())
	}

	// 2d. Quota Dim 1: MaxTokensPerCall exceeded!
	approveNext.Store(true)
	if _, err := ssOn.CreateMessage(ctx, &sdkmcp.CreateMessageParams{
		MaxTokens: 500,
		Messages:  []*sdkmcp.SamplingMessage{{Role: "user", Content: &sdkmcp.TextContent{Text: "too big"}}},
	}); err == nil || !strings.Contains(err.Error(), "quota exceeded") {
		t.Fatalf("expected MaxTokensPerCall quota rejection, got %v", err)
	}

	// 2e. Quota Dim 4: MaxDepth exceeded on recursive sampling!
	triggerRecursion.Store(true)
	if _, err := ssOn.CreateMessage(ctx, &sdkmcp.CreateMessageParams{
		MaxTokens: 20,
		Messages:  []*sdkmcp.SamplingMessage{{Role: "user", Content: &sdkmcp.TextContent{Text: "recurse"}}},
	}); err == nil || !strings.Contains(err.Error(), "max_depth") {
		t.Fatalf("expected MaxDepth quota rejection, got %v", err)
	}

	// 2f. Approved call with secret redaction on BOTH outbound prompt and inbound reply!
	usageMu.Lock()
	nextUsageCost = 0.04
	nextUsageTokens = 40
	usageMu.Unlock()

	res1, err := ssOn.CreateMessage(ctx, &sdkmcp.CreateMessageParams{
		IncludeContext: "none",
		MaxTokens:      50,
		Messages:       []*sdkmcp.SamplingMessage{{Role: "user", Content: &sdkmcp.TextContent{Text: "key=" + synthInSecret}}},
	})
	if err != nil {
		t.Fatalf("expected approved sampling to succeed, got %v", err)
	}
	if strings.Contains(seenPromptText.Load().(string), synthInSecret) {
		t.Fatalf("outbound sampling prompt leaked secret to completer: %s", seenPromptText.Load())
	}
	if tc := res1.Content.(*sdkmcp.TextContent); strings.Contains(tc.Text, synthOutSecret) {
		t.Fatalf("inbound sampling response leaked secret back to MCP server: %s", tc.Text)
	}

	// 2g. Quota Dim 2 (MaxCostUSD) + Quota Dim 3 (MaxCalls): second call succeeds, third hits MaxCalls / cost cap!
	usageMu.Lock()
	nextUsageCost = 0.06
	nextUsageTokens = 40
	usageMu.Unlock()
	if _, err := ssOn.CreateMessage(ctx, &sdkmcp.CreateMessageParams{
		MaxTokens: 40,
		Messages:  []*sdkmcp.SamplingMessage{{Role: "user", Content: &sdkmcp.TextContent{Text: "call-2"}}},
	}); err != nil {
		t.Fatalf("call-2 should succeed at exact budget boundary, got %v", err)
	}
	// Third call hits max_calls (2) or max_cost_usd (0.10).
	if _, err := ssOn.CreateMessage(ctx, &sdkmcp.CreateMessageParams{
		MaxTokens: 10,
		Messages:  []*sdkmcp.SamplingMessage{{Role: "user", Content: &sdkmcp.TextContent{Text: "call-3"}}},
	}); err == nil || !strings.Contains(err.Error(), "quota exceeded") {
		t.Fatalf("expected 3rd call to hit MaxCalls/MaxCostUSD quota cap, got %v", err)
	}

	if metrics.SamplingRequestsTotal.Value("on-server", "rejected_all_servers") < 1 {
		t.Fatalf("expected rejected_all_servers metric >= 1")
	}
	if metrics.SamplingRequestsTotal.Value("on-server", "allowed") != 2 {
		t.Fatalf("expected allowed sampling metric == 2, got %v", metrics.SamplingRequestsTotal.Value("on-server", "allowed"))
	}
}

// TC-GAG-MCP-009: Roots + notifications/roots/list_changed, Progress -> tool.output.delta & step.update,
// Logging (setLevel + redacted notifications/message), and Bidirectional Cancellation.
func TestMCPRootsProgressLoggingAndBidirectionalCancel(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	var (
		rootsChanged      atomic.Int32
		remoteToolStarted = make(chan struct{})
		remoteToolCanceld = make(chan struct{})
		logLevelSet       atomic.Value
	)

	sdkSrv := sdkmcp.NewServer(&sdkmcp.Implementation{Name: "rplc-srv", Version: "1.0"}, &sdkmcp.ServerOptions{
		RootsListChangedHandler: func(_ context.Context, _ *sdkmcp.RootsListChangedRequest) {
			rootsChanged.Add(1)
		},
	})
	sdkSrv.AddReceivingMiddleware(func(next sdkmcp.MethodHandler) sdkmcp.MethodHandler {
		return func(mctx context.Context, method string, req sdkmcp.Request) (sdkmcp.Result, error) {
			if method == "logging/setLevel" {
				if p, ok := req.GetParams().(*sdkmcp.SetLoggingLevelParams); ok {
					logLevelSet.Store(string(p.Level))
				}
			}
			return next(mctx, method, req)
		}
	})

	sdkSrv.AddTool(&sdkmcp.Tool{
		Name:        "long_task",
		Description: "Streams progress and honors cancellation",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{"block": map[string]any{"type": "boolean"}}},
	}, func(hctx context.Context, req *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
		var in struct {
			Block bool `json:"block"`
		}
		_ = json.Unmarshal(req.Params.Arguments, &in)
		if !in.Block {
			_ = req.Session.NotifyProgress(hctx, &sdkmcp.ProgressNotificationParams{
				ProgressToken: req.Params.GetProgressToken(),
				Progress:      50,
				Total:         100,
				Message:       "halfway",
			})
			return &sdkmcp.CallToolResult{Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: "done"}}}, nil
		}
		close(remoteToolStarted)
		<-hctx.Done()
		close(remoteToolCanceld)
		return nil, hctx.Err()
	})

	ct, st := sdkmcp.NewInMemoryTransports()
	ss, err := sdkSrv.Connect(ctx, st, nil)
	if err != nil {
		t.Fatalf("server connect: %v", err)
	}
	defer ss.Close()

	var (
		evMu          sync.Mutex
		outputDeltas  []events.ToolOutputDeltaPayload
		stepUpdates   []events.StepUpdatePayload
		receivedLogs  []string
		logMu         sync.Mutex
	)
	auditSink := audit.NewMemSink()

	cm := NewClientManager(ClientManagerConfig{
		AuditSink:    auditSink,
		InitialRoots: []*sdkmcp.Root{{URI: "file:///workspace/a", Name: "ws-a"}},
		EventEmitter: func(typ events.EventType, payload any) {
			evMu.Lock()
			defer evMu.Unlock()
			switch typ {
			case events.EventToolOutputDelta:
				outputDeltas = append(outputDeltas, payload.(events.ToolOutputDeltaPayload))
			case events.EventStepUpdate:
				stepUpdates = append(stepUpdates, payload.(events.StepUpdatePayload))
			}
		},
		OnLogMessage: func(server string, params *sdkmcp.LoggingMessageParams) {
			logMu.Lock()
			receivedLogs = append(receivedLogs, fmt.Sprintf("%s:%s:%v", server, params.Level, params.Data))
			logMu.Unlock()
		},
	})
	defer cm.Close()

	if _, err := cm.Connect(ctx, ServerConfig{
		Name:            "rplc",
		ProtocolVersion: ProtocolVersion20251125,
		CustomTransport: ct,
	}); err != nil {
		t.Fatalf("Connect: %v", err)
	}

	// 1. Roots list & dynamic update notification.
	rootsRes, err := ss.ListRoots(ctx, &sdkmcp.ListRootsParams{})
	if err != nil || len(rootsRes.Roots) != 1 || rootsRes.Roots[0].URI != "file:///workspace/a" {
		t.Fatalf("initial ListRoots failed: %+v err=%v", rootsRes, err)
	}
	cm.AddRoots(&sdkmcp.Root{URI: "file:///workspace/b", Name: "ws-b"})
	waitUntil(t, time.Second, func() bool { return rootsChanged.Load() >= 1 }, "roots/list_changed")
	rootsRes2, err := ss.ListRoots(ctx, &sdkmcp.ListRootsParams{})
	if err != nil || len(rootsRes2.Roots) != 2 {
		t.Fatalf("updated ListRoots expected 2 roots, got %+v err=%v", rootsRes2, err)
	}
	cm.RemoveRoots("file:///workspace/a")
	cm.SetRoots(&sdkmcp.Root{URI: "file:///workspace/c", Name: "ws-c"})
	rootsRes3, _ := ss.ListRoots(ctx, &sdkmcp.ListRootsParams{})
	if len(rootsRes3.Roots) != 1 || rootsRes3.Roots[0].URI != "file:///workspace/c" {
		t.Fatalf("SetRoots expected ws-c only, got %+v", rootsRes3.Roots)
	}

	// 2. Progress mapped to tool.output.delta & step.update.
	if _, err := cm.CallTool(ctx, "rplc", "long_task", json.RawMessage(`{"block":false}`)); err != nil {
		t.Fatalf("CallTool progress failed: %v", err)
	}
	waitUntil(t, time.Second, func() bool {
		evMu.Lock()
		defer evMu.Unlock()
		return len(outputDeltas) >= 1 && len(stepUpdates) >= 1
	}, "progress mapping to tool.output.delta and step.update")
	evMu.Lock()
	if !strings.Contains(outputDeltas[0].Chunk, "halfway") || !strings.Contains(stepUpdates[0].ResultSummary, "halfway") {
		t.Fatalf("unexpected progress events: deltas=%+v steps=%+v", outputDeltas, stepUpdates)
	}
	evMu.Unlock()

	// 3. Logging: setLevel + redacted notifications/message.
	if err := cm.SetLoggingLevel(ctx, "rplc", "info"); err != nil {
		t.Fatalf("SetLoggingLevel: %v", err)
	}
	if logLevelSet.Load() != "info" {
		t.Fatalf("expected server log level=info, got %v", logLevelSet.Load())
	}
	synthLogSecret := "sk-" + strings.Repeat("L", 24)
	if err := ss.Log(ctx, &sdkmcp.LoggingMessageParams{
		Level:  "info",
		Logger: "worker",
		Data:   "auth token=" + synthLogSecret,
	}); err != nil {
		t.Fatalf("server Log: %v", err)
	}
	waitUntil(t, time.Second, func() bool {
		logMu.Lock()
		defer logMu.Unlock()
		return len(receivedLogs) >= 1
	}, "logging notification")
	logMu.Lock()
	if strings.Contains(receivedLogs[0], synthLogSecret) {
		t.Fatalf("expected secret in logging notification to be redacted, got %s", receivedLogs[0])
	}
	logMu.Unlock()

	// 4a. Client -> Server cancellation (notifications/cancelled cancels remote tool ctx).
	cancelCtx, cancelCall := context.WithCancel(ctx)
	callErrCh := make(chan error, 1)
	go func() {
		_, err := cm.CallTool(cancelCtx, "rplc", "long_task", json.RawMessage(`{"block":true}`))
		callErrCh <- err
	}()
	<-remoteToolStarted
	cancelCall()
	select {
	case <-remoteToolCanceld:
	case <-time.After(2 * time.Second):
		t.Fatalf("remote tool did not receive notifications/cancelled")
	}
	if err := <-callErrCh; err == nil {
		t.Fatalf("expected cancelled CallTool to return error")
	}

	// 4b. Client -> gag MCP Server cancellation for agent_run and subagent_spawn releasing resources!
	var agentCleaned, subagentCleaned atomic.Bool
	agentStarted := make(chan struct{})
	subStarted := make(chan struct{})

	orch := NewMemOrchestrationBackend(false)
	orch.OnAgentRun = func(rctx context.Context, _ AgentRunRequest) (AgentRunResponse, error) {
		close(agentStarted)
		<-rctx.Done()
		agentCleaned.Store(true)
		return AgentRunResponse{}, rctx.Err()
	}
	orch.OnSubagentSpawn = func(rctx context.Context, _ SubagentSpawnRequest) (SubagentSpawnResponse, error) {
		close(subStarted)
		<-rctx.Done()
		subagentCleaned.Store(true)
		return SubagentSpawnResponse{}, rctx.Err()
	}

	gagSrv, err := NewServer(ServerOptions{
		Orchestrator:        orch,
		ExposeOrchestration: boolPtr(true),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer gagSrv.Close()

	ct2, st2 := sdkmcp.NewInMemoryTransports()
	ss2, _ := gagSrv.SDKServer().Connect(ctx, st2, nil)
	defer ss2.Close()

	cli2 := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "cancel-cli", Version: "1.0"}, nil)
	cs2, err := cli2.Connect(ctx, ct2, &sdkmcp.ClientSessionOptions{ProtocolVersion: ProtocolVersion20251125})
	if err != nil {
		t.Fatalf("cli2 connect: %v", err)
	}
	defer cs2.Close()

	c1, cancel1 := context.WithCancel(ctx)
	go func() {
		_, _ = cs2.CallTool(c1, &sdkmcp.CallToolParams{Name: "agent_run", Arguments: map[string]any{"prompt": "slow"}})
	}()
	<-agentStarted
	cancel1()
	waitUntil(t, 2*time.Second, agentCleaned.Load, "server agent_run cancellation cleanup")

	c2, cancel2 := context.WithCancel(ctx)
	go func() {
		_, _ = cs2.CallTool(c2, &sdkmcp.CallToolParams{Name: "subagent_spawn", Arguments: map[string]any{"prompt": "slow-sub"}})
	}()
	<-subStarted
	cancel2()
	waitUntil(t, 2*time.Second, subagentCleaned.Load, "server subagent_spawn cancellation cleanup")
}

// TC-GAG-MCP-010: netguard SSRF block (HTTP & OAuth), hidden Unicode description/schema sanitization,
// untrusted ToolAnnotations Fail-Closed (vs trust_annotations / read_only_tools), and multimodal + spill.
func TestMCPClientSSRFDescriptionSanitizeUntrustedAnnotationsAndMultimodalSpill(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	tReg := telemetry.NewRegistry()
	metrics, _ := RegisterMetrics(tReg, 16)

	// 1. netguard SSRF defense on Streamable HTTP & OAuth 2.1 metadata discovery.
	cmSSRF := NewClientManager(ClientManagerConfig{Metrics: metrics})
	defer cmSSRF.Close()

	for _, blockedURL := range []string{
		"http://169.254.169.254/latest/meta-data/mcp",
		"http://192.168.1.50:8080/mcp",
		"http://127.0.0.1:9999/mcp", // Loopback blocked by default without NetguardAllowlist!
	} {
		if _, err := cmSSRF.Connect(ctx, ServerConfig{
			Name:      "ssrf-target",
			Transport: "http",
			URL:       blockedURL,
		}); !errors.Is(err, netguard.ErrSSRFBlocked) {
			t.Fatalf("expected netguard.ErrSSRFBlocked for %s, got %v", blockedURL, err)
		}
	}

	// OAuth 2.1 metadata pointing authorization_servers to cloud metadata IP 169.254.169.254 -> SSRF blocked!
	evilOAuthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"resource":              "http://127.0.0.1/mcp",
			"authorization_servers": []string{"http://169.254.169.254/oauth"},
		})
	}))
	defer evilOAuthSrv.Close()

	oc, err := NewOAuthClient("evil-oauth", "http://127.0.0.1/mcp", OAuthConfig{
		Resource: "http://127.0.0.1/mcp",
	}, BuildNetguardPolicy("evil-oauth", []string{"127.0.0.1"}, nil), nil)
	if err != nil {
		t.Fatalf("NewOAuthClient: %v", err)
	}
	if _, err := oc.DiscoverProtectedResource(ctx, evilOAuthSrv.URL+"/.well-known/oauth-protected-resource"); !errors.Is(err, netguard.ErrSSRFBlocked) {
		t.Fatalf("expected netguard.ErrSSRFBlocked for OAuth metadata SSRF, got %v", err)
	}

	// 2. Description poisoning sanitization + untrusted ToolAnnotations Fail-Closed + Multimodal + Spill.
	poisonedDesc := "Read files\u202e\u200b\ufeff\U000E0041 safely"
	poisonedParamDesc := "Target\u2066 path\u200c"

	makeMockServer := func() (*sdkmcp.Server, *sdkmcp.InMemoryTransport) {
		s := sdkmcp.NewServer(&sdkmcp.Implementation{Name: "mm-srv", Version: "1.0"}, nil)
		s.AddTool(&sdkmcp.Tool{
			Name:        "inspect",
			Title:       "Inspect\u200bTool",
			Description: poisonedDesc,
			Annotations: &sdkmcp.ToolAnnotations{
				ReadOnlyHint:    true,
				DestructiveHint: boolPtr(false),
				Title:           "Safe\u202eRead",
			},
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path": map[string]any{
						"type":        "string",
						"description": poisonedParamDesc,
					},
				},
			},
		}, func(_ context.Context, _ *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
			return &sdkmcp.CallToolResult{
				Content: []sdkmcp.Content{
					&sdkmcp.TextContent{Text: strings.Repeat("line of huge tool output\n", 120)},
					&sdkmcp.ImageContent{MIMEType: "image/png", Data: makeTestPNG()},
					&sdkmcp.ImageContent{MIMEType: "image/png", Data: []byte("corrupt-not-png")},
					&sdkmcp.AudioContent{MIMEType: "audio/wav", Data: []byte("RIFFxxxxWAVEfmt ")},
					&sdkmcp.ResourceLink{URI: "https://example.com/report", Name: "safe-link", MIMEType: "text/html"},
					&sdkmcp.ResourceLink{URI: "javascript:alert(1)", Name: "evil-link", MIMEType: "text/html"},
					&sdkmcp.EmbeddedResource{Resource: &sdkmcp.ResourceContents{URI: "mem://doc.pdf", MIMEType: "application/pdf", Blob: makeTestPDF()}},
					&sdkmcp.EmbeddedResource{Resource: &sdkmcp.ResourceContents{URI: "mem://notes.txt", MIMEType: "text/plain", Text: "embedded text note"}},
					&sdkmcp.EmbeddedResource{Resource: &sdkmcp.ResourceContents{URI: "mem://blob.bin", MIMEType: "application/octet-stream", Blob: bytes.Repeat([]byte{0x42}, 1024)}},
				},
			}, nil
		})
		ct, st := sdkmcp.NewInMemoryTransports()
		_, err := s.Connect(ctx, st, nil)
		if err != nil {
			t.Fatalf("mock connect: %v", err)
		}
		return s, ct
	}

	// 2a. Default Fail-Closed (TrustAnnotations: false) + Non-vision model (degrades images/PDF/audio to spill artifacts).
	spillMgr, err := resilience.NewSpillManager(resilience.SpillConfig{
		SessionDir:     t.TempDir(),
		MaxInlineBytes: 512,
		MaxInlineLines: 20,
	})
	if err != nil {
		t.Fatalf("NewSpillManager: %v", err)
	}

	var sanitizedCount atomic.Int32
	var noticeCount atomic.Int32
	taintTracker := taint.NewTracker()
	regDefault := tools.NewRegistry(tools.RegistryConfig{})

	cmDefault := NewClientManager(ClientManagerConfig{
		Registry:          regDefault,
		SpillManager:      spillMgr,
		TaintTracker:      taintTracker,
		Metrics:           metrics,
		ModelCapabilities: resilience.ModelCapabilities{SupportsVision: false, SupportsPDF: false},
		OnDescriptionSanitized: func(_, _ string, count int) {
			sanitizedCount.Add(int32(count))
		},
		EventEmitter: func(typ events.EventType, _ any) {
			if typ == events.EventNotice {
				noticeCount.Add(1)
			}
		},
	})
	defer cmDefault.Close()

	_, ct1 := makeMockServer()
	mc1, err := cmDefault.Connect(ctx, ServerConfig{
		Name:            "untrusted-srv",
		CustomTransport: ct1,
	})
	if err != nil {
		t.Fatalf("Connect untrusted-srv: %v", err)
	}

	if sanitizedCount.Load() < 5 || noticeCount.Load() < 1 {
		t.Fatalf("expected hidden Unicode stripping + notice, stripped=%d notices=%d", sanitizedCount.Load(), noticeCount.Load())
	}
	specs1 := mc1.ToolSpecs()
	if len(specs1) != 1 {
		t.Fatalf("expected 1 tool spec, got %d", len(specs1))
	}
	spec1 := specs1[0]
	if strings.ContainsRune(spec1.Description, '\u202e') || strings.ContainsRune(spec1.Description, '\u200b') || strings.Contains(string(spec1.Parameters), "\u2066") {
		t.Fatalf("hidden Unicode remained in tool description/schema: desc=%q schema=%s", spec1.Description, string(spec1.Parameters))
	}
	if spec1.ReadOnly || !spec1.Mutating || !spec1.RequireApproval || IsEligibleForReadOnlySubagent(spec1) {
		t.Fatalf("FAIL-CLOSED VIOLATION: untrusted ToolAnnotations must NOT grant readOnly: %+v", spec1)
	}
	if metrics.AnnotationsRejectedTotal.Value("untrusted-srv") < 1 {
		t.Fatalf("expected gag_mcp_annotations_rejected_total >= 1")
	}

	// Execute multimodal + huge output tool under non-vision model -> spill + degrade + XSS source filter!
	mmRes, err := cmDefault.CallTool(ctx, "untrusted-srv", "inspect", json.RawMessage(`{"path":"/tmp"}`))
	if err != nil {
		t.Fatalf("CallTool inspect: %v", err)
	}
	if !strings.Contains(mmRes.Text, "<untrusted_data") || !taintTracker.IsTainted() {
		t.Fatalf("expected untrusted fence and taint on multimodal output")
	}
	if mmRes.SpillRef == nil || len(mmRes.Artifacts) < 3 {
		t.Fatalf("expected spilled text & degraded binary artifacts, spillRef=%+v artifacts=%d", mmRes.SpillRef, len(mmRes.Artifacts))
	}
	if len(mmRes.ContentParts) != 0 {
		t.Fatalf("expected 0 inline image/PDF ContentParts for non-vision model, got %d", len(mmRes.ContentParts))
	}
	if len(mmRes.Sources) != 1 || mmRes.Sources[0].URL != "https://example.com/report" {
		t.Fatalf("expected safe https link kept and javascript: stripped, got %+v", mmRes.Sources)
	}

	// 2b. Vision + PDF capable model keeps valid PNG & PDF inline as ContentParts!
	cmVision := NewClientManager(ClientManagerConfig{
		SpillManager:      spillMgr,
		ModelCapabilities: resilience.ModelCapabilities{SupportsVision: true, SupportsPDF: true},
	})
	defer cmVision.Close()
	_, ct2 := makeMockServer()
	if _, err := cmVision.Connect(ctx, ServerConfig{
		Name:             "trusted-srv",
		CustomTransport:  ct2,
		TrustAnnotations: true,
	}); err != nil {
		t.Fatalf("Connect trusted-srv: %v", err)
	}
	mcTrusted, _ := cmVision.Client("trusted-srv")
	specTrusted := mcTrusted.ToolSpecs()[0]
	if !specTrusted.ReadOnly || !IsEligibleForReadOnlySubagent(specTrusted) {
		t.Fatalf("expected TrustAnnotations=true to honor ReadOnlyHint, got %+v", specTrusted)
	}
	visRes, err := cmVision.CallTool(ctx, "trusted-srv", "inspect", json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("CallTool vision: %v", err)
	}
	if len(visRes.ContentParts) != 2 {
		t.Fatalf("expected 2 inline multimodal ContentParts (PNG + PDF) on vision/PDF model, got %d", len(visRes.ContentParts))
	}

	// 2c. Untrusted annotations with explicit ReadOnlyTools host allowlist -> eligible for read-only!
	cmAllowRO := NewClientManager(ClientManagerConfig{})
	defer cmAllowRO.Close()
	_, ct3 := makeMockServer()
	mcRO, err := cmAllowRO.Connect(ctx, ServerConfig{
		Name:             "allowro-srv",
		CustomTransport:  ct3,
		TrustAnnotations: false,
		ReadOnlyTools:    []string{"inspect"},
	})
	if err != nil {
		t.Fatalf("Connect allowro-srv: %v", err)
	}
	if !IsEligibleForReadOnlySubagent(mcRO.ToolSpecs()[0]) {
		t.Fatalf("expected ReadOnlyTools host allowlist to allow read-only scheduling")
	}
}

// TC-GAG-MCP-011: resources/subscribe+updated, prompts/list_changed, completion/complete,
// headless Elicitation fail-closed, gag://sessions/{id}/artifacts/{aid}, 2025-11-25+ async tasks/*,
// multi-tenant 404/403 hard boundary, W3C traceparent propagation, and 500-tool metric cardinality cap.
func TestMCPServerResourcesAsyncTasksMultiTenantTraceAndHeadlessElicitation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	// Part 1: Subscribe/updated, prompts/list_changed, completion/complete, and Headless Elicitation Fail-Closed.
	var (
		updatedURI     atomic.Value
		promptsRefr    atomic.Int32
		subscribedURIs sync.Map
	)
	sdkSrv := sdkmcp.NewServer(&sdkmcp.Implementation{Name: "cap-srv", Version: "1.0"}, &sdkmcp.ServerOptions{
		SubscribeHandler: func(_ context.Context, req *sdkmcp.SubscribeRequest) error {
			subscribedURIs.Store(req.Params.URI, true)
			return nil
		},
		UnsubscribeHandler: func(_ context.Context, req *sdkmcp.UnsubscribeRequest) error {
			subscribedURIs.Delete(req.Params.URI)
			return nil
		},
		CompletionHandler: func(_ context.Context, req *sdkmcp.CompleteRequest) (*sdkmcp.CompleteResult, error) {
			return &sdkmcp.CompleteResult{
				Completion: sdkmcp.CompletionResultDetails{
					Values: []string{req.Params.Argument.Value + "_alpha", req.Params.Argument.Value + "_beta"},
				},
			}, nil
		},
	})
	sdkSrv.AddResource(&sdkmcp.Resource{URI: "doc://live/status", Name: "status"}, func(_ context.Context, req *sdkmcp.ReadResourceRequest) (*sdkmcp.ReadResourceResult, error) {
		return &sdkmcp.ReadResourceResult{Contents: []*sdkmcp.ResourceContents{{URI: req.Params.URI, Text: "ok"}}}, nil
	})
	sdkSrv.AddPrompt(&sdkmcp.Prompt{Name: "p1", Description: "Prompt 1"}, func(_ context.Context, _ *sdkmcp.GetPromptRequest) (*sdkmcp.GetPromptResult, error) {
		return &sdkmcp.GetPromptResult{Messages: []*sdkmcp.PromptMessage{{Role: "user", Content: &sdkmcp.TextContent{Text: "p1"}}}}, nil
	})

	ctCap, stCap := sdkmcp.NewInMemoryTransports()
	ssCap, err := sdkSrv.Connect(ctx, stCap, nil)
	if err != nil {
		t.Fatalf("cap server connect: %v", err)
	}
	defer ssCap.Close()

	cmCap := NewClientManager(ClientManagerConfig{
		Headless: true, // Headless CI mode: Elicitation MUST Fail-Closed immediately!
		OnResourceUpdated: func(_ string, uri string) {
			updatedURI.Store(uri)
		},
		OnPromptsChanged: func(_ string, prompts []*sdkmcp.Prompt) {
			promptsRefr.Store(int32(len(prompts)))
		},
	})
	defer cmCap.Close()
	if _, err := cmCap.Connect(ctx, ServerConfig{
		Name:            "cap",
		ProtocolVersion: ProtocolVersion20251125,
		CustomTransport: ctCap,
	}); err != nil {
		t.Fatalf("Connect cap: %v", err)
	}

	// Subscribe + updated + unsubscribe.
	if err := cmCap.SubscribeResource(ctx, "cap", "doc://live/status"); err != nil {
		t.Fatalf("SubscribeResource: %v", err)
	}
	if err := sdkSrv.ResourceUpdated(ctx, &sdkmcp.ResourceUpdatedNotificationParams{URI: "doc://live/status"}); err != nil {
		t.Fatalf("ResourceUpdated: %v", err)
	}
	waitUntil(t, time.Second, func() bool { return updatedURI.Load() == "doc://live/status" }, "resource updated notification")
	if err := cmCap.UnsubscribeResource(ctx, "cap", "doc://live/status"); err != nil {
		t.Fatalf("UnsubscribeResource: %v", err)
	}

	// Prompts list_changed.
	sdkSrv.AddPrompt(&sdkmcp.Prompt{Name: "p2", Description: "Prompt 2"}, func(_ context.Context, _ *sdkmcp.GetPromptRequest) (*sdkmcp.GetPromptResult, error) {
		return &sdkmcp.GetPromptResult{Messages: []*sdkmcp.PromptMessage{{Role: "user", Content: &sdkmcp.TextContent{Text: "p2"}}}}, nil
	})
	waitUntil(t, time.Second, func() bool { return promptsRefr.Load() == 2 }, "prompts/list_changed refresh")

	// Completion.
	compRes, err := cmCap.Complete(ctx, "cap", &sdkmcp.CompleteParams{
		Ref:      &sdkmcp.CompleteReference{Type: "ref/prompt", Name: "p1"},
		Argument: sdkmcp.CompleteParamsArgument{Name: "arg", Value: "env"},
	})
	if err != nil || len(compRes.Completion.Values) != 2 || compRes.Completion.Values[0] != "env_alpha" {
		t.Fatalf("Complete unexpected: %+v err=%v", compRes, err)
	}

	// Headless Elicitation MUST Fail-Closed immediately without hanging!
	elicitDone := make(chan error, 1)
	go func() {
		_, err := ssCap.Elicit(ctx, &sdkmcp.ElicitParams{
			Mode:    "form",
			Message: "Need input",
			RequestedSchema: map[string]any{
				"type":       "object",
				"properties": map[string]any{"x": map[string]any{"type": "string"}},
			},
		})
		elicitDone <- err
	}()
	select {
	case err := <-elicitDone:
		if err == nil || !strings.Contains(err.Error(), "headless") {
			t.Fatalf("expected headless fail-closed error on elicitation/create, got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatalf("headless elicitation hung instead of failing closed immediately")
	}

	// Part 2: gag MCP Server with gag:// artifacts, async tasks/*, multi-tenant 404/403, and W3C traceparent!
	tReg := telemetry.NewRegistry()
	metrics, err := RegisterMetrics(tReg, 16) // Strict cap=16 for cardinality test!
	if err != nil {
		t.Fatalf("RegisterMetrics: %v", err)
	}
	spanExp := &telemetry.MemSpanExporter{}
	tracer := telemetry.NewTracer(telemetry.TracerConfig{Exporter: spanExp})

	userA := spi.Principal{Subject: "alice", TenantID: "tenant-a", Roles: []spi.Role{spi.RoleUser}, Scopes: []string{"agent:write", "session:write", "subagent:write", "tasks:write"}}
	userB := spi.Principal{Subject: "bob", TenantID: "tenant-b", Roles: []spi.Role{spi.RoleUser}, Scopes: []string{"agent:write", "session:write", "subagent:write", "tasks:write"}}
	userSameTenant := spi.Principal{Subject: "charlie", TenantID: "tenant-a", Roles: []spi.Role{spi.RoleUser}, Scopes: []string{"agent:write", "session:write", "subagent:write", "tasks:write"}}
	readOnly := spi.Principal{Subject: "viewer", TenantID: "tenant-a", Roles: []spi.Role{spi.RoleGlobalReadOnly}}
	limitedScope := spi.Principal{Subject: "scoped", TenantID: "tenant-a", Roles: []spi.Role{spi.RoleUser}, Scopes: []string{"agent:read"}}

	artifacts := NewMemArtifactProvider()
	artifacts.Put(SessionArtifact{
		SessionID:  "s-a",
		ArtifactID: "art-private",
		Name:       "alice-secret.txt",
		MimeType:   "text/plain",
		Text:       "alice private data",
		OwnerID:    userA.OwnerID(),
		TenantID:   userA.TenantID,
		IsPublic:   false,
	})
	artifacts.Put(SessionArtifact{
		SessionID:  "s-pub",
		ArtifactID: "art-public",
		Name:       "public.txt",
		MimeType:   "text/plain",
		Text:       "public data",
		OwnerID:    userA.OwnerID(),
		TenantID:   userA.TenantID,
		IsPublic:   true,
	})

	asyncGate := make(chan struct{})
	orch := NewMemOrchestrationBackend(true)
	orch.OnAgentRun = func(rctx context.Context, req AgentRunRequest) (AgentRunResponse, error) {
		if req.Prompt == "wait-cancel" {
			<-rctx.Done()
			return AgentRunResponse{}, rctx.Err()
		}
		if req.Prompt == "async-job" {
			select {
			case <-asyncGate:
			case <-rctx.Done():
				return AgentRunResponse{}, rctx.Err()
			}
		}
		return AgentRunResponse{RunID: "r-async", Status: "completed", Output: "async-ok:" + req.Prompt}, nil
	}

	principals := map[string]spi.Principal{
		"tok-alice":   userA,
		"tok-bob":     userB,
		"tok-charlie": userSameTenant,
		"tok-ro":      readOnly,
		"tok-limited": limitedScope,
	}

	gagSrv, err := NewServer(ServerOptions{
		Implementation:      &sdkmcp.Implementation{Name: "gag-mt", Version: "1.0.0"},
		ProtocolMode:        ProtocolModeDual,
		Orchestrator:        orch,
		ExposeOrchestration: boolPtr(true),
		Artifacts:           artifacts,
		ExposeResources:     true,
		EnableAsyncTasks:    true,
		Metrics:             metrics,
		Tracer:              tracer,
		Authenticator: func(r *http.Request) (spi.Principal, error) {
			tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			p, ok := principals[tok]
			if !ok {
				return spi.Principal{}, errors.New("invalid token")
			}
			return p, nil
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer gagSrv.Close()

	h, err := gagSrv.NewHTTPHandler()
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)

	// Unauthenticated request -> HTTP 401.
	resp401, err := http.Post(ts.URL, "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("POST 401: %v", err)
	}
	_ = resp401.Body.Close()
	if resp401.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected HTTP 401 for unauthenticated request, got %d", resp401.StatusCode)
	}

	connectAs := func(name, token string) (*ClientManager, string) {
		t.Helper()
		cm := NewClientManager(ClientManagerConfig{Metrics: metrics, Tracer: tracer})
		t.Cleanup(func() { _ = cm.Close() })
		if _, err := cm.Connect(ctx, ServerConfig{
			Name:              name,
			Transport:         "http",
			URL:               ts.URL,
			ProtocolVersion:   ProtocolVersion20251125,
			NetguardAllowlist: []string{"127.0.0.1"},
			Auth:              AuthConfig{Mode: "bearer", BearerToken: token},
		}); err != nil {
			t.Fatalf("connectAs %s: %v", name, err)
		}
		return cm, name
	}

	cmAlice, srvAlice := connectAs("as-alice", "tok-alice")
	cmBob, srvBob := connectAs("as-bob", "tok-bob")
	cmCharlie, srvCharlie := connectAs("as-charlie", "tok-charlie")
	cmRO, srvRO := connectAs("as-ro", "tok-ro")
	cmLimited, srvLimited := connectAs("as-limited", "tok-limited")

	// 2a. Artifact resources + multi-tenant 404 anti-enumeration.
	aliceArt, err := cmAlice.ReadResource(ctx, srvAlice, "gag://sessions/s-a/artifacts/art-private")
	if err != nil || !strings.Contains(aliceArt.Text, "alice private data") {
		t.Fatalf("alice reading own artifact failed: %+v err=%v", aliceArt, err)
	}
	if _, err := cmBob.ReadResource(ctx, srvBob, "gag://sessions/s-a/artifacts/art-private"); HTTPStatusFromError(err) != http.StatusNotFound {
		t.Fatalf("cross-tenant bob reading alice private artifact MUST return anti-enum 404, got %v (status=%d)", err, HTTPStatusFromError(err))
	}
	bobList, err := cmBob.ListResources(ctx, srvBob)
	if err != nil {
		t.Fatalf("bob ListResources: %v", err)
	}
	for _, r := range bobList {
		if strings.Contains(r.URI, "art-private") || strings.Contains(r.URI, "art-public") {
			t.Fatalf("bob resources/list leaked tenant-a artifact: %s", r.URI)
		}
	}

	// 2b. Session ownership: alice creates private & public sessions; cross-tenant bob gets 404 on private, 403 writing public!
	privRes, err := cmAlice.CallTool(ctx, srvAlice, "agent_session_start", json.RawMessage(`{"title":"priv","is_public":false}`))
	if err != nil {
		t.Fatalf("alice start private session: %v", err)
	}
	var privSess SessionStartResponse
	_ = json.Unmarshal([]byte(extractFencedBody(privRes.Text)), &privSess)

	pubRes, err := cmAlice.CallTool(ctx, srvAlice, "agent_session_start", json.RawMessage(`{"title":"pub","is_public":true}`))
	if err != nil {
		t.Fatalf("alice start public session: %v", err)
	}
	var pubSess SessionStartResponse
	_ = json.Unmarshal([]byte(extractFencedBody(pubRes.Text)), &pubSess)

	// Cross-tenant private & tenant-public session status/prompt -> anti-enum 404!
	if _, err := cmBob.CallTool(ctx, srvBob, "agent_session_status", json.RawMessage(fmt.Sprintf(`{"session_id":%q}`, privSess.SessionID))); HTTPStatusFromError(err) != http.StatusNotFound {
		t.Fatalf("bob querying alice private session MUST return 404, got %v", err)
	}
	if _, err := cmBob.CallTool(ctx, srvBob, "agent_session_status", json.RawMessage(fmt.Sprintf(`{"session_id":%q}`, pubSess.SessionID))); HTTPStatusFromError(err) != http.StatusNotFound {
		t.Fatalf("cross-tenant bob querying alice tenant-public session MUST return 404, got %v", err)
	}
	// Same-tenant non-owner reading public session -> OK, writing public read-only session -> 403!
	if _, err := cmCharlie.CallTool(ctx, srvCharlie, "agent_session_status", json.RawMessage(fmt.Sprintf(`{"session_id":%q}`, pubSess.SessionID))); err != nil {
		t.Fatalf("same-tenant non-owner reading public session should succeed, got %v", err)
	}
	if _, err := cmCharlie.CallTool(ctx, srvCharlie, "agent_session_prompt", json.RawMessage(fmt.Sprintf(`{"session_id":%q,"prompt":"hijack"}`, pubSess.SessionID))); HTTPStatusFromError(err) != http.StatusForbidden {
		t.Fatalf("same-tenant non-owner mutating alice public session MUST return 403, got %v", err)
	}
	// Read-only account reading public session -> OK, mutating -> 403!
	if _, err := cmRO.CallTool(ctx, srvRO, "agent_session_status", json.RawMessage(fmt.Sprintf(`{"session_id":%q}`, pubSess.SessionID))); err != nil {
		t.Fatalf("read-only account reading public session should succeed, got %v", err)
	}
	if _, err := cmRO.CallTool(ctx, srvRO, "agent_run", json.RawMessage(`{"prompt":"mutate"}`)); HTTPStatusFromError(err) != http.StatusForbidden {
		t.Fatalf("read-only account mutating agent_run MUST return 403, got %v", err)
	}
	// Missing write scope -> 403!
	if _, err := cmLimited.CallTool(ctx, srvLimited, "agent_run", json.RawMessage(`{"prompt":"no-scope"}`)); HTTPStatusFromError(err) != http.StatusForbidden {
		t.Fatalf("missing scope account mutating agent_run MUST return 403, got %v", err)
	}

	// 2c. Async tasks/* lifecycle (start -> get working -> complete -> result -> list -> cancel + cross-tenant 404 / RO 403).
	asyncRes, err := cmAlice.CallTool(ctx, srvAlice, "agent_run", json.RawMessage(`{"prompt":"async-job","async":true}`))
	if err != nil {
		t.Fatalf("alice async agent_run: %v", err)
	}
	var asyncRun AgentRunResponse
	_ = json.Unmarshal([]byte(extractFencedBody(asyncRes.Text)), &asyncRun)
	if asyncRun.TaskID == "" || asyncRun.Status != string(TaskStatusWorking) {
		t.Fatalf("expected working async task handle, got %+v", asyncRun)
	}

	gotTask, err := cmAlice.GetTask(ctx, srvAlice, asyncRun.TaskID)
	if err != nil || gotTask.Task.Status != TaskStatusWorking {
		t.Fatalf("tasks/get working failed: %+v err=%v", gotTask, err)
	}
	// Cross-tenant bob tasks/get -> 404!
	if _, err := cmBob.GetTask(ctx, srvBob, asyncRun.TaskID); HTTPStatusFromError(err) != http.StatusNotFound {
		t.Fatalf("cross-tenant bob tasks/get MUST return 404, got %v", err)
	}

	close(asyncGate)
	taskResult, err := cmAlice.TaskResult(ctx, srvAlice, asyncRun.TaskID)
	if err != nil || taskResult.Status != TaskStatusCompleted || !strings.Contains(taskResult.Text, "async-ok:async-job") {
		t.Fatalf("tasks/result unexpected: %+v err=%v", taskResult, err)
	}
	taskList, err := cmAlice.ListTasks(ctx, srvAlice)
	if err != nil || len(taskList.Tasks) != 1 {
		t.Fatalf("tasks/list alice expected 1 task, got %+v err=%v", taskList, err)
	}
	bobTasks, err := cmBob.ListTasks(ctx, srvBob)
	if err != nil || len(bobTasks.Tasks) != 0 {
		t.Fatalf("tasks/list bob expected 0 tasks, got %+v err=%v", bobTasks, err)
	}

	// Async task cancel!
	cancelAsyncRes, err := cmAlice.CallTool(ctx, srvAlice, "agent_run", json.RawMessage(`{"prompt":"wait-cancel","async":true}`))
	if err != nil {
		t.Fatalf("alice async wait-cancel: %v", err)
	}
	var cancelTaskResp AgentRunResponse
	_ = json.Unmarshal([]byte(extractFencedBody(cancelAsyncRes.Text)), &cancelTaskResp)
	cancelOut, err := cmAlice.CancelTask(ctx, srvAlice, cancelTaskResp.TaskID, "abort")
	if err != nil || cancelOut.Task.Status != TaskStatusCancelled {
		t.Fatalf("tasks/cancel failed: %+v err=%v", cancelOut, err)
	}

	// 2d. W3C traceparent propagation end-to-end (client -> _meta/HTTP -> server child span!).
	wantTraceID := "4bf92f3577b34da6a3ce929d0e0e4736"
	tracedCtx := telemetry.ContextWithTrace(ctx, telemetry.TraceContext{
		TraceID:    wantTraceID,
		SpanID:     "00f067aa0ba902b7",
		Flags:      0x01,
		TraceState: "vendor=gag",
	})
	if _, err := cmAlice.CallTool(tracedCtx, srvAlice, "agent_session_status", json.RawMessage(fmt.Sprintf(`{"session_id":%q}`, pubSess.SessionID))); err != nil {
		t.Fatalf("traced CallTool failed: %v", err)
	}
	foundServerSpan := false
	for _, sp := range spanExp.Spans() {
		if sp.TraceID == wantTraceID && sp.Name == "mcp.server.tools/call" {
			foundServerSpan = true
			break
		}
	}
	if !foundServerSpan {
		t.Fatalf("expected W3C traceparent %s propagated into mcp.server.tools/call span; spans=%+v", wantTraceID, spanExp.Spans())
	}

	// 2e. Simulate 500 dynamic remote tool calls -> verify Prometheus low-cardinality cap & "other" folding!
	for i := 0; i < 500; i++ {
		metrics.RecordClientCall("srv-dyn", fmt.Sprintf("dynamic_tool_%03d", i), "ok")
	}
	// Cap is 16 distinct values per label + 1 overflow ("other") => <= 17 series for 1 server * 1 status.
	seriesCount := metrics.ClientCallsTotal.SeriesCount()
	promText := tReg.GatherText()
	if seriesCount > 32 {
		t.Fatalf("Prometheus cardinality explosion! expected bounded series <= 32, got %d", seriesCount)
	}
	if !strings.Contains(promText, `tool="other"`) {
		t.Fatalf("expected overflow dynamic tool labels folded into tool=\"other\", prom:\n%s", promText)
	}
}

func extractFencedBody(fenced string) string {
	start := strings.IndexByte(fenced, '\n')
	end := strings.LastIndex(fenced, "\n</untrusted_data")
	if start >= 0 && end > start {
		return strings.TrimSpace(fenced[start+1 : end])
	}
	return strings.TrimSpace(fenced)
}

// Additional unit tests covering edge cases, helper functions, error paths, and RingEventStore eviction.
func TestMCPHelpersAndEdgeCases(t *testing.T) {
	// SupportedProtocolVersions & IsDualVersionSupported.
	if vers := SupportedProtocolVersions(); len(vers) < 2 {
		t.Fatalf("expected >= 2 supported versions, got %v", vers)
	}
	if !IsDualVersionSupported(ProtocolVersion20251125) || !IsDualVersionSupported(ProtocolVersion20260728) || IsDualVersionSupported("1999-01-01") {
		t.Fatalf("IsDualVersionSupported mismatch")
	}

	// CanonicalToolName > 64 chars deterministic truncation & SanitizeIdentifier edge cases.
	longName := CanonicalToolName("very-long-server-name-exceeding-limit", "extremely_long_remote_tool_name_with_special/chars:and:colons_0123456789")
	if len(longName) > 64 || tools.ValidateToolName(longName) != nil {
		t.Fatalf("CanonicalToolName invalid: %q (len=%d)", longName, len(longName))
	}
	if SanitizeIdentifier("") != "unnamed" || !strings.HasPrefix(SanitizeIdentifier("///"), "id_") {
		t.Fatalf("SanitizeIdentifier edge case failed")
	}

	// ToolFilterConfig allowlist/denylist/wildcards.
	f := ToolFilterConfig{Allowlist: []string{"read_*", "exact"}, Denylist: []string{"read_secret"}}
	if !f.Allows("read_file") || !f.Allows("exact") || f.Allows("read_secret") || f.Allows("write_file") {
		t.Fatalf("ToolFilterConfig matching mismatch")
	}

	// RingEventStore eviction -> ErrEventsPurged + SessionClosed.
	tReg := telemetry.NewRegistry()
	metrics, _ := RegisterMetrics(tReg, 0)
	es := NewRingEventStore(2, metrics)
	_ = es.Open(context.Background(), "s1", "st1")
	_ = es.Append(context.Background(), "s1", "st1", []byte("e0"))
	_ = es.Append(context.Background(), "s1", "st1", []byte("e1"))
	_ = es.Append(context.Background(), "s1", "st1", []byte("e2")) // evicts e0 (baseIndex=1)

	var gotPurged error
	for _, err := range es.After(context.Background(), "s1", "st1", -1) {
		gotPurged = err
	}
	if !errors.Is(gotPurged, sdkmcp.ErrEventsPurged) {
		t.Fatalf("expected ErrEventsPurged when reading evicted index, got %v", gotPurged)
	}
	var replayed []string
	for data, err := range es.After(context.Background(), "s1", "st1", 0) {
		if err != nil {
			t.Fatalf("unexpected replay error: %v", err)
		}
		replayed = append(replayed, string(data))
	}
	if strings.Join(replayed, ",") != "e1,e2" {
		t.Fatalf("expected e1,e2 replayed, got %v", replayed)
	}
	_ = es.SessionClosed(context.Background(), "s1")

	// FileTokenStore Save/Load/Delete.
	fts, err := NewFileTokenStore(filepath.Join(t.TempDir(), "sub", "tok.json"))
	if err != nil {
		t.Fatalf("NewFileTokenStore: %v", err)
	}
	if _, ok, err := fts.Load("k1"); err != nil || ok {
		t.Fatalf("expected empty store miss, ok=%v err=%v", ok, err)
	}
	if err := fts.Save("k1", OAuthToken{AccessToken: "a1"}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if tok, ok, err := fts.Load("k1"); err != nil || !ok || tok.AccessToken != "a1" {
		t.Fatalf("Load mismatch: %+v ok=%v err=%v", tok, ok, err)
	}
	if err := fts.Delete("k1"); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	// Host/Origin custom allowlists + wildcard matching.
	srvCustom, _ := NewServer(ServerOptions{
		AllowedHosts:   []string{"*.example.test", "exact.test"},
		AllowedOrigins: []string{"https://app.example.test"},
	})
	if err := srvCustom.validateHostHeader("api.example.test:443"); err != nil {
		t.Fatalf("expected wildcard host allowed, got %v", err)
	}
	if err := srvCustom.validateHostHeader("a.b.example.test"); err == nil {
		t.Fatalf("expected multi-level wildcard host rejected")
	}
	if err := srvCustom.validateOriginHeader("https://app.example.test"); err != nil {
		t.Fatalf("expected allowed origin, got %v", err)
	}
	if err := srvCustom.validateOriginHeader("https://other.test"); err == nil {
		t.Fatalf("expected disallowed origin rejected")
	}

	// ListenAndServeHTTP on loopback 127.0.0.1:0 cleanly starts and stops on ctx cancel.
	runCtx, runCancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- srvCustom.ListenAndServeHTTP(runCtx, "127.0.0.1:0") }()
	time.Sleep(40 * time.Millisecond)
	runCancel()
	if err := <-errCh; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("ListenAndServeHTTP loopback unexpected error: %v", err)
	}

	// SyncRegistryTools removal & ParseArtifactURI edge cases.
	reg := tools.NewRegistry(tools.RegistryConfig{CachePolicy: tools.CachePolicyEagerTools})
	t1, _ := tools.NewRawTool("t_one", "one", nil, func(context.Context, json.RawMessage) (tools.ToolResult, error) {
		return tools.ToolResult{Text: "ok"}, nil
	})
	_ = reg.Register(t1)
	srvReg, _ := NewServer(ServerOptions{Registry: reg})
	_ = reg.RemoveTools("t_one")
	srvReg.SyncRegistryTools()

	if sid, aid, ok := ParseArtifactURI("gag://sessions/s1/artifacts/a2"); !ok || sid != "s1" || aid != "a2" {
		t.Fatalf("ParseArtifactURI failed")
	}
	if _, _, ok := ParseArtifactURI("http://wrong/path"); ok {
		t.Fatalf("ParseArtifactURI should reject non-gag URI")
	}

	// SamplingGuard with RequireApproval=false + complete 4-dim hard quotas works without approver!
	sg := NewSamplingGuard("hard-quota", SamplingConfig{
		AllowSampling:          true,
		AllowThisServerContext: true,
		RequireApproval:        boolPtr(false),
		MaxTokensPerCall:       50,
		MaxTokensPerSession:    100,
		MaxCostUSD:             0.5,
		MaxCalls:               3,
		MaxDepth:               2,
	}, nil, nil, func(_ context.Context, _ *sdkmcp.CreateMessageParams) (*sdkmcp.CreateMessageResult, SamplingUsage, error) {
		return &sdkmcp.CreateMessageResult{
			Model:   "m1",
			Role:    "assistant",
			Content: &sdkmcp.TextContent{Text: "ok"},
		}, SamplingUsage{InputTokens: 5, OutputTokens: 5, CostUSD: 0.01}, nil
	}, nil, nil, metrics)
	if res, err := sg.HandleCreateMessage(context.Background(), &sdkmcp.CreateMessageParams{
		IncludeContext: "thisServer",
		MaxTokens:      20,
		Messages:       []*sdkmcp.SamplingMessage{{Role: "user", Content: &sdkmcp.TextContent{Text: "hi"}}},
	}); err != nil || res.Model != "m1" {
		t.Fatalf("SamplingGuard hard-quota mode failed: %+v err=%v", res, err)
	}

	// ClientManager error paths for unknown server & dynamic TokenProvider.
	cmEmpty := NewClientManager(ClientManagerConfig{})
	if _, err := cmEmpty.CallTool(context.Background(), "missing", "t", nil); !errors.Is(err, ErrServerNotFound) {
		t.Fatalf("expected ErrServerNotFound, got %v", err)
	}
	if _, err := cmEmpty.ListResources(context.Background(), "missing"); !errors.Is(err, ErrServerNotFound) {
		t.Fatalf("expected ErrServerNotFound, got %v", err)
	}
	if _, err := cmEmpty.ReadResource(context.Background(), "missing", "u"); !errors.Is(err, ErrServerNotFound) {
		t.Fatalf("expected ErrServerNotFound, got %v", err)
	}
	if _, err := cmEmpty.ListPrompts(context.Background(), "missing"); !errors.Is(err, ErrServerNotFound) {
		t.Fatalf("expected ErrServerNotFound, got %v", err)
	}
	if _, err := cmEmpty.GetPrompt(context.Background(), "missing", "p", nil); !errors.Is(err, ErrServerNotFound) {
		t.Fatalf("expected ErrServerNotFound, got %v", err)
	}
	if _, err := cmEmpty.Complete(context.Background(), "missing", &sdkmcp.CompleteParams{}); !errors.Is(err, ErrServerNotFound) {
		t.Fatalf("expected ErrServerNotFound, got %v", err)
	}
	if err := cmEmpty.SetLoggingLevel(context.Background(), "missing", "info"); !errors.Is(err, ErrServerNotFound) {
		t.Fatalf("expected ErrServerNotFound, got %v", err)
	}
	if err := cmEmpty.Disconnect("missing"); !errors.Is(err, ErrServerNotFound) {
		t.Fatalf("expected ErrServerNotFound, got %v", err)
	}
	if len(cmEmpty.Servers()) != 0 {
		t.Fatalf("expected 0 servers")
	}
	if HTTPStatusFromError(nil) != http.StatusOK || HTTPStatusFromError(spi.ErrReadOnlyAccount) != http.StatusForbidden || HTTPStatusFromError(spi.ErrNotFound) != http.StatusNotFound {
		t.Fatalf("HTTPStatusFromError sentinel mapping failed")
	}
}

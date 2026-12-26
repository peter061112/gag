package gag_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/gag"
	"github.com/peter061112/gag/pkg/react"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/tools"
)

// TestHardeningM4StartRunShutdownRaceStress verifies concurrent StartRun + Runtime.Shutdown
// never triggers a WaitGroup Add/Wait reuse panic or race.
func TestHardeningM4StartRunShutdownRaceStress(t *testing.T) {
	for iter := 0; iter < 30; iter++ {
		rt, err := gag.NewRuntime(
			gag.WithModeFake(func(ctx context.Context, tc gag.FakeTurnContext) (react.StopReason, error) {
				select {
				case <-ctx.Done():
					return react.StopCancelled, ctx.Err()
				case <-time.After(5 * time.Millisecond):
					tc.SetFinalText("ok")
					return react.StopCompleted, nil
				}
			}),
		)
		if err != nil {
			t.Fatalf("NewRuntime: %v", err)
		}

		var sessions []*gag.Session
		for i := 0; i < 4; i++ {
			s, err := rt.CreateSession(context.Background(), gag.SessionSpec{
				ID: fmt.Sprintf("stress-%d-%d", iter, i),
			})
			if err != nil {
				t.Fatalf("CreateSession: %v", err)
			}
			sessions = append(sessions, s)
		}

		var wg sync.WaitGroup
		start := make(chan struct{})
		for _, s := range sessions {
			sess := s
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				_, _ = sess.StartRun(context.Background(), gag.PromptInput{Text: "race"})
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_ = rt.Shutdown(context.Background())
		}()
		close(start)
		wg.Wait()
		_ = rt.Shutdown(context.Background())
	}
}

// TestHardeningM5SnapshotDeepCloneAndCompactionRace verifies atomic snapshots deep-clone
// mutable slices (ArtifactCards, TaskList, etc.) and guard headID/compactionStats under -race.
func TestHardeningM5SnapshotDeepCloneAndCompactionRace(t *testing.T) {
	ctx := context.Background()
	rt, err := gag.NewRuntime(
		gag.WithModeFake(func(runCtx context.Context, tc gag.FakeTurnContext) (react.StopReason, error) {
			for i := 0; i < 20; i++ {
				tc.AddArtifact(events.ArtifactUpsertPayload{
					ID:    fmt.Sprintf("art-%d", i%3),
					Title: fmt.Sprintf("Artifact %d", i),
					Metadata: map[string]any{
						"step": i,
					},
				})
				tc.UpdateTasks([]events.TaskItem{{ID: "t1", Title: fmt.Sprintf("task-%d", i), Status: "in_progress"}})
				_ = tc.Emit(events.EventThinkDelta, events.ThinkDeltaPayload{Delta: "thinking..."})
				_ = tc.Emit(events.EventContentDelta, events.ContentDeltaPayload{Delta: "chunk "})
				if i == 10 {
					tc.RecordCompaction(1000, 400, "stage2", "hash123")
				}
			}
			return react.StopCompleted, nil
		}),
	)
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	defer func() { _ = rt.Shutdown(ctx) }()

	sess, err := rt.CreateSession(ctx, gag.SessionSpec{ID: "snap-race"})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	rh, err := sess.StartRun(ctx, gag.PromptInput{Text: "emit deltas and artifacts"})
	if err != nil {
		t.Fatalf("StartRun: %v", err)
	}

	stopRead := make(chan struct{})
	var readWG sync.WaitGroup
	for r := 0; r < 6; r++ {
		readWG.Add(1)
		go func() {
			defer readWG.Done()
			for {
				select {
				case <-stopRead:
					return
				default:
					snap := rh.Snapshot()
					// Mutate returned snapshot slices to prove isolation from internal working state.
					if len(snap.ArtifactCards) > 0 {
						snap.ArtifactCards[0].Title = "mutated-by-reader"
					}
					if len(snap.TaskList) > 0 {
						snap.TaskList[0].Title = "mutated-by-reader"
					}
				}
			}
		}()
	}

	snap, err := rh.Wait(ctx)
	close(stopRead)
	readWG.Wait()
	if err != nil {
		t.Fatalf("Wait: %v", err)
	}
	if snap.CompactionStats.TriggerCount != 1 {
		t.Fatalf("expected CompactionStats.TriggerCount=1, got %+v", snap.CompactionStats)
	}
}

// TestHardeningM6PerSessionToolRegistryIsolation proves that cloning rt.baseToolRegistry
// per session prevents AddTools / RemoveTools / WithExtraTools from leaking across
// sessions or tenants.
func TestHardeningM6PerSessionToolRegistryIsolation(t *testing.T) {
	ctx := context.Background()
	baseReg := tools.NewRegistry(tools.RegistryConfig{
		CachePolicy:        tools.CachePolicyPreservePrefix,
		EnableTier2Gateway: true,
		InitialCapabilities: []string{"cap_base"},
	})
	baseTool, err := tools.NewRawTool("shared_base_tool", "Base tool", json.RawMessage(`{"type":"object","properties":{}}`),
		func(_ context.Context, _ json.RawMessage) (tools.ToolResult, error) {
			return tools.ToolResult{Text: "base"}, nil
		}, tools.WithCapability("cap_base"))
	if err != nil {
		t.Fatalf("NewRawTool base: %v", err)
	}
	if err := baseReg.Register(baseTool); err != nil {
		t.Fatalf("baseReg.Register: %v", err)
	}

	rt, err := gag.NewRuntime(
		gag.WithToolRegistry(baseReg),
		gag.WithProvider(newMockProvider(mockTurn{content: []string{"ok"}})),
	)
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	defer func() { _ = rt.Shutdown(ctx) }()

	ctxA := spi.ContextWithPrincipal(ctx, spi.Principal{TenantID: "tA", Subject: "alice", Roles: []spi.Role{spi.RoleUser}})
	ctxB := spi.ContextWithPrincipal(ctx, spi.Principal{TenantID: "tB", Subject: "bob", Roles: []spi.Role{spi.RoleUser}})

	sessA, err := rt.CreateSession(ctxA, gag.SessionSpec{ID: "sess-a"})
	if err != nil {
		t.Fatalf("CreateSession A: %v", err)
	}
	sessB, err := rt.CreateSession(ctxB, gag.SessionSpec{ID: "sess-b"})
	if err != nil {
		t.Fatalf("CreateSession B: %v", err)
	}

	// Add tenant-A private tool and remove shared_base_tool on sessA ONLY.
	toolA, err := tools.NewRawTool("tenant_a_only_tool", "Only for Tenant A", json.RawMessage(`{"type":"object","properties":{}}`),
		func(_ context.Context, _ json.RawMessage) (tools.ToolResult, error) {
			return tools.ToolResult{Text: "a"}, nil
		})
	if err != nil {
		t.Fatalf("NewRawTool toolA: %v", err)
	}
	if err := sessA.AddTools(toolA); err != nil {
		t.Fatalf("sessA.AddTools: %v", err)
	}
	if err := sessA.RemoveTools("shared_base_tool"); err != nil {
		t.Fatalf("sessA.RemoveTools: %v", err)
	}

	// Open sessC with WithExtraTools -> must not leak into sessB or baseReg.
	extraTool, err := tools.NewRawTool("extra_session_tool", "Only for sessC", json.RawMessage(`{"type":"object","properties":{}}`),
		func(_ context.Context, _ json.RawMessage) (tools.ToolResult, error) {
			return tools.ToolResult{Text: "c"}, nil
		})
	if err != nil {
		t.Fatalf("NewRawTool extraTool: %v", err)
	}
	sessC, err := rt.OpenSession(ctxA, "sess-c", gag.WithCreateIfMissing(true), gag.WithSessionTools(extraTool))
	if err != nil {
		t.Fatalf("OpenSession C: %v", err)
	}
	_ = sessC

	// Verify sessB still has shared_base_tool (NOT tombstoned) and does NOT see tenant_a_only_tool or extra_session_tool!
	resB := sessB.Resources()
	foundBase := false
	for _, mt := range resB.MountedTools {
		if mt.Name == "shared_base_tool" {
			foundBase = true
			if mt.Tombstoned {
				t.Fatalf("sessB's shared_base_tool was tombstoned by sessA.RemoveTools!")
			}
		}
		if mt.Name == "tenant_a_only_tool" || mt.Name == "extra_session_tool" {
			t.Fatalf("cross-tenant tool leak into sessB: %+v", mt)
		}
	}
	if !foundBase {
		t.Fatalf("expected sessB to inherit shared_base_tool, got %+v", resB.MountedTools)
	}

	// Verify baseReg itself was never mutated.
	baseSnap := baseReg.Snapshot()
	if _, leaked := baseSnap.GetTool("tenant_a_only_tool"); leaked {
		t.Fatal("baseReg was mutated with tenant_a_only_tool")
	}
	if baseSnap.IsTombstoned("shared_base_tool") {
		t.Fatal("baseReg shared_base_tool was tombstoned")
	}
}

// TestHardeningM7ProxyNetguardRedirectsAndPathEscapes verifies:
// 1. Default proxy blocks loopback via netguard when AllowLoopback is false.
// 2. Cross-origin 302 redirects are blocked and never leak injected auth headers.
// 3. Same-origin redirect works, while excessive redirects (>5) are blocked.
// 4. Path traversal (`..`, `%2e%2e`, backslashes, NUL) is rejected with 400.
func TestHardeningM7ProxyNetguardRedirectsAndPathEscapes(t *testing.T) {
	var evilHit atomic.Int32
	evilTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evilHit.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer evilTarget.Close()

	var upstreamHits atomic.Int32
	var upstream *httptest.Server
	upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		switch r.URL.Path {
		case "/v1/redirect-cross":
			http.Redirect(w, r, evilTarget.URL+"/steal", http.StatusFound)
			return
		case "/v1/redirect-same":
			http.Redirect(w, r, upstream.URL+"/v1/final", http.StatusFound)
			return
		case "/v1/redirect-loop":
			http.Redirect(w, r, upstream.URL+"/v1/redirect-loop", http.StatusFound)
			return
		case "/v1/final":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("same-origin-ok"))
			return
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(r.URL.Path))
		}
	}))
	defer upstream.Close()

	// 1. Fail-closed netguard blocks loopback when AllowLoopback is false!
	blockedProxy, err := gag.StartSubprocessGatewayProxy(gag.SubprocessGatewayProxyConfig{
		UpstreamBaseURL: upstream.URL + "/v1",
	})
	if err != nil {
		t.Fatalf("StartSubprocessGatewayProxy default: %v", err)
	}
	defer blockedProxy.Close()

	resp, err := http.Get(blockedProxy.URL() + "/ping")
	if err != nil {
		t.Fatalf("GET blockedProxy: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 when netguard blocks loopback upstream, got %d", resp.StatusCode)
	}
	if upstreamHits.Load() != 0 {
		t.Fatalf("expected 0 upstream hits when netguard blocks loopback, got %d", upstreamHits.Load())
	}

	// 2. Explicit AllowLoopback=true proxy: test cross-origin redirect blocked, same-origin allowed, loop blocked, traversal rejected!
	px, err := gag.StartSubprocessGatewayProxy(gag.SubprocessGatewayProxyConfig{
		UpstreamBaseURL: upstream.URL + "/v1",
		AllowLoopback:   true,
		AuthProvider: gag.ToolAuthProviderFunc(func(_ context.Context, _ *http.Request) (http.Header, error) {
			h := make(http.Header)
			h.Set("Authorization", "Bearer top-secret-upstream-token")
			return h, nil
		}),
	})
	if err != nil {
		t.Fatalf("StartSubprocessGatewayProxy AllowLoopback: %v", err)
	}
	defer px.Close()

	// 2a. Cross-origin redirect MUST fail (502) and NEVER contact evilTarget!
	resp, err = http.Get(px.URL() + "/redirect-cross")
	if err != nil {
		t.Fatalf("GET redirect-cross: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 on cross-origin redirect, got %d", resp.StatusCode)
	}
	if evilHit.Load() != 0 {
		t.Fatalf("cross-origin redirect reached evilTarget (%d hits)!", evilHit.Load())
	}

	// 2b. Same-origin redirect succeeds.
	resp, err = http.Get(px.URL() + "/redirect-same")
	if err != nil {
		t.Fatalf("GET redirect-same: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on same-origin redirect, got %d", resp.StatusCode)
	}

	// 2c. Infinite redirect loop blocked (>5 hops).
	resp, err = http.Get(px.URL() + "/redirect-loop")
	if err != nil {
		t.Fatalf("GET redirect-loop: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 on redirect loop, got %d", resp.StatusCode)
	}

	// 2d. Path traversal / prefix escape attempts rejected with HTTP 400!
	hitsBefore := upstreamHits.Load()
	for _, badPath := range []string{
		"/../admin",
		"/%2e%2e/admin",
		"/foo/../../bar",
		"/%5c../admin",
		"/a/%2e./b",
	} {
		req, _ := http.NewRequest(http.MethodGet, px.URL()+badPath, nil)
		// Send raw escaped path directly via RawPath so Go client doesn't normalize away "..".
		req.URL.Path = badPath
		req.URL.RawPath = badPath
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", badPath, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for traversal path %q, got %d", badPath, resp.StatusCode)
		}
	}
	if upstreamHits.Load() != hitsBefore {
		t.Fatalf("traversal requests leaked to upstream (%d -> %d)", hitsBefore, upstreamHits.Load())
	}
}

// TestHardeningM15JSONLRuntimeStoreRedactionAndAllSessionMetas proves that secrets
// (e.g. sk-...) in user prompts, assistant outputs, titles, tasks, artifacts, and
// subagent summaries are NEVER written plaintext to runtime_store.jsonl, and verifies
// AllSessionMetas authorization.
func TestHardeningM15JSONLRuntimeStoreRedactionAndAllSessionMetas(t *testing.T) {
	ctx := context.Background()
	storeDir := t.TempDir()
	secretKey := syntheticTestSecret()
	customLiteral := "CUSTOM_SUPER_SECRET_TOKEN_98765"

	red := redactor.New()
	red.RegisterLiteral("custom_tok", customLiteral)

	rt, err := gag.NewRuntime(
		gag.WithConfig(gag.Config{DataDir: storeDir}),
		gag.WithRedactor(red),
		gag.WithModeFake(func(_ context.Context, tc gag.FakeTurnContext) (react.StopReason, error) {
			tc.UpdateTasks([]events.TaskItem{{ID: "t1", Title: "Check " + secretKey, Status: "completed"}})
			tc.AddArtifact(events.ArtifactUpsertPayload{ID: "a1", Title: "Leak " + customLiteral})
			tc.UpdateSubagent(gag.SubagentView{
				ID:      "sub-1",
				Status:  spi.SubagentStatusCompleted,
				Summary: "Subagent saw " + secretKey,
			})
			tc.SetFinalText("Assistant output with " + secretKey + " and " + customLiteral)
			return react.StopCompleted, nil
		}),
	)
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	defer func() { _ = rt.Shutdown(ctx) }()

	ctxA := spi.ContextWithPrincipal(ctx, spi.Principal{TenantID: "t1", Subject: "alice", Roles: []spi.Role{spi.RoleUser}})
	sess, err := rt.CreateSession(ctxA, gag.SessionSpec{
		ID:         "redact-sess",
		Title:      "Title with " + secretKey,
		Visibility: gag.SessionVisibilityPublic,
	})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	rh, err := sess.StartRun(ctxA, gag.PromptInput{
		Text: "User prompt containing " + secretKey + " and " + customLiteral,
	})
	if err != nil {
		t.Fatalf("StartRun: %v", err)
	}
	if _, err := rh.Wait(ctxA); err != nil {
		t.Fatalf("Wait: %v", err)
	}

	rawJSONL, err := os.ReadFile(filepath.Join(storeDir, "runtime_store.jsonl"))
	if err != nil {
		t.Fatalf("ReadFile runtime_store.jsonl: %v", err)
	}
	content := string(rawJSONL)
	if strings.Contains(content, secretKey) {
		t.Fatalf("runtime_store.jsonl leaked plaintext sk-... secret!\n%s", content)
	}
	if strings.Contains(content, customLiteral) {
		t.Fatalf("runtime_store.jsonl leaked custom registered secret!\n%s", content)
	}
	if !strings.Contains(content, "[REDACTED") {
		t.Fatalf("expected [REDACTED...] markers in runtime_store.jsonl, got:\n%s", content)
	}

	// Verify AllSessionMetas denies non-admin principal, succeeds for admin and background ctx.
	if _, err := rt.AllSessionMetas(ctxA); !errors.Is(err, gag.ErrReadOnlyContext) {
		t.Fatalf("expected ErrReadOnlyContext for non-admin AllSessionMetas, got %v", err)
	}
	adminCtx := spi.ContextWithPrincipal(ctx, spi.Principal{TenantID: "t1", Subject: "admin", Roles: []spi.Role{spi.RoleGlobalAdmin}})
	metas, err := rt.AllSessionMetas(adminCtx)
	if err != nil || len(metas) != 1 || !metas[0].IsPublic {
		t.Fatalf("AllSessionMetas(admin) failed: metas=%+v err=%v", metas, err)
	}
}

package gag

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/peter061112/gag/pkg/compaction"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/llm"
	"github.com/peter061112/gag/pkg/react"
	"github.com/peter061112/gag/pkg/spi"
)

type covTurn struct {
	content   []string
	toolCalls []llm.ToolCall
	err       error
	failAfter int
}

type covProvider struct {
	mu    sync.Mutex
	proto llm.Protocol
	turns []covTurn
	idx   int
}

func (p *covProvider) Protocol() llm.Protocol {
	if p.proto != "" {
		return p.proto
	}
	return llm.ProtocolOpenAIChat
}

func (p *covProvider) Stream(ctx context.Context, _ llm.Request) (<-chan llm.StreamEvent, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p.mu.Lock()
	var t covTurn
	if len(p.turns) == 0 {
		t = covTurn{content: []string{"ok"}}
	} else if p.idx < len(p.turns) {
		t = p.turns[p.idx]
		p.idx++
	} else {
		t = p.turns[len(p.turns)-1]
		p.idx++
	}
	p.mu.Unlock()

	if t.err != nil && t.failAfter <= 0 {
		return nil, t.err
	}
	ch := make(chan llm.StreamEvent, 16)
	go func() {
		defer close(ch)
		for i, c := range t.content {
			select {
			case ch <- llm.StreamEvent{Kind: llm.EventContentDelta, Delta: c}:
			case <-ctx.Done():
				return
			}
			if t.err != nil && t.failAfter > 0 && i+1 >= t.failAfter {
				ch <- llm.StreamEvent{Kind: llm.EventError, Err: t.err}
				return
			}
		}
		for i, tc := range t.toolCalls {
			id := tc.ID
			if id == "" {
				id = "tc-1"
			}
			ch <- llm.StreamEvent{Kind: llm.EventToolCallStart, Index: i, ToolCallID: id, ToolName: tc.Name}
			ch <- llm.StreamEvent{Kind: llm.EventToolCallDone, Index: i, ToolCallID: id, ToolName: tc.Name, ToolInput: llm.NormalizeToolInput(tc.Input)}
		}
		ch <- llm.StreamEvent{Kind: llm.EventUsage, Usage: &llm.CanonicalUsage{InputTokens: 10, OutputTokens: 5, TotalTokens: 15}}
		sr := llm.StopReasonEndTurn
		if len(t.toolCalls) > 0 {
			sr = llm.StopReasonToolUse
		}
		ch <- llm.StreamEvent{Kind: llm.EventDone, StopReason: sr}
	}()
	return ch, nil
}

func (p *covProvider) CountTokens(_ context.Context, req llm.Request) (int64, error) {
	return llm.EstimateTokens(req, "cl100k"), nil
}
func (p *covProvider) ListModels(_ context.Context) ([]llm.ModelInfo, error) {
	return []llm.ModelInfo{{ID: "cov-m"}}, nil
}
func (p *covProvider) Embed(_ context.Context, req llm.EmbedRequest) (*llm.EmbedResponse, error) {
	return &llm.EmbedResponse{Model: req.Model, Embeddings: [][]float64{{1}}}, nil
}

type failingCoord struct {
	spi.RunCoordinator
	failAcquire bool
}

func (f *failingCoord) AcquireLease(ctx context.Context, req spi.LeaseRequest) (spi.LeaseToken, error) {
	if f.failAcquire {
		return spi.LeaseToken{}, spi.ErrConflict
	}
	return f.RunCoordinator.AcquireLease(ctx, req)
}

func TestInternalHelpersStoreEdgesAndCtxCancellation(t *testing.T) {
	ctx := context.Background()
	canceled, cancel := context.WithCancel(ctx)
	cancel()

	// 1. Internal helper coverage: joinURLPaths, formatAskUserAnswers, sanitizeSchemaName, historyPrefixProvider, cloneFrameWithZeroSeq
	if joinURLPaths("", "") != "/" || joinURLPaths("/v1/", "") != "/v1" || joinURLPaths("/v1", "chat") != "/v1/chat" {
		t.Fatalf("joinURLPaths mismatch")
	}
	if formatAskUserAnswers(AskUserAnswers{Text: "plain"}) != "plain" {
		t.Fatalf("formatAskUserAnswers text mismatch")
	}
	if got := formatAskUserAnswers(AskUserAnswers{Answers: map[string][]string{"q1": {"a", "b"}}, Text: "note"}); !strings.Contains(got, "q1") || !strings.Contains(got, "note") {
		t.Fatalf("formatAskUserAnswers combined mismatch: %q", got)
	}
	if got := formatAskUserAnswers(AskUserAnswers{}); got == "" {
		t.Fatalf("formatAskUserAnswers empty mismatch")
	}
	if sanitizeSchemaName("!!!") != "typed_response" || sanitizeSchemaName("MyType-1") != "MyType-1" {
		t.Fatalf("sanitizeSchemaName mismatch")
	}
	if cloneFrameWithZeroSeq(nil) != nil {
		t.Fatalf("cloneFrameWithZeroSeq(nil) expected nil")
	}
	if cf := cloneFrameWithZeroSeq(&events.EncodedFrame{Seq: 5, Type: events.EventNotice, RawJSON: []byte(`{}`)}); cf.Seq != 0 {
		t.Fatalf("cloneFrameWithZeroSeq expected seq=0")
	}

	hpp := &historyPrefixProvider{
		base:   &covProvider{},
		prefix: []llm.Message{{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "prev"}}}},
	}
	if tok, err := hpp.CountTokens(ctx, llm.Request{Model: "m"}); err != nil || tok <= 0 {
		t.Fatalf("hpp.CountTokens failed: %d %v", tok, err)
	}
	if ms, err := hpp.ListModels(ctx); err != nil || len(ms) == 0 {
		t.Fatalf("hpp.ListModels failed: %v %v", ms, err)
	}
	if emb, err := hpp.Embed(ctx, llm.EmbedRequest{Model: "m", Input: []string{"x"}}); err != nil || len(emb.Embeddings) != 1 {
		t.Fatalf("hpp.Embed failed: %v %v", emb, err)
	}
	if s, err := decodeRunSnapshotFromCheckpoint(spi.RunCheckpoint{RunID: "cp1", SessionID: "s1", Status: "completed"}); err != nil || s.RunID != "cp1" {
		t.Fatalf("decodeRunSnapshotFromCheckpoint fallback failed: %+v err=%v", s, err)
	}
	sm := sessionMetaFromSPI(spi.SessionRecord{ID: "s1", OwnerID: "o1", Title: "T", IsPublic: true})
	if sm.Visibility != SessionVisibilityPublic {
		t.Fatalf("expected public visibility from IsPublic=true")
	}

	// 2. MemRuntimeStore, JSONLRuntimeStore, SPIStoreAdapter error & cancellation coverage
	memSt := NewMemRuntimeStore()
	if err := memSt.SaveRunSnapshot(canceled, RunSnapshot{RunID: "r1"}); err == nil {
		t.Fatalf("expected canceled err")
	}
	if err := memSt.SaveRunSnapshot(ctx, RunSnapshot{}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected invalid arg on empty RunID")
	}
	if _, err := memSt.LoadRunSnapshot(canceled, "r1"); err == nil {
		t.Fatalf("expected canceled err")
	}
	if _, err := memSt.LoadRunSnapshot(ctx, "missing"); !errors.Is(err, ErrRunNotFound) {
		t.Fatalf("expected ErrRunNotFound")
	}
	if _, err := memSt.ListSessionRuns(canceled, "s1"); err == nil {
		t.Fatalf("expected canceled err")
	}
	now := time.Now().UTC()
	_ = memSt.SaveRunSnapshot(ctx, RunSnapshot{RunID: "r2", SessionID: "s1", OwnerID: DefaultOwnerID, StartedAt: now.Add(time.Second)})
	_ = memSt.SaveRunSnapshot(ctx, RunSnapshot{RunID: "r1", SessionID: "s1", OwnerID: DefaultOwnerID, StartedAt: now})
	runs, err := memSt.ListSessionRuns(ctx, "s1")
	if err != nil || len(runs) != 2 || runs[0].RunID != "r1" {
		t.Fatalf("ListSessionRuns sort failed: %+v err=%v", runs, err)
	}
	if err := memSt.SaveSessionMeta(canceled, SessionMeta{ID: "s1"}); err == nil {
		t.Fatalf("expected canceled err")
	}
	if err := memSt.SaveSessionMeta(ctx, SessionMeta{}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected invalid arg on empty session ID")
	}
	if _, err := memSt.LoadSessionMeta(canceled, "s1"); err == nil {
		t.Fatalf("expected canceled err")
	}
	if _, err := memSt.ListSessionMetas(canceled, DefaultOwnerID, SessionFilter{}); err == nil {
		t.Fatalf("expected canceled err")
	}
	if err := memSt.DeleteSessionMeta(canceled, DefaultOwnerID, "s1"); err == nil {
		t.Fatalf("expected canceled err")
	}
	if err := memSt.DeleteSessionMeta(ctx, DefaultOwnerID, "missing"); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected ErrSessionNotFound")
	}
	if err := memSt.AppendDAGNode(canceled, "s1", DAGNode{ID: "n1"}); err == nil {
		t.Fatalf("expected canceled err")
	}
	if err := memSt.AppendDAGNode(ctx, "", DAGNode{}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected invalid arg on empty dag node")
	}
	if _, err := memSt.ListDAGNodes(canceled, "s1"); err == nil {
		t.Fatalf("expected canceled err")
	}

	// JSONLRuntimeStore corrupted line skip + canceled ctx + replay
	jDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(jDir, "runtime.jsonl"), []byte("\n{corrupted-json-line\n"), 0o600)
	jSt, err := NewJSONLRuntimeStore(jDir)
	if err != nil {
		t.Fatalf("NewJSONLRuntimeStore with corrupt line: %v", err)
	}
	if err := jSt.SaveRunSnapshot(canceled, RunSnapshot{RunID: "r1"}); err == nil {
		t.Fatalf("expected canceled err")
	}
	if err := jSt.SaveSessionMeta(canceled, SessionMeta{ID: "s1"}); err == nil {
		t.Fatalf("expected canceled err")
	}
	if err := jSt.DeleteSessionMeta(canceled, DefaultOwnerID, "s1"); err == nil {
		t.Fatalf("expected canceled err")
	}
	if err := jSt.AppendDAGNode(canceled, "s1", DAGNode{ID: "n1"}); err == nil {
		t.Fatalf("expected canceled err")
	}

	// SPIStoreAdapter missing / update / cancel branches
	spiAdapt := NewSPIStoreAdapter(spi.NewMemStore())
	if _, err := spiAdapt.LoadRunSnapshot(ctx, "missing"); !errors.Is(err, ErrRunNotFound) {
		t.Fatalf("expected ErrRunNotFound on SPIStoreAdapter, got %v", err)
	}
	if _, err := spiAdapt.LoadSessionMeta(ctx, "missing"); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected ErrSessionNotFound on SPIStoreAdapter, got %v", err)
	}
	if err := spiAdapt.DeleteSessionMeta(ctx, DefaultOwnerID, "missing"); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected ErrSessionNotFound delete on SPIStoreAdapter, got %v", err)
	}
	_ = spiAdapt.SaveSessionMeta(ctx, SessionMeta{ID: "sp1", OwnerID: DefaultOwnerID, Title: "T1", CreatedAt: now, UpdatedAt: now, LastActiveAt: now})
	// Update existing meta exercises UpdateSessionMeta branch!
	_ = spiAdapt.SaveSessionMeta(ctx, SessionMeta{ID: "sp1", OwnerID: DefaultOwnerID, Title: "T2", Pinned: true, Archived: true, IsPublic: true, Tags: []string{"x"}, CreatedAt: now, UpdatedAt: now, LastActiveAt: now})
	if err := spiAdapt.AppendDAGNode(ctx, "sp1", DAGNode{ID: "n1", Role: "user", Content: "hi", Editable: true, CreatedAt: now}); err != nil {
		t.Fatalf("SPIStoreAdapter AppendDAGNode: %v", err)
	}
	if nodes, err := spiAdapt.ListDAGNodes(ctx, "sp1"); err != nil || len(nodes) != 1 {
		t.Fatalf("SPIStoreAdapter ListDAGNodes: %+v err=%v", nodes, err)
	}

	// 3. Runtime Start(DataDir) + canceled ctx + closed runtime checks + lease failure + proxy nil auth
	if _, err := Start(canceled, Config{}); err == nil {
		t.Fatalf("expected canceled Start error")
	}
	fc := &failingCoord{RunCoordinator: spi.NewMemCoordinator()}
	rtDir := t.TempDir()
	rt, err := Start(ctx, Config{DataDir: rtDir, Model: "cov-m"},
		WithProvider(&covProvider{turns: []covTurn{
			{err: errors.New("stream start err")},
			{content: []string{"partial"}, err: errors.New("mid-stream err"), failAfter: 1},
			{content: []string{"turn 1 response"}},
			{content: []string{"turn 2 response"}},
		}}),
		WithCoordinator(fc),
		WithCompactor(compaction.NewCompactor(compaction.CompactorConfig{})),
	)
	if err != nil {
		t.Fatalf("Start with DataDir failed: %v", err)
	}

	// Cancelled ctx across Runtime methods
	if _, err := rt.CreateSession(canceled, SessionSpec{}); err == nil {
		t.Fatalf("expected canceled CreateSession")
	}
	if _, err := rt.OpenSession(canceled, "s1"); err == nil {
		t.Fatalf("expected canceled OpenSession")
	}
	if _, err := rt.ListSessions(canceled, SessionFilter{}); err == nil {
		t.Fatalf("expected canceled ListSessions")
	}
	if err := rt.DeleteSession(canceled, "s1"); err == nil {
		t.Fatalf("expected canceled DeleteSession")
	}
	if _, err := rt.GetRunSnapshot(canceled, "r1"); err == nil {
		t.Fatalf("expected canceled GetRunSnapshot")
	}
	if _, err := rt.CompleteOnce(canceled, CompleteRequest{Prompt: "x"}); err == nil {
		t.Fatalf("expected canceled CompleteOnce")
	}
	if _, err := rt.CompleteStreamOnce(canceled, CompleteRequest{Prompt: "x"}); err == nil {
		t.Fatalf("expected canceled CompleteStreamOnce")
	}
	if _, err := RunTyped[struct{ A int }](canceled, rt, TypedRequest{Prompt: "x"}); err == nil {
		t.Fatalf("expected canceled RunTyped")
	}
	if _, err := rt.CreateSession(ctx, SessionSpec{Visibility: SessionVisibility("bogus")}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for invalid visibility, got %v", err)
	}
	if autoSess, err := rt.OpenSession(ctx, "   "); err != nil || autoSess == nil || autoSess.ID() == "" {
		t.Fatalf("expected OpenSession with empty ID to create new session, got sess=%v err=%v", autoSess, err)
	}
	if _, err := rt.GetRunSnapshot(ctx, "   "); !errors.Is(err, ErrRunNotFound) {
		t.Fatalf("expected ErrRunNotFound empty runID, got %v", err)
	}
	if err := rt.DeleteSession(ctx, "nonexistent"); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected ErrSessionNotFound on DeleteSession")
	}
	roCtx := spi.ContextWithPrincipal(ctx, spi.Principal{TenantID: "t", Subject: "v", Roles: []spi.Role{spi.RoleGlobalReadOnly}, AuthType: spi.AuthTypeOIDCJWT})
	if err := rt.DeleteSession(roCtx, "nonexistent"); !errors.Is(err, ErrReadOnlyContext) {
		t.Fatalf("expected ErrReadOnlyContext on DeleteSession")
	}

	// RunTyped provider Stream error & mid-stream CollectStream error + anonymous struct schema name + negative retries
	if _, err := RunTyped[struct{ A int }](nil, rt, TypedRequest{Prompt: "fail stream", MaxValidationRetries: IntPtr(-2)}); err == nil {
		t.Fatalf("expected stream start error in RunTyped")
	}
	if _, err := RunTyped[struct{ A int }](ctx, rt, TypedRequest{Prompt: "fail mid"}); err == nil {
		t.Fatalf("expected mid-stream error in RunTyped")
	}

	// Create session + duplicate ID conflict + Session edge cases
	s, err := rt.CreateSession(ctx, SessionSpec{ID: "cov-s1", Title: "Cov"})
	if err != nil {
		t.Fatalf("CreateSession cov-s1: %v", err)
	}
	if _, err := rt.CreateSession(ctx, SessionSpec{ID: "cov-s1"}); !errors.Is(err, spi.ErrConflict) {
		t.Fatalf("expected ErrConflict on duplicate session ID, got %v", err)
	}

	// Cancelled ctx across Session methods
	if _, err := s.StartRun(canceled, PromptInput{Text: "x"}); err == nil {
		t.Fatalf("expected canceled StartRun")
	}
	if err := s.FollowUp(canceled, "x"); err == nil {
		t.Fatalf("expected canceled FollowUp")
	}
	if err := s.CancelSubagent(canceled, "x"); err == nil {
		t.Fatalf("expected canceled CancelSubagent")
	}
	if _, err := s.Compact(canceled, ""); err == nil {
		t.Fatalf("expected canceled Compact")
	}
	if _, err := s.Fork(canceled, "x"); err == nil {
		t.Fatalf("expected canceled Fork")
	}
	if err := s.SwitchBranch(canceled, "x", ""); err == nil {
		t.Fatalf("expected canceled SwitchBranch")
	}
	if _, err := s.EditAndRegenerate(canceled, "x", PromptInput{Text: "y"}); err == nil {
		t.Fatalf("expected canceled EditAndRegenerate")
	}
	if err := s.SetTitle(canceled, "x", true); err == nil {
		t.Fatalf("expected canceled SetTitle")
	}
	if _, err := s.PatchMeta(canceled, MetaPatch{}); err == nil {
		t.Fatalf("expected canceled PatchMeta")
	}
	if _, err := s.Export(canceled, ExportFormatJSON, true); err == nil {
		t.Fatalf("expected canceled Export")
	}

	// Read-only + empty follow-up + coordinator lease failure
	if _, err := s.StartRun(roCtx, PromptInput{Text: "hi"}); !errors.Is(err, ErrReadOnlyContext) {
		t.Fatalf("expected ErrReadOnlyContext StartRun")
	}
	if err := s.FollowUp(ctx, "   "); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument empty follow-up")
	}
	fc.failAcquire = true
	if _, err := s.StartRun(ctx, PromptInput{Text: "lease fail"}); !errors.Is(err, spi.ErrConflict) {
		t.Fatalf("expected ErrConflict on lease acquire fail, got %v", err)
	}
	fc.failAcquire = false

	// Run 2 turns so history is non-empty, then Compact with real compactor + Fork default ID/title + PatchMeta IsPublic/Title!
	rh1, err := s.StartRun(ctx, PromptInput{Text: "first turn"})
	if err != nil {
		t.Fatalf("StartRun 1: %v", err)
	}
	_, _ = rh1.Wait(ctx)
	rh2, err := s.StartRun(ctx, PromptInput{Text: "second turn"})
	if err != nil {
		t.Fatalf("StartRun 2: %v", err)
	}
	_, _ = rh2.Wait(ctx)
	if _, err := s.Compact(ctx, "focus"); err != nil {
		t.Fatalf("Compact with real compactor failed: %v", err)
	}
	dag := s.DAGTree()
	if fr, err := s.Fork(ctx, dag.Nodes[0].ID, WithForkNewSession("", "")); err != nil || fr.DerivedSession == nil {
		t.Fatalf("Fork default new session ID/title failed: %+v err=%v", fr, err)
	}
	badTitle := "bad\x00title"
	if _, err := s.PatchMeta(ctx, MetaPatch{Title: &badTitle}); !errors.Is(err, ErrInvalidTitle) {
		t.Fatalf("expected ErrInvalidTitle on PatchMeta")
	}
	pubFalse := false
	_, _ = s.PatchMeta(ctx, MetaPatch{IsPublic: &pubFalse})
	privVis := SessionVisibilityPrivate
	_, _ = s.PatchMeta(ctx, MetaPatch{Visibility: &privVis})

	// SessionRunTyped empty prompt path + archived/closed session errors
	if _, err := SessionRunTyped[struct{ A int }](canceled, s, TypedRequest{Prompt: "x"}); err == nil {
		t.Fatalf("expected canceled SessionRunTyped")
	}
	archTrue := true
	_, _ = s.PatchMeta(ctx, MetaPatch{Archived: &archTrue})
	if _, err := SessionRunTyped[struct{ A int }](ctx, s, TypedRequest{Prompt: "x"}); !errors.Is(err, ErrSessionArchived) {
		t.Fatalf("expected ErrSessionArchived on SessionRunTyped, got %v", err)
	}
	if err := s.AddTools(); !errors.Is(err, ErrSessionArchived) {
		t.Fatalf("expected ErrSessionArchived AddTools")
	}
	if err := s.RemoveTools("x"); !errors.Is(err, ErrSessionArchived) {
		t.Fatalf("expected ErrSessionArchived RemoveTools")
	}
	if _, err := s.Fork(ctx, dag.Nodes[0].ID); !errors.Is(err, ErrSessionArchived) {
		t.Fatalf("expected ErrSessionArchived Fork")
	}
	if err := s.SwitchBranch(ctx, dag.Nodes[0].ID, ""); !errors.Is(err, ErrSessionArchived) {
		t.Fatalf("expected ErrSessionArchived SwitchBranch")
	}
	if _, err := s.EditAndRegenerate(ctx, dag.Nodes[0].ID, PromptInput{Text: "x"}); !errors.Is(err, ErrSessionArchived) {
		t.Fatalf("expected ErrSessionArchived EditAndRegenerate")
	}

	// Closed session remaining paths
	_ = s.Close()
	_ = s.Close() // idempotent
	if _, err := SessionRunTyped[struct{ A int }](ctx, s, TypedRequest{Prompt: "x"}); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("expected ErrSessionClosed on SessionRunTyped")
	}
	if _, err := s.Fork(ctx, "x"); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("expected ErrSessionClosed Fork")
	}
	if err := s.SwitchBranch(ctx, "x", ""); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("expected ErrSessionClosed SwitchBranch")
	}
	if _, err := s.EditAndRegenerate(ctx, "x", PromptInput{Text: "y"}); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("expected ErrSessionClosed Edit")
	}
	if _, err := s.PatchMeta(ctx, MetaPatch{}); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("expected ErrSessionClosed PatchMeta")
	}
	if err := s.CancelSubagent(ctx, "x"); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("expected ErrSessionClosed CancelSubagent")
	}

	// Finalized RunHandle negative checks
	if err := rh1.Steer(ctx, "late"); !errors.Is(err, ErrRunNotFound) {
		t.Fatalf("expected ErrRunNotFound steering finished run, got %v", err)
	}
	if err := rh1.ResolveApproval(ctx, "x", ApprovalDecision{}); !errors.Is(err, ErrApprovalNotFound) {
		t.Fatalf("expected ErrApprovalNotFound on finished run")
	}
	if err := rh1.ResolveAskUser(ctx, "x", AskUserAnswers{}); !errors.Is(err, ErrAskUserNotFound) {
		t.Fatalf("expected ErrAskUserNotFound on finished run")
	}

	// Shutdown + closed Runtime checks across all remaining Runtime methods
	_ = rt.Shutdown(ctx)
	_ = rt.Shutdown(ctx) // idempotent
	if _, err := rt.OpenSession(ctx, "x"); !errors.Is(err, ErrRuntimeClosed) {
		t.Fatalf("expected ErrRuntimeClosed OpenSession")
	}
	if _, err := rt.ListSessions(ctx, SessionFilter{}); !errors.Is(err, ErrRuntimeClosed) {
		t.Fatalf("expected ErrRuntimeClosed ListSessions")
	}
	if err := rt.DeleteSession(ctx, "x"); !errors.Is(err, ErrRuntimeClosed) {
		t.Fatalf("expected ErrRuntimeClosed DeleteSession")
	}
	if _, err := rt.GetRunSnapshot(ctx, "x"); !errors.Is(err, ErrRuntimeClosed) {
		t.Fatalf("expected ErrRuntimeClosed GetRunSnapshot")
	}
	if _, err := rt.StartSubprocessGatewayProxy(SubprocessGatewayProxyConfig{UpstreamBaseURL: "http://127.0.0.1:80"}); !errors.Is(err, ErrRuntimeClosed) {
		t.Fatalf("expected ErrRuntimeClosed StartSubprocessGatewayProxy")
	}
}

func TestHandleEngineEventAllBranchesAndFakeModeErrors(t *testing.T) {
	ctx := context.Background()

	// Exercise EventSubagentUpdate, EventArtifactUpsert replacement, EventCompactionNotice done, SetFinalText, and error stop reasons!
	step := 0
	rt, err := NewRuntime(WithModel("ev-model"), WithModeFake(func(_ context.Context, tc FakeTurnContext) (react.StopReason, error) {
		step++
		_ = tc.Emit(events.EventRunStart, events.RunStartPayload{SessionID: tc.SessionID, RunID: tc.RunID, Model: tc.Model, StartedAt: time.Now().UTC()})
		switch step {
		case 1:
			// Duplicate artifact upsert (update branch) + SubagentUpdate event + CompactionNotice done + SetFinalText
			tc.AddArtifact(events.ArtifactUpsertPayload{ID: "a1", Kind: "log", Title: "v1"})
			tc.AddArtifact(events.ArtifactUpsertPayload{ID: "a1", Kind: "log", Title: "v2"})
			_ = tc.Emit(events.EventSubagentUpdate, events.SubagentUpdatePayload{
				SubagentID:       "sub-ev-1",
				ParentAgentID:    tc.RunID,
				Name:             "ev-worker",
				Role:             "checker",
				Isolation:        "process",
				IsolationBackend: "process",
				Status:           string(spi.SubagentStatusCompleted),
				StepCount:        4,
				DurationMS:       22,
				CacheHitRatio:    0.8,
				Summary:          "done",
			})
			_ = tc.Emit(events.EventCompactionNotice, events.CompactionNoticePayload{
				Phase:        events.CompactionPhaseDone,
				Stage:        "stage2",
				TokensBefore: 5000,
				TokensAfter:  1500,
				TokensSaved:  3500,
			})
			tc.SetFinalText("overridden final text")
			return "", nil // default StopCompleted
		case 2:
			return "", spi.ErrQuotaExceeded
		case 3:
			return "", spi.ErrLeaseLost
		default:
			return "", context.Canceled
		}
	}))
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	defer func() { _ = rt.Shutdown(ctx) }()

	s, _ := rt.CreateSession(ctx, SessionSpec{Title: "Events"})

	// Turn 1: events + SetFinalText + live GetRunSnapshot check
	rh1, _ := s.StartRun(ctx, PromptInput{Text: "t1"})
	_, _ = rt.GetRunSnapshot(ctx, rh1.ID())
	snap1, err := rh1.Wait(ctx)
	if err != nil || snap1.FinalText != "overridden final text" || len(snap1.ArtifactCards) != 1 || snap1.ArtifactCards[0].Title != "v2" {
		t.Fatalf("turn 1 unexpected: %+v err=%v", snap1, err)
	}
	if _, ok := s.Subagent("sub-ev-1"); !ok {
		t.Fatalf("expected sub-ev-1 recorded via EventSubagentUpdate")
	}

	// Turns 2, 3, 4: QuotaExceeded, LeaseLost, ContextCanceled error mapping in finalize()!
	for _, label := range []string{"quota", "lease", "cancel"} {
		rh, _ := s.StartRun(ctx, PromptInput{Text: label})
		if _, wErr := rh.Wait(ctx); wErr == nil {
			t.Fatalf("expected error for %s", label)
		}
	}

	// Also verify proxy X-Forwarded-Custom prefix stripping & custom http.Server error path
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Forwarded-Custom") != "" || r.Header.Get("X-Internal-Custom") != "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer up.Close()
	px, err := StartSubprocessGatewayProxy(SubprocessGatewayProxyConfig{
		UpstreamBaseURL: up.URL,
		AllowLoopback:   true,
	})
	if err != nil {
		t.Fatalf("StartSubprocessGatewayProxy: %v", err)
	}
	defer px.Close()
	req, _ := http.NewRequest(http.MethodGet, px.URL()+"/", nil)
	req.Header.Set("X-Forwarded-Custom", "spoof")
	req.Header.Set("X-Internal-Custom", "spoof")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("proxy prefix strip failed: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()
}

func TestFinalCoveragePush(t *testing.T) {
	ctx := context.Background()

	// 1. CompleteOnce mid-stream error + CompleteStreamOnce start error
	rtErrs, err := NewRuntime(WithProvider(&covProvider{turns: []covTurn{
		{content: []string{"p"}, err: errors.New("mid fail"), failAfter: 1},
		{err: errors.New("start fail")},
		{err: errors.New("react provider fail")},
	}}))
	if err != nil {
		t.Fatalf("NewRuntime rtErrs: %v", err)
	}
	if _, err := rtErrs.CompleteOnce(ctx, CompleteRequest{Prompt: "mid"}); err == nil {
		t.Fatalf("expected CompleteOnce mid-stream error")
	}
	if _, err := rtErrs.CompleteStreamOnce(ctx, CompleteRequest{Prompt: "start"}); err == nil {
		t.Fatalf("expected CompleteStreamOnce start error")
	}

	// ReAct engine provider error branch (run.go:807-815)
	sErr, err := rtErrs.CreateSession(ctx, SessionSpec{Title: "ErrSess"})
	if err != nil {
		t.Fatalf("CreateSession sErr: %v", err)
	}
	rhErr, err := sErr.StartRun(ctx, PromptInput{Text: "trigger react provider error"})
	if err != nil {
		t.Fatalf("StartRun sErr: %v", err)
	}
	if snapErr, wErr := rhErr.Wait(ctx); wErr == nil || snapErr.Status != RunFailed {
		t.Fatalf("expected RunFailed on react provider error, got snap=%+v err=%v", snapErr, wErr)
	}

	// 2. Monotonic SessionVisibilityRestricted invariant (session.go:1102, 1122) + AddTools duplicate + Export closed + DeleteSession while active
	resVis := SessionVisibilityRestricted
	if _, err := sErr.PatchMeta(ctx, MetaPatch{Visibility: &resVis}); err != nil {
		t.Fatalf("set restricted visibility: %v", err)
	}
	privVis := SessionVisibilityPrivate
	if _, err := sErr.PatchMeta(ctx, MetaPatch{Visibility: &privVis}); !errors.Is(err, spi.ErrConflict) {
		t.Fatalf("expected ErrConflict downgrading restricted visibility, got %v", err)
	}
	pubTrue := true
	if _, err := sErr.PatchMeta(ctx, MetaPatch{IsPublic: &pubTrue}); !errors.Is(err, spi.ErrConflict) {
		t.Fatalf("expected ErrConflict setting IsPublic=true on restricted session, got %v", err)
	}

	// OpenSession CreateIfMissing with read-only principal
	roCtx := spi.ContextWithPrincipal(ctx, spi.Principal{TenantID: "t", Subject: "v", Roles: []spi.Role{spi.RoleGlobalReadOnly}, AuthType: spi.AuthTypeOIDCJWT})
	if _, err := rtErrs.OpenSession(roCtx, "ro-new", WithCreateIfMissing(true)); !errors.Is(err, ErrReadOnlyContext) {
		t.Fatalf("expected ErrReadOnlyContext on OpenSession CreateIfMissing, got %v", err)
	}

	// Shut down rtErrs while keeping reference to sErr -> StartRun returns ErrRuntimeClosed!
	_ = rtErrs.Shutdown(ctx)
	if _, err := sErr.StartRun(ctx, PromptInput{Text: "after rt close"}); !errors.Is(err, ErrRuntimeClosed) && !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("expected ErrRuntimeClosed/ErrSessionClosed, got %v", err)
	}

	// 3. EditAndRegenerate while active + DeleteSession while active + ActiveRun nil checks
	blkStarted := make(chan struct{}, 1)
	rtAct, _ := NewRuntime(WithModeFake(func(runCtx context.Context, tc FakeTurnContext) (react.StopReason, error) {
		_ = tc.Emit(events.EventRunStart, events.RunStartPayload{SessionID: tc.SessionID, RunID: tc.RunID, Model: tc.Model, StartedAt: time.Now().UTC()})
		blkStarted <- struct{}{}
		<-runCtx.Done()
		return react.StopCancelled, runCtx.Err()
	}))
	defer func() { _ = rtAct.Shutdown(ctx) }()
	sAct, _ := rtAct.CreateSession(ctx, SessionSpec{ID: "act-sess", Title: "Active"})
	rhAct, _ := sAct.StartRun(ctx, PromptInput{Text: "stay active"})
	<-blkStarted
	dagAct := sAct.DAGTree()
	if _, err := sAct.EditAndRegenerate(ctx, dagAct.Nodes[0].ID, PromptInput{Text: "new"}); !errors.Is(err, ErrRunActive) {
		t.Fatalf("expected ErrRunActive on EditAndRegenerate, got %v", err)
	}
	// DeleteSession while run is active cancels the run cleanly!
	if err := rtAct.DeleteSession(ctx, "act-sess"); err != nil {
		t.Fatalf("DeleteSession active: %v", err)
	}
	_, _ = rhAct.Wait(ctx)
	if _, err := sAct.Export(ctx, ExportFormatJSON, true); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("expected ErrSessionClosed on Export after close, got %v", err)
	}

	// 4. SPIStoreAdapter cross-owner LoadSessionMeta returns ErrSessionNotFound (store.go:602)
	spiAdapt := NewSPIStoreAdapter(spi.NewMemStore())
	ownerA := spi.ContextWithPrincipal(ctx, spi.Principal{TenantID: "tA", Subject: "a", Roles: []spi.Role{spi.RoleUser}, AuthType: spi.AuthTypeOIDCJWT})
	ownerB := spi.ContextWithPrincipal(ctx, spi.Principal{TenantID: "tB", Subject: "b", Roles: []spi.Role{spi.RoleUser}, AuthType: spi.AuthTypeOIDCJWT})
	now := time.Now().UTC()
	_ = spiAdapt.SaveSessionMeta(ownerA, SessionMeta{ID: "iso-1", OwnerID: "tA:a", Title: "A", CreatedAt: now, UpdatedAt: now, LastActiveAt: now})
	if _, err := spiAdapt.LoadSessionMeta(ownerB, "iso-1"); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected ErrSessionNotFound for cross-owner LoadSessionMeta, got %v", err)
	}

	// 5. Typed helpers: formatRepairFeedback & ValidateJSONAgainstSchema edge cases
	if msg := formatRepairFeedback([]SchemaViolation{{Rule: "json", Message: "syntax"}, {Path: "$.a", Rule: "min", Message: "too small"}}); !strings.Contains(msg, "$.a") {
		t.Fatalf("formatRepairFeedback unexpected: %q", msg)
	}
	if vs := ValidateJSONAgainstSchema(json.RawMessage(`{"x":null}`), json.RawMessage(`{"type":"object","properties":{"x":{"type":"string"}}}`)); len(vs) != 0 {
		t.Fatalf("expected optional null string to be allowed, got %+v", vs)
	}
	if vs := ValidateJSONAgainstSchema(json.RawMessage(`{"x":123}`), json.RawMessage(`{"type":"object","required":["x"],"properties":{"x":{"type":"string"}}}`)); len(vs) == 0 {
		t.Fatalf("expected type violation for number in string field")
	}
	if vs := ValidateJSONAgainstSchema(json.RawMessage(`[1,2]`), json.RawMessage(`{"type":"object"}`)); len(vs) == 0 {
		t.Fatalf("expected object type violation for array")
	}
	if vs := ValidateJSONAgainstSchema(json.RawMessage(`"str"`), json.RawMessage(`{"type":"array"}`)); len(vs) == 0 {
		t.Fatalf("expected array type violation for string")
	}
	if vs := ValidateJSONAgainstSchema(json.RawMessage(`true`), json.RawMessage(`{"type":"integer"}`)); len(vs) == 0 {
		t.Fatalf("expected integer type violation for bool")
	}
	if vs := ValidateJSONAgainstSchema(json.RawMessage(`1`), json.RawMessage(`{"type":"boolean"}`)); len(vs) == 0 {
		t.Fatalf("expected boolean type violation for number")
	}
	if vs := ValidateJSONAgainstSchema(json.RawMessage(`{}`), json.RawMessage(`{"type":"number","minimum":5}`)); len(vs) == 0 {
		t.Fatalf("expected number type violation for object")
	}
	if vs := ValidateJSONAgainstSchema(json.RawMessage(`{"x":1}`), json.RawMessage(`{"type":"object","properties":{"x":{"type":"integer","minimum":10,"maximum":20,"enum":[12,14]}}}`)); len(vs) < 2 {
		t.Fatalf("expected min + enum violations for integer, got %+v", vs)
	}
	if vs := ValidateJSONAgainstSchema(json.RawMessage(`{"x":25}`), json.RawMessage(`{"type":"object","properties":{"x":{"type":"integer","minimum":10,"maximum":20}}}`)); len(vs) == 0 {
		t.Fatalf("expected max violation for integer")
	}
	if vs := ValidateJSONAgainstSchema(json.RawMessage(`{"x":0.5}`), json.RawMessage(`{"type":"object","properties":{"x":{"type":"number","minimum":1.0,"maximum":2.0}}}`)); len(vs) == 0 {
		t.Fatalf("expected min violation for number")
	}
	if vs := ValidateJSONAgainstSchema(json.RawMessage(`{"x":3.5}`), json.RawMessage(`{"type":"object","properties":{"x":{"type":"number","minimum":1.0,"maximum":2.0}}}`)); len(vs) == 0 {
		t.Fatalf("expected max violation for number")
	}

	// 6. Snapshot nil-atomic fallback paths (run.go:168, session.go:294, session.go:348) & AddTools duplicate / RemoveTools error
	bareSess := &Session{id: "bare-1"}
	_ = bareSess.Resources()
	_ = bareSess.DAGTree()
	_ = bareSess.Subagents()
	bareRun := &RunHandle{id: "bare-run", sess: bareSess}
	if s := bareRun.Snapshot(); s.RunID != "bare-run" || s.SessionID != "bare-1" {
		t.Fatalf("bareRun.Snapshot fallback failed: %+v", s)
	}
	// Duplicate tool add & unknown tool remove coverage
	rtDup, _ := NewRuntime(WithProvider(&covProvider{}))
	defer func() { _ = rtDup.Shutdown(ctx) }()
	sDup, _ := rtDup.CreateSession(ctx, SessionSpec{Title: "DupTools"})
	_ = sDup.AddTools()
	_ = sDup.RemoveTools("")
	// Test Compact when active run exists
	blk2 := make(chan struct{}, 1)
	rtC, _ := NewRuntime(WithModeFake(func(runCtx context.Context, tc FakeTurnContext) (react.StopReason, error) {
		_ = tc.Emit(events.EventRunStart, events.RunStartPayload{SessionID: tc.SessionID, RunID: tc.RunID, Model: tc.Model, StartedAt: time.Now().UTC()})
		blk2 <- struct{}{}
		<-runCtx.Done()
		return react.StopCancelled, runCtx.Err()
	}))
	defer func() { _ = rtC.Shutdown(ctx) }()
	sC, _ := rtC.CreateSession(ctx, SessionSpec{Title: "CompactActive"})
	rhC, _ := sC.StartRun(ctx, PromptInput{Text: "block"})
	<-blk2
	if st, err := sC.Compact(ctx, "x"); err != nil || st.TriggerCount != 1 {
		t.Fatalf("expected live Compact during active run to succeed, got st=%+v err=%v", st, err)
	}
	rhC.Cancel()
	_, _ = rhC.Wait(ctx)

	// 7. Hardening helper branch coverage: sameURLOrigin, effectiveURLPort, joinURLPaths, JSONL redaction, AllSessionMetas.
	uHTTP, _ := url.Parse("http://example.com/v1")
	uHTTPS, _ := url.Parse("https://example.com/v1")
	uOtherHost, _ := url.Parse("http://other.com/v1")
	if sameURLOrigin(nil, uHTTP) || sameURLOrigin(uHTTP, uHTTPS) || sameURLOrigin(uHTTP, uOtherHost) || !sameURLOrigin(uHTTPS, uHTTPS) {
		t.Fatal("sameURLOrigin edge cases failed")
	}
	if effectiveURLPort(uHTTP) != "80" || effectiveURLPort(uHTTPS) != "443" {
		t.Fatal("effectiveURLPort defaults failed")
	}
	if joinURLPaths("/v1", "/../escape") != "" || joinURLPaths("/v1", "sub/") != "/v1/sub/" || joinURLPaths("/", "") != "/" || joinURLPaths("/v1", "/") != "/v1/" {
		t.Fatal("joinURLPaths edge cases failed")
	}
	jsDir := t.TempDir()
	js, err := NewJSONLRuntimeStore(jsDir)
	if err != nil {
		t.Fatalf("NewJSONLRuntimeStore: %v", err)
	}
	js.SetRedactor(nil)
	dynSecret := "sk-" + "demo" + strings.Repeat("b", 20)
	_ = js.AppendDAGNode(ctx, "s1", DAGNode{
		ID:      "n1",
		Role:    "user",
		Content: "hello",
		Payload: json.RawMessage(`{"k":"` + dynSecret + `"}`),
	})
	_ = js.SaveRunSnapshot(ctx, RunSnapshot{
		RunID:     "r1",
		SessionID: "s1",
		SubagentTree: []SubagentView{{
			ID:       "p1",
			Children: []SubagentView{{ID: "c1", Summary: dynSecret}},
		}},
	})
	cancelCtx, cancelFn := context.WithCancel(ctx)
	cancelFn()
	if _, err := rtC.AllSessionMetas(cancelCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected Canceled on AllSessionMetas, got %v", err)
	}
	if metas, err := rtC.AllSessionMetas(nil); err != nil || len(metas) == 0 {
		t.Fatalf("AllSessionMetas(nil) failed: %v %d", err, len(metas))
	}
	_ = rtC.Shutdown(ctx)
	if _, err := rtC.AllSessionMetas(ctx); !errors.Is(err, ErrRuntimeClosed) {
		t.Fatalf("expected ErrRuntimeClosed on closed AllSessionMetas, got %v", err)
	}
}

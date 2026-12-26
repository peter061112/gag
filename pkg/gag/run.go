package gag

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/llm"
	"github.com/peter061112/gag/pkg/policy"
	"github.com/peter061112/gag/pkg/react"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/stream"
	"github.com/peter061112/gag/pkg/telemetry"
	"github.com/peter061112/gag/sdk/streamhttp"
)

// RunHandle is a live, thread-safe handle to a single asynchronous agent turn/run.
// Read queries (Snapshot) are completely lock-free via atomic.Pointer swapping (< 50us p99).
type RunHandle struct {
	id         string
	sess       *Session
	rt         *Runtime
	input      PromptInput
	leaseToken *spi.LeaseToken

	runCtx    context.Context
	cancel    context.CancelFunc
	broker    *stream.Broker
	doneCh    chan struct{}
	startedAt time.Time

	// Lock-free atomic snapshot swapped on write path; zero lock on read path!
	snap atomic.Pointer[RunSnapshot]

	// stateMu protects only write-side mutation of the working RunSnapshot & interactive waiters.
	stateMu          sync.Mutex
	working          RunSnapshot
	pendingApprovals map[string]chan ApprovalDecision
	pendingAskUsers  map[string]chan AskUserAnswers
	waitErr          error
	finalized        bool
	released         bool
	suppressRunStart atomic.Bool
}

func newRunHandle(sess *Session, runID string, input PromptInput, leaseToken *spi.LeaseToken, callerCtx context.Context) *RunHandle {
	now := sess.rt.clock().UTC()

	// Detach background run lifecycle from short-lived HTTP request ctx while preserving
	// caller Principal and W3C TraceContext, tied cleanly to Runtime.Shutdown!
	baseCtx := sess.rt.shutdownCtx
	if p, ok := spi.PrincipalFromContext(callerCtx); ok {
		baseCtx = spi.ContextWithPrincipal(baseCtx, p)
	}
	if tc, ok := telemetry.TraceFromContext(callerCtx); ok {
		baseCtx = telemetry.ContextWithTrace(baseCtx, tc)
	}
	runCtx, cancel := context.WithCancel(baseCtx)

	model := strings.TrimSpace(input.Model)
	if model == "" {
		model = sess.meta.Model
	}
	if model == "" {
		model = sess.rt.cfg.Model
	}
	maxTurns := input.MaxTurns
	if maxTurns <= 0 {
		effort := input.Effort
		if effort == "" {
			effort = sess.rt.cfg.DefaultEffort
		}
		maxTurns = effort.Limits(input.UltraConcurrent).MaxTurns
		if sess.rt.cfg.DefaultMaxTurns > 0 {
			maxTurns = sess.rt.cfg.DefaultMaxTurns
		}
	}

	traceID := ""
	if tc, ok := telemetry.TraceFromContext(runCtx); ok {
		traceID = tc.TraceID
	}

	b := stream.NewBroker(stream.Config{
		SessionID: sess.id,
		RunID:     runID,
		TraceID:   traceID,
		Redactor:  sess.rt.redactor,
		Spiller:   stream.NewMemoryArtifactSpiller("artifact://" + sess.id),
		Metrics:   sess.rt.stdMetrics,
	})

	initial := RunSnapshot{
		RunID:              runID,
		SessionID:          sess.id,
		OwnerID:            sess.ownerID,
		Status:             RunStatusRunning,
		Phase:              "initializing",
		Turn:               0,
		MaxTurns:           maxTurns,
		Model:              model,
		Title:              sess.meta.Title,
		WorkspaceDir:       sess.meta.WorkspaceDir,
		LeafEntryID:        sess.headID,
		TaskList:           slices.Clone(sess.tasks),
		SubagentTree:       sess.buildSubagentTreeLocked(),
		ArtifactCards:      make([]events.ArtifactUpsertPayload, 0),
		ExecutionSummary:   ExecutionSummary{Status: RunStatusRunning},
		ActiveCapabilities: slices.Clone(sess.activeCaps),
		PrefixHash:         sess.prefixHash,
		PrefixHitRate:      sess.prefixHitRate,
		CompactionStats:    sess.compactionStats,
		CreatedAt:          now,
		StartedAt:          now,
		UpdatedAt:          now,
	}
	for _, aid := range sess.artifactOrder {
		if art, ok := sess.artifacts[aid]; ok {
			initial.ArtifactCards = append(initial.ArtifactCards, art)
		}
	}
	initial.Normalize()

	rh := &RunHandle{
		id:               runID,
		sess:             sess,
		rt:               sess.rt,
		input:            input,
		leaseToken:       leaseToken,
		runCtx:           runCtx,
		cancel:           cancel,
		broker:           b,
		doneCh:           make(chan struct{}),
		startedAt:        now,
		working:          initial,
		pendingApprovals: make(map[string]chan ApprovalDecision),
		pendingAskUsers:  make(map[string]chan AskUserAnswers),
	}
	snapCopy := initial.Clone()
	rh.snap.Store(&snapCopy)
	return rh
}

// ID returns the run's unique identifier.
func (h *RunHandle) ID() string { return h.id }

// SessionID returns the parent session's identifier.
func (h *RunHandle) SessionID() string { return h.sess.id }

// OwnerID returns the canonical owner identifier.
func (h *RunHandle) OwnerID() string { return h.sess.ownerID }

// Broker returns the run's zero-copy StreamBroker.
func (h *RunHandle) Broker() *stream.Broker { return h.broker }

// Snapshot returns a lock-free, defensive copy of the current RunSnapshot (< 50us p99).
func (h *RunHandle) Snapshot() RunSnapshot {
	ptr := h.snap.Load()
	if ptr == nil {
		s := RunSnapshot{RunID: h.id, SessionID: h.sess.id}
		s.Normalize()
		return s
	}
	return ptr.Clone()
}

// Wait blocks until the run reaches a terminal state or ctx expires, returning the
// final RunSnapshot and any terminal or persistence error (e.g. ErrSnapshotPersistFailed).
func (h *RunHandle) Wait(ctx context.Context) (RunSnapshot, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case <-h.doneCh:
		h.stateMu.Lock()
		err := h.waitErr
		h.stateMu.Unlock()
		return h.Snapshot(), err
	case <-ctx.Done():
		return h.Snapshot(), ctx.Err()
	}
}

// Cancel immediately cancels the run context without blocking.
func (h *RunHandle) Cancel() {
	h.cancel()
}

// CancelSubagent cancels a specific subagent (and its descendants) without terminating
// sibling subagents or the parent run.
func (h *RunHandle) CancelSubagent(ctx context.Context, subID string) error {
	return h.sess.CancelSubagent(ctx, subID)
}

// Steer injects a live steering directive to take effect at the next safe ReAct boundary (FUN-117 §3).
func (h *RunHandle) Steer(ctx context.Context, text string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return fmt.Errorf("%w: steer text must not be empty", ErrInvalidArgument)
	}
	select {
	case <-h.doneCh:
		return ErrRunNotFound
	default:
	}

	h.sess.mu.RLock()
	src := h.sess.steerSource
	h.sess.mu.RUnlock()

	msg := react.SteerMessage{
		ID:        h.rt.nextID("steer"),
		SessionID: h.sess.id,
		Content:   trimmed,
		CreatedAt: h.rt.clock().UTC(),
	}
	if mem, ok := src.(*react.MemSteerSource); ok {
		msg = mem.Enqueue(h.sess.id, msg)
	} else {
		// Fallback for custom SteerSource implementations that expose an Enqueue method.
		type enqueuer interface {
			Enqueue(sessionID string, msg react.SteerMessage) react.SteerMessage
		}
		if eq, ok := src.(enqueuer); ok {
			msg = eq.Enqueue(h.sess.id, msg)
		}
	}

	h.publishEvent(ctx, events.EventSteerEvent, events.SteerEventPayload{
		Phase:      events.SteerPhaseQueued,
		MessageIDs: []string{msg.ID},
		Summary:    trimmed,
	})
	return nil
}

// FollowUp queues a follow-up turn to run automatically after the current turn completes.
func (h *RunHandle) FollowUp(ctx context.Context, text string) error {
	return h.sess.FollowUp(ctx, text)
}

// ResolveApproval delivers a decision to a pending interactive approval request, immediately
// unblocking the suspended ReAct turn. Unknown reqIDs return ErrApprovalNotFound.
func (h *RunHandle) ResolveApproval(ctx context.Context, reqID string, decision ApprovalDecision) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if decision.Decision == "" {
		decision.Decision = policy.ApprovalAllowOnce
	}
	if !decision.Decision.Valid() {
		return fmt.Errorf("%w: invalid approval decision %q", ErrInvalidArgument, decision.Decision)
	}

	h.stateMu.Lock()
	ch, ok := h.pendingApprovals[reqID]
	if !ok {
		h.stateMu.Unlock()
		return ErrApprovalNotFound
	}
	delete(h.pendingApprovals, reqID)
	h.stateMu.Unlock()

	select {
	case ch <- decision:
		return nil
	case <-h.runCtx.Done():
		return h.runCtx.Err()
	}
}

// ResolveAskUser submits structured clarification answers to a pending ask_user request,
// immediately resuming the suspended turn. Unknown reqIDs return ErrAskUserNotFound.
func (h *RunHandle) ResolveAskUser(ctx context.Context, reqID string, answers AskUserAnswers) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}

	h.stateMu.Lock()
	ch, ok := h.pendingAskUsers[reqID]
	if !ok {
		h.stateMu.Unlock()
		return ErrAskUserNotFound
	}
	delete(h.pendingAskUsers, reqID)
	h.stateMu.Unlock()

	select {
	case ch <- answers:
		return nil
	case <-h.runCtx.Done():
		return h.runCtx.Err()
	}
}

// Stream creates a zero-copy atomic subscription to this run's event stream.
func (h *RunHandle) Stream(afterSeq uint64) (*stream.Subscription, error) {
	return h.broker.SubscribeWithSnapshot(afterSeq)
}

// WriteSSE streams pre-encoded SSE frames from this run directly to w with zero re-encoding.
func (h *RunHandle) WriteSSE(ctx context.Context, w http.ResponseWriter, r *http.Request, opts streamhttp.SSEOptions) error {
	return streamhttp.WriteSSE(ctx, w, r, h.broker, opts)
}

// PipeWebSocket pipes pre-encoded WebSocket text frames from this run directly to conn.
func (h *RunHandle) PipeWebSocket(ctx context.Context, conn streamhttp.WSFrameWriter, opts streamhttp.WSOptions) error {
	return streamhttp.PipeWebSocket(ctx, conn, h.broker, opts)
}

// ServeWS upgrades an HTTP connection and streams this run's WebSocket frames.
func (h *RunHandle) ServeWS(w http.ResponseWriter, r *http.Request, opts streamhttp.WSOptions) error {
	return streamhttp.ServeWS(w, r, h.broker, opts)
}

// EmitCustomEvent validates eventType against ^custom\.[a-z][a-z0-9_-]{0,31}\.[a-z][a-z0-9_.-]{0,63}$
// and publishes it zero-copy onto both the run broker and session broker (plus optional host emitter).
func (h *RunHandle) EmitCustomEvent(ctx context.Context, eventType events.EventType, payload any) error {
	if !events.IsCustom(eventType) {
		return fmt.Errorf("%w: %q must match custom.<ns>.<name>", ErrInvalidCustomEvent, string(eventType))
	}
	if ctx == nil {
		ctx = h.runCtx
	}
	frames, err := h.broker.Publish(ctx, eventType, payload)
	if err != nil {
		return err
	}
	for _, f := range frames {
		_, _ = h.sess.broker.PublishPreEncodedFrame(cloneFrameWithZeroSeq(f))
	}
	if len(frames) > 0 {
		h.updateSeq(frames[len(frames)-1].Seq)
	}
	if h.rt.customEventEmitter != nil {
		if err := h.rt.customEventEmitter.EmitCustomEvent(ctx, h.sess.id, h.id, eventType, payload); err != nil {
			return err
		}
	}
	return nil
}

func cloneFrameWithZeroSeq(f *events.EncodedFrame) *events.EncodedFrame {
	if f == nil {
		return nil
	}
	return &events.EncodedFrame{
		Seq:     0, // let session broker assign its own monotonic seq
		Type:    f.Type,
		RunID:   f.RunID,
		TraceID: f.TraceID,
		RawJSON: f.RawJSON,
	}
}

func (h *RunHandle) publishEvent(ctx context.Context, typ events.EventType, payload any) uint64 {
	if ctx == nil {
		ctx = context.Background()
	}
	// Use background context for terminal delivery if runCtx was just cancelled.
	pubCtx := ctx
	if typ == events.EventRunDone || typ == events.EventRunError {
		pubCtx = context.Background()
	}
	frames, err := h.broker.Publish(pubCtx, typ, payload)
	if err != nil || len(frames) == 0 {
		return 0
	}
	lastSeq := frames[len(frames)-1].Seq
	for _, f := range frames {
		_, _ = h.sess.broker.PublishPreEncodedFrame(cloneFrameWithZeroSeq(f))
	}
	h.updateSeq(lastSeq)
	return lastSeq
}

func (h *RunHandle) updateSeq(seq uint64) {
	if seq == 0 {
		return
	}
	h.stateMu.Lock()
	if seq > h.working.LastSeq {
		h.working.LastSeq = seq
		h.working.UpdatedAt = h.rt.clock().UTC()
		h.swapSnapshotLocked()
	}
	h.stateMu.Unlock()
}

// swapSnapshotLocked publishes an immutable RunSnapshot pointer atomically.
// Caller MUST hold h.stateMu.
func (h *RunHandle) swapSnapshotLocked() {
	cp := h.working.Clone()
	h.snap.Store(&cp)
}

func (h *RunHandle) recordCompactionStats(stats CompactionStats) {
	h.stateMu.Lock()
	h.working.CompactionStats = stats
	h.working.UpdatedAt = h.rt.clock().UTC()
	h.swapSnapshotLocked()
	h.stateMu.Unlock()
}

func (h *RunHandle) syncSubagentsFromSession() {
	tree := h.sess.Subagents()
	h.stateMu.Lock()
	h.working.SubagentTree = tree
	h.working.UpdatedAt = h.rt.clock().UTC()
	h.swapSnapshotLocked()
	h.stateMu.Unlock()
}

func (h *RunHandle) waitApprovalInteractive(ctx context.Context, req events.ApprovalRequestPayload) (ApprovalDecision, error) {
	ch := make(chan ApprovalDecision, 1)
	h.stateMu.Lock()
	h.pendingApprovals[req.RequestID] = ch
	h.working.Status = RunStatusWaitingApproval
	h.working.Phase = "waiting_approval"
	ap := req
	h.working.PendingApproval = &ap
	h.working.UpdatedAt = h.rt.clock().UTC()
	h.swapSnapshotLocked()
	h.stateMu.Unlock()

	defer func() {
		h.stateMu.Lock()
		delete(h.pendingApprovals, req.RequestID)
		h.working.PendingApproval = nil
		if h.working.Status == RunStatusWaitingApproval {
			h.working.Status = RunStatusRunning
			h.working.Phase = "running"
		}
		h.working.UpdatedAt = h.rt.clock().UTC()
		h.swapSnapshotLocked()
		h.stateMu.Unlock()
	}()

	select {
	case dec := <-ch:
		return dec, nil
	case <-ctx.Done():
		return ApprovalDecision{}, ctx.Err()
	case <-h.runCtx.Done():
		return ApprovalDecision{}, h.runCtx.Err()
	}
}

func (h *RunHandle) waitAskUserInteractive(ctx context.Context, req events.AskUserRequestPayload) (AskUserAnswers, error) {
	ch := make(chan AskUserAnswers, 1)
	h.stateMu.Lock()
	h.pendingAskUsers[req.RequestID] = ch
	h.working.Status = RunStatusWaitingUser
	h.working.Phase = "waiting_user"
	au := req
	h.working.PendingAskUser = &au
	h.working.UpdatedAt = h.rt.clock().UTC()
	h.swapSnapshotLocked()
	h.stateMu.Unlock()

	defer func() {
		h.stateMu.Lock()
		delete(h.pendingAskUsers, req.RequestID)
		h.working.PendingAskUser = nil
		if h.working.Status == RunStatusWaitingUser {
			h.working.Status = RunStatusRunning
			h.working.Phase = "running"
		}
		h.working.UpdatedAt = h.rt.clock().UTC()
		h.swapSnapshotLocked()
		h.stateMu.Unlock()
	}()

	select {
	case ans := <-ch:
		return ans, nil
	case <-ctx.Done():
		return AskUserAnswers{}, ctx.Err()
	case <-h.runCtx.Done():
		return AskUserAnswers{}, h.runCtx.Err()
	}
}

func (h *RunHandle) execute() {
	defer h.rt.runWG.Done()
	defer h.cancel()

	var (
		finalText  string
		stopReason react.StopReason = react.StopCompleted
		runErr     error
		turnsUsed  int
		toolsUsed  int
		leafID     string
	)

	// Persist initial user prompt node on Session DAG before running.
	userNode := DAGNode{
		ID:        h.rt.nextID("usr"),
		Role:      "user",
		Type:      string(react.NodeUser),
		SurfaceOp: string(react.SurfaceAppend),
		Content:   h.input.Text,
		RunID:     h.id,
		Editable:  true,
		Children:  make([]string, 0),
		CreatedAt: h.startedAt,
	}
	h.sess.mu.Lock()
	userNode.ParentID = h.sess.headID
	h.sess.appendDAGNodeLocked(userNode)
	h.sess.meta.HeadEntryID = userNode.ID
	h.sess.meta.ContentRev++
	h.sess.meta.UpdatedAt = h.startedAt
	h.sess.meta.LastActiveAt = h.startedAt
	h.sess.publishSnapshotsLocked()
	metaAfterUser := h.sess.meta.Clone()
	h.sess.mu.Unlock()
	leafID = userNode.ID

	storeCtx := h.rt.ctxWithOwner(context.Background(), h.sess.ownerID, nil)
	_ = h.rt.store.AppendDAGNode(storeCtx, h.sess.id, userNode)
	_ = h.rt.store.SaveSessionMeta(storeCtx, metaAfterUser)

	// Execute either deterministic ModeFake handler or full pkg/react Engine.
	if h.rt.fakeTurnHandler != nil {
		finalText, stopReason, turnsUsed, toolsUsed, runErr = h.executeFakeMode()
	} else {
		finalText, stopReason, turnsUsed, toolsUsed, runErr = h.executeReactEngine()
	}

	// Persist assistant output node on Session DAG when run generated content.
	now := h.rt.clock().UTC()
	if strings.TrimSpace(finalText) != "" {
		asstNode := DAGNode{
			ID:        h.rt.nextID("ast"),
			ParentID:  userNode.ID,
			Role:      "assistant",
			Type:      string(react.NodeAssistant),
			SurfaceOp: string(react.SurfaceAppend),
			Content:   finalText,
			RunID:     h.id,
			Editable:  false,
			Children:  make([]string, 0),
			CreatedAt: now,
		}
		h.sess.mu.Lock()
		h.sess.appendDAGNodeLocked(asstNode)
		h.sess.rebuildHistoryLocked()
		h.sess.meta.HeadEntryID = asstNode.ID
		h.sess.meta.ContentRev++
		h.sess.meta.UpdatedAt = now
		h.sess.meta.LastActiveAt = now
		h.sess.publishSnapshotsLocked()
		metaAfterAsst := h.sess.meta.Clone()
		h.sess.mu.Unlock()
		leafID = asstNode.ID
		_ = h.rt.store.AppendDAGNode(storeCtx, h.sess.id, asstNode)
		_ = h.rt.store.SaveSessionMeta(storeCtx, metaAfterAsst)
	} else {
		h.sess.mu.Lock()
		h.sess.rebuildHistoryLocked()
		h.sess.publishSnapshotsLocked()
		h.sess.mu.Unlock()
	}

	h.finalize(finalText, stopReason, turnsUsed, toolsUsed, leafID, runErr)
}

func (h *RunHandle) executeFakeMode() (finalText string, stopReason react.StopReason, turnsUsed int, toolsUsed int, err error) {
	var textBuf strings.Builder
	turnsUsed = 1

	tc := FakeTurnContext{
		SessionID:    h.sess.id,
		RunID:        h.id,
		OwnerID:      h.sess.ownerID,
		Model:        h.Snapshot().Model,
		Title:        h.sess.Meta().Title,
		WorkspaceDir: h.sess.Meta().WorkspaceDir,
		Prompt:       h.input.Text,
		Emit: func(typ events.EventType, payload any) error {
			if typ == events.EventRunDone || typ == events.EventRunError {
				// Terminal events are emitted centrally in finalize() after SaveRunSnapshot.
				return nil
			}
			if typ == events.EventContentDelta {
				if p, ok := payload.(events.ContentDeltaPayload); ok {
					textBuf.WriteString(p.Delta)
				}
			}
			h.handleEngineEvent(typ, payload)
			if events.IsCustom(typ) && h.rt.customEventEmitter != nil {
				_ = h.rt.customEventEmitter.EmitCustomEvent(h.runCtx, h.sess.id, h.id, typ, payload)
			}
			return nil
		},
		WaitApproval: func(ctx context.Context, req events.ApprovalRequestPayload) (ApprovalDecision, error) {
			h.handleEngineEvent(events.EventApprovalRequest, req)
			return h.waitApprovalInteractive(ctx, req)
		},
		WaitAskUser: func(ctx context.Context, req events.AskUserRequestPayload) (AskUserAnswers, error) {
			h.handleEngineEvent(events.EventAskUserRequest, req)
			return h.waitAskUserInteractive(ctx, req)
		},
		UpdateSubagent: func(view SubagentView) {
			view.SessionID = h.sess.id
			view.RunID = h.id
			h.sess.mu.Lock()
			h.sess.upsertSubagentLocked(view)
			h.sess.publishSnapshotsLocked()
			h.sess.mu.Unlock()
			h.syncSubagentsFromSession()
		},
		UpdateTasks: func(tasks []events.TaskItem) {
			h.handleEngineEvent(events.EventTaskSync, events.TaskSyncPayload{Tasks: tasks})
		},
		AddArtifact: func(art events.ArtifactUpsertPayload) {
			h.handleEngineEvent(events.EventArtifactUpsert, art)
		},
		RecordCompaction: func(tokensBefore, tokensAfter int64, stage, summaryHash string) {
			saved := max(int64(0), tokensBefore-tokensAfter)
			now := h.rt.clock().UTC()
			h.sess.mu.Lock()
			h.sess.compactionStats.TriggerCount++
			h.sess.compactionStats.TokensReclaimed += saved
			h.sess.compactionStats.LastSummaryHash = summaryHash
			h.sess.compactionStats.CompactionEpoch++
			h.sess.compactionStats.LastStage = stage
			h.sess.compactionStats.LastCompactedAt = timePtr(now)
			stCopy := h.sess.compactionStats
			h.sess.publishSnapshotsLocked()
			h.sess.mu.Unlock()
			h.recordCompactionStats(stCopy)
		},
		RecordUsage: func(u events.UsageUpdatePayload) {
			h.handleEngineEvent(events.EventUsageUpdate, u)
		},
		SetFinalText: func(text string) {
			textBuf.Reset()
			textBuf.WriteString(text)
		},
	}

	sr, ferr := h.rt.fakeTurnHandler(h.runCtx, tc)
	if ferr != nil {
		if sr == "" {
			if errors.Is(ferr, context.Canceled) || errors.Is(ferr, context.DeadlineExceeded) {
				sr = react.StopCancelled
			} else {
				sr = react.StopError
			}
		}
		return textBuf.String(), sr, turnsUsed, toolsUsed, ferr
	}
	if sr == "" {
		sr = react.StopCompleted
	}
	return textBuf.String(), sr, turnsUsed, toolsUsed, nil
}

func (h *RunHandle) executeReactEngine() (finalText string, stopReason react.StopReason, turnsUsed int, toolsUsed int, err error) {
	model := h.Snapshot().Model
	h.sess.mu.RLock()
	steerSrc := h.sess.steerSource
	leaseChecker := h.sess.leaseChecker
	baseHistory := slices.Clone(h.sess.history)
	// Exclude the user node we just appended since Engine.Run appends cfg.UserPrompt itself.
	if len(baseHistory) > 0 && baseHistory[len(baseHistory)-1].Role == "user" {
		baseHistory = baseHistory[:len(baseHistory)-1]
	}
	h.sess.mu.RUnlock()

	var runProvider llm.Provider = h.rt.provider
	if len(baseHistory) > 0 {
		runProvider = &historyPrefixProvider{
			base:   h.rt.provider,
			prefix: baseHistory,
		}
	}

	effort := h.input.Effort
	if effort == "" {
		effort = h.rt.cfg.DefaultEffort
	}

	compOpts := h.rt.cfg.CompactionOptions
	if effCap := h.rt.cfg.ModelCapabilities.EffectiveMaxOutputCap(effort, compOpts.MaxOutputCap); effCap > 0 {
		compOpts.MaxOutputCap = effCap
	}

	engCfg := react.EngineConfig{
		Provider:           runProvider,
		ProviderName:       h.rt.providerName,
		Protocol:           h.rt.protocol,
		Model:              model,
		ModelCapabilities:  h.rt.cfg.ModelCapabilities,
		CompactionOptions:  compOpts,
		BaseSystemPrompt:   h.rt.cfg.BaseSystemPrompt,
		CapabilityRegistry: h.rt.capabilityRegistry,
		ToolRegistry:       h.sess.toolRegistry,
		PolicyEngine:       h.rt.policyEngine,
		ApprovalHandler: func(ctx context.Context, req events.ApprovalRequestPayload) (policy.ApprovalResolution, error) {
			dec, wErr := h.waitApprovalInteractive(ctx, req)
			if wErr != nil {
				return policy.ApprovalResolution{}, wErr
			}
			actor := dec.ActorID
			if actor == "" {
				actor = h.sess.ownerID
			}
			surface := dec.Surface
			if surface == "" {
				surface = h.rt.cfg.Surface
			}
			return policy.ApprovalResolution{
				RequestID:  req.RequestID,
				ToolCallID: req.ToolCallID,
				ToolName:   req.ToolName,
				Surface:    surface,
				ActorID:    actor,
				SessionID:  h.sess.id,
				RunID:      h.id,
				Decision:   dec.Decision,
				Scope:      dec.Scope,
				Feedback:   dec.Feedback,
				TaintAware: dec.TaintAware,
			}, nil
		},
		Compactor:          h.rt.compactor,
		HooksEngine:        h.rt.hooksEngine,
		Interceptors:       h.rt.interceptors,
		SteerSource:        steerSrc,
		FollowUpQueue:      h.sess.followUpQueue,
		Coordinator:        h.rt.coordinator,
		SubagentDispatcher: h.rt.subagentDispatcher,
		Redactor:           h.rt.redactor,
		AuditSink:          h.rt.auditSink,
		StandardMetrics:    h.rt.stdMetrics,
		Tracer:             h.rt.tracer,
		FinishGuards:       h.rt.finishGuards,
		Surface:            h.rt.cfg.Surface,
		Clock:              h.rt.clock,
		CheckContinue: func(ctx context.Context) error {
			if leaseChecker != nil {
				if lerr := leaseChecker.CheckLease(ctx, h.sess.key, h.id); lerr != nil {
					return fmt.Errorf("%w: %v", ErrLeaseLost, lerr)
				}
			}
			return nil
		},
		EventEmitter: func(typ events.EventType, payload any) {
			// Suppress Engine's internal terminal events; RunHandle emits terminal events
			// deterministically in finalize() AFTER SaveRunSnapshot completes!
			if typ == events.EventRunDone || typ == events.EventRunError {
				return
			}
			if typ == events.EventRunStart && h.suppressRunStart.Load() {
				return
			}
			h.handleEngineEvent(typ, payload)
		},
	}

	eng, err := react.NewEngine(engCfg)
	if err != nil {
		return "", react.StopError, 0, 0, err
	}

	prompt := h.input.Text
	askAnswer := ""
	for {
		res, rErr := eng.Run(h.runCtx, react.RunConfig{
			SessionID:         h.sess.id,
			RunID:             h.id,
			Title:             h.sess.Meta().Title,
			WorkspaceDir:      h.sess.Meta().WorkspaceDir,
			OwnerID:           h.sess.ownerID,
			NodeID:            h.rt.cfg.NodeID,
			UserPrompt:        prompt,
			AskUserAnswer:     askAnswer,
			ActivePaths:       h.input.ActivePaths,
			Effort:            effort,
			UltraConcurrent:   h.input.UltraConcurrent,
			MaxTurns:          h.input.MaxTurns,
			MaxToolCalls:      h.input.MaxToolCalls,
			AutoDrainFollowUp: true,
			LeaseToken:        h.leaseToken,
		})
		if res != nil {
			turnsUsed += res.TurnsUsed
			toolsUsed += res.ToolsUsed
			if res.FinalText != "" {
				finalText = res.FinalText
			}
		}
		if rErr != nil {
			sr := react.StopError
			if res != nil && res.StopReason != "" {
				sr = res.StopReason
			} else if errors.Is(rErr, context.Canceled) || errors.Is(rErr, context.DeadlineExceeded) {
				sr = react.StopCancelled
			} else if errors.Is(rErr, spi.ErrLeaseLost) {
				sr = react.StopLeaseLost
			}
			return finalText, sr, turnsUsed, toolsUsed, rErr
		}

		// Interactive ask_user pause/resume loop (FUN-117 §3 & G-03).
		if res != nil && res.StopReason == react.StopAskUser && res.PendingAskUser != nil {
			ans, wErr := h.waitAskUserInteractive(h.runCtx, *res.PendingAskUser)
			if wErr != nil {
				return finalText, react.StopCancelled, turnsUsed, toolsUsed, wErr
			}
			h.suppressRunStart.Store(true)
			prompt = ""
			askAnswer = formatAskUserAnswers(ans)
			continue
		}

		if res != nil && res.StopReason != "" {
			stopReason = res.StopReason
		} else {
			stopReason = react.StopCompleted
		}
		h.sess.mu.Lock()
		h.sess.lastTurnHistory = append(slices.Clone(baseHistory), eng.History()...)
		h.sess.mu.Unlock()
		return finalText, stopReason, turnsUsed, toolsUsed, nil
	}
}

type historyPrefixProvider struct {
	base   llm.Provider
	prefix []llm.Message
}

func (p *historyPrefixProvider) Stream(ctx context.Context, req llm.Request) (<-chan llm.StreamEvent, error) {
	cp := req
	cp.Messages = make([]llm.Message, 0, len(p.prefix)+len(req.Messages))
	cp.Messages = append(cp.Messages, p.prefix...)
	cp.Messages = append(cp.Messages, req.Messages...)
	return p.base.Stream(ctx, cp)
}

func (p *historyPrefixProvider) CountTokens(ctx context.Context, req llm.Request) (int64, error) {
	cp := req
	cp.Messages = make([]llm.Message, 0, len(p.prefix)+len(req.Messages))
	cp.Messages = append(cp.Messages, p.prefix...)
	cp.Messages = append(cp.Messages, req.Messages...)
	return p.base.CountTokens(ctx, cp)
}

func (p *historyPrefixProvider) ListModels(ctx context.Context) ([]llm.ModelInfo, error) {
	return p.base.ListModels(ctx)
}

func (p *historyPrefixProvider) Embed(ctx context.Context, req llm.EmbedRequest) (*llm.EmbedResponse, error) {
	return p.base.Embed(ctx, req)
}

func formatAskUserAnswers(ans AskUserAnswers) string {
	if strings.TrimSpace(ans.Text) != "" && len(ans.Answers) == 0 {
		return strings.TrimSpace(ans.Text)
	}
	b, err := json.Marshal(ans)
	if err != nil {
		return ans.Text
	}
	return string(b)
}

func (h *RunHandle) handleEngineEvent(typ events.EventType, payload any) {
	now := h.rt.clock().UTC()
	seq := h.publishEvent(h.runCtx, typ, payload)

	// Fast path for high-frequency streaming deltas: update lightweight fields without deep session rebuilds!
	switch typ {
	case events.EventContentDelta:
		var delta string
		if p, ok := payload.(events.ContentDeltaPayload); ok {
			delta = p.Delta
		} else if p, ok := payload.(*events.ContentDeltaPayload); ok && p != nil {
			delta = p.Delta
		}
		h.stateMu.Lock()
		h.working.Phase = "streaming"
		h.working.FinalText += delta
		h.working.ExecutionSummary.FinalText = h.working.FinalText
		if seq > h.working.LastSeq {
			h.working.LastSeq = seq
		}
		h.working.UpdatedAt = now
		// Deep-clone mutable slices before publishing atomic snapshot to avoid reader/writer races.
		h.swapSnapshotLocked()
		h.stateMu.Unlock()
		return

	case events.EventThinkDelta:
		h.stateMu.Lock()
		h.working.Phase = "thinking"
		if seq > h.working.LastSeq {
			h.working.LastSeq = seq
		}
		h.working.UpdatedAt = now
		h.swapSnapshotLocked()
		h.stateMu.Unlock()
		return
	}

	// Structured state updates for control events.
	h.stateMu.Lock()
	if seq > h.working.LastSeq {
		h.working.LastSeq = seq
	}
	h.working.UpdatedAt = now

	switch typ {
	case events.EventRunStart:
		h.working.Phase = "running"
		if p, ok := payload.(events.RunStartPayload); ok {
			if p.Model != "" {
				h.working.Model = p.Model
			}
			if p.Title != "" {
				h.working.Title = p.Title
			}
		}

	case events.EventStepUpdate:
		if p, ok := payload.(events.StepUpdatePayload); ok {
			if p.Phase != "" {
				h.working.Phase = p.Phase
			}
			if p.CapabilityChanged != nil && len(p.CapabilityChanged.Active) > 0 {
				h.working.ActiveCapabilities = nonNilStrings(p.CapabilityChanged.Active)
				h.sess.mu.Lock()
				h.sess.activeCaps = nonNilStrings(p.CapabilityChanged.Active)
				h.sess.mu.Unlock()
			}
		}

	case events.EventTaskSync:
		if p, ok := payload.(events.TaskSyncPayload); ok {
			h.working.TaskList = make([]events.TaskItem, len(p.Tasks))
			copy(h.working.TaskList, p.Tasks)
			h.sess.mu.Lock()
			h.sess.tasks = slices.Clone(p.Tasks)
			h.sess.mu.Unlock()
		}

	case events.EventArtifactUpsert:
		if p, ok := payload.(events.ArtifactUpsertPayload); ok {
			replaced := false
			for i := range h.working.ArtifactCards {
				if h.working.ArtifactCards[i].ID == p.ID {
					h.working.ArtifactCards[i] = p
					replaced = true
					break
				}
			}
			if !replaced {
				h.working.ArtifactCards = append(h.working.ArtifactCards, p)
			}
			h.sess.mu.Lock()
			if _, exists := h.sess.artifacts[p.ID]; !exists {
				h.sess.artifactOrder = append(h.sess.artifactOrder, p.ID)
			}
			h.sess.artifacts[p.ID] = p
			h.sess.publishSnapshotsLocked()
			h.sess.mu.Unlock()
		}

	case events.EventSubagentUpdate:
		if p, ok := payload.(events.SubagentUpdatePayload); ok {
			iso := spi.IsolationLightweight
			if p.Isolation != "" {
				if parsed, err := spi.ParseSubagentIsolation(p.Isolation); err == nil {
					iso = parsed
				}
			}
			sv := SubagentView{
				ID:               p.SubagentID,
				ParentID:         p.ParentAgentID,
				SessionID:        h.sess.id,
				RunID:            h.id,
				Name:             p.Name,
				Role:             p.Role,
				Isolation:        iso,
				IsolationBackend: p.IsolationBackend,
				Status:           spi.SubagentStatus(p.Status),
				NodeID:           h.rt.cfg.NodeID,
				Steps:            p.StepCount,
				DurationMS:       p.DurationMS,
				CacheHitRatio:    p.CacheHitRatio,
				Summary:          p.Summary,
				Error:            p.Error,
				StartedAt:        now,
			}
			if sv.Status == spi.SubagentStatusCompleted || sv.Status == spi.SubagentStatusFailed || sv.Status == spi.SubagentStatusCancelled {
				sv.FinishedAt = timePtr(now)
			}
			sv.normalize()
			h.sess.mu.Lock()
			h.sess.upsertSubagentLocked(sv)
			h.sess.publishSnapshotsLocked()
			tree := h.sess.buildSubagentTreeLocked()
			h.sess.mu.Unlock()
			h.working.SubagentTree = tree
		}

	case events.EventUsageUpdate:
		if p, ok := payload.(events.UsageUpdatePayload); ok {
			h.working.Turn++
			winRatio := 0.0
			if p.Limit > 0 {
				winRatio = float64(p.Used) / float64(p.Limit)
			}
			h.working.ContextUsage = ContextUsage{
				ContextBreakdown: p.ContextBreakdown,
				Used:             p.Used,
				Limit:            p.Limit,
				HeadroomTokens:   p.HeadroomTokens,
				WindowRatio:      winRatio,
				InputTokens:      p.InputTokens,
				OutputTokens:     p.OutputTokens,
				ReasoningTokens:  p.ReasoningTokens,
				TotalTokens:      p.TotalTokens,
				CacheReadTokens:  p.CacheReadTokens,
				CacheWriteTokens: p.CacheWriteTokens,
				CacheHitRatio:    p.CacheHitRatio,
				CacheKnown:       p.CacheKnown,
				CostUSD:          p.CostUSD,
				CostKnown:        p.CostKnown,
			}
			if p.CacheKnown {
				h.working.PrefixHitRate = p.CacheHitRatio
			}
			model := p.Model
			if model == "" {
				model = h.working.Model
			}
			h.sess.mu.Lock()
			ub := h.sess.usageByModel[model]
			ub.InputTokens += p.InputTokens
			ub.OutputTokens += p.OutputTokens
			ub.CacheReadTokens += p.CacheReadTokens
			ub.CacheWriteTokens += p.CacheWriteTokens
			ub.TotalTokens += p.TotalTokens
			ub.CostUSD += p.CostUSD
			ub.Calls++
			h.sess.usageByModel[model] = ub
			h.sess.totalUsage.InputTokens += p.InputTokens
			h.sess.totalUsage.OutputTokens += p.OutputTokens
			h.sess.totalUsage.CacheReadTokens += p.CacheReadTokens
			h.sess.totalUsage.CacheWriteTokens += p.CacheWriteTokens
			h.sess.totalUsage.TotalTokens += p.TotalTokens
			h.sess.totalUsage.CostUSD += p.CostUSD
			h.sess.totalUsage.Calls++
			if p.CacheKnown {
				h.sess.prefixHitRate = p.CacheHitRatio
			}
			h.sess.publishSnapshotsLocked()
			h.sess.mu.Unlock()
		}

	case events.EventCompactionNotice:
		if p, ok := payload.(events.CompactionNoticePayload); ok && p.Phase == events.CompactionPhaseDone {
			h.working.CompactionStats.TriggerCount++
			h.working.CompactionStats.TokensReclaimed += p.TokensSaved
			h.working.CompactionStats.LastStage = p.Stage
			h.working.CompactionStats.LastCompactedAt = timePtr(now)
			h.sess.mu.Lock()
			h.sess.compactionStats = h.working.CompactionStats
			h.sess.mu.Unlock()
		}
	}

	h.swapSnapshotLocked()
	h.stateMu.Unlock()
}

func (h *RunHandle) releaseLiveSlotAndLease() {
	h.stateMu.Lock()
	if h.released {
		h.stateMu.Unlock()
		return
	}
	h.released = true
	h.stateMu.Unlock()

	// Remove from runtime live tracker and session active slot immediately!
	h.rt.mu.Lock()
	if cur, ok := h.rt.activeRuns[h.sess.key]; ok && cur == h {
		delete(h.rt.activeRuns, h.sess.key)
	}
	delete(h.rt.runsByID, h.id)
	h.rt.mu.Unlock()

	h.sess.mu.Lock()
	if h.sess.activeRun == h {
		h.sess.activeRun = nil
	}
	h.sess.mu.Unlock()

	if h.rt.coordinator != nil && h.leaseToken != nil {
		_ = h.rt.coordinator.ReleaseLease(context.Background(), *h.leaseToken)
	}
}

// finalize executes terminal state assembly, SaveRunSnapshot (with FUN-117 §4 4-step
// failure degradation), terminal event publication, and live-slot/lease release.
func (h *RunHandle) finalize(
	finalText string,
	stopReason react.StopReason,
	turnsUsed int,
	toolsUsed int,
	leafID string,
	runErr error,
) {
	now := h.rt.clock().UTC()
	durMS := now.Sub(h.startedAt).Milliseconds()
	if durMS < 0 {
		durMS = 0
	}

	status := RunStatusCompleted
	errText := ""
	if runErr != nil {
		if stopReason == react.StopCancelled || errors.Is(runErr, context.Canceled) || errors.Is(runErr, context.DeadlineExceeded) {
			status = RunStatusCancelled
			stopReason = react.StopCancelled
		} else {
			status = RunStatusFailed
			if stopReason == "" {
				stopReason = react.StopError
			}
		}
		errText, _ = h.rt.redactor.RedactString(runErr.Error())
	} else if stopReason == react.StopCancelled {
		status = RunStatusCancelled
	}

	h.sess.mu.RLock()
	compStats := h.sess.compactionStats
	if compStats.LastCompactedAt != nil {
		t := compStats.LastCompactedAt.UTC()
		compStats.LastCompactedAt = &t
	}
	h.sess.mu.RUnlock()

	h.stateMu.Lock()
	h.working.Status = status
	h.working.StopReason = stopReason
	h.working.Phase = string(status)
	if turnsUsed > h.working.Turn {
		h.working.Turn = turnsUsed
	}
	h.working.LeafEntryID = leafID
	if finalText != "" {
		h.working.FinalText = finalText
	}
	h.working.Error = errText
	h.working.PartialSaved = leafID != ""
	h.working.PendingApproval = nil
	h.working.PendingAskUser = nil
	h.working.SubagentTree = h.sess.Subagents()
	h.working.CompactionStats = compStats
	h.working.ExecutionSummary = ExecutionSummary{
		Status:     status,
		StopReason: stopReason,
		TurnsUsed:  h.working.Turn,
		ToolsUsed:  toolsUsed,
		DurationMS: durMS,
		FinalText:  h.working.FinalText,
	}
	h.working.UpdatedAt = now
	h.working.FinishedAt = timePtr(now)
	h.working.Normalize()

	// Pre-compute next sequence so persisted snapshot matches post-terminal snapshot exactly!
	candidateSnap := h.working.Clone()
	h.stateMu.Unlock()

	// Persist final RunSnapshot to RuntimeStore.
	storeCtx := h.rt.ctxWithOwner(context.Background(), h.sess.ownerID, nil)
	persistErr := h.rt.store.SaveRunSnapshot(storeCtx, candidateSnap)
	if persistErr != nil {
		// =========================================================================
		// FUN-117 §4 4-Step Deterministic Degradation on SaveRunSnapshot failure:
		// 1. Immediately remove runID from live tracker & release active slot/lease
		// 2. Mark in-memory terminal snapshot RunFailed / StopError + redacted reason
		// 3. Emit terminal run.error event (partial_saved: false) so subscribers unblock
		// 4. Return wrapped ErrSnapshotPersistFailed from run.Wait(ctx)
		// =========================================================================
		h.releaseLiveSlotAndLease()

		redactedPersistMsg, _ := h.rt.redactor.RedactString(persistErr.Error())
		wrappedErr := fmt.Errorf("%w: %s", ErrSnapshotPersistFailed, redactedPersistMsg)

		h.stateMu.Lock()
		h.working.Status = RunStatusFailed
		h.working.StopReason = react.StopError
		h.working.Phase = string(RunStatusFailed)
		h.working.PartialSaved = false
		h.working.Error = redactedPersistMsg
		h.working.ExecutionSummary.Status = RunStatusFailed
		h.working.ExecutionSummary.StopReason = react.StopError
		h.working.UpdatedAt = h.rt.clock().UTC()
		h.working.FinishedAt = timePtr(h.working.UpdatedAt)
		h.waitErr = wrappedErr
		h.finalized = true
		h.swapSnapshotLocked()
		h.stateMu.Unlock()

		h.publishEvent(context.Background(), events.EventRunError, events.RunErrorPayload{
			Code:         "ERR_SNAPSHOT_PERSIST_FAILED",
			Message:      redactedPersistMsg,
			PartialSaved: false,
			Resumable:    false,
			LeafEntryID:  leafID,
		})

		close(h.doneCh)
		return
	}

	// Normal persistence succeeded: emit terminal event, re-sync final LastSeq, release live slot & lease!
	if runErr != nil {
		code := react.ErrCodeProviderFailed
		switch {
		case errors.Is(runErr, context.Canceled), errors.Is(runErr, context.DeadlineExceeded):
			code = react.ErrCodeRunCancelled
		case errors.Is(runErr, spi.ErrLeaseLost):
			code = react.ErrCodeLeaseLost
		case errors.Is(runErr, spi.ErrQuotaExceeded):
			code = react.ErrCodeQuotaExceeded
		}
		h.publishEvent(context.Background(), events.EventRunError, events.RunErrorPayload{
			Code:         code,
			Message:      errText,
			PartialSaved: leafID != "",
			Resumable:    true,
			LeafEntryID:  leafID,
		})
	} else {
		var usagePayload *events.UsageUpdatePayload
		if candidateSnap.ContextUsage.Used > 0 || candidateSnap.ContextUsage.TotalTokens > 0 {
			u := events.UsageUpdatePayload{
				ContextBreakdown: candidateSnap.ContextUsage.ContextBreakdown,
				Used:             candidateSnap.ContextUsage.Used,
				Limit:            candidateSnap.ContextUsage.Limit,
				HeadroomTokens:   candidateSnap.ContextUsage.HeadroomTokens,
				InputTokens:      candidateSnap.ContextUsage.InputTokens,
				OutputTokens:     candidateSnap.ContextUsage.OutputTokens,
				ReasoningTokens:  candidateSnap.ContextUsage.ReasoningTokens,
				TotalTokens:      candidateSnap.ContextUsage.TotalTokens,
				CacheReadTokens:  candidateSnap.ContextUsage.CacheReadTokens,
				CacheWriteTokens: candidateSnap.ContextUsage.CacheWriteTokens,
				CacheHitRatio:    candidateSnap.ContextUsage.CacheHitRatio,
				CacheKnown:       candidateSnap.ContextUsage.CacheKnown,
				CostUSD:          candidateSnap.ContextUsage.CostUSD,
				CostKnown:        candidateSnap.ContextUsage.CostKnown,
				Model:            candidateSnap.Model,
				DurationMS:       durMS,
			}
			usagePayload = &u
		}
		h.publishEvent(context.Background(), events.EventRunDone, events.RunDonePayload{
			RunID:       h.id,
			SessionID:   h.sess.id,
			StopReason:  string(stopReason),
			LeafEntryID: leafID,
			TurnsUsed:   candidateSnap.ExecutionSummary.TurnsUsed,
			ToolsUsed:   toolsUsed,
			DurationMS:  durMS,
			Usage:       usagePayload,
		})
	}

	// Persist final LastSeq synchronously so live Snapshot() and restarted LoadRunSnapshot() are 100% byte-identical!
	h.stateMu.Lock()
	h.working.UpdatedAt = candidateSnap.UpdatedAt
	h.working.FinishedAt = candidateSnap.FinishedAt
	finalSnap := h.working.Clone()
	h.waitErr = runErr
	h.finalized = true
	h.snap.Store(&finalSnap)
	h.stateMu.Unlock()

	_ = h.rt.store.SaveRunSnapshot(storeCtx, finalSnap)

	h.releaseLiveSlotAndLease()
	close(h.doneCh)

	// Auto-drain FIFO FollowUpQueue after clean completion when session & runtime remain open.
	if status == RunStatusCompleted && h.rt.shutdownCtx.Err() == nil && !h.sess.IsClosed() {
		if next, ok := h.sess.followUpQueue.Dequeue(); ok && strings.TrimSpace(next.Prompt) != "" {
			nextCtx := h.rt.ctxWithOwner(h.rt.shutdownCtx, h.sess.ownerID, nil)
			_, _ = h.sess.StartRun(nextCtx, PromptInput{
				Text:     next.Prompt,
				Metadata: next.Metadata,
			})
		}
	}
}

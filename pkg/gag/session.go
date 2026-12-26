package gag

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"

	"github.com/peter061112/gag/pkg/compaction"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/llm"
	"github.com/peter061112/gag/pkg/react"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/stream"
	"github.com/peter061112/gag/pkg/tools"
)

// Session is a long-lived in-process handle representing an agent session, supporting
// lock-free real-time queries (Resources, Subagents, DAGTree), live turn control,
// mid-session dynamic tools, manual compaction, DAG branching, metadata governance, and export.
type Session struct {
	rt      *Runtime
	id      string
	ownerID string
	key     spi.RunKey

	mu              sync.RWMutex
	closed          bool
	meta            SessionMeta
	activeRun       *RunHandle
	lastRun         *RunHandle
	dagNodes        []DAGNode
	dagByID         map[string]int
	headID          string
	branchLabels    map[string]string
	history         []llm.Message
	lastTurnHistory []llm.Message
	artifacts       map[string]events.ArtifactUpsertPayload
	artifactOrder   []string
	attachments     []AttachmentRef
	subagents       map[string]*SubagentView
	subagentOrder   []string
	sandboxLeases   []SandboxLeaseView
	usageByModel    map[string]UsageBreakdown
	usageBySubagent map[string]UsageBreakdown
	totalUsage      UsageBreakdown
	compactionStats CompactionStats
	tasks           []events.TaskItem
	activeCaps      []string
	prefixHash      string
	prefixHitRate   float64
	toolSources     map[string]string

	toolRegistry  *tools.Registry
	steerSource   react.SteerSource
	followUpQueue *react.FollowUpQueue
	leaseChecker  LeaseChecker
	toolAuth      ToolAuthProvider
	broker        *stream.Broker

	// Lock-free atomic snapshots guaranteeing < 50us p99 reads with zero write contention.
	resSnap  atomic.Pointer[SessionResources]
	subSnap  atomic.Pointer[[]SubagentView]
	dagSnap  atomic.Pointer[SessionDAG]
	metaSnap atomic.Pointer[SessionMeta]
}

func cloneToolRegistry(base *tools.Registry) *tools.Registry {
	reg := tools.NewRegistry(tools.RegistryConfig{
		CachePolicy:        tools.CachePolicyPreservePrefix,
		EnableTier2Gateway: true,
	})
	if base == nil {
		return reg
	}
	snap := base.Snapshot()
	seen := make(map[string]struct{})
	addFromBase := func(name string) {
		if _, already := seen[name]; already {
			return
		}
		if t, ok := snap.GetTool(name); ok && t != nil {
			seen[name] = struct{}{}
			if capID := t.Spec().Capability; capID != "" && snap.IsCapabilityActive(capID) {
				reg.ActivateCapabilities(capID)
			}
			_ = reg.Register(t)
		}
	}
	for _, spec := range snap.VisibleSpecs {
		addFromBase(spec.Name)
	}
	for _, res := range base.Search("", "", 1<<20) {
		addFromBase(res.Spec.Name)
	}
	return reg
}

func newSession(rt *Runtime, key spi.RunKey, meta SessionMeta, openOpts sessionOpenOptions) *Session {
	meta.normalize()

	// Always clone baseToolRegistry per session so dynamic AddTools/RemoveTools/extraTools
	// remain strictly isolated per session/tenant and never mutate shared runtime state.
	reg := cloneToolRegistry(rt.baseToolRegistry)

	toolSources := make(map[string]string)
	for _, spec := range reg.ListVisible() {
		toolSources[spec.Name] = "builtin"
	}
	for _, t := range rt.initialTools {
		if t != nil {
			_ = reg.Register(t)
			toolSources[t.Spec().Name] = "sdk"
		}
	}
	for _, t := range openOpts.extraTools {
		if t != nil {
			_ = reg.Register(t)
			toolSources[t.Spec().Name] = "session"
		}
	}
	prefixHash := reg.FreezeEpoch()

	steerSrc := openOpts.steerSource
	if steerSrc == nil {
		steerSrc = rt.steerSource
	}
	if steerSrc == nil {
		steerSrc = react.NewMemSteerSource()
	}
	lc := openOpts.leaseChecker
	if lc == nil {
		lc = rt.leaseChecker
	}
	ta := openOpts.toolAuth
	if ta == nil {
		ta = rt.toolAuthProvider
	}

	b := stream.NewBroker(stream.Config{
		SessionID: meta.ID,
		Redactor:  rt.redactor,
		Spiller:   stream.NewMemoryArtifactSpiller("artifact://" + meta.ID),
		Metrics:   rt.stdMetrics,
	})

	s := &Session{
		rt:              rt,
		id:              meta.ID,
		ownerID:         key.OwnerID,
		key:             key,
		meta:            meta,
		dagNodes:        make([]DAGNode, 0),
		dagByID:         make(map[string]int),
		headID:          meta.HeadEntryID,
		branchLabels:    make(map[string]string),
		history:         make([]llm.Message, 0),
		artifacts:       make(map[string]events.ArtifactUpsertPayload),
		artifactOrder:   make([]string, 0),
		attachments:     make([]AttachmentRef, 0),
		subagents:       make(map[string]*SubagentView),
		subagentOrder:   make([]string, 0),
		sandboxLeases:   make([]SandboxLeaseView, 0),
		usageByModel:    make(map[string]UsageBreakdown),
		usageBySubagent: make(map[string]UsageBreakdown),
		tasks:           make([]events.TaskItem, 0),
		activeCaps:      make([]string, 0),
		prefixHash:      prefixHash,
		toolSources:     toolSources,
		toolRegistry:    reg,
		steerSource:     steerSrc,
		followUpQueue:   react.NewFollowUpQueue(),
		leaseChecker:    lc,
		toolAuth:        ta,
		broker:          b,
	}

	s.mu.Lock()
	s.publishSnapshotsLocked()
	s.mu.Unlock()
	return s
}

func (s *Session) hydrateFromStore(nodes []DAGNode, runs []RunSnapshot) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, n := range nodes {
		cp := n.Clone()
		if _, dup := s.dagByID[cp.ID]; dup {
			continue
		}
		s.dagByID[cp.ID] = len(s.dagNodes)
		s.dagNodes = append(s.dagNodes, cp)
		if cp.BranchLabel != "" {
			s.branchLabels[cp.ID] = cp.BranchLabel
		}
		if s.headID == "" {
			s.headID = cp.ID
		}
	}
	// Reconstruct parent -> children adjacency links deterministically across restarts.
	for i := range s.dagNodes {
		pid := s.dagNodes[i].ParentID
		if pid == "" {
			continue
		}
		if pIdx, ok := s.dagByID[pid]; ok {
			if !slices.Contains(s.dagNodes[pIdx].Children, s.dagNodes[i].ID) {
				s.dagNodes[pIdx].Children = append(s.dagNodes[pIdx].Children, s.dagNodes[i].ID)
			}
		}
	}
	if s.meta.HeadEntryID != "" {
		if _, ok := s.dagByID[s.meta.HeadEntryID]; ok {
			s.headID = s.meta.HeadEntryID
		}
	} else if len(s.dagNodes) > 0 {
		s.headID = s.dagNodes[len(s.dagNodes)-1].ID
	}
	s.rebuildHistoryLocked()

	for _, rs := range runs {
		for _, art := range rs.ArtifactCards {
			if _, exists := s.artifacts[art.ID]; !exists {
				s.artifactOrder = append(s.artifactOrder, art.ID)
			}
			s.artifacts[art.ID] = art
		}
		for _, sv := range rs.SubagentTree {
			s.upsertSubagentRecursiveLocked(sv)
		}
		if rs.CompactionStats.TriggerCount > s.compactionStats.TriggerCount {
			s.compactionStats = rs.CompactionStats
		}
		if len(rs.TaskList) > 0 {
			s.tasks = slices.Clone(rs.TaskList)
		}
		if rs.PrefixHash != "" {
			s.prefixHash = rs.PrefixHash
		}
		if rs.PrefixHitRate > 0 {
			s.prefixHitRate = rs.PrefixHitRate
		}
		if rs.ContextUsage.TotalTokens > 0 || rs.ContextUsage.InputTokens > 0 {
			model := rs.Model
			if model == "" {
				model = s.meta.Model
			}
			ub := s.usageByModel[model]
			ub.InputTokens += rs.ContextUsage.InputTokens
			ub.OutputTokens += rs.ContextUsage.OutputTokens
			ub.CacheReadTokens += rs.ContextUsage.CacheReadTokens
			ub.CacheWriteTokens += rs.ContextUsage.CacheWriteTokens
			ub.TotalTokens += rs.ContextUsage.TotalTokens
			ub.CostUSD += rs.ContextUsage.CostUSD
			ub.Calls++
			s.usageByModel[model] = ub
			s.totalUsage.InputTokens += rs.ContextUsage.InputTokens
			s.totalUsage.OutputTokens += rs.ContextUsage.OutputTokens
			s.totalUsage.CacheReadTokens += rs.ContextUsage.CacheReadTokens
			s.totalUsage.CacheWriteTokens += rs.ContextUsage.CacheWriteTokens
			s.totalUsage.TotalTokens += rs.ContextUsage.TotalTokens
			s.totalUsage.CostUSD += rs.ContextUsage.CostUSD
			s.totalUsage.Calls++
		}
	}

	s.publishSnapshotsLocked()
}

// ID returns the session's identifier.
func (s *Session) ID() string { return s.id }

// OwnerID returns the canonical owner identifier for this session.
func (s *Session) OwnerID() string { return s.ownerID }

// RunKey returns the composite dual key spi.RunKey{OwnerID, SessionID}.
func (s *Session) RunKey() spi.RunKey { return s.key }

// Broker returns the session-level zero-copy StreamBroker.
func (s *Session) Broker() *stream.Broker { return s.broker }

// Meta returns a lock-free defensive copy of the session's metadata.
func (s *Session) Meta() SessionMeta {
	ptr := s.metaSnap.Load()
	if ptr == nil {
		return SessionMeta{ID: s.id, OwnerID: s.ownerID, Tags: make([]string, 0)}
	}
	return ptr.Clone()
}

// IsClosed reports whether the session handle has been closed.
func (s *Session) IsClosed() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.closed
}

// ActiveRun returns the currently running RunHandle, or nil if idle.
func (s *Session) ActiveRun() *RunHandle {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.activeRun
}

// Resources returns a lock-free defensive copy of the session's full resource ledger (FUN-117 §2).
func (s *Session) Resources() SessionResources {
	ptr := s.resSnap.Load()
	if ptr == nil {
		r := SessionResources{SessionID: s.id}
		r.Normalize()
		return r
	}
	return ptr.Clone()
}

// Subagents returns a lock-free defensive copy of the nested subagent tree (FUN-117 §2).
func (s *Session) Subagents() []SubagentView {
	ptr := s.subSnap.Load()
	if ptr == nil || len(*ptr) == 0 {
		return make([]SubagentView, 0)
	}
	src := *ptr
	out := make([]SubagentView, len(src))
	for i := range src {
		out[i] = src[i].Clone()
	}
	return out
}

// Subagent looks up a single SubagentView by ID from the lock-free snapshot (FUN-117 §2).
func (s *Session) Subagent(id string) (SubagentView, bool) {
	if strings.TrimSpace(id) == "" {
		return SubagentView{}, false
	}
	ptr := s.subSnap.Load()
	if ptr == nil {
		return SubagentView{}, false
	}
	if found, ok := findSubagentInTree(*ptr, id); ok {
		return found.Clone(), true
	}
	return SubagentView{}, false
}

func findSubagentInTree(nodes []SubagentView, id string) (SubagentView, bool) {
	for i := range nodes {
		if nodes[i].ID == id {
			return nodes[i], true
		}
		if len(nodes[i].Children) > 0 {
			if found, ok := findSubagentInTree(nodes[i].Children, id); ok {
				return found, true
			}
		}
	}
	return SubagentView{}, false
}

// DAGTree returns a lock-free defensive copy of the session's branchable DAG tree (FUN-117 §2).
func (s *Session) DAGTree() SessionDAG {
	ptr := s.dagSnap.Load()
	if ptr == nil {
		d := SessionDAG{SessionID: s.id}
		d.Normalize()
		return d
	}
	return ptr.Clone()
}

// StartTurn is an alias for StartRun aligned with FUN-117 §1.
func (s *Session) StartTurn(ctx context.Context, input PromptInput) (*RunHandle, error) {
	return s.StartRun(ctx, input)
}

// StartRun launches an asynchronous ReAct turn under dual-key spi.RunKey{OwnerID, SessionID},
// immediately returning a live *RunHandle for streaming, queries, and real-time control.
func (s *Session) StartRun(ctx context.Context, input PromptInput) (*RunHandle, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if p, ok := spi.PrincipalFromContext(ctx); ok && p.IsReadOnly() {
		return nil, ErrReadOnlyContext
	}

	s.rt.mu.Lock()
	if s.rt.closed {
		s.rt.mu.Unlock()
		return nil, ErrRuntimeClosed
	}
	if _, active := s.rt.activeRuns[s.key]; active {
		s.rt.mu.Unlock()
		return nil, ErrRunActive
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		s.rt.mu.Unlock()
		return nil, ErrSessionClosed
	}
	if s.meta.Archived {
		s.mu.Unlock()
		s.rt.mu.Unlock()
		return nil, ErrSessionArchived
	}
	if s.activeRun != nil {
		s.mu.Unlock()
		s.rt.mu.Unlock()
		return nil, ErrRunActive
	}

	if s.rt.fakeTurnHandler == nil && s.rt.provider == nil {
		s.mu.Unlock()
		s.rt.mu.Unlock()
		return nil, ErrProviderRequired
	}

	runID := strings.TrimSpace(input.RunID)
	if runID == "" {
		runID = s.rt.nextID("run")
	}

	// Verify external lease checker and acquire coordinator lease before claiming active slot.
	leaseCtx := s.rt.ctxWithOwner(ctx, s.ownerID, nil)
	if s.leaseChecker != nil {
		if err := s.leaseChecker.CheckLease(leaseCtx, s.key, runID); err != nil {
			s.mu.Unlock()
			s.rt.mu.Unlock()
			return nil, fmt.Errorf("%w: %v", ErrLeaseLost, err)
		}
	}

	var leaseToken *spi.LeaseToken
	if s.rt.coordinator != nil {
		tok, err := s.rt.coordinator.AcquireLease(leaseCtx, spi.LeaseRequest{
			OwnerID:   s.ownerID,
			SessionID: s.id,
			RunID:     runID,
			NodeID:    s.rt.cfg.NodeID,
			TTL:       s.rt.cfg.LeaseTTL,
			Limits:    s.rt.cfg.LeaseLimits,
		})
		if err != nil {
			s.mu.Unlock()
			s.rt.mu.Unlock()
			return nil, err
		}
		leaseToken = &tok
	}

	rh := newRunHandle(s, runID, input, leaseToken, ctx)
	s.activeRun = rh
	s.lastRun = rh
	s.rt.activeRuns[s.key] = rh
	s.rt.runsByID[runID] = rh
	// Register with runWG while still holding s.rt.mu (and verified !s.rt.closed)
	// so concurrent Runtime.Shutdown cannot race runWG.Wait() against runWG.Add(1).
	s.rt.runWG.Add(1)
	s.mu.Unlock()
	s.rt.mu.Unlock()

	go rh.execute()

	return rh, nil
}

// FollowUp queues a follow-up user turn on the session's FIFO follow-up queue (FUN-117 §3).
func (s *Session) FollowUp(ctx context.Context, msg string) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	s.mu.RLock()
	closed := s.closed
	archived := s.meta.Archived
	s.mu.RUnlock()
	if closed {
		return ErrSessionClosed
	}
	if archived {
		return ErrSessionArchived
	}
	trimmed := strings.TrimSpace(msg)
	if trimmed == "" {
		return fmt.Errorf("%w: follow-up message must not be empty", ErrInvalidArgument)
	}
	s.followUpQueue.Enqueue(trimmed, nil)
	return nil
}

// ResolveApproval forwards an interactive approval resolution to the session's active run.
func (s *Session) ResolveApproval(ctx context.Context, reqID string, decision ApprovalDecision) error {
	run := s.ActiveRun()
	if run == nil {
		return ErrApprovalNotFound
	}
	return run.ResolveApproval(ctx, reqID, decision)
}

// ResolveAskUser forwards structured clarification answers to the session's active run.
func (s *Session) ResolveAskUser(ctx context.Context, reqID string, answers AskUserAnswers) error {
	run := s.ActiveRun()
	if run == nil {
		return ErrAskUserNotFound
	}
	return run.ResolveAskUser(ctx, reqID, answers)
}

// CancelSubagent cancels a specific subagent and its descendants without terminating siblings or parent turn.
func (s *Session) CancelSubagent(ctx context.Context, subID string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()
		return ErrSessionClosed
	}
	_, knownLocal := s.subagents[subID]
	descendants := s.collectSubagentDescendantsLocked(subID)
	s.mu.RUnlock()

	// Check dispatcher as well in case subagent was dispatched externally.
	if !knownLocal {
		if _, err := s.rt.subagentDispatcher.Status(ctx, subID); err != nil {
			return ErrSubagentNotFound
		}
	}

	targets := append([]string{subID}, descendants...)
	for _, tid := range targets {
		_ = s.rt.subagentDispatcher.Cancel(ctx, tid)
	}

	now := s.rt.clock().UTC()
	s.mu.Lock()
	for _, tid := range targets {
		if sv, ok := s.subagents[tid]; ok {
			sv.Status = spi.SubagentStatusCancelled
			sv.FinishedAt = timePtr(now)
			sv.DurationMS = now.Sub(sv.StartedAt).Milliseconds()
		}
	}
	s.publishSnapshotsLocked()
	activeRun := s.activeRun
	s.mu.Unlock()

	for _, tid := range targets {
		if sv, ok := s.Subagent(tid); ok {
			payload := events.SubagentUpdatePayload{
				SubagentID:       sv.ID,
				ParentAgentID:    sv.ParentID,
				Name:             sv.Name,
				Role:             sv.Role,
				Isolation:        string(sv.Isolation),
				IsolationBackend: sv.IsolationBackend,
				Status:           string(spi.SubagentStatusCancelled),
				StepCount:        sv.Steps,
				DurationMS:       sv.DurationMS,
				Summary:          sv.Summary,
				Error:            "cancelled",
			}
			_, _ = s.broker.Publish(ctx, events.EventSubagentUpdate, payload)
			if activeRun != nil {
				activeRun.syncSubagentsFromSession()
				_, _ = activeRun.broker.Publish(ctx, events.EventSubagentUpdate, payload)
			}
		}
	}
	return nil
}

func (s *Session) collectSubagentDescendantsLocked(rootID string) []string {
	var out []string
	queue := []string{rootID}
	visited := map[string]struct{}{rootID: {}}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for id, sv := range s.subagents {
			if sv.ParentID == cur {
				if _, seen := visited[id]; !seen {
					visited[id] = struct{}{}
					out = append(out, id)
					queue = append(queue, id)
				}
			}
		}
	}
	return out
}

// AddTools dynamically registers tools mid-session while preserving KV-Cache prefix stability (FUN-110/FUN-117).
func (s *Session) AddTools(ts ...tools.Tool) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return ErrSessionClosed
	}
	if s.meta.Archived {
		s.mu.Unlock()
		return ErrSessionArchived
	}
	if err := s.toolRegistry.AddTools(ts...); err != nil {
		s.mu.Unlock()
		return err
	}
	for _, t := range ts {
		if t != nil {
			s.toolSources[t.Spec().Name] = "sdk"
		}
	}
	_, s.prefixHash = s.toolRegistry.Zone1ToolsJSON()
	s.publishSnapshotsLocked()
	s.mu.Unlock()
	return nil
}

// RemoveTools dynamically tombstones/removes tools mid-session while preserving KV-Cache prefix stability.
func (s *Session) RemoveTools(names ...string) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return ErrSessionClosed
	}
	if s.meta.Archived {
		s.mu.Unlock()
		return ErrSessionArchived
	}
	if err := s.toolRegistry.RemoveTools(names...); err != nil {
		s.mu.Unlock()
		return err
	}
	_, s.prefixHash = s.toolRegistry.Zone1ToolsJSON()
	s.publishSnapshotsLocked()
	s.mu.Unlock()
	return nil
}

// Compact manually triggers wall-proof context compaction (FUN-108/FUN-117) and returns updated CompactionStats.
func (s *Session) Compact(ctx context.Context, focus string) (CompactionStats, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return CompactionStats{}, err
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return CompactionStats{}, ErrSessionClosed
	}
	if s.meta.Archived {
		s.mu.Unlock()
		return CompactionStats{}, ErrSessionArchived
	}
	histCopy := slices.Clone(s.history)
	model := s.meta.Model
	headID := s.headID
	tasksCopy := slices.Clone(s.tasks)
	capsCopy := slices.Clone(s.activeCaps)
	s.mu.Unlock()

	comp := s.rt.compactor
	if comp == nil {
		comp = compaction.NewCompactor(compaction.CompactorConfig{})
	}
	ctxLimit := s.rt.cfg.ModelCapabilities.ContextLimit
	if ctxLimit <= 0 {
		ctxLimit = DefaultContextWindowLimit
	}
	maxOut := int64(s.rt.cfg.ModelCapabilities.MaxOutput)
	if maxOut <= 0 {
		maxOut = 16_384
	}
	compOpts := s.rt.cfg.CompactionOptions
	if effCap := s.rt.cfg.ModelCapabilities.EffectiveMaxOutputCap(s.rt.cfg.DefaultEffort, compOpts.MaxOutputCap); effCap > 0 {
		compOpts.MaxOutputCap = effCap
	}
	pol, err := compaction.ComputePolicy(ctxLimit, maxOut, compOpts)
	if err != nil {
		return CompactionStats{}, err
	}

	compMsgs := make([]compaction.Message, len(histCopy))
	for i, m := range histCopy {
		parts := make([]compaction.ContentPart, 0, len(m.Content))
		for _, p := range m.Content {
			switch p.Kind {
			case llm.PartKindToolUse:
				parts = append(parts, compaction.ContentPart{Type: "tool_use", ToolUseID: p.ToolCallID, ToolName: p.ToolName, ToolInput: string(p.ToolInput)})
			case llm.PartKindToolResult:
				parts = append(parts, compaction.ContentPart{Type: "tool_result", ToolUseID: p.ToolCallID, ToolName: p.ToolName, Text: p.ToolResultContent, IsError: p.IsError})
			default:
				parts = append(parts, compaction.ContentPart{Type: "text", Text: p.Text})
			}
		}
		compMsgs[i] = compaction.Message{Role: m.Role, Parts: parts}
	}

	_, _ = s.broker.Publish(ctx, events.EventCompactionNotice, events.CompactionNoticePayload{
		Phase: events.CompactionPhaseStart,
		Stage: compaction.Stage2,
		Focus: focus,
	})

	res, err := comp.EvaluateAndCompact(ctx, compaction.CompactRequest{
		Policy:             pol,
		Provider:           s.rt.providerName,
		Model:              model,
		LeafEntryID:        headID,
		SystemPrompt:       s.rt.cfg.BaseSystemPrompt,
		Messages:           compMsgs,
		ForceManual:        true,
		Focus:              focus,
		ActiveCapabilities: capsCopy,
		TaskSnapshot:       tasksCopy,
	})
	if err != nil {
		_, _ = s.broker.Publish(ctx, events.EventCompactionNotice, events.CompactionNoticePayload{
			Phase: events.CompactionPhaseFailed,
			Stage: compaction.Stage2,
			Focus: focus,
			Error: err.Error(),
		})
		return CompactionStats{}, err
	}

	saved := max(int64(0), res.TokensBefore-res.TokensAfter)
	sumText := res.Summary
	if sumText == "" {
		sumText = fmt.Sprintf("compacted %d -> %d tokens", res.TokensBefore, res.TokensAfter)
	}
	sumDigest := sha256.Sum256([]byte(sumText))
	sumHash := hex.EncodeToString(sumDigest[:8])
	now := s.rt.clock().UTC()

	newHist := make([]llm.Message, len(res.Messages))
	for i, cm := range res.Messages {
		parts := make([]llm.ContentPart, 0, len(cm.Parts))
		for _, p := range cm.Parts {
			parts = append(parts, llm.ContentPart{Kind: llm.PartKindText, Text: p.Text})
		}
		newHist[i] = llm.Message{Role: cm.Role, Content: parts}
	}

	compNode := DAGNode{
		ID:              s.rt.nextID("cmp"),
		ParentID:        headID,
		Role:            "system",
		Type:            string(react.NodeCompaction),
		SurfaceOp:       string(react.SurfaceReplace),
		Summary:         sumText,
		CompactionEpoch: res.CompactionEpoch,
		Editable:        false,
		Children:        make([]string, 0),
		CreatedAt:       now,
	}

	s.mu.Lock()
	s.history = newHist
	s.compactionStats.TriggerCount++
	s.compactionStats.TokensReclaimed += saved
	s.compactionStats.LastSummaryHash = sumHash
	s.compactionStats.CompactionEpoch = res.CompactionEpoch
	s.compactionStats.LastStage = res.Stage
	s.compactionStats.LastCompactedAt = timePtr(now)
	statsCopy := s.compactionStats
	s.appendDAGNodeLocked(compNode)
	s.meta.HeadEntryID = compNode.ID
	s.meta.ContentRev++
	s.meta.UpdatedAt = now
	s.meta.LastActiveAt = now
	metaCopy := s.meta.Clone()
	activeRun := s.activeRun
	s.publishSnapshotsLocked()
	s.mu.Unlock()

	storeCtx := s.rt.ctxWithOwner(ctx, s.ownerID, nil)
	_ = s.rt.store.AppendDAGNode(storeCtx, s.id, compNode)
	_ = s.rt.store.SaveSessionMeta(storeCtx, metaCopy)

	notice := events.CompactionNoticePayload{
		Phase:        events.CompactionPhaseDone,
		Stage:        res.Stage,
		TokensBefore: res.TokensBefore,
		TokensAfter:  res.TokensAfter,
		TokensSaved:  saved,
		Focus:        focus,
	}
	_, _ = s.broker.Publish(ctx, events.EventCompactionNotice, notice)
	if activeRun != nil {
		activeRun.recordCompactionStats(statsCopy)
		_, _ = activeRun.broker.Publish(ctx, events.EventCompactionNotice, notice)
	}
	return statsCopy, nil
}

// Fork atomically forks the session DAG at entryID (in-place branch or derived session) (FUN-117 §5).
func (s *Session) Fork(ctx context.Context, entryID string, opts ...ForkOption) (*ForkResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var o forkOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, ErrSessionClosed
	}
	if s.meta.Archived {
		s.mu.Unlock()
		return nil, ErrSessionArchived
	}
	idx, ok := s.dagByID[entryID]
	if !ok {
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: %s", ErrDAGNodeNotFound, entryID)
	}

	ancestry := s.ancestryLocked(entryID)
	if o.createSession {
		baseMeta := s.meta.Clone()
		s.mu.Unlock()

		title := strings.TrimSpace(o.newTitle)
		if title == "" {
			if baseMeta.Title != "" {
				title = baseMeta.Title + " (fork)"
			} else {
				title = "fork"
			}
		}
		storeCtx := s.rt.ctxWithOwner(ctx, s.ownerID, nil)
		derived, err := s.rt.CreateSession(storeCtx, SessionSpec{
			ID:           o.newSessionID,
			Title:        title,
			WorkspaceDir: baseMeta.WorkspaceDir,
			Model:        baseMeta.Model,
			Tags:         slices.Clone(baseMeta.Tags),
			Visibility:   baseMeta.Visibility,
		})
		if err != nil {
			return nil, err
		}
		derived.mu.Lock()
		for _, anc := range ancestry {
			cp := anc.Clone()
			cp.Children = make([]string, 0)
			derived.appendDAGNodeLocked(cp)
			_ = s.rt.store.AppendDAGNode(storeCtx, derived.id, cp)
		}
		derived.headID = entryID
		derived.meta.HeadEntryID = entryID
		derived.rebuildHistoryLocked()
		derived.publishSnapshotsLocked()
		dMeta := derived.meta.Clone()
		derived.mu.Unlock()
		_ = s.rt.store.SaveSessionMeta(storeCtx, dMeta)

		return &ForkResult{
			SessionID:      derived.id,
			BranchLabel:    o.branchLabel,
			HeadEntryID:    entryID,
			DerivedSession: derived,
		}, nil
	}

	// In-place branch fork at entryID.
	label := strings.TrimSpace(o.branchLabel)
	if label == "" {
		label = fmt.Sprintf("fork-%d", len(s.branchLabels)+1)
	}
	s.dagNodes[idx].BranchLabel = label
	s.branchLabels[entryID] = label
	prevHead := s.headID
	s.headID = entryID
	s.meta.HeadEntryID = entryID
	s.meta.ContentRev++
	s.meta.UpdatedAt = s.rt.clock().UTC()
	s.rebuildHistoryLocked()
	s.publishSnapshotsLocked()
	metaCopy := s.meta.Clone()
	s.mu.Unlock()

	storeCtx := s.rt.ctxWithOwner(ctx, s.ownerID, nil)
	_ = s.rt.store.SaveSessionMeta(storeCtx, metaCopy)
	_, _ = s.broker.Publish(ctx, events.EventStepUpdate, events.StepUpdatePayload{
		Phase:  "dag.fork",
		Status: "completed",
		TreeUpdate: &events.TreeUpdate{
			SessionID:     s.id,
			HeadEntryID:   entryID,
			BranchName:    label,
			ParentEntryID: prevHead,
			EntryID:       entryID,
		},
	})

	return &ForkResult{
		SessionID:   s.id,
		BranchLabel: label,
		HeadEntryID: entryID,
	}, nil
}

// SwitchBranch moves HEAD to leafID (optionally appending a branch_summary node) (FUN-117 §5).
// Rejects with ErrRunActive if a turn is currently running and ErrDAGNodeNotFound if leafID is unknown.
func (s *Session) SwitchBranch(ctx context.Context, leafID string, summary string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return ErrSessionClosed
	}
	if s.meta.Archived {
		s.mu.Unlock()
		return ErrSessionArchived
	}
	if s.activeRun != nil {
		s.mu.Unlock()
		return ErrRunActive
	}
	if _, ok := s.dagByID[leafID]; !ok {
		s.mu.Unlock()
		return fmt.Errorf("%w: %s", ErrDAGNodeNotFound, leafID)
	}

	prevHead := s.headID
	newHead := leafID
	now := s.rt.clock().UTC()

	var summaryNode *DAGNode
	if strings.TrimSpace(summary) != "" {
		sn := DAGNode{
			ID:        s.rt.nextID("brsum"),
			ParentID:  leafID,
			Role:      "user",
			Type:      string(react.NodeBranchSummary),
			SurfaceOp: string(react.SurfaceBranchSummary),
			Summary:   strings.TrimSpace(summary),
			Content:   "<branch_summary>\n" + strings.TrimSpace(summary) + "\n</branch_summary>",
			Editable:  false,
			Children:  make([]string, 0),
			CreatedAt: now,
		}
		s.appendDAGNodeLocked(sn)
		newHead = sn.ID
		summaryNode = &sn
	}

	s.headID = newHead
	s.meta.HeadEntryID = newHead
	s.meta.ContentRev++
	s.meta.UpdatedAt = now
	s.rebuildHistoryLocked()
	s.publishSnapshotsLocked()
	metaCopy := s.meta.Clone()
	s.mu.Unlock()

	storeCtx := s.rt.ctxWithOwner(ctx, s.ownerID, nil)
	if summaryNode != nil {
		_ = s.rt.store.AppendDAGNode(storeCtx, s.id, *summaryNode)
	}
	_ = s.rt.store.SaveSessionMeta(storeCtx, metaCopy)

	_, _ = s.broker.Publish(ctx, events.EventStepUpdate, events.StepUpdatePayload{
		Phase:  "dag.branch_switch",
		Status: "completed",
		TreeUpdate: &events.TreeUpdate{
			SessionID:     s.id,
			HeadEntryID:   newHead,
			ParentEntryID: prevHead,
			EntryID:       newHead,
		},
	})
	return nil
}

// EditAndRegenerate forks at the parent of editable user node entryID (preserving the original
// branch intact) and immediately launches a new turn with newInput (FUN-117 §5).
func (s *Session) EditAndRegenerate(ctx context.Context, entryID string, newInput PromptInput) (*RunHandle, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, ErrSessionClosed
	}
	if s.meta.Archived {
		s.mu.Unlock()
		return nil, ErrSessionArchived
	}
	if s.activeRun != nil {
		s.mu.Unlock()
		return nil, ErrRunActive
	}
	idx, ok := s.dagByID[entryID]
	if !ok {
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: %s", ErrDAGNodeNotFound, entryID)
	}
	target := s.dagNodes[idx]
	if !target.Editable && target.Role != "user" {
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: node %q (role=%s) is not editable", ErrInvalidDAGNode, entryID, target.Role)
	}

	// Rewind HEAD to target's parent so original branch remains untouched as sibling.
	s.headID = target.ParentID
	s.meta.HeadEntryID = target.ParentID
	s.meta.ContentRev++
	s.meta.UpdatedAt = s.rt.clock().UTC()
	s.rebuildHistoryLocked()
	s.publishSnapshotsLocked()
	metaCopy := s.meta.Clone()
	s.mu.Unlock()

	storeCtx := s.rt.ctxWithOwner(ctx, s.ownerID, nil)
	_ = s.rt.store.SaveSessionMeta(storeCtx, metaCopy)
	return s.StartRun(ctx, newInput)
}

// SetTitle validates and persists the session title, broadcasting via canonical step.update (FUN-117 §5).
func (s *Session) SetTitle(ctx context.Context, title string, manual bool) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	clean, err := validateSessionTitle(title)
	if err != nil {
		return err
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return ErrSessionClosed
	}
	if s.meta.TitleManual && !manual {
		s.mu.Unlock()
		return nil
	}
	s.meta.Title = clean
	s.meta.TitleManual = manual
	s.meta.UpdatedAt = s.rt.clock().UTC()
	metaCopy := s.meta.Clone()
	s.publishSnapshotsLocked()
	s.mu.Unlock()

	storeCtx := s.rt.ctxWithOwner(ctx, s.ownerID, nil)
	if err := s.rt.store.SaveSessionMeta(storeCtx, metaCopy); err != nil {
		return err
	}
	_, _ = s.broker.Publish(ctx, events.EventStepUpdate, events.StepUpdatePayload{
		Phase:  "session.meta.update",
		Status: "completed",
		SessionMetaUpdate: &events.SessionMetaUpdate{
			SessionID: s.id,
			Title:     &clean,
		},
	})
	return nil
}

// PatchMeta atomically applies governance metadata updates (pinned, tags, visibility, archived, etc.).
// Archiving activates a write lock blocking generation/DAG writes until unarchived (FUN-117 §5).
func (s *Session) PatchMeta(ctx context.Context, patch MetaPatch) (SessionMeta, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return SessionMeta{}, err
	}

	var cleanTitle *string
	if patch.Title != nil {
		ct, err := validateSessionTitle(*patch.Title)
		if err != nil {
			return SessionMeta{}, err
		}
		cleanTitle = &ct
	}
	if patch.Visibility != nil && !patch.Visibility.Valid() {
		return SessionMeta{}, fmt.Errorf("%w: invalid visibility %q", ErrInvalidArgument, *patch.Visibility)
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return SessionMeta{}, ErrSessionClosed
	}

	if patch.Visibility != nil {
		// Monotonic restricted visibility invariant: restricted cannot be downgraded.
		if s.meta.Visibility == SessionVisibilityRestricted && *patch.Visibility != SessionVisibilityRestricted {
			s.mu.Unlock()
			return SessionMeta{}, fmt.Errorf("%w: restricted visibility is irreversible", spi.ErrConflict)
		}
		s.meta.Visibility = *patch.Visibility
		s.meta.IsPublic = *patch.Visibility == SessionVisibilityPublic
	}
	if cleanTitle != nil {
		s.meta.Title = *cleanTitle
	}
	if patch.Pinned != nil {
		s.meta.Pinned = *patch.Pinned
	}
	if patch.Archived != nil {
		s.meta.Archived = *patch.Archived
	}
	if patch.SortOrder != nil {
		s.meta.SortOrder = *patch.SortOrder
	}
	if patch.IsPublic != nil {
		if s.meta.Visibility == SessionVisibilityRestricted && *patch.IsPublic {
			s.mu.Unlock()
			return SessionMeta{}, fmt.Errorf("%w: restricted session cannot be public", spi.ErrConflict)
		}
		s.meta.IsPublic = *patch.IsPublic
	}
	if patch.Tags != nil {
		s.meta.Tags = nonNilStrings(*patch.Tags)
	}
	if patch.Intent != nil {
		s.meta.Intent = strings.TrimSpace(*patch.Intent)
	}
	s.meta.UpdatedAt = s.rt.clock().UTC()
	metaCopy := s.meta.Clone()
	s.publishSnapshotsLocked()
	s.mu.Unlock()

	storeCtx := s.rt.ctxWithOwner(ctx, s.ownerID, nil)
	if err := s.rt.store.SaveSessionMeta(storeCtx, metaCopy); err != nil {
		return SessionMeta{}, err
	}

	update := &events.SessionMetaUpdate{
		SessionID: s.id,
		Title:     cleanTitle,
		Pinned:    patch.Pinned,
		Archived:  patch.Archived,
		SortOrder: patch.SortOrder,
		IsPublic:  patch.IsPublic,
		Intent:    patch.Intent,
	}
	if patch.Tags != nil {
		update.Taxonomy = slices.Clone(*patch.Tags)
	}
	if patch.Visibility != nil {
		visStr := string(*patch.Visibility)
		update.Visibility = &visStr
	}
	_, _ = s.broker.Publish(ctx, events.EventStepUpdate, events.StepUpdatePayload{
		Phase:             "session.meta.update",
		Status:            "completed",
		SessionMetaUpdate: update,
	})
	return metaCopy, nil
}

// Export serializes the session DAG (jsonl, markdown, or json), scrubbing credentials via Redactor when redact is true.
func (s *Session) Export(ctx context.Context, format ExportFormat, redact bool) ([]byte, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()
		return nil, ErrSessionClosed
	}
	meta := s.meta.Clone()
	dag := s.buildDAGLocked()
	activeBranch := s.ancestryLocked(s.headID)
	s.mu.RUnlock()

	var raw []byte
	var err error
	switch format {
	case ExportFormatJSONL:
		var buf bytes.Buffer
		metaLine, mErr := json.Marshal(map[string]any{"type": "session_meta", "meta": meta})
		if mErr != nil {
			return nil, mErr
		}
		buf.Write(metaLine)
		buf.WriteByte('\n')
		for _, node := range dag.Nodes {
			b, nErr := json.Marshal(node)
			if nErr != nil {
				return nil, nErr
			}
			buf.Write(b)
			buf.WriteByte('\n')
		}
		raw = buf.Bytes()

	case ExportFormatMarkdown:
		var buf bytes.Buffer
		title := meta.Title
		if title == "" {
			title = meta.ID
		}
		buf.WriteString("# " + title + "\n\n")
		buf.WriteString(fmt.Sprintf("- Session ID: `%s`\n- Head: `%s`\n\n", meta.ID, dag.HeadID))
		for _, node := range activeBranch {
			content := node.Content
			if content == "" {
				content = node.Summary
			}
			buf.WriteString(fmt.Sprintf("## %s (`%s`)\n\n%s\n\n", strings.ToUpper(node.Role), node.ID, content))
		}
		raw = buf.Bytes()

	case ExportFormatJSON, "":
		doc := map[string]any{
			"meta":          meta,
			"dag":           dag,
			"active_branch": activeBranch,
		}
		raw, err = json.MarshalIndent(doc, "", "  ")
		if err != nil {
			return nil, err
		}

	default:
		return nil, fmt.Errorf("%w: unsupported export format %q", ErrInvalidArgument, format)
	}

	if redact && s.rt.redactor != nil {
		scrubbed, _ := s.rt.redactor.RedactString(string(raw))
		return []byte(scrubbed), nil
	}
	return raw, nil
}

// RegisterAttachment records an attachment/blob reference in the session's resource ledger.
func (s *Session) RegisterAttachment(att AttachmentRef) {
	s.mu.Lock()
	att.CreatedAt = att.CreatedAt.UTC()
	s.attachments = append(s.attachments, att)
	s.publishSnapshotsLocked()
	s.mu.Unlock()
}

// Close closes the session handle and its stream broker cleanly.
func (s *Session) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	active := s.activeRun
	s.mu.Unlock()

	if active != nil {
		active.Cancel()
	}
	return s.broker.Close()
}

func (s *Session) appendDAGNodeLocked(node DAGNode) {
	cp := node.Clone()
	if _, dup := s.dagByID[cp.ID]; dup {
		return
	}
	s.dagByID[cp.ID] = len(s.dagNodes)
	s.dagNodes = append(s.dagNodes, cp)
	if cp.ParentID != "" {
		if pIdx, ok := s.dagByID[cp.ParentID]; ok {
			if !slices.Contains(s.dagNodes[pIdx].Children, cp.ID) {
				s.dagNodes[pIdx].Children = append(s.dagNodes[pIdx].Children, cp.ID)
			}
		}
	}
	s.headID = cp.ID
}

func (s *Session) ancestryLocked(leafID string) []DAGNode {
	if leafID == "" {
		return make([]DAGNode, 0)
	}
	var rev []DAGNode
	visited := make(map[string]struct{})
	cur := leafID
	for cur != "" {
		if _, seen := visited[cur]; seen {
			break
		}
		visited[cur] = struct{}{}
		idx, ok := s.dagByID[cur]
		if !ok {
			break
		}
		n := s.dagNodes[idx].Clone()
		rev = append(rev, n)
		if n.SurfaceOp == string(react.SurfaceReplace) {
			break
		}
		cur = n.ParentID
	}
	slices.Reverse(rev)
	return rev
}

func (s *Session) rebuildHistoryLocked() {
	anc := s.ancestryLocked(s.headID)
	msgs := make([]llm.Message, 0, len(anc))
	for _, n := range anc {
		text := n.Content
		if text == "" {
			text = n.Summary
		}
		if text == "" {
			continue
		}
		role := n.Role
		if role != "user" && role != "assistant" {
			role = "user"
		}
		msgs = append(msgs, llm.Message{
			Role:    role,
			Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: text}},
		})
	}
	s.history = msgs
}

func (s *Session) upsertSubagentLocked(view SubagentView) {
	view.normalize()
	existing, ok := s.subagents[view.ID]
	if !ok {
		cp := view.Clone()
		s.subagents[view.ID] = &cp
		s.subagentOrder = append(s.subagentOrder, view.ID)
		return
	}
	if view.ParentID != "" {
		existing.ParentID = view.ParentID
	}
	if view.Name != "" {
		existing.Name = view.Name
	}
	if view.Role != "" {
		existing.Role = view.Role
	}
	if view.Isolation != "" {
		existing.Isolation = view.Isolation
	}
	if view.IsolationBackend != "" {
		existing.IsolationBackend = view.IsolationBackend
	}
	if view.Status != "" {
		existing.Status = view.Status
	}
	if view.NodeID != "" {
		existing.NodeID = view.NodeID
	}
	if view.PID > 0 {
		existing.PID = view.PID
	}
	if view.Steps > existing.Steps {
		existing.Steps = view.Steps
	}
	if len(view.StepTrace) > 0 {
		existing.StepTrace = append([]SubagentStep(nil), view.StepTrace...)
	}
	if view.DurationMS > 0 {
		existing.DurationMS = view.DurationMS
	}
	if view.CacheHitRatio > 0 {
		existing.CacheHitRatio = view.CacheHitRatio
	}
	if view.Summary != "" {
		existing.Summary = view.Summary
	}
	if view.Error != "" {
		existing.Error = view.Error
	}
	if view.FinishedAt != nil {
		t := view.FinishedAt.UTC()
		existing.FinishedAt = &t
	}
	existing.normalize()
}

func (s *Session) upsertSubagentRecursiveLocked(view SubagentView) {
	s.upsertSubagentLocked(view)
	for _, ch := range view.Children {
		s.upsertSubagentRecursiveLocked(ch)
	}
}

func (s *Session) buildSubagentTreeLocked() []SubagentView {
	if len(s.subagentOrder) == 0 {
		return make([]SubagentView, 0)
	}
	copies := make(map[string]*SubagentView, len(s.subagents))
	for _, id := range s.subagentOrder {
		if sv, ok := s.subagents[id]; ok {
			c := sv.Clone()
			c.Children = make([]SubagentView, 0)
			copies[id] = &c
		}
	}
	childrenMap := make(map[string][]string)
	var rootIDs []string
	for _, id := range s.subagentOrder {
		sv := copies[id]
		if sv == nil {
			continue
		}
		if sv.ParentID != "" && sv.ParentID != id {
			if _, hasParent := copies[sv.ParentID]; hasParent {
				childrenMap[sv.ParentID] = append(childrenMap[sv.ParentID], id)
				continue
			}
		}
		rootIDs = append(rootIDs, id)
	}
	var build func(id string) SubagentView
	build = func(id string) SubagentView {
		node := *copies[id]
		chIDs := childrenMap[id]
		node.Children = make([]SubagentView, 0, len(chIDs))
		for _, cid := range chIDs {
			node.Children = append(node.Children, build(cid))
		}
		node.normalize()
		return node
	}
	roots := make([]SubagentView, 0, len(rootIDs))
	for _, rid := range rootIDs {
		roots = append(roots, build(rid))
	}
	return roots
}

func (s *Session) buildResourcesLocked() SessionResources {
	arts := make([]events.ArtifactUpsertPayload, 0, len(s.artifactOrder))
	for _, id := range s.artifactOrder {
		if a, ok := s.artifacts[id]; ok {
			ac := a
			if a.Metadata != nil {
				ac.Metadata = maps.Clone(a.Metadata)
			}
			arts = append(arts, ac)
		}
	}

	regSnap := s.toolRegistry.Snapshot()
	mounted := make([]MountedToolInfo, 0, len(regSnap.VisibleSpecs))
	seenTools := make(map[string]struct{}, len(regSnap.VisibleSpecs))
	for _, spec := range regSnap.VisibleSpecs {
		seenTools[spec.Name] = struct{}{}
		src := s.toolSources[spec.Name]
		if src == "" {
			src = "builtin"
		}
		mounted = append(mounted, MountedToolInfo{
			Name:       spec.Name,
			Source:     src,
			Version:    "v1",
			Namespace:  spec.Namespace,
			ReadOnly:   spec.ReadOnly,
			Mutating:   spec.Mutating,
			Tombstoned: regSnap.IsTombstoned(spec.Name),
		})
	}
	for name, src := range s.toolSources {
		if _, already := seenTools[name]; already {
			continue
		}
		if t, ok := regSnap.GetTool(name); ok {
			spec := t.Spec()
			mounted = append(mounted, MountedToolInfo{
				Name:       spec.Name,
				Source:     src,
				Version:    "v1",
				Namespace:  spec.Namespace,
				ReadOnly:   spec.ReadOnly,
				Mutating:   spec.Mutating,
				Tombstoned: regSnap.IsTombstoned(spec.Name),
			})
		} else if regSnap.IsTombstoned(name) {
			mounted = append(mounted, MountedToolInfo{
				Name:       name,
				Source:     src,
				Version:    "v1",
				Tombstoned: true,
			})
		}
	}
	slices.SortFunc(mounted, func(a, b MountedToolInfo) int {
		return strings.Compare(a.Name, b.Name)
	})

	mcpServers := make([]MCPServerStatus, 0)
	if s.rt.mcpManager != nil {
		for _, srvName := range s.rt.mcpManager.Servers() {
			if mc, ok := s.rt.mcpManager.Client(srvName); ok {
				mcpServers = append(mcpServers, MCPServerStatus{
					Name:            srvName,
					Status:          "connected",
					ProtocolVersion: mc.ProtocolVersion(),
					ToolCount:       len(mc.ToolSpecs()),
				})
			}
		}
	}

	res := SessionResources{
		SessionID:            s.id,
		WorkspaceDir:         s.meta.WorkspaceDir,
		Artifacts:            arts,
		Attachments:          slices.Clone(s.attachments),
		MountedTools:         mounted,
		MCPServers:           mcpServers,
		SandboxLeases:        slices.Clone(s.sandboxLeases),
		TokenUsageByModel:    maps.Clone(s.usageByModel),
		TokenUsageBySubagent: maps.Clone(s.usageBySubagent),
		TotalUsage:           s.totalUsage,
		UpdatedAt:            s.rt.clock().UTC(),
	}
	res.Normalize()
	return res
}

func (s *Session) buildDAGLocked() SessionDAG {
	nodes := make([]DAGNode, len(s.dagNodes))
	hasChild := make(map[string]bool, len(s.dagNodes))
	for i := range s.dagNodes {
		nodes[i] = s.dagNodes[i].Clone()
		if nodes[i].ParentID != "" {
			hasChild[nodes[i].ParentID] = true
		}
	}
	branches := make([]DAGBranch, 0)
	for _, n := range nodes {
		if !hasChild[n.ID] {
			lbl := n.BranchLabel
			if lbl == "" {
				if n.ID == s.headID {
					lbl = "main"
				} else {
					lbl = "branch-" + n.ID
				}
			}
			branches = append(branches, DAGBranch{
				Label:     lbl,
				LeafID:    n.ID,
				NodeCount: len(s.ancestryLocked(n.ID)),
				UpdatedAt: n.CreatedAt.UTC(),
				IsActive:  n.ID == s.headID,
			})
		}
	}
	dag := SessionDAG{
		SessionID:  s.id,
		HeadID:     s.headID,
		TotalNodes: len(nodes),
		Nodes:      nodes,
		Branches:   branches,
	}
	dag.Normalize()
	return dag
}

func (s *Session) publishSnapshotsLocked() {
	res := s.buildResourcesLocked()
	s.resSnap.Store(&res)

	subs := s.buildSubagentTreeLocked()
	s.subSnap.Store(&subs)

	dag := s.buildDAGLocked()
	s.dagSnap.Store(&dag)

	meta := s.meta.Clone()
	s.metaSnap.Store(&meta)
}

func validateSessionTitle(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("%w: title must not be empty", ErrInvalidTitle)
	}
	if utf8.RuneCountInString(trimmed) > MaxSessionTitleRunes {
		return "", fmt.Errorf("%w: title exceeds %d runes", ErrInvalidTitle, MaxSessionTitleRunes)
	}
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("%w: title contains illegal control character", ErrInvalidTitle)
		}
	}
	return trimmed, nil
}

package react

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peter061112/gag/pkg/capability"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/llm"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/security/taint"
)

// DefaultDAGLockTimeout is the default wait duration when acquiring a POSIX flock
// on a session JSONL file before returning ErrSessionLocked.
const DefaultDAGLockTimeout = 2 * time.Second

// DAGNodeType enumerates all canonical append-only JSONL DAG node types (FUN-109 §2.5).
type DAGNodeType string

const (
	NodeSessionMeta   DAGNodeType = "session_meta"
	NodeUser          DAGNodeType = "user"
	NodeAssistant     DAGNodeType = "assistant"
	NodeToolResult    DAGNodeType = "tool_result"
	NodeSteer         DAGNodeType = "steer"
	NodeCompaction    DAGNodeType = "compaction"
	NodeBranchSummary DAGNodeType = "branch_summary"
	NodeTaskSnapshot  DAGNodeType = "task_snapshot"
	NodeCustomHook    DAGNodeType = "custom_hook"
)

// SurfaceOp identifies how a DAG entry projects onto the linearized conversation window.
type SurfaceOp string

const (
	SurfaceAppend        SurfaceOp = "append"
	SurfaceReplace       SurfaceOp = "replace"
	SurfaceBranchSummary SurfaceOp = "branch_summary"
)

// BranchRuntimeState captures all 5 runtime state dimensions synchronized on DAG
// branch switches (/fork and /tree) plus taint/trace/epoch metadata (FUN-109 §2.5 G-09).
type BranchRuntimeState struct {
	Capabilities    *capability.State `json:"capabilities,omitempty"`
	InjectedRules   []string          `json:"injected_rules,omitempty"`
	DynamicTools    []string          `json:"dynamic_tools,omitempty"`
	TombstonedTools []string          `json:"tombstoned_tools,omitempty"`
	Tasks           []events.TaskItem `json:"tasks,omitempty"`
	AnchorTokens    int64             `json:"anchor_tokens,omitempty"`
	AnchorTokenizer string            `json:"anchor_tokenizer,omitempty"`
	PrefixVersion   int               `json:"prefix_version,omitempty"`
}

// DAGEntry is a single immutable append-only JSONL record in the session DAG tree.
type DAGEntry struct {
	ID              string              `json:"id"`
	ParentID        string              `json:"parent_id,omitempty"`
	Type            DAGNodeType         `json:"type"`
	SurfaceOp       SurfaceOp           `json:"surface_op"`
	CompactionEpoch int                 `json:"compaction_epoch,omitempty"`
	TraceID         string              `json:"trace_id,omitempty"`
	TaintState      *taint.State        `json:"taint_state,omitempty"`
	Payload         json.RawMessage     `json:"payload,omitempty"`
	Usage           *llm.CanonicalUsage `json:"usage,omitempty"`
	BranchState     *BranchRuntimeState `json:"branch_state,omitempty"`
	TS              string              `json:"ts"`
}

// MessagePayload is the structured payload stored on user, assistant, tool_result,
// steer, compaction, and branch_summary DAG entries.
type MessagePayload struct {
	Message          *llm.Message `json:"message,omitempty"`
	Text             string       `json:"text,omitempty"`
	Summary          string       `json:"summary,omitempty"`
	FirstKeptEntryID string       `json:"first_kept_entry_id,omitempty"`
	SourceBranchID   string       `json:"source_branch_id,omitempty"`
	MessageIDs       []string     `json:"message_ids,omitempty"`
	TokensBefore     int64        `json:"tokens_before,omitempty"`
	TokensAfter      int64        `json:"tokens_after,omitempty"`
	Synthesized      bool         `json:"synthesized,omitempty"`
}

// RepairReport summarizes crash-recovery repairs performed when opening a JSONL DAG.
type RepairReport struct {
	TornTailDetected   bool       `json:"torn_tail_detected"`
	TruncatedBytes     int64      `json:"truncated_bytes,omitempty"`
	QuarantinedTail    string     `json:"quarantined_tail,omitempty"`
	OrphanToolCallIDs  []string   `json:"orphan_tool_call_ids,omitempty"`
	SynthesizedEntries []DAGEntry `json:"synthesized_entries,omitempty"`
}

// BranchSwitchResult reports the outcome of switching branches on a DAGStore.
type BranchSwitchResult struct {
	PreviousHeadID    string             `json:"previous_head_id"`
	NewHeadID         string             `json:"new_head_id"`
	SummaryEntry      *DAGEntry          `json:"summary_entry,omitempty"`
	RestoredState     BranchRuntimeState `json:"restored_state"`
	RestoredTaint     taint.State        `json:"restored_taint"`
	RestoredTraceID   string             `json:"restored_trace_id,omitempty"`
	CompactionEpoch   int                `json:"compaction_epoch"`
	PrefixResetReason string             `json:"prefix_reset_reason"`
}

// DAGTreeNode represents one node in the topological /tree rendering.
type DAGTreeNode struct {
	ID              string         `json:"id"`
	ParentID        string         `json:"parent_id,omitempty"`
	Type            DAGNodeType    `json:"type"`
	SurfaceOp       SurfaceOp      `json:"surface_op"`
	CompactionEpoch int            `json:"compaction_epoch,omitempty"`
	IsHead          bool           `json:"is_head,omitempty"`
	IsBranchPoint   bool           `json:"is_branch_point,omitempty"`
	BranchTokens    int64          `json:"branch_tokens,omitempty"`
	Children        []*DAGTreeNode `json:"children,omitempty"`
}

// DAGTree is the reconstructed topological tree view returned by DAGStore.Tree().
type DAGTree struct {
	HeadID       string           `json:"head_id"`
	TotalNodes   int              `json:"total_nodes"`
	BranchPoints []string         `json:"branch_points,omitempty"`
	BranchTokens map[string]int64 `json:"branch_tokens,omitempty"`
	Roots        []*DAGTreeNode   `json:"roots"`
}

// DAGStoreConfig configures an append-only JSONL DAGStore.
type DAGStoreConfig struct {
	Path                 string
	SyncMode             string // "fsync" (default) or "buffered"
	LockTimeout          time.Duration
	ExclusiveSessionLock bool // When true, holds exclusive POSIX flock for lifetime of handle
	AutoReconcileOrphans bool // When true, reconciles orphan tool_use blocks on Open
	Redactor             *redactor.Redactor
	Clock                func() time.Time
}

// DAGStore manages an append-only, POSIX-flock-protected, secret-redacted JSONL DAG
// session tree with torn-tail crash recovery, orphan tool_call reconciliation, and
// O(1) lossless branching (/fork and /tree).
type DAGStore struct {
	cfg      DAGStoreConfig
	path     string
	syncMode string
	redactor *redactor.Redactor
	clock    func() time.Time

	mu          sync.RWMutex
	sessionFile *os.File // Held open with LOCK_EX when ExclusiveSessionLock is active
	entries     []DAGEntry
	byID        map[string]int
	headID      string
	seq         atomic.Uint64
	closed      bool
}

// OpenDAGStore opens (or creates with 0600 permissions) an append-only JSONL DAG file,
// repairs any torn trailing half-line from a prior crash, reloads all valid entries,
// and optionally reconciles orphaned assistant tool_use blocks.
func OpenDAGStore(cfg DAGStoreConfig) (*DAGStore, *RepairReport, error) {
	p := strings.TrimSpace(cfg.Path)
	if p == "" {
		return nil, nil, fmt.Errorf("%w: DAGStore path is required", ErrInvalidConfig)
	}
	if cfg.LockTimeout <= 0 {
		cfg.LockTimeout = DefaultDAGLockTimeout
	}
	syncMode := strings.ToLower(strings.TrimSpace(cfg.SyncMode))
	if syncMode == "" {
		syncMode = "fsync"
	}
	red := cfg.Redactor
	if red == nil {
		red = redactor.New()
	}
	clk := cfg.Clock
	if clk == nil {
		clk = func() time.Time { return time.Now().UTC() }
	}

	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return nil, nil, fmt.Errorf("react: create DAG directory: %w", err)
	}

	s := &DAGStore{
		cfg:      cfg,
		path:     p,
		syncMode: syncMode,
		redactor: red,
		clock:    clk,
		byID:     make(map[string]int),
	}

	f, err := os.OpenFile(p, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, nil, fmt.Errorf("react: open DAG file %q: %w", p, err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return nil, nil, fmt.Errorf("react: chmod 0600 DAG file %q: %w", p, err)
	}

	if err := acquireFlockWithTimeout(f, cfg.LockTimeout); err != nil {
		_ = f.Close()
		return nil, nil, err
	}

	report, loadErr := s.loadAndRepairLocked(f)
	if loadErr != nil {
		_ = unlockFlock(f)
		_ = f.Close()
		return nil, nil, loadErr
	}

	if cfg.ExclusiveSessionLock {
		s.sessionFile = f
	} else {
		_ = unlockFlock(f)
		_ = f.Close()
	}

	if cfg.AutoReconcileOrphans && s.headID != "" {
		synth, err := s.ReconcileOrphanToolCalls(s.headID)
		if err != nil {
			_ = s.Close()
			return nil, report, err
		}
		if len(synth) > 0 {
			report.SynthesizedEntries = synth
			for _, se := range synth {
				var mp MessagePayload
				if json.Unmarshal(se.Payload, &mp) == nil && mp.Message != nil {
					for _, part := range mp.Message.Content {
						if part.Kind == llm.PartKindToolResult && part.ToolCallID != "" {
							report.OrphanToolCallIDs = append(report.OrphanToolCallIDs, part.ToolCallID)
						}
					}
				}
			}
		}
	}

	return s, report, nil
}

// Close releases any held exclusive session flock and closes open descriptors.
func (s *DAGStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	if s.sessionFile != nil {
		_ = unlockFlock(s.sessionFile)
		err := s.sessionFile.Close()
		s.sessionFile = nil
		return err
	}
	return nil
}

// Path returns the filesystem path of the backing JSONL file.
func (s *DAGStore) Path() string {
	return s.path
}

// HeadID returns the current active DAG leaf entry ID.
func (s *DAGStore) HeadID() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.headID
}

// Get returns the DAGEntry with id if present.
func (s *DAGStore) Get(id string) (DAGEntry, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	idx, ok := s.byID[id]
	if !ok {
		return DAGEntry{}, false
	}
	return cloneDAGEntry(s.entries[idx]), true
}

// AllEntries returns a defensive copy of all entries in append order.
func (s *DAGStore) AllEntries() []DAGEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]DAGEntry, len(s.entries))
	for i, e := range s.entries {
		out[i] = cloneDAGEntry(e)
	}
	return out
}

// Append redacts secrets from entry, assigns missing ID/ParentID/SurfaceOp/TS,
// acquires an exclusive POSIX flock, appends a single JSONL line to disk, and
// advances the active HeadID.
func (s *DAGStore) Append(entry DAGEntry) (DAGEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return DAGEntry{}, errors.New("react: DAGStore is closed")
	}

	return s.appendLocked(entry)
}

func (s *DAGStore) appendLocked(entry DAGEntry) (DAGEntry, error) {
	if strings.TrimSpace(entry.ID) == "" {
		entry.ID = fmt.Sprintf("e-%d-%d", s.clock().UnixNano(), s.seq.Add(1))
	}
	if _, exists := s.byID[entry.ID]; exists {
		return DAGEntry{}, fmt.Errorf("react: duplicate DAG entry id %q", entry.ID)
	}
	if entry.ParentID == "" && s.headID != "" && entry.Type != NodeSessionMeta {
		entry.ParentID = s.headID
	}
	if entry.SurfaceOp == "" {
		if entry.Type == NodeBranchSummary {
			entry.SurfaceOp = SurfaceBranchSummary
		} else {
			entry.SurfaceOp = SurfaceAppend
		}
	}
	if entry.TS == "" {
		entry.TS = s.clock().UTC().Format(time.RFC3339Nano)
	}

	// Mandatory secret redaction BEFORE any bytes are serialized or written to disk (FUN-143 / FUN-109 §2.5).
	sanitized := s.redactEntry(entry)

	line, err := json.Marshal(sanitized)
	if err != nil {
		return DAGEntry{}, fmt.Errorf("react: marshal DAG entry: %w", err)
	}
	line = append(line, '\n')

	err = s.withWriteFileLocked(func(f *os.File) error {
		if _, err := f.Seek(0, io.SeekEnd); err != nil {
			return fmt.Errorf("react: seek DAG file end: %w", err)
		}
		if _, err := f.Write(line); err != nil {
			return fmt.Errorf("react: write DAG entry: %w", err)
		}
		if s.syncMode == "fsync" {
			if err := f.Sync(); err != nil {
				return fmt.Errorf("react: sync DAG file: %w", err)
			}
		}
		return nil
	})
	if err != nil {
		return DAGEntry{}, err
	}

	s.byID[sanitized.ID] = len(s.entries)
	s.entries = append(s.entries, cloneDAGEntry(sanitized))
	s.headID = sanitized.ID
	return cloneDAGEntry(sanitized), nil
}

// ReloadFromDisk reloads any newly appended entries from disk under POSIX flock
// (used when multiple handles coordinate on the same JSONL file).
func (s *DAGStore) ReloadFromDisk() (*RepairReport, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, errors.New("react: DAGStore is closed")
	}

	var report *RepairReport
	err := s.withWriteFileLocked(func(f *os.File) error {
		var rErr error
		report, rErr = s.loadAndRepairLocked(f)
		return rErr
	})
	return report, err
}

// BranchFrom sets the active DAG head to entryID in O(1) without copying or mutating
// any prior JSONL bytes (supporting /fork <entry_id>).
func (s *DAGStore) BranchFrom(entryID string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.byID[entryID]; !ok {
		return "", fmt.Errorf("%w: %s", ErrDAGNodeNotFound, entryID)
	}
	s.headID = entryID
	return entryID, nil
}

// SwitchBranch switches the active branch head to targetEntryID, optionally appending
// a branch_summary node carrying conclusions from the previous branch, reconstructs
// all 5 runtime state categories for the target branch, and signals a planned
// "branch_switch" KV prefix reset (FUN-109 §2.5 & G-09).
func (s *DAGStore) SwitchBranch(targetEntryID string, branchSummary string) (BranchSwitchResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.byID[targetEntryID]; !ok {
		return BranchSwitchResult{}, fmt.Errorf("%w: %s", ErrDAGNodeNotFound, targetEntryID)
	}
	prevHead := s.headID

	// Reconstruct target branch runtime state BEFORE appending optional summary.
	restoredState, restoredTaint, restoredTrace, restoredEpoch := s.reconstructStateLocked(targetEntryID)

	s.headID = targetEntryID
	res := BranchSwitchResult{
		PreviousHeadID:    prevHead,
		NewHeadID:         targetEntryID,
		RestoredState:     restoredState,
		RestoredTaint:     restoredTaint,
		RestoredTraceID:   restoredTrace,
		CompactionEpoch:   restoredEpoch,
		PrefixResetReason: "branch_switch",
	}

	if strings.TrimSpace(branchSummary) != "" {
		payloadBytes, err := json.Marshal(MessagePayload{
			Summary:        strings.TrimSpace(branchSummary),
			SourceBranchID: prevHead,
			Message: &llm.Message{
				Role: "user",
				Content: []llm.ContentPart{{
					Kind: llm.PartKindText,
					Text: "<branch_summary source=\"" + prevHead + "\">\n" + strings.TrimSpace(branchSummary) + "\n</branch_summary>",
				}},
			},
		})
		if err != nil {
			return BranchSwitchResult{}, err
		}
		tCopy := restoredTaint
		stCopy := cloneBranchRuntimeState(restoredState)
		summaryEntry, err := s.appendLocked(DAGEntry{
			ParentID:        targetEntryID,
			Type:            NodeBranchSummary,
			SurfaceOp:       SurfaceBranchSummary,
			CompactionEpoch: restoredEpoch,
			TraceID:         restoredTrace,
			TaintState:      &tCopy,
			Payload:         payloadBytes,
			BranchState:     &stCopy,
		})
		if err != nil {
			return BranchSwitchResult{}, err
		}
		res.SummaryEntry = &summaryEntry
		res.NewHeadID = summaryEntry.ID
	}

	return res, nil
}

// LinearizePath walks parent_id backward from headID and stops at the most recent
// surface_op="replace" compaction node (inclusive), returning the active conversation
// projection in chronological root->head order (FUN-109 §2.5 & G-07).
func (s *DAGStore) LinearizePath(headID string) ([]DAGEntry, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.linearizeLocked(headID, true)
}

// FullAncestry walks parent_id all the way back to the root node without stopping
// at surface_op="replace" nodes, preserving full audit and rollback history.
func (s *DAGStore) FullAncestry(headID string) ([]DAGEntry, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.linearizeLocked(headID, false)
}

func (s *DAGStore) linearizeLocked(headID string, stopAtReplace bool) ([]DAGEntry, error) {
	if headID == "" {
		headID = s.headID
	}
	if headID == "" {
		return nil, nil
	}
	if _, ok := s.byID[headID]; !ok {
		return nil, fmt.Errorf("%w: %s", ErrDAGNodeNotFound, headID)
	}

	visited := make(map[string]struct{})
	var rev []DAGEntry
	cur := headID
	for cur != "" {
		if _, cycle := visited[cur]; cycle {
			return nil, fmt.Errorf("%w: cycle detected at node %q", ErrDAGCorrupted, cur)
		}
		visited[cur] = struct{}{}
		idx, ok := s.byID[cur]
		if !ok {
			return nil, fmt.Errorf("%w: missing parent %q", ErrDAGNodeNotFound, cur)
		}
		entry := cloneDAGEntry(s.entries[idx])
		rev = append(rev, entry)
		if stopAtReplace && entry.SurfaceOp == SurfaceReplace {
			break
		}
		cur = entry.ParentID
	}

	slices.Reverse(rev)
	return rev, nil
}

// ProjectMessages projects the active linearized path from headID into canonical
// llm.Message slices suitable for LLM streaming or compaction.
func (s *DAGStore) ProjectMessages(headID string) ([]llm.Message, error) {
	path, err := s.LinearizePath(headID)
	if err != nil {
		return nil, err
	}
	msgs := make([]llm.Message, 0, len(path))
	for _, entry := range path {
		switch entry.Type {
		case NodeUser, NodeAssistant, NodeToolResult, NodeSteer, NodeCompaction, NodeBranchSummary:
			var mp MessagePayload
			if len(entry.Payload) > 0 && json.Unmarshal(entry.Payload, &mp) == nil {
				if mp.Message != nil {
					msgs = append(msgs, *mp.Message)
					continue
				}
				if entry.Type == NodeCompaction && mp.Summary != "" {
					msgs = append(msgs, llm.Message{
						Role: "user",
						Content: []llm.ContentPart{{
							Kind: llm.PartKindText,
							Text: "<compaction_summary>\n" + mp.Summary + "\n</compaction_summary>",
						}},
					})
					continue
				}
				if entry.Type == NodeBranchSummary && mp.Summary != "" {
					msgs = append(msgs, llm.Message{
						Role: "user",
						Content: []llm.ContentPart{{
							Kind: llm.PartKindText,
							Text: "<branch_summary>\n" + mp.Summary + "\n</branch_summary>",
						}},
					})
					continue
				}
				if mp.Text != "" {
					role := "user"
					if entry.Type == NodeAssistant {
						role = "assistant"
					}
					msgs = append(msgs, llm.Message{
						Role:    role,
						Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: mp.Text}},
					})
				}
			}
		}
	}
	return msgs, nil
}

// ReconcileOrphanToolCalls inspects the active linearized path ending at headID;
// for any assistant message containing tool_use blocks that lack matching tool_result
// blocks (e.g. abrupt SIGKILL mid-tool), it synthesizes and persists deterministic
// error tool_result entries ("interrupted before completion") in missing tool_call_id
// order so subsequent upstream LLM requests never fail with HTTP 400 (FUN-109 §2.5 G-09).
func (s *DAGStore) ReconcileOrphanToolCalls(headID string) ([]DAGEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if headID == "" {
		headID = s.headID
	}
	if headID == "" {
		return nil, nil
	}

	path, err := s.linearizeLocked(headID, true)
	if err != nil {
		return nil, err
	}

	type pendingCall struct {
		id   string
		name string
	}
	var orderedPending []pendingCall
	resolved := make(map[string]bool)

	for _, entry := range path {
		var mp MessagePayload
		if len(entry.Payload) == 0 || json.Unmarshal(entry.Payload, &mp) != nil || mp.Message == nil {
			continue
		}
		for _, part := range mp.Message.Content {
			switch part.Kind {
			case llm.PartKindToolUse:
				if part.ToolCallID != "" {
					orderedPending = append(orderedPending, pendingCall{id: part.ToolCallID, name: part.ToolName})
				}
			case llm.PartKindToolResult:
				if part.ToolCallID != "" {
					resolved[part.ToolCallID] = true
				}
			}
		}
	}

	var missing []pendingCall
	for _, pc := range orderedPending {
		if !resolved[pc.id] {
			missing = append(missing, pc)
		}
	}
	if len(missing) == 0 {
		return nil, nil
	}

	parts := make([]llm.ContentPart, 0, len(missing))
	for _, mc := range missing {
		parts = append(parts, llm.ContentPart{
			Kind:              llm.PartKindToolResult,
			ToolCallID:        mc.id,
			ToolName:          mc.name,
			ToolResultContent: "interrupted before completion",
			IsError:           true,
		})
	}
	payloadBytes, err := json.Marshal(MessagePayload{
		Synthesized: true,
		Message: &llm.Message{
			Role:    "tool",
			Content: parts,
		},
	})
	if err != nil {
		return nil, err
	}

	_, lastTaint, lastTrace, lastEpoch := s.reconstructStateLocked(headID)
	tCopy := lastTaint
	prevHead := s.headID
	s.headID = headID
	synthEntry, err := s.appendLocked(DAGEntry{
		ParentID:        headID,
		Type:            NodeToolResult,
		SurfaceOp:       SurfaceAppend,
		CompactionEpoch: lastEpoch,
		TraceID:         lastTrace,
		TaintState:      &tCopy,
		Payload:         payloadBytes,
	})
	if err != nil {
		s.headID = prevHead
		return nil, err
	}
	return []DAGEntry{synthEntry}, nil
}

// LatestRuntimeState deterministically reconstructs all runtime state dimensions along
// the ancestry of headID (Capabilities, InjectedRules, DynamicTools, TombstonedTools,
// Tasks, AnchorTokens, TaintState, TraceID, CompactionEpoch).
func (s *DAGStore) LatestRuntimeState(headID string) (BranchRuntimeState, taint.State, string, int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if headID == "" {
		headID = s.headID
	}
	return s.reconstructStateLocked(headID)
}

func (s *DAGStore) reconstructStateLocked(headID string) (BranchRuntimeState, taint.State, string, int) {
	ancestry, err := s.linearizeLocked(headID, false)
	if err != nil || len(ancestry) == 0 {
		return BranchRuntimeState{}, taint.State{}, "", 0
	}

	var state BranchRuntimeState
	taintTracker := taint.NewTracker()
	var traceID string
	var epoch int

	for _, e := range ancestry {
		if e.CompactionEpoch > epoch {
			epoch = e.CompactionEpoch
		}
		if e.TraceID != "" {
			traceID = e.TraceID
		}
		if e.TaintState != nil {
			taintTracker.Merge(*e.TaintState)
		}
		if e.BranchState != nil {
			bs := cloneBranchRuntimeState(*e.BranchState)
			if bs.Capabilities != nil {
				state.Capabilities = bs.Capabilities
			}
			if bs.InjectedRules != nil {
				state.InjectedRules = bs.InjectedRules
			}
			if bs.DynamicTools != nil {
				state.DynamicTools = bs.DynamicTools
			}
			if bs.TombstonedTools != nil {
				state.TombstonedTools = bs.TombstonedTools
			}
			if bs.Tasks != nil {
				state.Tasks = bs.Tasks
			}
			if bs.AnchorTokens > 0 || bs.AnchorTokenizer != "" {
				state.AnchorTokens = bs.AnchorTokens
				state.AnchorTokenizer = bs.AnchorTokenizer
			}
			if bs.PrefixVersion > 0 {
				state.PrefixVersion = bs.PrefixVersion
			}
		}
	}

	return state, taintTracker.Snapshot(), traceID, epoch
}

// Tree builds the complete topological DAG tree for /tree visualization, marking
// current HeadID, branch points, compaction replace nodes, and per-branch token usage.
func (s *DAGStore) Tree() *DAGTree {
	s.mu.RLock()
	defer s.mu.RUnlock()

	tree := &DAGTree{
		HeadID:       s.headID,
		TotalNodes:   len(s.entries),
		BranchTokens: make(map[string]int64),
	}
	if len(s.entries) == 0 {
		return tree
	}

	nodes := make(map[string]*DAGTreeNode, len(s.entries))
	usageByID := make(map[string]int64, len(s.entries))
	for _, e := range s.entries {
		var tok int64
		if e.Usage != nil {
			tok = e.Usage.TotalTokens
			if tok == 0 {
				tok = e.Usage.InputTokens + e.Usage.OutputTokens
			}
		}
		usageByID[e.ID] = tok
		nodes[e.ID] = &DAGTreeNode{
			ID:              e.ID,
			ParentID:        e.ParentID,
			Type:            e.Type,
			SurfaceOp:       e.SurfaceOp,
			CompactionEpoch: e.CompactionEpoch,
			IsHead:          e.ID == s.headID,
		}
	}

	for _, e := range s.entries {
		node := nodes[e.ID]
		if e.ParentID == "" {
			tree.Roots = append(tree.Roots, node)
		} else if parent, ok := nodes[e.ParentID]; ok {
			parent.Children = append(parent.Children, node)
		} else {
			tree.Roots = append(tree.Roots, node)
		}
	}

	// Accumulate branch tokens top-down and identify branch points and leaf branches.
	var walk func(n *DAGTreeNode, acc int64)
	walk = func(n *DAGTreeNode, acc int64) {
		cur := acc + usageByID[n.ID]
		n.BranchTokens = cur
		if len(n.Children) > 1 {
			n.IsBranchPoint = true
			tree.BranchPoints = append(tree.BranchPoints, n.ID)
		}
		if len(n.Children) == 0 {
			tree.BranchTokens[n.ID] = cur
		}
		for _, ch := range n.Children {
			walk(ch, cur)
		}
	}
	for _, root := range tree.Roots {
		walk(root, 0)
	}
	return tree
}

func (s *DAGStore) loadAndRepairLocked(f *os.File) (*RepairReport, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, fmt.Errorf("react: seek DAG file start: %w", err)
	}
	raw, err := io.ReadAll(f)
	if err != nil {
		return nil, fmt.Errorf("react: read DAG file: %w", err)
	}

	report := &RepairReport{}
	s.entries = nil
	s.byID = make(map[string]int)
	s.headID = ""

	if len(raw) == 0 {
		return report, nil
	}

	var validEnd int64
	offset := 0
	for offset < len(raw) {
		nl := bytes.IndexByte(raw[offset:], '\n')
		var line []byte
		var nextOffset int
		hasNewline := nl >= 0
		if hasNewline {
			line = raw[offset : offset+nl]
			nextOffset = offset + nl + 1
		} else {
			line = raw[offset:]
			nextOffset = len(raw)
		}

		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			if hasNewline {
				validEnd = int64(nextOffset)
			}
			offset = nextOffset
			continue
		}

		var entry DAGEntry
		if err := json.Unmarshal(trimmed, &entry); err != nil || strings.TrimSpace(entry.ID) == "" {
			// Detect torn tail (incomplete or corrupted trailing half-line from crash/SIGKILL).
			if !hasNewline || nextOffset == len(raw) {
				report.TornTailDetected = true
				report.TruncatedBytes = int64(len(raw)) - validEnd
				quarantined, _ := s.redactor.RedactString(string(raw[validEnd:]))
				report.QuarantinedTail = quarantined
				if err := f.Truncate(validEnd); err != nil {
					return nil, fmt.Errorf("react: truncate torn tail: %w", err)
				}
				if s.syncMode == "fsync" {
					_ = f.Sync()
				}
				break
			}
			return nil, fmt.Errorf("%w: invalid JSONL entry at byte offset %d: %v", ErrDAGCorrupted, offset, err)
		}

		if !hasNewline {
			// Valid JSON without trailing newline: normalize by appending '\n'.
			if _, err := f.Seek(0, io.SeekEnd); err == nil {
				_, _ = f.Write([]byte{'\n'})
			}
		}

		s.byID[entry.ID] = len(s.entries)
		s.entries = append(s.entries, entry)
		s.headID = entry.ID
		validEnd = int64(nextOffset)
		offset = nextOffset
	}

	return report, nil
}

func (s *DAGStore) withWriteFileLocked(fn func(f *os.File) error) error {
	if s.sessionFile != nil {
		return fn(s.sessionFile)
	}
	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("react: open DAG file for write: %w", err)
	}
	defer f.Close()

	if err := acquireFlockWithTimeout(f, s.cfg.LockTimeout); err != nil {
		return err
	}
	defer func() {
		_ = unlockFlock(f)
	}()
	return fn(f)
}

func (s *DAGStore) redactEntry(entry DAGEntry) DAGEntry {
	cp := cloneDAGEntry(entry)
	if s.redactor == nil {
		return cp
	}
	if len(cp.Payload) > 0 {
		cp.Payload = redactJSONRaw(s.redactor, cp.Payload)
	}
	if cp.BranchState != nil {
		for i := range cp.BranchState.Tasks {
			cp.BranchState.Tasks[i].Title, _ = s.redactor.RedactString(cp.BranchState.Tasks[i].Title)
			cp.BranchState.Tasks[i].Note, _ = s.redactor.RedactString(cp.BranchState.Tasks[i].Note)
		}
		if cp.BranchState.Capabilities != nil {
			for k, v := range cp.BranchState.Capabilities.Guidance {
				cp.BranchState.Capabilities.Guidance[k], _ = s.redactor.RedactString(v)
			}
			for k, v := range cp.BranchState.Capabilities.URLBindings {
				cp.BranchState.Capabilities.URLBindings[k] = redactor.SanitizeURL(v)
			}
		}
	}
	return cp
}

// redactJSONRaw recursively redacts all string leaves inside a JSON payload while
// strictly preserving valid JSON structure.
func redactJSONRaw(red *redactor.Redactor, raw json.RawMessage) json.RawMessage {
	if len(bytes.TrimSpace(raw)) == 0 || red == nil {
		return raw
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		redacted, _ := red.RedactString(string(raw))
		b, _ := json.Marshal(redacted)
		return b
	}
	cleaned := redactAnyValue(red, v)
	out, err := json.Marshal(cleaned)
	if err != nil {
		return raw
	}
	return out
}

func redactAnyValue(red *redactor.Redactor, v any) any {
	switch val := v.(type) {
	case string:
		out, _ := red.RedactString(val)
		return out
	case []any:
		res := make([]any, len(val))
		for i, item := range val {
			res[i] = redactAnyValue(red, item)
		}
		return res
	case map[string]any:
		res := make(map[string]any, len(val))
		for k, item := range val {
			res[k] = redactAnyValue(red, item)
		}
		return res
	default:
		return v
	}
}

func cloneDAGEntry(e DAGEntry) DAGEntry {
	cp := e
	if e.Payload != nil {
		cp.Payload = bytes.Clone(e.Payload)
	}
	if e.Usage != nil {
		u := *e.Usage
		if e.Usage.Anomalies != nil {
			u.Anomalies = slices.Clone(e.Usage.Anomalies)
		}
		cp.Usage = &u
	}
	if e.TaintState != nil {
		ts := taint.State{
			Tainted: e.TaintState.Tainted,
			Labels:  slices.Clone(e.TaintState.Labels),
			Sources: slices.Clone(e.TaintState.Sources),
		}
		cp.TaintState = &ts
	}
	if e.BranchState != nil {
		bs := cloneBranchRuntimeState(*e.BranchState)
		cp.BranchState = &bs
	}
	return cp
}

func cloneBranchRuntimeState(bs BranchRuntimeState) BranchRuntimeState {
	cp := bs
	if bs.Capabilities != nil {
		c := *bs.Capabilities
		c.ActiveCapabilities = slices.Clone(bs.Capabilities.ActiveCapabilities)
		c.PersistentCapabilities = slices.Clone(bs.Capabilities.PersistentCapabilities)
		c.LoadedSkills = slices.Clone(bs.Capabilities.LoadedSkills)
		if bs.Capabilities.URLBindings != nil {
			c.URLBindings = make(map[string]string, len(bs.Capabilities.URLBindings))
			for k, v := range bs.Capabilities.URLBindings {
				c.URLBindings[k] = v
			}
		}
		if bs.Capabilities.Guidance != nil {
			c.Guidance = make(map[string]string, len(bs.Capabilities.Guidance))
			for k, v := range bs.Capabilities.Guidance {
				c.Guidance[k] = v
			}
		}
		cp.Capabilities = &c
	}
	cp.InjectedRules = slices.Clone(bs.InjectedRules)
	cp.DynamicTools = slices.Clone(bs.DynamicTools)
	cp.TombstonedTools = slices.Clone(bs.TombstonedTools)
	cp.Tasks = slices.Clone(bs.Tasks)
	return cp
}

package ha

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/spi"
)

// CheckpointUpdate captures the incremental execution state flushed to spi.Store
// on every tool batch completion and immediately after every Pass 3 mutating tool.
type CheckpointUpdate struct {
	RunID             string
	SessionID         string
	OwnerID           string
	LeafEntryID       string
	ContentRev        int64
	PendingApprovalID string
	PendingAskUserID  string
	Status            string
	Snapshot          *events.SnapshotPayload
}

// CheckpointManager atomically persists incremental spi.RunCheckpoint records
// through spi.Store so crashed runs can resume without re-executing completed
// Pass 3 mutating tools.
type CheckpointManager struct {
	store spi.Store
	clock func() time.Time
	mu    sync.Mutex
}

// NewCheckpointManager constructs a CheckpointManager backed by store.
func NewCheckpointManager(store spi.Store, clock func() time.Time) (*CheckpointManager, error) {
	if store == nil {
		return nil, fmt.Errorf("%w: spi.Store is required", spi.ErrInvalidArgument)
	}
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	return &CheckpointManager{
		store: store,
		clock: clock,
	}, nil
}

// RecordMutatingToolCompleted immediately flushes an incremental checkpoint right
// after a single Pass 3 mutating tool finishes, appending toolCallID into
// completed_tool_call_ids without duplicates.
func (m *CheckpointManager) RecordMutatingToolCompleted(ctx context.Context, upd CheckpointUpdate, toolCallID string) (spi.RunCheckpoint, error) {
	if strings.TrimSpace(toolCallID) == "" {
		return spi.RunCheckpoint{}, fmt.Errorf("%w: tool_call_id is required", spi.ErrInvalidArgument)
	}
	return m.RecordToolBatchCompleted(ctx, upd, []string{toolCallID})
}

// RecordToolBatchCompleted atomically merges completed toolCallIDs into the run's
// persisted RunCheckpoint, increments CheckpointSeq, and saves it via spi.Store.
func (m *CheckpointManager) RecordToolBatchCompleted(ctx context.Context, upd CheckpointUpdate, toolCallIDs []string) (spi.RunCheckpoint, error) {
	if ctx != nil && ctx.Err() != nil {
		return spi.RunCheckpoint{}, ctx.Err()
	}
	if strings.TrimSpace(upd.RunID) == "" || strings.TrimSpace(upd.SessionID) == "" || strings.TrimSpace(upd.OwnerID) == "" {
		return spi.RunCheckpoint{}, fmt.Errorf("%w: run_id, session_id, and owner_id are required", spi.ErrInvalidArgument)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	existing, err := m.store.LoadCheckpoint(ctx, upd.OwnerID, upd.RunID)
	if err != nil && err != spi.ErrNotFound {
		return spi.RunCheckpoint{}, err
	}

	cp := existing
	cp.RunID = upd.RunID
	cp.SessionID = upd.SessionID
	cp.OwnerID = upd.OwnerID
	cp.CheckpointSeq++
	if upd.LeafEntryID != "" {
		cp.LeafEntryID = upd.LeafEntryID
	}
	if upd.ContentRev > 0 {
		cp.ContentRev = upd.ContentRev
	}
	cp.PendingApprovalID = upd.PendingApprovalID
	cp.PendingAskUserID = upd.PendingAskUserID
	if upd.Status != "" {
		cp.Status = upd.Status
	} else if cp.Status == "" {
		cp.Status = string(LeaseStatusRunning)
	}
	if upd.Snapshot != nil {
		cp.Snapshot = upd.Snapshot
	}

	seen := make(map[string]struct{}, len(cp.CompletedToolCallIDs)+len(toolCallIDs))
	for _, id := range cp.CompletedToolCallIDs {
		seen[id] = struct{}{}
	}
	for _, id := range toolCallIDs {
		trimmed := strings.TrimSpace(id)
		if trimmed == "" {
			continue
		}
		if _, dup := seen[trimmed]; dup {
			continue
		}
		seen[trimmed] = struct{}{}
		cp.CompletedToolCallIDs = append(cp.CompletedToolCallIDs, trimmed)
	}
	cp.UpdatedAt = m.clock().UTC()

	if err := m.store.SaveCheckpoint(ctx, cp); err != nil {
		return spi.RunCheckpoint{}, err
	}
	return cp, nil
}

// RecordWaitState persists a pause point when waiting for approval or ask_user input.
func (m *CheckpointManager) RecordWaitState(ctx context.Context, upd CheckpointUpdate) (spi.RunCheckpoint, error) {
	return m.RecordToolBatchCompleted(ctx, upd, nil)
}

// MarkStatus updates only the status (and optional leaf/rev) of an existing checkpoint.
func (m *CheckpointManager) MarkStatus(ctx context.Context, ownerID, runID, status string) (spi.RunCheckpoint, error) {
	if ctx != nil && ctx.Err() != nil {
		return spi.RunCheckpoint{}, ctx.Err()
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	cp, err := m.store.LoadCheckpoint(ctx, ownerID, runID)
	if err != nil {
		return spi.RunCheckpoint{}, err
	}
	cp.CheckpointSeq++
	cp.Status = status
	cp.UpdatedAt = m.clock().UTC()
	if err := m.store.SaveCheckpoint(ctx, cp); err != nil {
		return spi.RunCheckpoint{}, err
	}
	return cp, nil
}

// Load retrieves the latest persisted RunCheckpoint for (ownerID, runID).
func (m *CheckpointManager) Load(ctx context.Context, ownerID, runID string) (spi.RunCheckpoint, error) {
	return m.store.LoadCheckpoint(ctx, ownerID, runID)
}

// ShouldSkipCompletedTool reports whether toolCallID is already recorded in
// cp.CompletedToolCallIDs and MUST be strictly skipped during crash recovery
// so mutating tool side effects execute strictly once.
func ShouldSkipCompletedTool(cp spi.RunCheckpoint, toolCallID string) bool {
	trimmed := strings.TrimSpace(toolCallID)
	if trimmed == "" || len(cp.CompletedToolCallIDs) == 0 {
		return false
	}
	return slices.Contains(cp.CompletedToolCallIDs, trimmed)
}

// CompletedToolSet builds an O(1) lookup set of completed tool_call_ids from cp.
func CompletedToolSet(cp spi.RunCheckpoint) map[string]struct{} {
	set := make(map[string]struct{}, len(cp.CompletedToolCallIDs))
	for _, id := range cp.CompletedToolCallIDs {
		if trimmed := strings.TrimSpace(id); trimmed != "" {
			set[trimmed] = struct{}{}
		}
	}
	return set
}

// FilterPendingTools preserves declaration order and returns only tool_call_ids
// that have NOT yet completed according to cp.
func FilterPendingTools(cp spi.RunCheckpoint, toolCallIDs []string) []string {
	done := CompletedToolSet(cp)
	out := make([]string, 0, len(toolCallIDs))
	for _, id := range toolCallIDs {
		trimmed := strings.TrimSpace(id)
		if trimmed == "" {
			continue
		}
		if _, ok := done[trimmed]; ok {
			continue
		}
		out = append(out, trimmed)
	}
	return out
}

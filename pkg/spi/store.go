package spi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/peter061112/gag/pkg/events"
)

// SessionRecord is the unified session metadata and optimistic concurrency record
// shared across local SQLite, HA PostgreSQL/MySQL, and in-memory stores.
type SessionRecord struct {
	ID           string     `json:"id"`
	OwnerID      string     `json:"owner_id"`
	Title        string     `json:"title"`
	WorkspaceDir string     `json:"workspace_dir,omitempty"`
	ContentRev   int64      `json:"content_rev"`
	EventSeq     uint64     `json:"event_seq"`
	Pinned       bool       `json:"pinned"`
	Archived     bool       `json:"archived"`
	SortOrder    int64      `json:"sort_order"`
	IsPublic     bool       `json:"is_public"`
	Taxonomy     []string   `json:"taxonomy,omitempty"`
	Intent       string     `json:"intent,omitempty"`
	Visibility   Visibility `json:"visibility"`
	HeadEntryID  string     `json:"head_entry_id,omitempty"`
	Tainted      bool       `json:"tainted,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
	LastActiveAt time.Time  `json:"last_active_at"`
	DeletedAt    *time.Time `json:"deleted_at,omitempty"`
}

// MetadataPatch specifies partial updates to UI/governance metadata fields.
// Updating any of the 6 decoupled metadata fields (Pinned, Archived, SortOrder,
// IsPublic, Taxonomy, Intent) intentionally does NOT increment ContentRev.
type MetadataPatch struct {
	Title      *string     `json:"title,omitempty"`
	Pinned     *bool       `json:"pinned,omitempty"`
	Archived   *bool       `json:"archived,omitempty"`
	SortOrder  *int64      `json:"sort_order,omitempty"`
	IsPublic   *bool       `json:"is_public,omitempty"`
	Taxonomy   *[]string   `json:"taxonomy,omitempty"`
	Intent     *string     `json:"intent,omitempty"`
	Visibility *Visibility `json:"visibility,omitempty"`
}

// MessageRecord represents an immutable append-only DAG node within a session.
type MessageRecord struct {
	ID        string          `json:"id"`
	SessionID string          `json:"session_id"`
	OwnerID   string          `json:"owner_id"`
	ParentID  string          `json:"parent_id,omitempty"`
	RunID     string          `json:"run_id,omitempty"`
	Role      string          `json:"role"`
	SurfaceOp string          `json:"surface_op,omitempty"`
	Content   string          `json:"content,omitempty"`
	Payload   json.RawMessage `json:"payload,omitempty"`
	TraceID   string          `json:"trace_id,omitempty"`
	Tainted   bool            `json:"tainted,omitempty"`
	CreatedAt time.Time       `json:"created_at"`
}

// RunCheckpoint captures incremental crash-recovery and snapshot state for a run.
type RunCheckpoint struct {
	RunID                string                  `json:"run_id"`
	SessionID            string                  `json:"session_id"`
	OwnerID              string                  `json:"owner_id"`
	CheckpointSeq        uint64                  `json:"checkpoint_seq"`
	LeafEntryID          string                  `json:"leaf_entry_id"`
	CompletedToolCallIDs []string                `json:"completed_tool_call_ids,omitempty"`
	PendingApprovalID    string                  `json:"pending_approval_id,omitempty"`
	PendingAskUserID     string                  `json:"pending_ask_user_id,omitempty"`
	ContentRev           int64                   `json:"content_rev"`
	Status               string                  `json:"status,omitempty"`
	Snapshot             *events.SnapshotPayload `json:"snapshot,omitempty"`
	UpdatedAt            time.Time               `json:"updated_at"`
}

// SessionListFilter controls sidebar listing without decrypting message bodies.
type SessionListFilter struct {
	Pinned   *bool
	Archived *bool
	IsPublic *bool
	Taxonomy string
	Intent   string
	Query    string
	Limit    int
	Offset   int
}

// AutoArchiveOpts configures per-owner automatic archival governance.
type AutoArchiveOpts struct {
	MaxActiveCount int       `json:"max_active_count"`
	InactiveDays   int       `json:"inactive_days"`
	DryRun         bool      `json:"dry_run"`
	Now            time.Time `json:"now,omitempty"`
}

// AutoArchiveResult reports sessions archived (or planned in dry-run mode).
type AutoArchiveResult struct {
	ArchivedIDs []string `json:"archived_ids"`
	Count       int      `json:"count"`
	DryRun      bool     `json:"dry_run"`
}

// Store is the unified Layer 0 persistence SPI covering RuntimeStore (FUN-117)
// and multi-backend storage governance (FUN-139).
type Store interface {
	CreateSession(ctx context.Context, rec SessionRecord) (SessionRecord, error)
	GetSession(ctx context.Context, ownerID, sessionID string) (SessionRecord, error)
	ListSessions(ctx context.Context, ownerID string, filter SessionListFilter) ([]SessionRecord, error)
	PatchMetadata(ctx context.Context, ownerID, sessionID string, patch MetadataPatch) (SessionRecord, error)
	SoftDeleteSession(ctx context.Context, ownerID, sessionID string) error

	AppendMessage(ctx context.Context, ownerID, sessionID string, expectedRev int64, msg MessageRecord) (SessionRecord, error)
	ListMessages(ctx context.Context, ownerID, sessionID string) ([]MessageRecord, error)
	SwitchHead(ctx context.Context, ownerID, sessionID string, expectedRev int64, headEntryID string) (SessionRecord, error)

	NextEventSeq(ctx context.Context, ownerID, sessionID string) (uint64, error)

	SaveCheckpoint(ctx context.Context, cp RunCheckpoint) error
	LoadCheckpoint(ctx context.Context, ownerID, runID string) (RunCheckpoint, error)
	ListSessionCheckpoints(ctx context.Context, ownerID, sessionID string) ([]RunCheckpoint, error)

	Search(ctx context.Context, ownerID, query string, limit int) ([]SessionRecord, error)
	RunAutoArchive(ctx context.Context, ownerID string, opts AutoArchiveOpts) (AutoArchiveResult, error)
}

type memSessionState struct {
	record   SessionRecord
	messages []MessageRecord
	msgIndex map[string]struct{}
}

// MemStore is a thread-safe reference implementation of Store enforcing
// owner isolation (anti-enumeration ErrNotFound), content_rev optimistic locking
// decoupled from metadata patches, monotonic event_seq, and soft-delete no-zombie
// protection.
type MemStore struct {
	mu          sync.RWMutex
	sessions    map[string]*memSessionState
	checkpoints map[string]RunCheckpoint // keyed by runID
	clock       func() time.Time
}

// NewMemStore returns a MemStore using the system UTC clock.
func NewMemStore() *MemStore {
	return NewMemStoreWithClock(nil)
}

// NewMemStoreWithClock returns a MemStore with an injectable clock for deterministic tests.
func NewMemStoreWithClock(clock func() time.Time) *MemStore {
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	return &MemStore{
		sessions:    make(map[string]*memSessionState),
		checkpoints: make(map[string]RunCheckpoint),
		clock:       clock,
	}
}

// CreateSession inserts a new session record, rejecting cross-owner or duplicate IDs with ErrConflict.
func (s *MemStore) CreateSession(ctx context.Context, rec SessionRecord) (SessionRecord, error) {
	if ctx != nil && ctx.Err() != nil {
		return SessionRecord{}, ctx.Err()
	}
	if strings.TrimSpace(rec.ID) == "" || strings.TrimSpace(rec.OwnerID) == "" {
		return SessionRecord{}, fmt.Errorf("%w: session id and owner_id are required", ErrInvalidArgument)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.sessions[rec.ID]; exists {
		return SessionRecord{}, ErrConflict
	}

	now := s.clock()
	cp := cloneSessionRecord(rec)
	if cp.ContentRev <= 0 {
		cp.ContentRev = 1
	}
	if cp.Visibility == "" {
		cp.Visibility = VisibilityDefault
	}
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = now
	}
	if cp.UpdatedAt.IsZero() {
		cp.UpdatedAt = cp.CreatedAt
	}
	if cp.LastActiveAt.IsZero() {
		cp.LastActiveAt = cp.UpdatedAt
	}
	cp.DeletedAt = nil

	s.sessions[cp.ID] = &memSessionState{
		record:   cp,
		msgIndex: make(map[string]struct{}),
	}
	return cloneSessionRecord(cp), nil
}

// GetSession retrieves an active (non-deleted) session owned by ownerID.
// Foreign owners or soft-deleted sessions receive ErrNotFound.
func (s *MemStore) GetSession(ctx context.Context, ownerID, sessionID string) (SessionRecord, error) {
	if ctx != nil && ctx.Err() != nil {
		return SessionRecord{}, ctx.Err()
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	st, ok := s.sessions[sessionID]
	if !ok || st.record.OwnerID != ownerID || st.record.DeletedAt != nil {
		return SessionRecord{}, ErrNotFound
	}
	return cloneSessionRecord(st.record), nil
}

// ListSessions lists non-deleted sessions owned by ownerID matching filter.
func (s *MemStore) ListSessions(ctx context.Context, ownerID string, filter SessionListFilter) ([]SessionRecord, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	q := strings.ToLower(strings.TrimSpace(filter.Query))
	out := make([]SessionRecord, 0)
	for _, st := range s.sessions {
		r := st.record
		if r.OwnerID != ownerID || r.DeletedAt != nil {
			continue
		}
		if filter.Pinned != nil && r.Pinned != *filter.Pinned {
			continue
		}
		if filter.Archived != nil && r.Archived != *filter.Archived {
			continue
		}
		if filter.IsPublic != nil && r.IsPublic != *filter.IsPublic {
			continue
		}
		if filter.Taxonomy != "" && !slices.Contains(r.Taxonomy, filter.Taxonomy) {
			continue
		}
		if filter.Intent != "" && r.Intent != filter.Intent {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(r.Title), q) {
			continue
		}
		out = append(out, cloneSessionRecord(r))
	}

	slices.SortFunc(out, func(a, b SessionRecord) int {
		if a.Pinned != b.Pinned {
			if a.Pinned {
				return -1
			}
			return 1
		}
		if a.SortOrder != b.SortOrder {
			if a.SortOrder < b.SortOrder {
				return -1
			}
			return 1
		}
		if a.UpdatedAt.After(b.UpdatedAt) {
			return -1
		}
		if a.UpdatedAt.Before(b.UpdatedAt) {
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})

	if filter.Offset > 0 {
		if filter.Offset >= len(out) {
			return []SessionRecord{}, nil
		}
		out = out[filter.Offset:]
	}
	if filter.Limit > 0 && len(out) > filter.Limit {
		out = out[:filter.Limit]
	}
	return out, nil
}

// PatchMetadata updates UI/governance metadata fields WITHOUT incrementing ContentRev.
// VisibilityRestricted is monotonic and cannot be downgraded back to VisibilityDefault.
func (s *MemStore) PatchMetadata(ctx context.Context, ownerID, sessionID string, patch MetadataPatch) (SessionRecord, error) {
	if ctx != nil && ctx.Err() != nil {
		return SessionRecord{}, ctx.Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	st, ok := s.sessions[sessionID]
	if !ok || st.record.OwnerID != ownerID || st.record.DeletedAt != nil {
		return SessionRecord{}, ErrNotFound
	}

	if patch.Title != nil {
		st.record.Title = *patch.Title
	}
	if patch.Pinned != nil {
		st.record.Pinned = *patch.Pinned
	}
	if patch.Archived != nil {
		st.record.Archived = *patch.Archived
	}
	if patch.SortOrder != nil {
		st.record.SortOrder = *patch.SortOrder
	}
	if patch.IsPublic != nil {
		st.record.IsPublic = *patch.IsPublic
	}
	if patch.Taxonomy != nil {
		st.record.Taxonomy = slices.Clone(*patch.Taxonomy)
	}
	if patch.Intent != nil {
		st.record.Intent = *patch.Intent
	}
	if patch.Visibility != nil {
		if st.record.Visibility == VisibilityRestricted && *patch.Visibility != VisibilityRestricted {
			return SessionRecord{}, fmt.Errorf("%w: visibility restricted is irreversible", ErrConflict)
		}
		st.record.Visibility = *patch.Visibility
	}
	st.record.UpdatedAt = s.clock()
	return cloneSessionRecord(st.record), nil
}

// SoftDeleteSession marks a session deleted immediately, making it invisible to normal queries
// and blocking any in-flight content commits from resurrecting it.
func (s *MemStore) SoftDeleteSession(ctx context.Context, ownerID, sessionID string) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	st, ok := s.sessions[sessionID]
	if !ok || st.record.OwnerID != ownerID || st.record.DeletedAt != nil {
		return ErrNotFound
	}
	now := s.clock()
	st.record.DeletedAt = &now
	st.record.UpdatedAt = now
	return nil
}

// AppendMessage appends a message under the optimistic lock predicate
// (owner_id == ownerID && id == sessionID && content_rev == expectedRev && deleted_at IS NULL).
func (s *MemStore) AppendMessage(ctx context.Context, ownerID, sessionID string, expectedRev int64, msg MessageRecord) (SessionRecord, error) {
	if ctx != nil && ctx.Err() != nil {
		return SessionRecord{}, ctx.Err()
	}
	if strings.TrimSpace(msg.ID) == "" {
		return SessionRecord{}, fmt.Errorf("%w: message id is required", ErrInvalidArgument)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	st, ok := s.sessions[sessionID]
	if !ok || st.record.OwnerID != ownerID {
		return SessionRecord{}, ErrNotFound
	}
	if st.record.DeletedAt != nil {
		return SessionRecord{}, ErrSessionDeleted
	}
	if st.record.ContentRev != expectedRev {
		return SessionRecord{}, ErrContentRevConflict
	}
	if _, dup := st.msgIndex[msg.ID]; dup {
		return SessionRecord{}, ErrConflict
	}

	now := s.clock()
	cp := cloneMessageRecord(msg)
	cp.SessionID = sessionID
	cp.OwnerID = ownerID
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = now
	}

	st.messages = append(st.messages, cp)
	st.msgIndex[cp.ID] = struct{}{}
	st.record.HeadEntryID = cp.ID
	st.record.ContentRev++
	if cp.Tainted {
		st.record.Tainted = true
	}
	st.record.UpdatedAt = now
	st.record.LastActiveAt = now
	return cloneSessionRecord(st.record), nil
}

// ListMessages returns all DAG message nodes for an active session owned by ownerID.
func (s *MemStore) ListMessages(ctx context.Context, ownerID, sessionID string) ([]MessageRecord, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	st, ok := s.sessions[sessionID]
	if !ok || st.record.OwnerID != ownerID || st.record.DeletedAt != nil {
		return nil, ErrNotFound
	}
	out := make([]MessageRecord, len(st.messages))
	for i, m := range st.messages {
		out[i] = cloneMessageRecord(m)
	}
	return out, nil
}

// SwitchHead updates the session's active DAG leaf under the content_rev optimistic lock.
func (s *MemStore) SwitchHead(ctx context.Context, ownerID, sessionID string, expectedRev int64, headEntryID string) (SessionRecord, error) {
	if ctx != nil && ctx.Err() != nil {
		return SessionRecord{}, ctx.Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	st, ok := s.sessions[sessionID]
	if !ok || st.record.OwnerID != ownerID {
		return SessionRecord{}, ErrNotFound
	}
	if st.record.DeletedAt != nil {
		return SessionRecord{}, ErrSessionDeleted
	}
	if st.record.ContentRev != expectedRev {
		return SessionRecord{}, ErrContentRevConflict
	}
	if _, exists := st.msgIndex[headEntryID]; !exists {
		return SessionRecord{}, ErrDAGNodeNotFound
	}

	now := s.clock()
	st.record.HeadEntryID = headEntryID
	st.record.ContentRev++
	st.record.UpdatedAt = now
	st.record.LastActiveAt = now
	return cloneSessionRecord(st.record), nil
}

// NextEventSeq atomically allocates and returns the next strictly monotonic event_seq.
func (s *MemStore) NextEventSeq(ctx context.Context, ownerID, sessionID string) (uint64, error) {
	if ctx != nil && ctx.Err() != nil {
		return 0, ctx.Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	st, ok := s.sessions[sessionID]
	if !ok || st.record.OwnerID != ownerID {
		return 0, ErrNotFound
	}
	if st.record.DeletedAt != nil {
		return 0, ErrSessionDeleted
	}
	st.record.EventSeq++
	return st.record.EventSeq, nil
}

// SaveCheckpoint persists or updates a run's incremental checkpoint.
func (s *MemStore) SaveCheckpoint(ctx context.Context, cp RunCheckpoint) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if strings.TrimSpace(cp.RunID) == "" || strings.TrimSpace(cp.OwnerID) == "" || strings.TrimSpace(cp.SessionID) == "" {
		return fmt.Errorf("%w: run_id, owner_id, and session_id are required", ErrInvalidArgument)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if existing, exists := s.checkpoints[cp.RunID]; exists && existing.OwnerID != cp.OwnerID {
		return ErrNotFound
	}
	cpCopy := cloneRunCheckpoint(cp)
	if cpCopy.UpdatedAt.IsZero() {
		cpCopy.UpdatedAt = s.clock()
	}
	s.checkpoints[cpCopy.RunID] = cpCopy
	return nil
}

// LoadCheckpoint retrieves a run checkpoint strictly scoped to ownerID.
func (s *MemStore) LoadCheckpoint(ctx context.Context, ownerID, runID string) (RunCheckpoint, error) {
	if ctx != nil && ctx.Err() != nil {
		return RunCheckpoint{}, ctx.Err()
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	cp, ok := s.checkpoints[runID]
	if !ok || cp.OwnerID != ownerID {
		return RunCheckpoint{}, ErrNotFound
	}
	return cloneRunCheckpoint(cp), nil
}

// ListSessionCheckpoints returns all checkpoints for a session owned by ownerID.
func (s *MemStore) ListSessionCheckpoints(ctx context.Context, ownerID, sessionID string) ([]RunCheckpoint, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]RunCheckpoint, 0)
	for _, cp := range s.checkpoints {
		if cp.OwnerID == ownerID && cp.SessionID == sessionID {
			out = append(out, cloneRunCheckpoint(cp))
		}
	}
	slices.SortFunc(out, func(a, b RunCheckpoint) int {
		if a.UpdatedAt.Before(b.UpdatedAt) {
			return -1
		}
		if a.UpdatedAt.After(b.UpdatedAt) {
			return 1
		}
		return strings.Compare(a.RunID, b.RunID)
	})
	return out, nil
}

// Search performs case-insensitive substring search across session titles and
// message contents owned by ownerID.
func (s *MemStore) Search(ctx context.Context, ownerID, query string, limit int) ([]SessionRecord, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return []SessionRecord{}, nil
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]SessionRecord, 0)
	for _, st := range s.sessions {
		if st.record.OwnerID != ownerID || st.record.DeletedAt != nil {
			continue
		}
		matched := strings.Contains(strings.ToLower(st.record.Title), q)
		if !matched {
			for _, m := range st.messages {
				if strings.Contains(strings.ToLower(m.Content), q) {
					matched = true
					break
				}
			}
		}
		if matched {
			out = append(out, cloneSessionRecord(st.record))
		}
	}

	slices.SortFunc(out, func(a, b SessionRecord) int {
		if a.UpdatedAt.After(b.UpdatedAt) {
			return -1
		}
		if a.UpdatedAt.Before(b.UpdatedAt) {
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// RunAutoArchive identifies or archives inactive or excess active sessions for ownerID.
// Pinned sessions (Pinned == true) are strictly exempt and never archived.
// DryRun == true performs zero mutations.
func (s *MemStore) RunAutoArchive(ctx context.Context, ownerID string, opts AutoArchiveOpts) (AutoArchiveResult, error) {
	if ctx != nil && ctx.Err() != nil {
		return AutoArchiveResult{}, ctx.Err()
	}
	now := opts.Now
	if now.IsZero() {
		now = s.clock()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	var pinnedCount int
	unpinned := make([]*memSessionState, 0)
	for _, st := range s.sessions {
		r := st.record
		if r.OwnerID != ownerID || r.DeletedAt != nil || r.Archived {
			continue
		}
		if r.Pinned {
			pinnedCount++
			continue
		}
		unpinned = append(unpinned, st)
	}

	// Sort oldest-active first so excess eviction is deterministic.
	slices.SortFunc(unpinned, func(a, b *memSessionState) int {
		if a.record.LastActiveAt.Before(b.record.LastActiveAt) {
			return -1
		}
		if a.record.LastActiveAt.After(b.record.LastActiveAt) {
			return 1
		}
		if a.record.CreatedAt.Before(b.record.CreatedAt) {
			return -1
		}
		if a.record.CreatedAt.After(b.record.CreatedAt) {
			return 1
		}
		return strings.Compare(a.record.ID, b.record.ID)
	})

	selected := make(map[string]*memSessionState)
	var ordered []*memSessionState

	// Phase 1: archive unpinned sessions inactive for >= InactiveDays.
	if opts.InactiveDays > 0 {
		cutoff := now.Add(-time.Duration(opts.InactiveDays) * 24 * time.Hour)
		for _, st := range unpinned {
			if !st.record.LastActiveAt.After(cutoff) {
				selected[st.record.ID] = st
				ordered = append(ordered, st)
			}
		}
	}

	// Phase 2: enforce MaxActiveCount by archiving oldest remaining unpinned sessions.
	if opts.MaxActiveCount > 0 {
		remainingActive := pinnedCount + (len(unpinned) - len(selected))
		if remainingActive > opts.MaxActiveCount {
			need := remainingActive - opts.MaxActiveCount
			for _, st := range unpinned {
				if need <= 0 {
					break
				}
				if _, already := selected[st.record.ID]; already {
					continue
				}
				selected[st.record.ID] = st
				ordered = append(ordered, st)
				need--
			}
		}
	}

	ids := make([]string, 0, len(ordered))
	for _, st := range ordered {
		ids = append(ids, st.record.ID)
		if !opts.DryRun {
			st.record.Archived = true
			st.record.UpdatedAt = now
		}
	}

	return AutoArchiveResult{
		ArchivedIDs: ids,
		Count:       len(ids),
		DryRun:      opts.DryRun,
	}, nil
}

func cloneSessionRecord(r SessionRecord) SessionRecord {
	cp := r
	if r.Taxonomy != nil {
		cp.Taxonomy = slices.Clone(r.Taxonomy)
	}
	if r.DeletedAt != nil {
		t := *r.DeletedAt
		cp.DeletedAt = &t
	}
	return cp
}

func cloneMessageRecord(m MessageRecord) MessageRecord {
	cp := m
	if m.Payload != nil {
		cp.Payload = bytes.Clone(m.Payload)
	}
	return cp
}

func cloneRunCheckpoint(cp RunCheckpoint) RunCheckpoint {
	out := cp
	if cp.CompletedToolCallIDs != nil {
		out.CompletedToolCallIDs = slices.Clone(cp.CompletedToolCallIDs)
	}
	if cp.Snapshot != nil {
		snapCopy := *cp.Snapshot
		if cp.Snapshot.Tasks != nil {
			snapCopy.Tasks = slices.Clone(cp.Snapshot.Tasks)
		}
		if cp.Snapshot.Subagents != nil {
			snapCopy.Subagents = slices.Clone(cp.Snapshot.Subagents)
		}
		if cp.Snapshot.Artifacts != nil {
			snapCopy.Artifacts = slices.Clone(cp.Snapshot.Artifacts)
		}
		if cp.Snapshot.ActiveCapabilities != nil {
			snapCopy.ActiveCapabilities = slices.Clone(cp.Snapshot.ActiveCapabilities)
		}
		if cp.Snapshot.Usage != nil {
			uCopy := *cp.Snapshot.Usage
			snapCopy.Usage = &uCopy
		}
		if cp.Snapshot.State != nil {
			snapCopy.State = bytes.Clone(cp.Snapshot.State)
		}
		out.Snapshot = &snapCopy
	}
	return out
}

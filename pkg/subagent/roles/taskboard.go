package roles

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/spi"
)

// BoardTaskStatus enumerates the deterministic team taskboard state machine (FUN-136 §2.4.1):
// pending -> claimed(owner_id, lease_ts) -> in_progress -> blocked | completed | failed.
type BoardTaskStatus string

const (
	TaskStatusPending    BoardTaskStatus = "pending"
	TaskStatusClaimed    BoardTaskStatus = "claimed"
	TaskStatusInProgress BoardTaskStatus = "in_progress"
	TaskStatusBlocked    BoardTaskStatus = "blocked"
	TaskStatusCompleted  BoardTaskStatus = "completed"
	TaskStatusFailed     BoardTaskStatus = "failed"
)

// IsTerminal reports whether s is a terminal task state (completed or failed).
func (s BoardTaskStatus) IsTerminal() bool {
	return s == TaskStatusCompleted || s == TaskStatusFailed
}

// BoardTask is one optimistic-lock versioned task on a shared team TaskBoard.
type BoardTask struct {
	ID        string          `json:"id"`
	SessionID string          `json:"session_id"`
	TeamID    string          `json:"team_id,omitempty"`
	Title     string          `json:"title"`
	Status    BoardTaskStatus `json:"status"`
	OwnerID   string          `json:"owner_id,omitempty"`
	LeaseTS   time.Time       `json:"lease_ts,omitempty"`
	Note      string          `json:"note,omitempty"`
	Version   uint64          `json:"version"`
	CreatedAt time.Time       `json:"created_at"`
	UpdatedAt time.Time       `json:"updated_at"`
}

// TaskBoardConfig configures a shared optimistic-lock TaskBoard.
type TaskBoardConfig struct {
	SessionID string
	TeamID    string
	Observer  EventObserver
	Redactor  *redactor.Redactor
	Audit     *AuditLogger
	Clock     func() time.Time
}

// TaskBoard is a thread-safe shared team taskboard guarded by optimistic-lock version CAS
// and strict session/team scope checks. Every legal mutation emits a canonical FUN-118
// events.EventTaskSync ("task.sync") frame.
type TaskBoard struct {
	scope    AgentScope
	observer EventObserver
	redactor *redactor.Redactor
	audit    *AuditLogger
	clock    func() time.Time
	revision atomic.Uint64

	mu       sync.RWMutex
	tasks    map[string]*BoardTask
	claimLog map[string][]string // taskID -> audit list of owners who ever claimed
}

// NewTaskBoard creates a TaskBoard scoped strictly to cfg.SessionID / cfg.TeamID.
func NewTaskBoard(cfg TaskBoardConfig) *TaskBoard {
	if cfg.Redactor == nil {
		cfg.Redactor = redactor.New()
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	return &TaskBoard{
		scope: AgentScope{
			AgentID:   "taskboard",
			SessionID: cfg.SessionID,
			TeamID:    cfg.TeamID,
		},
		observer: cfg.Observer,
		redactor: cfg.Redactor,
		audit:    cfg.Audit,
		clock:    cfg.Clock,
		tasks:    make(map[string]*BoardTask),
		claimLog: make(map[string][]string),
	}
}

func (tb *TaskBoard) checkScope(ctx context.Context, actor AgentScope, op string) error {
	if !SameScope(actor, tb.scope) {
		tb.audit.Record(ctx, "subagent.taskboard.scope_denied", actor.SessionID, actor.AgentID,
			fmt.Sprintf("op=%s actor=%s actor_team=%s board_team=%s", op, actor.AgentID, actor.TeamID, tb.scope.TeamID), true)
		return &CodedError{
			Code: CodeMailboxScopeDenied,
			Message: fmt.Sprintf("taskboard %s denied: actor %q (session=%q team=%q) cannot mutate board (session=%q team=%q)",
				op, actor.AgentID, actor.SessionID, actor.TeamID, tb.scope.SessionID, tb.scope.TeamID),
		}
	}
	return nil
}

// CreateTask creates a new pending task (version=1) and emits task.sync.
func (tb *TaskBoard) CreateTask(ctx context.Context, actor AgentScope, id, title string) (BoardTask, error) {
	if err := tb.checkScope(ctx, actor, "create_task"); err != nil {
		return BoardTask{}, err
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return BoardTask{}, fmt.Errorf("%w: task id is required", spi.ErrInvalidArgument)
	}
	cleanTitle, _ := tb.redactor.RedactString(strings.TrimSpace(title))
	now := tb.clock().UTC()

	tb.mu.Lock()
	if _, exists := tb.tasks[id]; exists {
		tb.mu.Unlock()
		return BoardTask{}, fmt.Errorf("%w: task %q already exists", spi.ErrConflict, id)
	}
	t := &BoardTask{
		ID:        id,
		SessionID: tb.scope.SessionID,
		TeamID:    tb.scope.TeamID,
		Title:     cleanTitle,
		Status:    TaskStatusPending,
		Version:   1,
		CreatedAt: now,
		UpdatedAt: now,
	}
	tb.tasks[id] = t
	cp := *t
	syncPayload := tb.buildSyncPayloadLocked()
	tb.mu.Unlock()

	tb.emitTaskSync(syncPayload)
	return cp, nil
}

// ClaimTask atomically claims a pending task using optimistic lock CAS on expectedVersion
// (pending -> claimed(owner_id, lease_ts)), preventing double-claims across concurrent roles.
func (tb *TaskBoard) ClaimTask(ctx context.Context, actor AgentScope, taskID string, expectedVersion uint64) (BoardTask, error) {
	if err := tb.checkScope(ctx, actor, "claim_task"); err != nil {
		return BoardTask{}, err
	}
	if strings.TrimSpace(actor.AgentID) == "" {
		return BoardTask{}, fmt.Errorf("%w: actor agent_id is required", spi.ErrInvalidArgument)
	}

	now := tb.clock().UTC()
	tb.mu.Lock()
	t, ok := tb.tasks[taskID]
	if !ok {
		tb.mu.Unlock()
		return BoardTask{}, spi.ErrNotFound
	}
	if t.Version != expectedVersion {
		curVer := t.Version
		tb.mu.Unlock()
		return BoardTask{}, &CodedError{
			Code:    CodeTaskVersionConflict,
			Message: fmt.Sprintf("claim task %q failed: expected version %d, current version %d", taskID, expectedVersion, curVer),
		}
	}
	if t.Status != TaskStatusPending {
		st := t.Status
		tb.mu.Unlock()
		return BoardTask{}, &CodedError{
			Code:    CodeInvalidStateTransition,
			Message: fmt.Sprintf("claim task %q failed: status is %q (expected pending)", taskID, st),
		}
	}

	t.Status = TaskStatusClaimed
	t.OwnerID = actor.AgentID
	t.LeaseTS = now
	t.Version++
	t.UpdatedAt = now
	tb.claimLog[taskID] = append(tb.claimLog[taskID], actor.AgentID)
	cp := *t
	syncPayload := tb.buildSyncPayloadLocked()
	tb.mu.Unlock()

	tb.emitTaskSync(syncPayload)
	return cp, nil
}

// TransitionTask advances a task along the deterministic state machine under optimistic
// version CAS and owner verification:
//   - claimed -> in_progress | pending | failed
//   - in_progress -> blocked | completed | failed
//   - blocked -> in_progress | claimed | failed
func (tb *TaskBoard) TransitionTask(
	ctx context.Context,
	actor AgentScope,
	taskID string,
	expectedVersion uint64,
	nextStatus BoardTaskStatus,
	note string,
) (BoardTask, error) {
	if err := tb.checkScope(ctx, actor, "transition_task"); err != nil {
		return BoardTask{}, err
	}

	cleanNote, _ := tb.redactor.RedactString(strings.TrimSpace(note))
	now := tb.clock().UTC()

	tb.mu.Lock()
	t, ok := tb.tasks[taskID]
	if !ok {
		tb.mu.Unlock()
		return BoardTask{}, spi.ErrNotFound
	}
	if t.Version != expectedVersion {
		curVer := t.Version
		tb.mu.Unlock()
		return BoardTask{}, &CodedError{
			Code:    CodeTaskVersionConflict,
			Message: fmt.Sprintf("transition task %q failed: expected version %d, current version %d", taskID, expectedVersion, curVer),
		}
	}
	if !isLegalTaskTransition(t.Status, nextStatus) {
		curSt := t.Status
		tb.mu.Unlock()
		return BoardTask{}, &CodedError{
			Code:    CodeInvalidStateTransition,
			Message: fmt.Sprintf("illegal task %q transition: %q -> %q", taskID, curSt, nextStatus),
		}
	}
	if t.OwnerID != "" && t.OwnerID != actor.AgentID {
		owner := t.OwnerID
		tb.mu.Unlock()
		return BoardTask{}, &CodedError{
			Code:    CodeInvalidStateTransition,
			Message: fmt.Sprintf("task %q is owned by %q; actor %q cannot transition it", taskID, owner, actor.AgentID),
		}
	}

	t.Status = nextStatus
	if nextStatus == TaskStatusPending {
		t.OwnerID = ""
		t.LeaseTS = time.Time{}
	}
	if cleanNote != "" {
		t.Note = cleanNote
	}
	t.Version++
	t.UpdatedAt = now
	cp := *t
	syncPayload := tb.buildSyncPayloadLocked()
	tb.mu.Unlock()

	tb.emitTaskSync(syncPayload)
	return cp, nil
}

// Get returns an immutable copy of task id.
func (tb *TaskBoard) Get(taskID string) (BoardTask, error) {
	tb.mu.RLock()
	defer tb.mu.RUnlock()
	t, ok := tb.tasks[taskID]
	if !ok {
		return BoardTask{}, spi.ErrNotFound
	}
	return *t, nil
}

// List returns all tasks sorted deterministically by ID.
func (tb *TaskBoard) List() []BoardTask {
	tb.mu.RLock()
	defer tb.mu.RUnlock()
	out := make([]BoardTask, 0, len(tb.tasks))
	for _, t := range tb.tasks {
		out = append(out, *t)
	}
	slices.SortFunc(out, func(a, b BoardTask) int {
		return strings.Compare(a.ID, b.ID)
	})
	return out
}

// ClaimHistory returns the ordered list of owners that successfully claimed taskID
// (used to audit zero double-claims under concurrent contention).
func (tb *TaskBoard) ClaimHistory(taskID string) []string {
	tb.mu.RLock()
	defer tb.mu.RUnlock()
	return slices.Clone(tb.claimLog[taskID])
}

func isLegalTaskTransition(from, to BoardTaskStatus) bool {
	switch from {
	case TaskStatusPending:
		return to == TaskStatusClaimed
	case TaskStatusClaimed:
		return to == TaskStatusInProgress || to == TaskStatusPending || to == TaskStatusFailed
	case TaskStatusInProgress:
		return to == TaskStatusBlocked || to == TaskStatusCompleted || to == TaskStatusFailed
	case TaskStatusBlocked:
		return to == TaskStatusInProgress || to == TaskStatusClaimed || to == TaskStatusFailed
	default:
		return false
	}
}

func (tb *TaskBoard) buildSyncPayloadLocked() events.TaskSyncPayload {
	items := make([]events.TaskItem, 0, len(tb.tasks))
	for _, t := range tb.tasks {
		note := t.Note
		if t.OwnerID != "" {
			if note != "" {
				note = fmt.Sprintf("owner=%s v=%d %s", t.OwnerID, t.Version, note)
			} else {
				note = fmt.Sprintf("owner=%s v=%d", t.OwnerID, t.Version)
			}
		}
		items = append(items, events.TaskItem{
			ID:     t.ID,
			Title:  t.Title,
			Status: string(t.Status),
			Note:   note,
		})
	}
	slices.SortFunc(items, func(a, b events.TaskItem) int {
		return strings.Compare(a.ID, b.ID)
	})
	return events.TaskSyncPayload{
		Tasks:    items,
		Revision: tb.revision.Add(1),
	}
}

func (tb *TaskBoard) emitTaskSync(payload events.TaskSyncPayload) {
	if tb.observer != nil {
		tb.observer.OnEvent(events.EventTaskSync, payload)
	}
}

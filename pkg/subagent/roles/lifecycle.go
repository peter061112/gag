package roles

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/subagent/lightweight"
	"github.com/peter061112/gag/pkg/subagent/scratch"
)

const (
	// DefaultMaxDormantSubagents is the default per-session LRU ceiling for dormant subagents.
	DefaultMaxDormantSubagents = 16
	// DefaultMaxRetainedScratchBytes bounds retained scratch storage across dormant subagents.
	DefaultMaxRetainedScratchBytes = 64 * 1024 * 1024
)

// LifecycleState enumerates the FUN-136 §2.3 persistent resumable subagent state machine.
type LifecycleState string

const (
	StateRunning    LifecycleState = "running"
	StateDormant    LifecycleState = "dormant"
	StateResumed    LifecycleState = "resumed"
	StateClosed     LifecycleState = "closed"
	StateTTLEvicted LifecycleState = "ttl_evicted"
)

// IsTerminal reports whether s is a terminal non-resumable state (closed or ttl_evicted).
func (s LifecycleState) IsTerminal() bool {
	return s == StateClosed || s == StateTTLEvicted
}

// DAGEntry represents one immutable append-only JSONL DAG branch record persisted for
// a persistent resumable subagent so dormant -> resumed recovers full conversation history.
type DAGEntry struct {
	ID        string          `json:"id"`
	ParentID  string          `json:"parent_id,omitempty"`
	Role      string          `json:"role"`
	Content   string          `json:"content"`
	Payload   json.RawMessage `json:"payload,omitempty"`
	CreatedAt time.Time       `json:"created_at"`
}

// EventObserver receives canonical FUN-118 wire events emitted by roles/lifecycle/taskboard
// (strictly events.EventSubagentUpdate and events.EventTaskSync).
type EventObserver interface {
	OnEvent(eventType events.EventType, payload any)
}

// EventObserverFunc adapts a plain function into an EventObserver.
type EventObserverFunc func(eventType events.EventType, payload any)

// OnEvent invokes f(eventType, payload).
func (f EventObserverFunc) OnEvent(eventType events.EventType, payload any) {
	f(eventType, payload)
}

// LifecycleConfig configures the dormant resumable LifecycleManager.
type LifecycleConfig struct {
	MaxDormantSubagents    int
	DefaultIdleTTL         time.Duration
	MaxRetainedScratchBytes int64
	DAGDir                 string // optional directory for atomic 0600 JSONL branch persistence
	WriteLeases            *lightweight.WriteLeaseManager
	Observer               EventObserver
	Metrics                *Metrics
	Audit                  *AuditLogger
	Clock                  func() time.Time
	// DisableRealTimers disables time.AfterFunc timers (useful when driving a fake Clock
	// deterministically via SweepExpired). Defaults to false so real TTLs auto-evict with
	// 0 live goroutines while dormant.
	DisableRealTimers bool
}

// SpawnInstanceRequest registers a newly running persistent/ephemeral role subagent.
type SpawnInstanceRequest struct {
	ID            string
	ParentAgentID string
	SessionID     string
	TeamID        string
	Name          string
	Resolved      *ResolvedRole
	Scratch       *scratch.ScratchDir
	ScratchPath   string // optional external scratch path cleaned on eviction/close
	WorkspaceRef  string
	InitialDAG    []DAGEntry
	OnCleanup     func(id string, reason string)
}

// SubagentRecord is an immutable snapshot of a managed subagent's lifecycle state and history.
type SubagentRecord struct {
	ID             string         `json:"id"`
	ParentAgentID  string         `json:"parent_agent_id,omitempty"`
	SessionID      string         `json:"session_id"`
	TeamID         string         `json:"team_id,omitempty"`
	Name           string         `json:"name,omitempty"`
	RoleName       string         `json:"role_name"`
	Isolation      string         `json:"isolation"`
	State          LifecycleState `json:"state"`
	Persistent     bool           `json:"persistent"`
	IdleTTL        time.Duration  `json:"idle_ttl,omitempty"`
	LeafEntryID    string         `json:"leaf_entry_id,omitempty"`
	DAGFilePath    string         `json:"dag_file_path,omitempty"`
	History        []DAGEntry     `json:"history,omitempty"`
	WorkspaceRef   string         `json:"workspace_ref,omitempty"`
	ScratchPath    string         `json:"scratch_path,omitempty"`
	ResumeCount    int            `json:"resume_count"`
	LastPrompt     string         `json:"last_prompt,omitempty"`
	EvictionReason string         `json:"eviction_reason,omitempty"`
	CreatedAt      time.Time      `json:"created_at"`
	UpdatedAt      time.Time      `json:"updated_at"`
	DormantSince   time.Time      `json:"dormant_since,omitempty"`
	ExpiresAt      time.Time      `json:"expires_at,omitempty"`
}

type managedInstance struct {
	id             string
	parentAgentID  string
	sessionID      string
	teamID         string
	name           string
	resolved       *ResolvedRole
	state          LifecycleState
	persistent     bool
	idleTTL        time.Duration
	history        []DAGEntry
	leafEntryID    string
	dagFilePath    string
	scratchDir     *scratch.ScratchDir
	scratchPath    string
	workspaceRef   string
	resumeCount    int
	lastPrompt     string
	evictionReason string
	createdAt      time.Time
	updatedAt      time.Time
	dormantSince   time.Time
	expiresAt      time.Time
	dormantOrder   uint64
	ttlTimer       *time.Timer
	onCleanup      func(id string, reason string)
}

// LifecycleManager governs the persistent resumable subagent state machine:
// running -> dormant (0 live goroutines!) -> resumed -> running -> closed | ttl_evicted.
// It persists each dormant instance's JSONL DAG branch atomically, enforces bounded
// per-session max_dormant_subagents LRU eviction and idle_ttl expiration, and cleans
// retained scratch directories and WriteLeases on eviction or session close.
type LifecycleManager struct {
	cfg     LifecycleConfig
	clock   func() time.Time
	seq     atomic.Uint64
	lruSeq  atomic.Uint64

	mu        sync.Mutex
	instances map[string]*managedInstance
}

// NewLifecycleManager constructs a LifecycleManager with validated defaults.
func NewLifecycleManager(cfg LifecycleConfig) *LifecycleManager {
	if cfg.MaxDormantSubagents <= 0 {
		cfg.MaxDormantSubagents = DefaultMaxDormantSubagents
	}
	if cfg.DefaultIdleTTL <= 0 {
		cfg.DefaultIdleTTL = DefaultIdleTTL
	}
	if cfg.MaxRetainedScratchBytes <= 0 {
		cfg.MaxRetainedScratchBytes = DefaultMaxRetainedScratchBytes
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	return &LifecycleManager{
		cfg:       cfg,
		clock:     cfg.Clock,
		instances: make(map[string]*managedInstance),
	}
}

// RegisterRunning registers a subagent instance in StateRunning.
func (m *LifecycleManager) RegisterRunning(ctx context.Context, req SpawnInstanceRequest) (SubagentRecord, error) {
	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = fmt.Sprintf("role-sub-%d", m.seq.Add(1))
	}
	now := m.clock().UTC()

	persistent := false
	idleTTL := m.cfg.DefaultIdleTTL
	if req.Resolved != nil {
		persistent = req.Resolved.Spec.DormantEnabled
		if req.Resolved.Spec.IdleTTL > 0 {
			idleTTL = req.Resolved.Spec.IdleTTL
		}
	}

	hist := slices.Clone(req.InitialDAG)
	var leafID string
	if len(hist) > 0 {
		leafID = hist[len(hist)-1].ID
	}

	inst := &managedInstance{
		id:            id,
		parentAgentID: req.ParentAgentID,
		sessionID:     req.SessionID,
		teamID:        req.TeamID,
		name:          req.Name,
		resolved:      req.Resolved,
		state:         StateRunning,
		persistent:    persistent,
		idleTTL:       idleTTL,
		history:       hist,
		leafEntryID:   leafID,
		scratchDir:    req.Scratch,
		scratchPath:   req.ScratchPath,
		workspaceRef:  req.WorkspaceRef,
		createdAt:     now,
		updatedAt:     now,
		onCleanup:     req.OnCleanup,
	}

	m.mu.Lock()
	if _, exists := m.instances[id]; exists {
		m.mu.Unlock()
		return SubagentRecord{}, fmt.Errorf("%w: subagent %q already registered", spi.ErrConflict, id)
	}
	m.instances[id] = inst
	snap := m.snapshotLocked(inst)
	m.mu.Unlock()

	m.emitUpdate(snap, "started")
	return snap, nil
}

// AppendHistory appends a conversation entry to the subagent's JSONL DAG branch.
func (m *LifecycleManager) AppendHistory(id, role, content string, payload json.RawMessage) (DAGEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	inst, ok := m.instances[id]
	if !ok {
		return DAGEntry{}, spi.ErrNotFound
	}
	if inst.state.IsTerminal() {
		return DAGEntry{}, &CodedError{
			Code:    CodeSubagentClosed,
			Message: fmt.Sprintf("cannot append history to terminal subagent %q (state=%s)", id, inst.state),
		}
	}
	entry := DAGEntry{
		ID:        fmt.Sprintf("dag-%s-%d", id, len(inst.history)+1),
		ParentID:  inst.leafEntryID,
		Role:      role,
		Content:   content,
		Payload:   slices.Clone(payload),
		CreatedAt: m.clock().UTC(),
	}
	inst.history = append(inst.history, entry)
	inst.leafEntryID = entry.ID
	inst.updatedAt = entry.CreatedAt
	return entry, nil
}

// CompleteTurn transitions a running subagent upon finishing its assigned turn:
//   - If persistent (DormantEnabled): atomically persists JSONL DAG branch, enters
//     StateDormant with 0 live goroutines, arms idle_ttl timer, and enforces bounded
//     max_dormant_subagents LRU eviction.
//   - Otherwise: transitions directly to StateClosed and releases all retained resources.
func (m *LifecycleManager) CompleteTurn(ctx context.Context, id string, summary string) (SubagentRecord, error) {
	if summary != "" {
		_, _ = m.AppendHistory(id, "assistant", summary, nil)
	}

	m.mu.Lock()
	inst, ok := m.instances[id]
	if !ok {
		m.mu.Unlock()
		return SubagentRecord{}, spi.ErrNotFound
	}
	if inst.state != StateRunning {
		st := inst.state
		m.mu.Unlock()
		return SubagentRecord{}, &CodedError{
			Code:    CodeInvalidStateTransition,
			Message: fmt.Sprintf("subagent %q cannot complete turn from state %q", id, st),
		}
	}

	if !inst.persistent {
		snap, cleanups := m.terminateLocked(inst, StateClosed, "completed")
		m.mu.Unlock()
		runCleanupFns(cleanups)
		m.emitUpdate(snap, "closed")
		return snap, nil
	}

	now := m.clock().UTC()
	if err := m.persistDAGLocked(inst); err != nil {
		m.mu.Unlock()
		return SubagentRecord{}, err
	}

	// Mark scratch workspace dormant (retaining directory on disk until Evict/Destroy).
	if inst.scratchDir != nil {
		_ = inst.scratchDir.MarkDormant()
	}

	inst.state = StateDormant
	inst.dormantSince = now
	inst.updatedAt = now
	inst.dormantOrder = m.lruSeq.Add(1)
	if inst.idleTTL > 0 {
		inst.expiresAt = now.Add(inst.idleTTL)
		if !m.cfg.DisableRealTimers {
			order := inst.dormantOrder
			inst.ttlTimer = time.AfterFunc(inst.idleTTL, func() {
				m.evictIfExpired(id, order)
			})
		}
	}

	// Enforce bounded max_dormant_subagents LRU eviction within the same session (and globally).
	evictedSnaps, cleanups := m.enforceDormantLRULocked(inst.sessionID)
	dormantCount := m.countDormantLocked("")
	snap := m.snapshotLocked(inst)
	m.mu.Unlock()

	if m.cfg.Metrics != nil {
		m.cfg.Metrics.SetDormantCount(dormantCount)
	}
	runCleanupFns(cleanups)
	for _, ev := range evictedSnaps {
		if m.cfg.Metrics != nil {
			m.cfg.Metrics.IncDormantEviction("lru")
		}
		m.cfg.Audit.Record(ctx, "subagent.dormant.evicted", ev.SessionID, ev.ID, "reason=lru", false)
		m.emitUpdate(ev, "ttl_evicted:lru")
	}
	m.emitUpdate(snap, "dormant")
	return snap, nil
}

// Resume reactivates a dormant subagent: reloads its persisted JSONL DAG branch
// losslessly, transitions dormant -> resumed -> running, cancels its idle_ttl timer,
// and records the follow-up prompt.
func (m *LifecycleManager) Resume(ctx context.Context, id string, prompt string) (SubagentRecord, error) {
	m.SweepExpired(ctx)

	m.mu.Lock()
	inst, ok := m.instances[id]
	if !ok {
		m.mu.Unlock()
		return SubagentRecord{}, spi.ErrNotFound
	}
	if inst.state.IsTerminal() {
		st := inst.state
		m.mu.Unlock()
		return SubagentRecord{}, &CodedError{
			Code:    CodeSubagentClosed,
			Message: fmt.Sprintf("subagent %q is in terminal state %q and cannot be resumed", id, st),
		}
	}
	if inst.state != StateDormant {
		st := inst.state
		m.mu.Unlock()
		return SubagentRecord{}, &CodedError{
			Code:    CodeSubagentNotDormant,
			Message: fmt.Sprintf("subagent %q is in state %q (expected dormant)", id, st),
		}
	}

	if inst.ttlTimer != nil {
		inst.ttlTimer.Stop()
		inst.ttlTimer = nil
	}

	// Reload persisted JSONL DAG branch if stored on disk to guarantee lossless recovery.
	if inst.dagFilePath != "" {
		if loaded, err := readDAGJSONL(inst.dagFilePath); err == nil && len(loaded) > 0 {
			inst.history = loaded
			inst.leafEntryID = loaded[len(loaded)-1].ID
		}
	}
	if inst.scratchDir != nil {
		if err := inst.scratchDir.Resume(); err != nil {
			m.mu.Unlock()
			return SubagentRecord{}, err
		}
	}

	now := m.clock().UTC()
	inst.state = StateResumed
	inst.updatedAt = now
	inst.dormantSince = time.Time{}
	inst.expiresAt = time.Time{}
	inst.resumeCount++
	inst.lastPrompt = prompt
	resumedSnap := m.snapshotLocked(inst)

	if strings.TrimSpace(prompt) != "" {
		entry := DAGEntry{
			ID:        fmt.Sprintf("dag-%s-%d", id, len(inst.history)+1),
			ParentID:  inst.leafEntryID,
			Role:      "user",
			Content:   prompt,
			CreatedAt: now,
		}
		inst.history = append(inst.history, entry)
		inst.leafEntryID = entry.ID
	}

	inst.state = StateRunning
	runningSnap := m.snapshotLocked(inst)
	dormantCount := m.countDormantLocked("")
	m.mu.Unlock()

	if m.cfg.Metrics != nil {
		m.cfg.Metrics.SetDormantCount(dormantCount)
	}
	m.emitUpdate(resumedSnap, "resumed")
	m.emitUpdate(runningSnap, "running")
	return runningSnap, nil
}

// Close explicitly closes a running or dormant subagent and releases its retained
// scratch directory, JSONL timer, and WriteLeases.
func (m *LifecycleManager) Close(ctx context.Context, id string, reason string) (SubagentRecord, error) {
	if reason == "" {
		reason = "explicit_close"
	}
	m.mu.Lock()
	inst, ok := m.instances[id]
	if !ok {
		m.mu.Unlock()
		return SubagentRecord{}, spi.ErrNotFound
	}
	if inst.state.IsTerminal() {
		snap := m.snapshotLocked(inst)
		m.mu.Unlock()
		return snap, nil
	}
	snap, cleanups := m.terminateLocked(inst, StateClosed, reason)
	dormantCount := m.countDormantLocked("")
	m.mu.Unlock()

	if m.cfg.Metrics != nil {
		m.cfg.Metrics.SetDormantCount(dormantCount)
	}
	runCleanupFns(cleanups)
	m.emitUpdate(snap, "closed:"+reason)
	return snap, nil
}

// CloseSession cascade-closes all running and dormant subagents belonging to sessionID,
// stopping all timers and reclaiming every scratch directory and WriteLease.
func (m *LifecycleManager) CloseSession(ctx context.Context, sessionID string) int {
	m.mu.Lock()
	var closedSnaps []SubagentRecord
	var allCleanups []func()
	for _, inst := range m.instances {
		if inst.sessionID != sessionID || inst.state.IsTerminal() {
			continue
		}
		wasDormant := inst.state == StateDormant
		snap, cleanups := m.terminateLocked(inst, StateClosed, "session_close")
		closedSnaps = append(closedSnaps, snap)
		allCleanups = append(allCleanups, cleanups...)
		if wasDormant && m.cfg.Metrics != nil {
			m.cfg.Metrics.IncDormantEviction("session_close")
		}
	}
	dormantCount := m.countDormantLocked("")
	m.mu.Unlock()

	if m.cfg.Metrics != nil {
		m.cfg.Metrics.SetDormantCount(dormantCount)
	}
	runCleanupFns(allCleanups)
	for _, snap := range closedSnaps {
		m.emitUpdate(snap, "closed:session_close")
	}
	return len(closedSnaps)
}

// SweepExpired checks all dormant subagents against the current clock and evicts
// any whose idle_ttl has expired to StateTTLEvicted, cleaning retained resources.
func (m *LifecycleManager) SweepExpired(ctx context.Context) int {
	now := m.clock().UTC()
	m.mu.Lock()
	var evictedSnaps []SubagentRecord
	var allCleanups []func()
	for _, inst := range m.instances {
		if inst.state != StateDormant || inst.expiresAt.IsZero() {
			continue
		}
		if !now.Before(inst.expiresAt) {
			snap, cleanups := m.terminateLocked(inst, StateTTLEvicted, "ttl")
			evictedSnaps = append(evictedSnaps, snap)
			allCleanups = append(allCleanups, cleanups...)
		}
	}
	dormantCount := m.countDormantLocked("")
	m.mu.Unlock()

	if len(evictedSnaps) == 0 {
		return 0
	}
	if m.cfg.Metrics != nil {
		m.cfg.Metrics.SetDormantCount(dormantCount)
	}
	runCleanupFns(allCleanups)
	for _, snap := range evictedSnaps {
		if m.cfg.Metrics != nil {
			m.cfg.Metrics.IncDormantEviction("ttl")
		}
		m.cfg.Audit.Record(ctx, "subagent.dormant.evicted", snap.SessionID, snap.ID, "reason=ttl", false)
		m.emitUpdate(snap, "ttl_evicted:ttl")
	}
	return len(evictedSnaps)
}

func (m *LifecycleManager) evictIfExpired(id string, expectedOrder uint64) {
	m.mu.Lock()
	inst, ok := m.instances[id]
	if !ok || inst.state != StateDormant || inst.dormantOrder != expectedOrder {
		m.mu.Unlock()
		return
	}
	snap, cleanups := m.terminateLocked(inst, StateTTLEvicted, "ttl")
	dormantCount := m.countDormantLocked("")
	m.mu.Unlock()

	if m.cfg.Metrics != nil {
		m.cfg.Metrics.SetDormantCount(dormantCount)
		m.cfg.Metrics.IncDormantEviction("ttl")
	}
	runCleanupFns(cleanups)
	m.cfg.Audit.Record(context.Background(), "subagent.dormant.evicted", snap.SessionID, snap.ID, "reason=ttl", false)
	m.emitUpdate(snap, "ttl_evicted:ttl")
}

// Get returns the current snapshot of subagent id (running lazy TTL sweep first).
func (m *LifecycleManager) Get(id string) (SubagentRecord, error) {
	m.SweepExpired(context.Background())
	m.mu.Lock()
	defer m.mu.Unlock()
	inst, ok := m.instances[id]
	if !ok {
		return SubagentRecord{}, spi.ErrNotFound
	}
	return m.snapshotLocked(inst), nil
}

// ResolvedRole returns the narrowed ResolvedRole associated with subagent id.
func (m *LifecycleManager) ResolvedRole(id string) (*ResolvedRole, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	inst, ok := m.instances[id]
	if !ok || inst.resolved == nil {
		return nil, false
	}
	cp := *inst.resolved
	return &cp, true
}

// DormantCount returns the current count of dormant subagents for sessionID (or all if empty).
func (m *LifecycleManager) DormantCount(sessionID string) int {
	m.SweepExpired(context.Background())
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.countDormantLocked(sessionID)
}

// List returns all managed subagent records for sessionID (or all if empty).
func (m *LifecycleManager) List(sessionID string) []SubagentRecord {
	m.SweepExpired(context.Background())
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]SubagentRecord, 0, len(m.instances))
	for _, inst := range m.instances {
		if sessionID == "" || inst.sessionID == sessionID {
			out = append(out, m.snapshotLocked(inst))
		}
	}
	slices.SortFunc(out, func(a, b SubagentRecord) int {
		if a.CreatedAt.Before(b.CreatedAt) {
			return -1
		}
		if a.CreatedAt.After(b.CreatedAt) {
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out
}

func (m *LifecycleManager) countDormantLocked(sessionID string) int {
	n := 0
	for _, inst := range m.instances {
		if inst.state == StateDormant && (sessionID == "" || inst.sessionID == sessionID) {
			n++
		}
	}
	return n
}

func (m *LifecycleManager) enforceDormantLRULocked(sessionID string) ([]SubagentRecord, []func()) {
	var dormant []*managedInstance
	for _, inst := range m.instances {
		if inst.state == StateDormant && inst.sessionID == sessionID {
			dormant = append(dormant, inst)
		}
	}
	if len(dormant) <= m.cfg.MaxDormantSubagents {
		return nil, nil
	}
	// Evict least-recently-dormant (smallest dormantOrder) first.
	slices.SortFunc(dormant, func(a, b *managedInstance) int {
		if a.dormantOrder < b.dormantOrder {
			return -1
		}
		if a.dormantOrder > b.dormantOrder {
			return 1
		}
		return strings.Compare(a.id, b.id)
	})

	excess := len(dormant) - m.cfg.MaxDormantSubagents
	var evicted []SubagentRecord
	var cleanups []func()
	for i := 0; i < excess; i++ {
		snap, fns := m.terminateLocked(dormant[i], StateTTLEvicted, "lru")
		evicted = append(evicted, snap)
		cleanups = append(cleanups, fns...)
	}
	return evicted, cleanups
}

func (m *LifecycleManager) terminateLocked(inst *managedInstance, target LifecycleState, reason string) (SubagentRecord, []func()) {
	if inst.ttlTimer != nil {
		inst.ttlTimer.Stop()
		inst.ttlTimer = nil
	}
	inst.state = target
	inst.evictionReason = reason
	inst.updatedAt = m.clock().UTC()
	inst.expiresAt = time.Time{}

	var cleanups []func()
	if inst.scratchDir != nil {
		sd := inst.scratchDir
		inst.scratchDir = nil
		cleanups = append(cleanups, func() { _ = sd.Evict() })
	}
	if inst.scratchPath != "" {
		sp := inst.scratchPath
		inst.scratchPath = ""
		cleanups = append(cleanups, func() { _ = os.RemoveAll(sp) })
	}
	if m.cfg.WriteLeases != nil {
		id := inst.id
		wl := m.cfg.WriteLeases
		cleanups = append(cleanups, func() { wl.ReleaseOwner(id) })
	}
	if inst.onCleanup != nil {
		fn := inst.onCleanup
		id := inst.id
		inst.onCleanup = nil
		cleanups = append(cleanups, func() { fn(id, reason) })
	}

	return m.snapshotLocked(inst), cleanups
}

func (m *LifecycleManager) persistDAGLocked(inst *managedInstance) error {
	if strings.TrimSpace(m.cfg.DAGDir) == "" {
		return nil
	}
	if err := os.MkdirAll(m.cfg.DAGDir, 0o700); err != nil {
		return fmt.Errorf("roles: create DAG dir: %w", err)
	}
	target := filepath.Join(m.cfg.DAGDir, inst.id+".jsonl")
	tmp, err := os.CreateTemp(m.cfg.DAGDir, ".dag-tmp-*")
	if err != nil {
		return fmt.Errorf("roles: create temp DAG file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return err
	}
	enc := json.NewEncoder(tmp)
	for _, entry := range inst.history {
		if err := enc.Encode(entry); err != nil {
			cleanup()
			return err
		}
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, target); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	inst.dagFilePath = target
	return nil
}

func readDAGJSONL(path string) ([]DAGEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var out []DAGEntry
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var entry DAGEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			return nil, err
		}
		out = append(out, entry)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func (m *LifecycleManager) snapshotLocked(inst *managedInstance) SubagentRecord {
	roleName := ""
	iso := string(spi.IsolationLightweight)
	if inst.resolved != nil {
		roleName = inst.resolved.Spec.Name
		if inst.resolved.Spec.Isolation != "" {
			iso = string(inst.resolved.Spec.Isolation)
		}
	}
	scratchPath := inst.scratchPath
	if scratchPath == "" && inst.scratchDir != nil {
		scratchPath = inst.scratchDir.RootDir()
	}
	return SubagentRecord{
		ID:             inst.id,
		ParentAgentID:  inst.parentAgentID,
		SessionID:      inst.sessionID,
		TeamID:         inst.teamID,
		Name:           inst.name,
		RoleName:       roleName,
		Isolation:      iso,
		State:          inst.state,
		Persistent:     inst.persistent,
		IdleTTL:        inst.idleTTL,
		LeafEntryID:    inst.leafEntryID,
		DAGFilePath:    inst.dagFilePath,
		History:        slices.Clone(inst.history),
		WorkspaceRef:   inst.workspaceRef,
		ScratchPath:    scratchPath,
		ResumeCount:    inst.resumeCount,
		LastPrompt:     inst.lastPrompt,
		EvictionReason: inst.evictionReason,
		CreatedAt:      inst.createdAt,
		UpdatedAt:      inst.updatedAt,
		DormantSince:   inst.dormantSince,
		ExpiresAt:      inst.expiresAt,
	}
}

func (m *LifecycleManager) emitUpdate(snap SubagentRecord, activity string) {
	if m.cfg.Observer == nil {
		return
	}
	m.cfg.Observer.OnEvent(events.EventSubagentUpdate, events.SubagentUpdatePayload{
		SubagentID:    snap.ID,
		ParentAgentID: snap.ParentAgentID,
		Name:          snap.Name,
		Role:          snap.RoleName,
		Isolation:     snap.Isolation,
		Status:        string(snap.State),
		LastActivity:  activity,
	})
}

func runCleanupFns(fns []func()) {
	for _, fn := range fns {
		if fn != nil {
			fn()
		}
	}
}

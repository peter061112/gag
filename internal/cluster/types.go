package cluster

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/spi"
)

// Canonical sentinel errors returned by internal/cluster.
var (
	ErrNoMatchingWorker       = errors.New("cluster: no matching healthy worker for label selector")
	ErrCapacityExceeded       = errors.New("cluster: worker capacity exceeded")
	ErrQueueTimeout           = errors.New("cluster: priority scheduling queue timeout")
	ErrQueueFull              = errors.New("cluster: priority scheduling queue full")
	ErrTeamQuotaExceeded      = errors.New("cluster: team fair-share quota exceeded")
	ErrStaleAssignmentEpoch   = errors.New("cluster: stale assignment epoch")
	ErrWorkerRevoked          = errors.New("worker_revoked")
	ErrUnauthorized           = errors.New("cluster: unauthorized")
	ErrWorkerNotFound         = errors.New("cluster: worker not found")
	ErrAssignmentNotFound     = errors.New("cluster: assignment not found")
	ErrTeamNotFound           = errors.New("cluster: team not found")
	ErrWorkerActiveTasks      = errors.New("cluster: worker still has active assignments")
	ErrInvalidJoinToken       = errors.New("cluster: invalid or already-consumed join token")
	ErrCallbackSANMismatch    = errors.New("cluster: callback URL host does not match peer identity SAN")
	ErrCallbackSSRFBlocked    = errors.New("cluster: callback URL blocked by netguard SSRF policy")
	ErrWorkerLost             = errors.New("cluster: worker lost before completion")
	ErrInvalidArgument        = errors.New("cluster: invalid argument")
	ErrAssignmentNotRunning   = errors.New("cluster: assignment is not running")
	ErrWorkerNotDrainRecover  = errors.New("cluster: worker cannot be undrained from current status")
)

// WorkerStatus represents the lifecycle state of a cluster worker node.
type WorkerStatus string

const (
	WorkerStatusOnline       WorkerStatus = "online"
	WorkerStatusDraining     WorkerStatus = "draining"
	WorkerStatusReconnecting WorkerStatus = "reconnecting"
	WorkerStatusOffline      WorkerStatus = "offline"
	WorkerStatusRevoked      WorkerStatus = "revoked"
)

// AssignmentStatus represents the lifecycle state of a remote subagent assignment.
type AssignmentStatus string

const (
	AssignmentStatusQueued     AssignmentStatus = "queued"
	AssignmentStatusRunning    AssignmentStatus = "running"
	AssignmentStatusCompleted  AssignmentStatus = "completed"
	AssignmentStatusFailed     AssignmentStatus = "failed"
	AssignmentStatusCancelled  AssignmentStatus = "cancelled"
	AssignmentStatusWorkerLost AssignmentStatus = "worker_lost"
)

// IsTerminal reports whether s is a terminal assignment state.
func (s AssignmentStatus) IsTerminal() bool {
	switch s {
	case AssignmentStatusCompleted, AssignmentStatusFailed, AssignmentStatusCancelled, AssignmentStatusWorkerLost:
		return true
	default:
		return false
	}
}

// Priority defines the 3-tier scheduling priority for remote subagent tasks.
type Priority string

const (
	PriorityUrgent     Priority = "urgent"
	PriorityNormal     Priority = "normal"
	PriorityBackground Priority = "background"
)

// NormalizePriority returns a valid Priority, defaulting to PriorityNormal.
func NormalizePriority(p Priority) Priority {
	switch p {
	case PriorityUrgent, PriorityNormal, PriorityBackground:
		return p
	default:
		return PriorityNormal
	}
}

func priorityBaseWeight(p Priority) float64 {
	switch NormalizePriority(p) {
	case PriorityUrgent:
		return 300
	case PriorityNormal:
		return 200
	case PriorityBackground:
		return 100
	default:
		return 200
	}
}

// WorkerTelemetry holds real-time capacity and resource telemetry reported by a Worker.
type WorkerTelemetry struct {
	MaxConcurrency  int     `json:"max_concurrency"`
	ActiveSlots     int     `json:"active_slots"`
	CPUUsagePercent float64 `json:"cpu_usage_percent,omitempty"`
	MemAvailBytes   int64   `json:"mem_avail_bytes,omitempty"`
	DiskAvailBytes  int64   `json:"disk_avail_bytes,omitempty"`
	HeartbeatRTTMS  float64 `json:"heartbeat_rtt_ms,omitempty"`
}

// WorkerSpec describes a static or dynamically registered worker node in the cluster mesh.
type WorkerSpec struct {
	ID                    string            `json:"id"`
	Name                  string            `json:"name,omitempty"`
	Static                bool              `json:"static,omitempty"`
	CallbackURL           string            `json:"callback_url,omitempty"`
	MCPEndpoint           string            `json:"mcp_endpoint,omitempty"`
	Labels                map[string]string `json:"labels,omitempty"`
	Tools                 []string          `json:"tools,omitempty"`
	MCPServers            []string          `json:"mcp_servers,omitempty"`
	SlotsCapacity         int               `json:"slots_capacity"`
	ActiveSlots           int               `json:"active_slots"`
	Status                WorkerStatus      `json:"status"`
	Telemetry             WorkerTelemetry   `json:"telemetry"`
	CredentialFingerprint string            `json:"credential_fingerprint,omitempty"`
	RegisteredAt          time.Time         `json:"registered_at"`
	LastHeartbeatAt       time.Time         `json:"last_heartbeat_at"`
	LeaseDeadline         time.Time         `json:"lease_deadline,omitempty"`
	RevokedAt             *time.Time        `json:"revoked_at,omitempty"`
}

// Clone returns a deep copy of w safe for concurrent readers.
func (w WorkerSpec) Clone() WorkerSpec {
	cp := w
	if w.Labels != nil {
		cp.Labels = maps.Clone(w.Labels)
	}
	if w.Tools != nil {
		cp.Tools = slices.Clone(w.Tools)
	}
	if w.MCPServers != nil {
		cp.MCPServers = slices.Clone(w.MCPServers)
	}
	if w.RevokedAt != nil {
		t := *w.RevokedAt
		cp.RevokedAt = &t
	}
	return cp
}

// WorkerFilter filters GET /v1/cluster/workers queries.
type WorkerFilter struct {
	Labels map[string]string
	Status WorkerStatus
	Tool   string
}

// LabelSelector declares hard constraints (RequiredLabels/RequiredTools) and soft affinity weights.
type LabelSelector struct {
	RequiredLabels  map[string]string `json:"required_labels,omitempty"`
	PreferredLabels map[string]int    `json:"preferred_labels,omitempty"`
	RequiredTools   []string          `json:"required_tools,omitempty"`
}

// Clone returns a deep copy of s.
func (s LabelSelector) Clone() LabelSelector {
	return LabelSelector{
		RequiredLabels:  maps.Clone(s.RequiredLabels),
		PreferredLabels: maps.Clone(s.PreferredLabels),
		RequiredTools:   slices.Clone(s.RequiredTools),
	}
}

// ArtifactExchange describes a content-addressed artifact shared across a cross-machine team.
type ArtifactExchange struct {
	ID          string   `json:"id"`
	URI         string   `json:"uri"`
	SHA256      string   `json:"sha256,omitempty"`
	SizeBytes   int64    `json:"size_bytes,omitempty"`
	MimeType    string   `json:"mime_type,omitempty"`
	ProducerID  string   `json:"producer_id,omitempty"`
	TaintLabels []string `json:"taint_labels,omitempty"`
}

// RemoteSubagentRequest specifies parameters for spawning a remote subagent.
type RemoteSubagentRequest struct {
	ID           string                `json:"id,omitempty"`
	SessionID    string                `json:"session_id"`
	TeamID       string                `json:"team_id,omitempty"`
	RunID        string                `json:"run_id,omitempty"`
	Role         string                `json:"role,omitempty"`
	Prompt       string                `json:"prompt"`
	Isolation    spi.SubagentIsolation `json:"isolation,omitempty"`
	Selector     LabelSelector         `json:"selector,omitempty"`
	AllowedTools []string              `json:"allowed_tools,omitempty"`
	Priority     Priority              `json:"priority,omitempty"`
	QueueTimeout time.Duration         `json:"queue_timeout,omitempty"`
	LeaseTTL     time.Duration         `json:"lease_ttl,omitempty"`
	TaintLabels  []string              `json:"taint_labels,omitempty"`
	TraceParent  string                `json:"traceparent,omitempty"`
	TraceState   string                `json:"tracestate,omitempty"`
	LLMMode      string                `json:"llm_mode,omitempty"`
	WorkspaceDir string                `json:"workspace_dir,omitempty"`
	Metadata     map[string]string     `json:"metadata,omitempty"`
}

// SubagentSubmitSummary is the strictly clean, structured payload allowed to enter the
// Coordinator parent session context (preventing raw stdout KV-cache pollution).
type SubagentSubmitSummary struct {
	AssignmentID    string                     `json:"assignment_id"`
	AttemptID       string                     `json:"attempt_id"`
	AssignmentEpoch uint64                     `json:"assignment_epoch"`
	WorkerID        string                     `json:"worker_id"`
	Status          AssignmentStatus           `json:"status"`
	Summary         string                     `json:"summary,omitempty"`
	Artifacts       []ArtifactExchange         `json:"artifacts,omitempty"`
	TaintLabels     []string                   `json:"taint_labels,omitempty"`
	Error           string                     `json:"error,omitempty"`
	Usage           *events.UsageUpdatePayload `json:"usage,omitempty"`
	DurationMS      int64                      `json:"duration_ms,omitempty"`
	Diff            *spi.WorkspaceDiff         `json:"diff,omitempty"`
}

// Assignment tracks a scheduled or completed remote subagent execution with anti-split-brain fencing.
type Assignment struct {
	ID              string                     `json:"id"`
	AttemptID       string                     `json:"attempt_id"`
	AssignmentEpoch uint64                     `json:"assignment_epoch"`
	WorkerID        string                     `json:"worker_id"`
	SessionID       string                     `json:"session_id"`
	TeamID          string                     `json:"team_id,omitempty"`
	RunID           string                     `json:"run_id,omitempty"`
	Role            string                     `json:"role,omitempty"`
	Prompt          string                     `json:"prompt,omitempty"`
	Isolation       spi.SubagentIsolation      `json:"isolation"`
	Priority        Priority                   `json:"priority"`
	Status          AssignmentStatus           `json:"status"`
	LeaseDeadline   time.Time                  `json:"lease_deadline,omitempty"`
	CreatedAt       time.Time                  `json:"created_at"`
	StartedAt       time.Time                  `json:"started_at,omitempty"`
	FinishedAt      time.Time                  `json:"finished_at,omitempty"`
	LastProgressSeq uint64                     `json:"last_progress_seq"`
	Summary         string                     `json:"summary,omitempty"`
	Artifacts       []ArtifactExchange         `json:"artifacts,omitempty"`
	TaintLabels     []string                   `json:"taint_labels,omitempty"`
	Error           string                     `json:"error,omitempty"`
	TraceParent     string                     `json:"traceparent,omitempty"`
	TraceState      string                     `json:"tracestate,omitempty"`
	Usage           *events.UsageUpdatePayload `json:"usage,omitempty"`
	DurationMS      int64                      `json:"duration_ms,omitempty"`
	Diff            *spi.WorkspaceDiff         `json:"diff,omitempty"`
	SteerHistory    []string                   `json:"steer_history,omitempty"`
	LogTailRef      string                     `json:"log_tail_ref,omitempty"`
	// ControlLogs retains verbose worker output on the control plane for inspection APIs,
	// never injected into the parent LLM prompt context.
	ControlLogs []string `json:"-"`
}

// Clone returns a deep copy of a.
func (a Assignment) Clone() Assignment {
	cp := a
	if a.Artifacts != nil {
		cp.Artifacts = make([]ArtifactExchange, len(a.Artifacts))
		for i, art := range a.Artifacts {
			art.TaintLabels = slices.Clone(art.TaintLabels)
			cp.Artifacts[i] = art
		}
	}
	if a.TaintLabels != nil {
		cp.TaintLabels = slices.Clone(a.TaintLabels)
	}
	if a.Usage != nil {
		u := *a.Usage
		cp.Usage = &u
	}
	if a.Diff != nil {
		d := *a.Diff
		d.Added = slices.Clone(a.Diff.Added)
		d.Modified = slices.Clone(a.Diff.Modified)
		d.Deleted = slices.Clone(a.Diff.Deleted)
		d.Renamed = slices.Clone(a.Diff.Renamed)
		d.Files = slices.Clone(a.Diff.Files)
		cp.Diff = &d
	}
	if a.SteerHistory != nil {
		cp.SteerHistory = slices.Clone(a.SteerHistory)
	}
	if a.ControlLogs != nil {
		cp.ControlLogs = slices.Clone(a.ControlLogs)
	}
	return cp
}

// SubmitSummary extracts the strictly clean parent-context summary (excluding verbose ControlLogs).
func (a Assignment) SubmitSummary() SubagentSubmitSummary {
	cp := a.Clone()
	return SubagentSubmitSummary{
		AssignmentID:    cp.ID,
		AttemptID:       cp.AttemptID,
		AssignmentEpoch: cp.AssignmentEpoch,
		WorkerID:        cp.WorkerID,
		Status:          cp.Status,
		Summary:         cp.Summary,
		Artifacts:       cp.Artifacts,
		TaintLabels:     cp.TaintLabels,
		Error:           cp.Error,
		Usage:           cp.Usage,
		DurationMS:      cp.DurationMS,
		Diff:            cp.Diff,
	}
}

// RegisterWorkerRequest is the payload for POST /v1/cluster/workers/register.
type RegisterWorkerRequest struct {
	WorkerID      string            `json:"worker_id"`
	Name          string            `json:"name,omitempty"`
	JoinToken     string            `json:"join_token,omitempty"`
	CallbackURL   string            `json:"callback_url,omitempty"`
	MCPEndpoint   string            `json:"mcp_endpoint,omitempty"`
	Labels        map[string]string `json:"labels,omitempty"`
	Tools         []string          `json:"tools,omitempty"`
	MCPServers    []string          `json:"mcp_servers,omitempty"`
	SlotsCapacity int               `json:"slots_capacity"`
	Telemetry     WorkerTelemetry   `json:"telemetry,omitempty"`
	OIDCClaimHost string            `json:"-"`
}

// RegisterWorkerResponse returns the registered worker record and freshly issued short-lived credential.
type RegisterWorkerResponse struct {
	Worker     WorkerSpec       `json:"worker"`
	Credential WorkerCredential `json:"credential"`
}

// HeartbeatRequest is sent periodically by Workers to renew node and assignment leases.
type HeartbeatRequest struct {
	WorkerID          string                  `json:"worker_id"`
	Telemetry         WorkerTelemetry         `json:"telemetry"`
	ActiveAssignments []WorkerAssignmentState `json:"active_assignments,omitempty"`
}

// HeartbeatResponse returns updated lease deadlines and any cancel directives from the Coordinator.
type HeartbeatResponse struct {
	WorkerStatus     WorkerStatus         `json:"worker_status"`
	LeaseDeadline    time.Time            `json:"lease_deadline"`
	RenewedDeadlines map[string]time.Time `json:"renewed_deadlines,omitempty"`
	CancelIDs        []string             `json:"cancel_ids,omitempty"`
}

// ProgressReport reports streaming progress or verbose control-plane logs from a Worker.
type ProgressReport struct {
	WorkerID        string   `json:"worker_id"`
	AssignmentID    string   `json:"assignment_id"`
	AttemptID       string   `json:"attempt_id"`
	AssignmentEpoch uint64   `json:"assignment_epoch"`
	Seq             uint64   `json:"seq"`
	Activity        string   `json:"activity,omitempty"`
	RawStdout       string   `json:"raw_stdout,omitempty"`
	TaintLabels     []string `json:"taint_labels,omitempty"`
	TraceParent     string   `json:"traceparent,omitempty"`
}

// CompletionReport delivers a terminal subagent submit_summary from a Worker.
type CompletionReport struct {
	WorkerID        string                     `json:"worker_id"`
	AssignmentID    string                     `json:"assignment_id"`
	AttemptID       string                     `json:"attempt_id"`
	AssignmentEpoch uint64                     `json:"assignment_epoch"`
	Status          AssignmentStatus           `json:"status"`
	Summary         string                     `json:"summary,omitempty"`
	RawStdout       string                     `json:"raw_stdout,omitempty"`
	Artifacts       []ArtifactExchange         `json:"artifacts,omitempty"`
	TaintLabels     []string                   `json:"taint_labels,omitempty"`
	Error           string                     `json:"error,omitempty"`
	Usage           *events.UsageUpdatePayload `json:"usage,omitempty"`
	Diff            *spi.WorkspaceDiff         `json:"diff,omitempty"`
	TraceParent     string                     `json:"traceparent,omitempty"`
}

// WorkerAssignmentState captures one assignment's runtime state reported by a Worker during
// heartbeats or ReconcileAssignments handshakes.
type WorkerAssignmentState struct {
	AssignmentID    string             `json:"assignment_id"`
	AttemptID       string             `json:"attempt_id"`
	AssignmentEpoch uint64             `json:"assignment_epoch"`
	Status          AssignmentStatus   `json:"status"`
	LastSeq         uint64             `json:"last_seq"`
	Summary         string             `json:"summary,omitempty"`
	Artifacts       []ArtifactExchange `json:"artifacts,omitempty"`
	TaintLabels     []string           `json:"taint_labels,omitempty"`
	Error           string             `json:"error,omitempty"`
}

// ReconcileAssignmentsRequest is sent by a Worker on reconnect or after Coordinator restart.
type ReconcileAssignmentsRequest struct {
	WorkerID string                  `json:"worker_id"`
	Active   []WorkerAssignmentState `json:"active"`
}

// ResumeDirective instructs a Worker to resume streaming from AfterSeq+1 with refreshed LeaseDeadline.
type ResumeDirective struct {
	AssignmentID    string    `json:"assignment_id"`
	AttemptID       string    `json:"attempt_id"`
	AssignmentEpoch uint64    `json:"assignment_epoch"`
	AfterSeq        uint64    `json:"after_seq"`
	LeaseDeadline   time.Time `json:"lease_deadline"`
}

// ReconcileAssignmentsResponse tells a Worker which assignments to resume, kill, or finalize.
type ReconcileAssignmentsResponse struct {
	Resume        []ResumeDirective `json:"resume,omitempty"`
	CancelOrphans []string          `json:"cancel_orphans,omitempty"`
	Lost          []string          `json:"lost,omitempty"`
	Completed     []string          `json:"completed,omitempty"`
}

// DrainRequest configures POST /v1/cluster/workers/{id}/drain.
type DrainRequest struct {
	TimeoutSeconds int  `json:"timeout_seconds,omitempty"`
	Force          bool `json:"force,omitempty"`
}

// TeamView aggregates cross-machine orchestration state for GET /v1/cluster/teams/{id}.
type TeamView struct {
	TeamID      string             `json:"team_id"`
	Tasks       []events.TaskItem  `json:"tasks,omitempty"`
	Artifacts   []ArtifactExchange `json:"artifacts,omitempty"`
	Assignments []Assignment       `json:"assignments,omitempty"`
}

// MCPDirectoryEntry describes a single node's /mcp endpoint and exposed tool catalog.
type MCPDirectoryEntry struct {
	NodeID      string   `json:"node_id"`
	Role        string   `json:"role"` // "coordinator" | "worker"
	MCPEndpoint string   `json:"mcp_endpoint"`
	Status      string   `json:"status"`
	Tools       []string `json:"tools,omitempty"`
}

// WorkerExecutor abstracts delivery of control-plane operations from Coordinator to Worker
// (implemented by WorkerRuntime direct bridge, HTTP control client, or FUN-138 reverse tunnel).
type WorkerExecutor interface {
	Spawn(ctx context.Context, worker WorkerSpec, assign Assignment, req RemoteSubagentRequest) error
	Steer(ctx context.Context, worker WorkerSpec, assign Assignment, message string) error
	Cancel(ctx context.Context, worker WorkerSpec, assign Assignment, reason string) error
	Disconnect(ctx context.Context, workerID string, reason string) error
}

// PersistedState is the serializable Coordinator snapshot stored in StateStore for crash/restart recovery.
type PersistedState struct {
	NextEpoch      uint64                        `json:"next_epoch"`
	Workers        map[string]WorkerSpec         `json:"workers"`
	Assignments    map[string]Assignment         `json:"assignments"`
	RevokedWorkers map[string]time.Time          `json:"revoked_workers"`
	RevokedJTIs    map[string]time.Time          `json:"revoked_jtis"`
	TeamArtifacts  map[string][]ArtifactExchange `json:"team_artifacts,omitempty"`
}

// StateStore persists Coordinator state across restarts (RuntimeStore SPI for cluster control plane).
type StateStore interface {
	SaveState(ctx context.Context, state PersistedState) error
	LoadState(ctx context.Context) (PersistedState, bool, error)
}

// MemStateStore is a thread-safe in-memory StateStore suitable for production embedding and restart tests.
type MemStateStore struct {
	mu     sync.RWMutex
	has    bool
	stored PersistedState
}

// NewMemStateStore constructs an empty MemStateStore.
func NewMemStateStore() *MemStateStore {
	return &MemStateStore{}
}

// SaveState deep-copies and persists state.
func (s *MemStateStore) SaveState(ctx context.Context, state PersistedState) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stored = clonePersistedState(state)
	s.has = true
	return nil
}

// LoadState loads a deep copy of the last persisted state.
func (s *MemStateStore) LoadState(ctx context.Context) (PersistedState, bool, error) {
	if ctx != nil && ctx.Err() != nil {
		return PersistedState{}, false, ctx.Err()
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.has {
		return PersistedState{}, false, nil
	}
	return clonePersistedState(s.stored), true, nil
}

func clonePersistedState(st PersistedState) PersistedState {
	out := PersistedState{
		NextEpoch:      st.NextEpoch,
		Workers:        make(map[string]WorkerSpec, len(st.Workers)),
		Assignments:    make(map[string]Assignment, len(st.Assignments)),
		RevokedWorkers: maps.Clone(st.RevokedWorkers),
		RevokedJTIs:    maps.Clone(st.RevokedJTIs),
		TeamArtifacts:  make(map[string][]ArtifactExchange, len(st.TeamArtifacts)),
	}
	for id, w := range st.Workers {
		out.Workers[id] = w.Clone()
	}
	for id, a := range st.Assignments {
		out.Assignments[id] = a.Clone()
	}
	for tid, arts := range st.TeamArtifacts {
		cpArts := make([]ArtifactExchange, len(arts))
		for i, art := range arts {
			art.TaintLabels = slices.Clone(art.TaintLabels)
			cpArts[i] = art
		}
		out.TeamArtifacts[tid] = cpArts
	}
	return out
}

// MergeTaintLabels returns a deterministically deduplicated union of taint labels.
func MergeTaintLabels(base, extra []string) []string {
	if len(base) == 0 && len(extra) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(base)+len(extra))
	out := make([]string, 0, len(base)+len(extra))
	for _, list := range [][]string{base, extra} {
		for _, lbl := range list {
			if lbl == "" {
				continue
			}
			if _, ok := seen[lbl]; !ok {
				seen[lbl] = struct{}{}
				out = append(out, lbl)
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func httpStatusForError(err error) int {
	switch {
	case err == nil:
		return 200
	case errors.Is(err, ErrWorkerRevoked):
		return 403
	case errors.Is(err, ErrUnauthorized), errors.Is(err, ErrInvalidJoinToken):
		return 401
	case errors.Is(err, ErrStaleAssignmentEpoch):
		return 409
	case errors.Is(err, ErrWorkerNotFound), errors.Is(err, ErrAssignmentNotFound), errors.Is(err, ErrTeamNotFound):
		return 404
	case errors.Is(err, ErrCallbackSANMismatch), errors.Is(err, ErrCallbackSSRFBlocked):
		return 403
	case errors.Is(err, ErrWorkerActiveTasks), errors.Is(err, ErrWorkerNotDrainRecover), errors.Is(err, ErrAssignmentNotRunning):
		return 409
	case errors.Is(err, ErrNoMatchingWorker), errors.Is(err, ErrCapacityExceeded), errors.Is(err, ErrQueueFull), errors.Is(err, ErrTeamQuotaExceeded):
		return 503
	case errors.Is(err, ErrQueueTimeout):
		return 504
	case errors.Is(err, ErrInvalidArgument):
		return 400
	default:
		return 500
	}
}

func formatEpochError(expected, got uint64, assignmentID string) error {
	return fmt.Errorf("%w: assignment %q got epoch=%d, current epoch=%d", ErrStaleAssignmentEpoch, assignmentID, got, expected)
}

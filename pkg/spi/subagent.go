package spi

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peter061112/gag/pkg/events"
)

// SubagentIsolation is the canonical 3-value subagent isolation enumeration.
type SubagentIsolation string

const (
	IsolationLightweight SubagentIsolation = "lightweight"
	IsolationIsolated    SubagentIsolation = "isolated"
	IsolationRemote      SubagentIsolation = "remote"
)

// Valid reports whether i is one of the 3 canonical SubagentIsolation values.
func (i SubagentIsolation) Valid() bool {
	switch i {
	case IsolationLightweight, IsolationIsolated, IsolationRemote:
		return true
	default:
		return false
	}
}

// ParseSubagentIsolation normalizes canonical isolation values and legacy aliases
// ("goroutine" -> "lightweight", "process" -> "isolated").
func ParseSubagentIsolation(s string) (SubagentIsolation, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "lightweight", "goroutine":
		return IsolationLightweight, nil
	case "isolated", "process":
		return IsolationIsolated, nil
	case "remote":
		return IsolationRemote, nil
	default:
		return "", fmt.Errorf("%w: unknown subagent isolation %q", ErrInvalidArgument, s)
	}
}

// SubagentStatus describes the lifecycle state of a dispatched subagent.
type SubagentStatus string

const (
	SubagentStatusPending   SubagentStatus = "pending"
	SubagentStatusRunning   SubagentStatus = "running"
	SubagentStatusCompleted SubagentStatus = "completed"
	SubagentStatusFailed    SubagentStatus = "failed"
	SubagentStatusCancelled SubagentStatus = "cancelled"
)

// SubagentRequest defines parameters for dispatching a subagent task.
type SubagentRequest struct {
	ID               string            `json:"id,omitempty"`
	ParentAgentID    string            `json:"parent_agent_id,omitempty"`
	SessionID        string            `json:"session_id"`
	RunID            string            `json:"run_id,omitempty"`
	Name             string            `json:"name,omitempty"`
	Role             string            `json:"role,omitempty"`
	Prompt           string            `json:"prompt"`
	Isolation        SubagentIsolation `json:"isolation,omitempty"`
	IsolationBackend string            `json:"isolation_backend,omitempty"`
	InheritPrefix    bool              `json:"inherit_prefix,omitempty"`
	WorkspaceDir     string            `json:"workspace_dir,omitempty"`
	AllowedTools     []string          `json:"allowed_tools,omitempty"`
	WriteLeasePaths  []string          `json:"write_lease_paths,omitempty"`
	MaxSteps         int               `json:"max_steps,omitempty"`
	MaxToolCalls     int               `json:"max_tool_calls,omitempty"`
	MaxDepth         int               `json:"max_depth,omitempty"`
	Timeout          time.Duration     `json:"timeout,omitempty"`
	MaxCostUSD       float64           `json:"max_cost_usd,omitempty"`
	Metadata         map[string]string `json:"metadata,omitempty"`
}

// SubagentResult holds the terminal execution outcome of a subagent.
type SubagentResult struct {
	ID               string                     `json:"id"`
	Status           SubagentStatus             `json:"status"`
	Isolation        SubagentIsolation          `json:"isolation"`
	IsolationBackend string                     `json:"isolation_backend,omitempty"`
	Summary          string                     `json:"summary,omitempty"`
	Error            string                     `json:"error,omitempty"`
	Steps            int                        `json:"steps,omitempty"`
	DurationMS       int64                      `json:"duration_ms,omitempty"`
	Usage            *events.UsageUpdatePayload `json:"usage,omitempty"`
	Diff             *WorkspaceDiff             `json:"diff,omitempty"`
}

// SubagentHandle exposes an immutable snapshot view of a dispatched subagent.
type SubagentHandle struct {
	ID               string            `json:"id"`
	ParentAgentID    string            `json:"parent_agent_id,omitempty"`
	SessionID        string            `json:"session_id"`
	RunID            string            `json:"run_id,omitempty"`
	Name             string            `json:"name,omitempty"`
	Role             string            `json:"role,omitempty"`
	Isolation        SubagentIsolation `json:"isolation"`
	IsolationBackend string            `json:"isolation_backend,omitempty"`
	Status           SubagentStatus    `json:"status"`
	Steps            int               `json:"steps,omitempty"`
	Summary          string            `json:"summary,omitempty"`
	Error            string            `json:"error,omitempty"`
	StartedAt        time.Time         `json:"started_at"`
	FinishedAt       time.Time         `json:"finished_at,omitempty"`
	Result           *SubagentResult   `json:"result,omitempty"`
}

// SubagentDispatcher is the Layer 0 SPI consumed by the ReAct scheduler and
// implemented by Wave 2 lightweight/isolated/remote execution pools.
type SubagentDispatcher interface {
	Dispatch(ctx context.Context, req SubagentRequest) (*SubagentHandle, error)
	Status(ctx context.Context, id string) (SubagentHandle, error)
	List(ctx context.Context, sessionID string) ([]SubagentHandle, error)
	Wait(ctx context.Context, id string) (SubagentResult, error)
	Cancel(ctx context.Context, id string) error
}

// SubagentHandler is an optional execution hook for MemSubagentDispatcher tests.
type SubagentHandler func(ctx context.Context, req SubagentRequest) (SubagentResult, error)

type memSubagentEntry struct {
	handle SubagentHandle
	cancel context.CancelFunc
	done   chan struct{}
	result SubagentResult
}

// MemSubagentDispatcher is a thread-safe in-memory Wave 1 / test stub implementing SubagentDispatcher.
type MemSubagentDispatcher struct {
	mu      sync.RWMutex
	seq     atomic.Uint64
	entries map[string]*memSubagentEntry
	handler SubagentHandler
}

// NewMemSubagentDispatcher creates a MemSubagentDispatcher with an optional handler.
// When handler is nil, dispatched tasks complete immediately with a stub summary.
func NewMemSubagentDispatcher(handler SubagentHandler) *MemSubagentDispatcher {
	return &MemSubagentDispatcher{
		entries: make(map[string]*memSubagentEntry),
		handler: handler,
	}
}

// Dispatch launches a supervised goroutine executing the subagent request.
func (d *MemSubagentDispatcher) Dispatch(ctx context.Context, req SubagentRequest) (*SubagentHandle, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	iso := IsolationLightweight
	if strings.TrimSpace(string(req.Isolation)) != "" {
		parsed, err := ParseSubagentIsolation(string(req.Isolation))
		if err != nil {
			return nil, err
		}
		iso = parsed
	}
	req.Isolation = iso

	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = fmt.Sprintf("sub-%d", d.seq.Add(1))
		req.ID = id
	}

	reqCopy := req
	reqCopy.AllowedTools = slices.Clone(req.AllowedTools)
	reqCopy.WriteLeasePaths = slices.Clone(req.WriteLeasePaths)
	reqCopy.Metadata = maps.Clone(req.Metadata)

	runCtx := ctx
	var cancel context.CancelFunc
	if req.Timeout > 0 {
		runCtx, cancel = context.WithTimeout(ctx, req.Timeout)
	} else {
		runCtx, cancel = context.WithCancel(ctx)
	}

	now := time.Now().UTC()
	entry := &memSubagentEntry{
		handle: SubagentHandle{
			ID:               id,
			ParentAgentID:    req.ParentAgentID,
			SessionID:        req.SessionID,
			RunID:            req.RunID,
			Name:             req.Name,
			Role:             req.Role,
			Isolation:        iso,
			IsolationBackend: req.IsolationBackend,
			Status:           SubagentStatusRunning,
			StartedAt:        now,
		},
		cancel: cancel,
		done:   make(chan struct{}),
	}

	d.mu.Lock()
	if _, exists := d.entries[id]; exists {
		d.mu.Unlock()
		cancel()
		return nil, fmt.Errorf("%w: subagent %q already exists", ErrConflict, id)
	}
	d.entries[id] = entry
	snapshot := entry.handle
	d.mu.Unlock()

	go func() {
		defer close(entry.done)
		defer cancel()

		var res SubagentResult
		func() {
			defer func() {
				if r := recover(); r != nil {
					res = SubagentResult{
						ID:               id,
						Status:           SubagentStatusFailed,
						Isolation:        iso,
						IsolationBackend: reqCopy.IsolationBackend,
						Error:            fmt.Sprintf("subagent panic: %v", r),
					}
				}
			}()

			if d.handler != nil {
				var err error
				res, err = d.handler(runCtx, reqCopy)
				if res.ID == "" {
					res.ID = id
				}
				if res.Isolation == "" {
					res.Isolation = iso
				}
				if res.IsolationBackend == "" {
					res.IsolationBackend = reqCopy.IsolationBackend
				}
				if err != nil {
					if runCtx.Err() != nil {
						res.Status = SubagentStatusCancelled
					} else if res.Status == "" || res.Status == SubagentStatusCompleted {
						res.Status = SubagentStatusFailed
					}
					if res.Error == "" {
						res.Error = err.Error()
					}
				} else if res.Status == "" {
					res.Status = SubagentStatusCompleted
				}
				return
			}

			res = SubagentResult{
				ID:               id,
				Status:           SubagentStatusCompleted,
				Isolation:        iso,
				IsolationBackend: reqCopy.IsolationBackend,
				Summary:          "stub completed: " + reqCopy.Prompt,
				Steps:            1,
			}
		}()

		finished := time.Now().UTC()
		res.DurationMS = finished.Sub(now).Milliseconds()

		d.mu.Lock()
		entry.result = res
		resCopy := res
		entry.handle.Status = res.Status
		entry.handle.Steps = res.Steps
		entry.handle.Summary = res.Summary
		entry.handle.Error = res.Error
		entry.handle.FinishedAt = finished
		entry.handle.Result = &resCopy
		d.mu.Unlock()
	}()

	return &snapshot, nil
}

// Status returns a snapshot of the subagent identified by id.
func (d *MemSubagentDispatcher) Status(ctx context.Context, id string) (SubagentHandle, error) {
	if ctx != nil && ctx.Err() != nil {
		return SubagentHandle{}, ctx.Err()
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	entry, ok := d.entries[id]
	if !ok {
		return SubagentHandle{}, ErrNotFound
	}
	return cloneSubagentHandle(entry.handle), nil
}

// List returns all subagents belonging to sessionID (or all if sessionID is empty).
func (d *MemSubagentDispatcher) List(ctx context.Context, sessionID string) ([]SubagentHandle, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]SubagentHandle, 0, len(d.entries))
	for _, entry := range d.entries {
		if sessionID == "" || entry.handle.SessionID == sessionID {
			out = append(out, cloneSubagentHandle(entry.handle))
		}
	}
	slices.SortFunc(out, func(a, b SubagentHandle) int {
		if a.StartedAt.Before(b.StartedAt) {
			return -1
		}
		if a.StartedAt.After(b.StartedAt) {
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out, nil
}

// Wait blocks until the subagent finishes or ctx is canceled.
func (d *MemSubagentDispatcher) Wait(ctx context.Context, id string) (SubagentResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	d.mu.RLock()
	entry, ok := d.entries[id]
	d.mu.RUnlock()
	if !ok {
		return SubagentResult{}, ErrNotFound
	}
	select {
	case <-entry.done:
		d.mu.RLock()
		res := entry.result
		d.mu.RUnlock()
		return res, nil
	case <-ctx.Done():
		return SubagentResult{}, ctx.Err()
	}
}

// Cancel cancels the target subagent without affecting siblings.
func (d *MemSubagentDispatcher) Cancel(ctx context.Context, id string) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	d.mu.RLock()
	entry, ok := d.entries[id]
	d.mu.RUnlock()
	if !ok {
		return ErrNotFound
	}
	entry.cancel()
	return nil
}

func cloneSubagentHandle(h SubagentHandle) SubagentHandle {
	cp := h
	if h.Result != nil {
		resCopy := *h.Result
		cp.Result = &resCopy
	}
	return cp
}

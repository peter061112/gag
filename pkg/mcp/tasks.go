package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/peter061112/gag/pkg/spi"
)

// Async MCP 2025-11-25+ task method names registered via official go-sdk custom methods.
const (
	MethodTasksGet    = "tasks/get"
	MethodTasksResult = "tasks/result"
	MethodTasksList   = "tasks/list"
	MethodTasksCancel = "tasks/cancel"
)

// TaskStatus enumerates MCP async task lifecycle states.
type TaskStatus string

const (
	TaskStatusWorking       TaskStatus = "working"
	TaskStatusInputRequired TaskStatus = "input_required"
	TaskStatusCompleted     TaskStatus = "completed"
	TaskStatusFailed        TaskStatus = "failed"
	TaskStatusCancelled     TaskStatus = "cancelled"
)

// TaskInfo is the public snapshot of an MCP server async task.
type TaskInfo struct {
	TaskID        string     `json:"taskId"`
	Status        TaskStatus `json:"status"`
	StatusMessage string     `json:"statusMessage,omitempty"`
	ToolName      string     `json:"toolName,omitempty"`
	Progress      float64    `json:"progress,omitempty"`
	Total         float64    `json:"total,omitempty"`
	CreatedAt     time.Time  `json:"createdAt"`
	LastUpdatedAt time.Time  `json:"lastUpdatedAt"`
}

// TaskGetParams holds parameters for tasks/get.
type TaskGetParams struct {
	sdkmcp.ParamsBase
	TaskID string `json:"taskId"`
}

// TaskGetResult holds the response for tasks/get.
type TaskGetResult struct {
	sdkmcp.ResultBase
	Task TaskInfo `json:"task"`
}

// TaskResultParams holds parameters for tasks/result.
type TaskResultParams struct {
	sdkmcp.ParamsBase
	TaskID string `json:"taskId"`
}

// TaskResultResponse holds the response for tasks/result.
type TaskResultResponse struct {
	sdkmcp.ResultBase
	TaskID   string          `json:"taskId"`
	Status   TaskStatus      `json:"status"`
	IsError  bool            `json:"isError,omitempty"`
	Error    string          `json:"error,omitempty"`
	Payload  json.RawMessage `json:"payload,omitempty"`
	Text     string          `json:"text,omitempty"`
}

// TaskListParams holds parameters for tasks/list.
type TaskListParams struct {
	sdkmcp.ParamsBase
	Cursor string `json:"cursor,omitempty"`
}

// TaskListResult holds the response for tasks/list.
type TaskListResult struct {
	sdkmcp.ResultBase
	Tasks []TaskInfo `json:"tasks"`
}

// TaskCancelParams holds parameters for tasks/cancel.
type TaskCancelParams struct {
	sdkmcp.ParamsBase
	TaskID string `json:"taskId"`
	Reason string `json:"reason,omitempty"`
}

// TaskCancelResult holds the response for tasks/cancel.
type TaskCancelResult struct {
	sdkmcp.ResultBase
	Task TaskInfo `json:"task"`
}

type managedTask struct {
	info     TaskInfo
	ownerID  string
	tenantID string
	isPublic bool

	cancel context.CancelFunc
	done   chan struct{}

	payload json.RawMessage
	text    string
	isError bool
	errMsg  string
}

// TaskManager coordinates MCP 2025-11-25+ asynchronous tasks/* lifecycles with
// strict multi-tenant ownership enforcement and cancellation propagation.
type TaskManager struct {
	mu      sync.RWMutex
	seq     atomic.Uint64
	tasks   map[string]*managedTask
	metrics *Metrics
}

// NewTaskManager constructs a TaskManager.
func NewTaskManager(metrics *Metrics) *TaskManager {
	return &TaskManager{
		tasks:   make(map[string]*managedTask),
		metrics: metrics,
	}
}

// RegisterServerMethods binds tasks/get, tasks/result, tasks/list, and tasks/cancel onto sdkServer.
func (tm *TaskManager) RegisterServerMethods(s *sdkmcp.Server, enforceAuth bool) error {
	if err := sdkmcp.AddReceivingCustomMethod(s, MethodTasksGet,
		func(ctx context.Context, _ *sdkmcp.ServerSession, params *TaskGetParams) (*TaskGetResult, error) {
			info, err := tm.Get(ctx, params.TaskID, enforceAuth)
			if err != nil {
				return nil, toWireError(err)
			}
			return &TaskGetResult{Task: info}, nil
		},
	); err != nil {
		return err
	}
	if err := sdkmcp.AddReceivingCustomMethod(s, MethodTasksResult,
		func(ctx context.Context, _ *sdkmcp.ServerSession, params *TaskResultParams) (*TaskResultResponse, error) {
			res, err := tm.Result(ctx, params.TaskID, enforceAuth)
			if err != nil {
				return nil, toWireError(err)
			}
			return res, nil
		},
	); err != nil {
		return err
	}
	if err := sdkmcp.AddReceivingCustomMethod(s, MethodTasksList,
		func(ctx context.Context, _ *sdkmcp.ServerSession, _ *TaskListParams) (*TaskListResult, error) {
			tasks, err := tm.List(ctx, enforceAuth)
			if err != nil {
				return nil, toWireError(err)
			}
			return &TaskListResult{Tasks: tasks}, nil
		},
	); err != nil {
		return err
	}
	if err := sdkmcp.AddReceivingCustomMethod(s, MethodTasksCancel,
		func(ctx context.Context, _ *sdkmcp.ServerSession, params *TaskCancelParams) (*TaskCancelResult, error) {
			info, err := tm.Cancel(ctx, params.TaskID, params.Reason, enforceAuth)
			if err != nil {
				return nil, toWireError(err)
			}
			return &TaskCancelResult{Task: info}, nil
		},
	); err != nil {
		return err
	}
	return nil
}

// RegisterClientMethods registers tasks/* sending custom methods on an MCP client.
func RegisterClientTaskMethods(c *sdkmcp.Client) error {
	if err := sdkmcp.AddSendingCustomMethod[*TaskGetParams, *TaskGetResult](c, MethodTasksGet); err != nil {
		return err
	}
	if err := sdkmcp.AddSendingCustomMethod[*TaskResultParams, *TaskResultResponse](c, MethodTasksResult); err != nil {
		return err
	}
	if err := sdkmcp.AddSendingCustomMethod[*TaskListParams, *TaskListResult](c, MethodTasksList); err != nil {
		return err
	}
	if err := sdkmcp.AddSendingCustomMethod[*TaskCancelParams, *TaskCancelResult](c, MethodTasksCancel); err != nil {
		return err
	}
	return nil
}

// Start launches an asynchronous task owned by the Principal in ctx and executes fn in a goroutine.
func (tm *TaskManager) Start(
	ctx context.Context,
	toolName string,
	fn func(taskCtx context.Context, updateProgress func(progress, total float64, msg string)) (any, error),
) TaskInfo {
	p, _ := spi.PrincipalFromContext(ctx)
	taskID := fmt.Sprintf("task-%d", tm.seq.Add(1))
	now := time.Now().UTC()

	// Detach from caller HTTP request lifecycle so async task runs after POST returns,
	// while preserving Principal and TraceContext values.
	bgCtx := context.WithoutCancel(ctx)
	taskCtx, cancel := context.WithCancel(bgCtx)

	mt := &managedTask{
		info: TaskInfo{
			TaskID:        taskID,
			Status:        TaskStatusWorking,
			StatusMessage: "running",
			ToolName:      toolName,
			CreatedAt:     now,
			LastUpdatedAt: now,
		},
		ownerID:  p.OwnerID(),
		tenantID: p.TenantID,
		cancel:   cancel,
		done:     make(chan struct{}),
	}

	tm.mu.Lock()
	tm.tasks[taskID] = mt
	snap := mt.info
	tm.mu.Unlock()

	tm.metrics.RecordServerTask(string(TaskStatusWorking))

	updateProgress := func(progress, total float64, msg string) {
		tm.mu.Lock()
		defer tm.mu.Unlock()
		if mt.info.Status != TaskStatusWorking {
			return
		}
		mt.info.Progress = progress
		mt.info.Total = total
		if msg != "" {
			mt.info.StatusMessage = msg
		}
		mt.info.LastUpdatedAt = time.Now().UTC()
	}

	go func() {
		defer close(mt.done)
		defer cancel()

		out, err := fn(taskCtx, updateProgress)

		tm.mu.Lock()
		defer tm.mu.Unlock()
		mt.info.LastUpdatedAt = time.Now().UTC()

		if mt.info.Status == TaskStatusCancelled || taskCtx.Err() != nil {
			if mt.info.Status != TaskStatusCancelled {
				mt.info.Status = TaskStatusCancelled
				mt.info.StatusMessage = "cancelled"
				tm.metrics.RecordServerTask(string(TaskStatusCancelled))
			}
			mt.isError = true
			if mt.errMsg == "" {
				mt.errMsg = "task cancelled"
			}
			return
		}

		if err != nil {
			mt.info.Status = TaskStatusFailed
			mt.info.StatusMessage = err.Error()
			mt.isError = true
			mt.errMsg = err.Error()
			tm.metrics.RecordServerTask(string(TaskStatusFailed))
			return
		}

		encoded, mErr := json.Marshal(out)
		if mErr != nil {
			mt.info.Status = TaskStatusFailed
			mt.info.StatusMessage = mErr.Error()
			mt.isError = true
			mt.errMsg = mErr.Error()
			tm.metrics.RecordServerTask(string(TaskStatusFailed))
			return
		}
		mt.payload = encoded
		mt.text = string(encoded)
		mt.info.Status = TaskStatusCompleted
		mt.info.StatusMessage = "completed"
		tm.metrics.RecordServerTask(string(TaskStatusCompleted))
	}()

	return snap
}

// Get returns the current status of taskID after enforcing multi-tenant ownership.
func (tm *TaskManager) Get(ctx context.Context, taskID string, enforceAuth bool) (TaskInfo, error) {
	tm.mu.RLock()
	mt, ok := tm.tasks[strings.TrimSpace(taskID)]
	if !ok {
		tm.mu.RUnlock()
		return TaskInfo{}, newNotFoundError("task")
	}
	ownerID, tenantID, isPublic := mt.ownerID, mt.tenantID, mt.isPublic
	info := mt.info
	tm.mu.RUnlock()

	if err := authorizeAccess(ctx, enforceAuth, ownerID, tenantID, isPublic, false, ""); err != nil {
		return TaskInfo{}, err
	}
	return info, nil
}

// Result waits until taskID reaches a terminal state (or ctx cancels) and returns its payload.
func (tm *TaskManager) Result(ctx context.Context, taskID string, enforceAuth bool) (*TaskResultResponse, error) {
	tm.mu.RLock()
	mt, ok := tm.tasks[strings.TrimSpace(taskID)]
	if !ok {
		tm.mu.RUnlock()
		return nil, newNotFoundError("task")
	}
	ownerID, tenantID, isPublic := mt.ownerID, mt.tenantID, mt.isPublic
	doneCh := mt.done
	tm.mu.RUnlock()

	if err := authorizeAccess(ctx, enforceAuth, ownerID, tenantID, isPublic, false, ""); err != nil {
		return nil, err
	}

	select {
	case <-doneCh:
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	tm.mu.RLock()
	defer tm.mu.RUnlock()
	return &TaskResultResponse{
		TaskID:  mt.info.TaskID,
		Status:  mt.info.Status,
		IsError: mt.isError,
		Error:   mt.errMsg,
		Payload: append(json.RawMessage(nil), mt.payload...),
		Text:    mt.text,
	}, nil
}

// List returns all tasks visible to the caller's Principal (filtering out other tenants' private tasks).
func (tm *TaskManager) List(ctx context.Context, enforceAuth bool) ([]TaskInfo, error) {
	p, hasP := spi.PrincipalFromContext(ctx)
	if enforceAuth && !hasP {
		return nil, newUnauthorizedError("principal required")
	}

	tm.mu.RLock()
	defer tm.mu.RUnlock()

	out := make([]TaskInfo, 0, len(tm.tasks))
	for _, mt := range tm.tasks {
		if hasP && !canViewResource(p, mt.ownerID, mt.tenantID, mt.isPublic) {
			continue
		}
		out = append(out, mt.info)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].TaskID < out[j].TaskID
	})
	return out, nil
}

// Cancel cancels taskID after enforcing multi-tenant ownership and read-only write guards.
func (tm *TaskManager) Cancel(ctx context.Context, taskID, reason string, enforceAuth bool) (TaskInfo, error) {
	tm.mu.RLock()
	mt, ok := tm.tasks[strings.TrimSpace(taskID)]
	if !ok {
		tm.mu.RUnlock()
		return TaskInfo{}, newNotFoundError("task")
	}
	ownerID, tenantID, isPublic := mt.ownerID, mt.tenantID, mt.isPublic
	tm.mu.RUnlock()

	if err := authorizeAccess(ctx, enforceAuth, ownerID, tenantID, isPublic, true, "tasks:write"); err != nil {
		return TaskInfo{}, err
	}

	tm.mu.Lock()
	cancelFn := mt.cancel
	if mt.info.Status == TaskStatusWorking || mt.info.Status == TaskStatusInputRequired {
		mt.info.Status = TaskStatusCancelled
		if reason != "" {
			mt.info.StatusMessage = "cancelled: " + reason
		} else {
			mt.info.StatusMessage = "cancelled"
		}
		mt.info.LastUpdatedAt = time.Now().UTC()
		mt.isError = true
		mt.errMsg = mt.info.StatusMessage
		tm.metrics.RecordServerTask(string(TaskStatusCancelled))
	}
	snap := mt.info
	tm.mu.Unlock()

	if cancelFn != nil {
		cancelFn()
	}
	return snap, nil
}

// Close cancels all running async tasks during server shutdown.
func (tm *TaskManager) Close() {
	tm.mu.Lock()
	cancels := make([]context.CancelFunc, 0, len(tm.tasks))
	for _, mt := range tm.tasks {
		if mt.cancel != nil {
			cancels = append(cancels, mt.cancel)
		}
	}
	tm.mu.Unlock()
	for _, c := range cancels {
		c()
	}
}

func canViewResource(p spi.Principal, ownerID, tenantID string, isPublic bool) bool {
	if p.HasRole(spi.RoleGlobalAdmin) {
		return true
	}
	if tenantID != "" && tenantID != p.TenantID {
		return false
	}
	if isPublic {
		return true
	}
	if ownerID == "" && tenantID == "" {
		return true
	}
	return ownerID == "" || ownerID == p.OwnerID()
}

// authorizeAccess enforces the FUN-112 / FUN-120 / FUN-142 multi-tenant boundary:
//   - Cross-tenant access to ANY tenant-scoped resource (including tenant-public ones) or
//     cross-owner access to a private resource -> anti-enum 404 (hiding existence).
//   - Read-only principal (global_readonly / shared_token) mutating -> 403 (spi.ErrReadOnlyAccount).
//   - Missing required write scope or non-owner writing a public read-only resource -> 403 (ErrForbidden).
func authorizeAccess(
	ctx context.Context,
	enforceAuth bool,
	ownerID, tenantID string,
	isPublic bool,
	isMutating bool,
	requiredScope string,
) error {
	p, hasP := spi.PrincipalFromContext(ctx)
	if !hasP {
		if enforceAuth {
			return newUnauthorizedError("principal required")
		}
		return nil
	}

	// Step 1: Tenant boundary & private ownership check ALWAYS run first to return anti-enum 404.
	if !p.HasRole(spi.RoleGlobalAdmin) {
		if tenantID != "" && tenantID != p.TenantID {
			return newNotFoundError("resource")
		}
		if !isPublic && ownerID != "" && ownerID != p.OwnerID() {
			return newNotFoundError("resource")
		}
	}

	// Step 2: Mutating operations require write privileges (403 boundary).
	if isMutating {
		if p.IsReadOnly() {
			return newReadOnlyForbiddenError()
		}
		if isPublic && !p.HasRole(spi.RoleGlobalAdmin) && ownerID != "" && ownerID != p.OwnerID() {
			return newForbiddenError("public resource is read-only for non-owners")
		}
		if requiredScope != "" && !p.HasRole(spi.RoleGlobalAdmin) && len(p.Scopes) > 0 && !p.HasScope(requiredScope) && !p.HasScope("*") {
			return newForbiddenError("missing required scope " + requiredScope)
		}
	}

	return nil
}

func toWireError(err error) error {
	if err == nil {
		return nil
	}
	var se *StatusError
	if errors.As(err, &se) {
		return se.ToJSONRPCError()
	}
	return err
}

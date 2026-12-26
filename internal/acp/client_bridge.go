package acp

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	sdk "github.com/coder/acp-go-sdk"

	"github.com/peter061112/gag/pkg/policy"
	"github.com/peter061112/gag/pkg/proc"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/workspace"
)

// ErrPeerDisconnected signals that an outbound client RPC failed because the
// underlying transport connection closed (potentially recoverable during WS grace).
var ErrPeerDisconnected = errors.New("acp: peer disconnected")

// ClientCallbacks is the outbound agent->client RPC surface.
// *sdk.AgentSideConnection satisfies this interface directly.
type ClientCallbacks interface {
	ReadTextFile(ctx context.Context, params sdk.ReadTextFileRequest) (sdk.ReadTextFileResponse, error)
	WriteTextFile(ctx context.Context, params sdk.WriteTextFileRequest) (sdk.WriteTextFileResponse, error)
	CreateTerminal(ctx context.Context, params sdk.CreateTerminalRequest) (sdk.CreateTerminalResponse, error)
	TerminalOutput(ctx context.Context, params sdk.TerminalOutputRequest) (sdk.TerminalOutputResponse, error)
	WaitForTerminalExit(ctx context.Context, params sdk.WaitForTerminalExitRequest) (sdk.WaitForTerminalExitResponse, error)
	KillTerminal(ctx context.Context, params sdk.KillTerminalRequest) (sdk.KillTerminalResponse, error)
	ReleaseTerminal(ctx context.Context, params sdk.ReleaseTerminalRequest) (sdk.ReleaseTerminalResponse, error)
	RequestPermission(ctx context.Context, params sdk.RequestPermissionRequest) (sdk.RequestPermissionResponse, error)
	SessionUpdate(ctx context.Context, params sdk.SessionNotification) error
}

// ReconnectableCallbacks is optionally implemented by transports (such as WebSocket
// with disconnect_grace) that can pause and resume outbound RPCs across reconnects.
type ReconnectableCallbacks interface {
	ClientCallbacks
	WaitReconnect(ctx context.Context) error
	CanReconnect() bool
}

// TerminalRunRequest describes a command execution delegated to the IDE client
// terminal (when supported) or executed via local workspace/proc fallback.
type TerminalRunRequest struct {
	ToolCallID      string
	Command         string
	Args            []string
	Cwd             string
	Env             map[string]string
	OutputByteLimit int64
	Timeout         time.Duration
	// TestHookAfterCreate is an optional hook invoked immediately after terminal/create
	// (useful for testing panic/cancel terminal/release guarantees).
	TestHookAfterCreate func(terminalID string)
}

// TerminalRunResult holds the result of a client-delegated or fallback command run.
type TerminalRunResult struct {
	TerminalID      string
	Output          string
	ExitCode        int
	Signal          string
	Truncated       bool
	UsedClient      bool
	Released        bool
	FallbackBackend string
}

// PermissionRequestInput specifies a controlled operation requiring user approval.
type PermissionRequestInput struct {
	ToolCallID   string
	ToolName     string
	Title        string
	Target       string
	Kind         sdk.ToolKind
	Reason       string
	RiskLevel    string
	TaintSources []string
	Content      []sdk.ToolCallContent
	Locations    []sdk.ToolCallLocation
	RawInput     any
}

// PermissionDecision captures the resolved outcome of RequestPermission.
type PermissionDecision struct {
	Allowed   bool
	Cancelled bool
	Cached    bool
	OptionID  sdk.PermissionOptionId
	Kind      policy.ApprovalDecisionKind
}

// DiffApprovalResult captures the outcome of isolated WorkspaceDiff preview & approval.
type DiffApprovalResult struct {
	Approved  bool
	Applied   bool
	Cancelled bool
	Diffs     []sdk.ToolCallContent
	Locations []sdk.ToolCallLocation
}

// ClientBridge mediates capability-gated IDE client callbacks (fs/*, terminal/*,
// session/request_permission) with silent fallback to local workspace/proc tools
// and guaranteed defer terminal/release cleanup.
type ClientBridge struct {
	sessionID     string
	cwd           string
	clientCaps    sdk.ClientCapabilities
	approvalStore *policy.ApprovalStore
	workspace     *workspace.Workspace
	supervisor    *proc.Supervisor

	mu              sync.Mutex
	callbacks       ClientCallbacks
	activeTerminals map[sdk.TerminalId]struct{}
	pendingPerms    map[string]sdk.RequestPermissionRequest
	releaseCount    int
}

// NewClientBridge creates a per-session ClientBridge.
func NewClientBridge(
	sessionID string,
	cwd string,
	clientCaps sdk.ClientCapabilities,
	callbacks ClientCallbacks,
	approvalStore *policy.ApprovalStore,
	ws *workspace.Workspace,
	sup *proc.Supervisor,
) *ClientBridge {
	if approvalStore == nil {
		approvalStore = policy.NewApprovalStore(nil)
	}
	return &ClientBridge{
		sessionID:       sessionID,
		cwd:             cwd,
		clientCaps:      clientCaps,
		callbacks:       callbacks,
		approvalStore:   approvalStore,
		workspace:       ws,
		supervisor:      sup,
		activeTerminals: make(map[sdk.TerminalId]struct{}),
		pendingPerms:    make(map[string]sdk.RequestPermissionRequest),
	}
}

// SetCallbacks updates the live transport callback sink (e.g., on reconnect).
func (b *ClientBridge) SetCallbacks(cb ClientCallbacks) {
	b.mu.Lock()
	b.callbacks = cb
	b.mu.Unlock()
}

// SetClientCapabilities updates the negotiated client capabilities.
func (b *ClientBridge) SetClientCapabilities(caps sdk.ClientCapabilities) {
	b.mu.Lock()
	b.clientCaps = caps
	b.mu.Unlock()
}

func (b *ClientBridge) currentState() (ClientCallbacks, sdk.ClientCapabilities) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.callbacks, b.clientCaps
}

// PendingPermissions returns a snapshot of in-flight permission requests awaiting user decision.
func (b *ClientBridge) PendingPermissions() []sdk.RequestPermissionRequest {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]sdk.RequestPermissionRequest, 0, len(b.pendingPerms))
	for _, req := range b.pendingPerms {
		out = append(out, req)
	}
	return out
}

// TerminalReleaseCount returns how many terminal/release calls completed via this bridge.
func (b *ClientBridge) TerminalReleaseCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.releaseCount
}

// ActiveTerminalIDs returns the currently unreleased client terminal IDs.
func (b *ClientBridge) ActiveTerminalIDs() []sdk.TerminalId {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]sdk.TerminalId, 0, len(b.activeTerminals))
	for id := range b.activeTerminals {
		out = append(out, id)
	}
	return out
}

// EmitUpdate sends a SessionUpdate notification to the connected client if available.
func (b *ClientBridge) EmitUpdate(ctx context.Context, update sdk.SessionUpdate) error {
	cb, _ := b.currentState()
	if cb == nil {
		return nil
	}
	return cb.SessionUpdate(ctx, sdk.SessionNotification{
		SessionId: sdk.SessionId(b.sessionID),
		Update:    update,
	})
}

// ReadTextFile reads a file via client fs/read_text_file (capturing unsaved IDE buffers)
// when the client advertises fs.readTextFile, otherwise falling back silently to local workspace.
func (b *ClientBridge) ReadTextFile(ctx context.Context, path string, line, limit int) (string, bool, error) {
	absPath := b.resolvePath(path)
	cb, caps := b.currentState()
	if cb != nil && caps.Fs.ReadTextFile {
		req := sdk.ReadTextFileRequest{
			SessionId: sdk.SessionId(b.sessionID),
			Path:      absPath,
		}
		if line > 0 {
			v := int64(line)
			req.Line = &v
		}
		if limit > 0 {
			v := int64(limit)
			req.Limit = &v
		}
		resp, err := cb.ReadTextFile(ctx, req)
		if err == nil {
			return resp.Content, true, nil
		}
		// Only propagate context cancellation; otherwise fallback if method unsupported.
		if ctx.Err() != nil {
			return "", true, err
		}
		var reqErr *sdk.RequestError
		if !errors.As(err, &reqErr) || reqErr.Code != CodeMethodNotFound {
			return "", true, err
		}
	}

	// Graceful silent fallback to local pkg/workspace or direct OS read.
	content, err := b.fallbackReadFile(ctx, absPath, line, limit)
	return content, false, err
}

// WriteTextFile writes a file via client fs/write_text_file when supported,
// otherwise falling back silently to local pkg/workspace atomic write.
func (b *ClientBridge) WriteTextFile(ctx context.Context, path, content string) (bool, error) {
	absPath := b.resolvePath(path)
	cb, caps := b.currentState()
	if cb != nil && caps.Fs.WriteTextFile {
		_, err := cb.WriteTextFile(ctx, sdk.WriteTextFileRequest{
			SessionId: sdk.SessionId(b.sessionID),
			Path:      absPath,
			Content:   content,
		})
		if err == nil {
			return true, nil
		}
		if ctx.Err() != nil {
			return true, err
		}
		var reqErr *sdk.RequestError
		if !errors.As(err, &reqErr) || reqErr.Code != CodeMethodNotFound {
			return true, err
		}
	}

	err := b.fallbackWriteFile(ctx, absPath, content)
	return false, err
}

// RunTerminal executes a command via client terminal/* RPCs when supported,
// guaranteeing defer terminal/release on completion, error, cancellation, or panic,
// and silently falling back to local pkg/workspace / pkg/proc when unsupported.
func (b *ClientBridge) RunTerminal(ctx context.Context, req TerminalRunRequest) (res TerminalRunResult, err error) {
	if req.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, req.Timeout)
		defer cancel()
	}

	cwd := req.Cwd
	if cwd == "" {
		cwd = b.cwd
	}

	cb, caps := b.currentState()
	if cb != nil && caps.Terminal {
		return b.runClientTerminal(ctx, cb, req, cwd)
	}
	return b.runFallbackTerminal(ctx, req, cwd)
}

func (b *ClientBridge) runClientTerminal(
	ctx context.Context,
	cb ClientCallbacks,
	req TerminalRunRequest,
	cwd string,
) (res TerminalRunResult, err error) {
	res.UsedClient = true

	var envVars []sdk.EnvVariable
	for k, v := range req.Env {
		envVars = append(envVars, sdk.EnvVariable{Name: k, Value: v})
	}
	createReq := sdk.CreateTerminalRequest{
		SessionId: sdk.SessionId(b.sessionID),
		Command:   req.Command,
		Args:      append([]string(nil), req.Args...),
		Env:       envVars,
	}
	if cwd != "" {
		createReq.Cwd = sdk.Ptr(cwd)
	}
	if req.OutputByteLimit > 0 {
		limit := req.OutputByteLimit
		createReq.OutputByteLimit = &limit
	}

	created, err := cb.CreateTerminal(ctx, createReq)
	if err != nil {
		return res, err
	}
	termID := created.TerminalId
	res.TerminalID = string(termID)

	b.mu.Lock()
	b.activeTerminals[termID] = struct{}{}
	b.mu.Unlock()

	// Guaranteed defer terminal/release contract: executes on normal return, error,
	// ctx cancellation, or panic using a non-canceled cleanup context.
	defer func() {
		releaseCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()

		if ctx.Err() != nil {
			_, _ = cb.KillTerminal(releaseCtx, sdk.KillTerminalRequest{
				SessionId:  sdk.SessionId(b.sessionID),
				TerminalId: termID,
			})
		}
		_, relErr := cb.ReleaseTerminal(releaseCtx, sdk.ReleaseTerminalRequest{
			SessionId:  sdk.SessionId(b.sessionID),
			TerminalId: termID,
		})
		b.mu.Lock()
		delete(b.activeTerminals, termID)
		if relErr == nil {
			b.releaseCount++
			res.Released = true
		}
		b.mu.Unlock()
	}()

	// Emit tool_call_update linking the IDE terminal widget immediately.
	if req.ToolCallID != "" {
		_ = b.EmitUpdate(ctx, sdk.UpdateToolCall(
			sdk.ToolCallId(req.ToolCallID),
			sdk.WithUpdateStatus(sdk.ToolCallStatusInProgress),
			sdk.WithUpdateContent([]sdk.ToolCallContent{sdk.ToolTerminalRef(string(termID))}),
		))
	}

	if req.TestHookAfterCreate != nil {
		req.TestHookAfterCreate(string(termID))
	}

	// Watch for cancellation while waiting so kill fires promptly (<200ms).
	waitDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			killCtx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
			_, _ = cb.KillTerminal(killCtx, sdk.KillTerminalRequest{
				SessionId:  sdk.SessionId(b.sessionID),
				TerminalId: termID,
			})
			cancel()
		case <-waitDone:
		}
	}()

	waitResp, waitErr := cb.WaitForTerminalExit(ctx, sdk.WaitForTerminalExitRequest{
		SessionId:  sdk.SessionId(b.sessionID),
		TerminalId: termID,
	})
	close(waitDone)

	if waitErr != nil {
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		return res, waitErr
	}
	if waitResp.ExitCode != nil {
		res.ExitCode = int(*waitResp.ExitCode)
	}
	if waitResp.Signal != nil {
		res.Signal = *waitResp.Signal
	}

	outCtx, outCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer outCancel()
	outResp, outErr := cb.TerminalOutput(outCtx, sdk.TerminalOutputRequest{
		SessionId:  sdk.SessionId(b.sessionID),
		TerminalId: termID,
	})
	if outErr == nil {
		res.Output = outResp.Output
		res.Truncated = outResp.Truncated
	}
	return res, nil
}

func (b *ClientBridge) runFallbackTerminal(
	ctx context.Context,
	req TerminalRunRequest,
	cwd string,
) (TerminalRunResult, error) {
	res := TerminalRunResult{UsedClient: false}
	if b.workspace != nil {
		res.FallbackBackend = "workspace"
		execRes, err := b.workspace.Exec(ctx, buildWorkspaceExecParams(req, b.relWorkDir(cwd)))
		if err != nil {
			return res, err
		}
		res.Output = execRes.Output
		res.ExitCode = execRes.ExitCode
		res.Truncated = execRes.Truncated
		if execRes.Canceled {
			return res, context.Canceled
		}
		return res, nil
	}

	if b.supervisor != nil {
		res.FallbackBackend = "proc"
		cmdSlice := append([]string{req.Command}, req.Args...)
		started, err := b.supervisor.ExecStart(ctx, proc.StartOptions{
			Command: cmdSlice,
			WorkDir: cwd,
			Env:     req.Env,
		})
		if err != nil {
			return res, err
		}
		res.TerminalID = started.ProcID
		waitRes, err := b.supervisor.ExecWait(ctx, proc.WaitOptions{
			ProcID:  started.ProcID,
			Timeout: req.Timeout,
		})
		if err != nil {
			_, _ = b.supervisor.ExecKill(context.Background(), proc.KillOptions{
				ProcID: started.ProcID,
				Reason: "acp_cancel",
			})
			return res, err
		}
		res.ExitCode = waitRes.ExitCode
		pollRes, pollErr := b.supervisor.ExecPoll(context.Background(), proc.PollOptions{
			ProcID: started.ProcID,
			Offset: 0,
		})
		if pollErr == nil {
			res.Output = pollRes.Chunk
		}
		return res, nil
	}

	// Last-resort temporary workspace anchored at cwd.
	root := cwd
	if root == "" {
		root = "."
	}
	ws, err := workspace.New(workspace.Config{RootDir: root})
	if err != nil {
		return res, err
	}
	defer func() { _ = ws.Close() }()
	res.FallbackBackend = "workspace"
	execRes, err := ws.Exec(ctx, buildWorkspaceExecParams(req, ""))
	if err != nil {
		return res, err
	}
	res.Output = execRes.Output
	res.ExitCode = execRes.ExitCode
	res.Truncated = execRes.Truncated
	if execRes.Canceled {
		return res, context.Canceled
	}
	return res, nil
}

// ReleaseAllTerminals kills and releases every active client terminal owned by this session.
func (b *ClientBridge) ReleaseAllTerminals() {
	b.mu.Lock()
	cb := b.callbacks
	ids := make([]sdk.TerminalId, 0, len(b.activeTerminals))
	for id := range b.activeTerminals {
		ids = append(ids, id)
	}
	b.activeTerminals = make(map[sdk.TerminalId]struct{})
	b.mu.Unlock()

	if cb == nil || len(ids) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for _, id := range ids {
		_, _ = cb.KillTerminal(ctx, sdk.KillTerminalRequest{
			SessionId:  sdk.SessionId(b.sessionID),
			TerminalId: id,
		})
		if _, err := cb.ReleaseTerminal(ctx, sdk.ReleaseTerminalRequest{
			SessionId:  sdk.SessionId(b.sessionID),
			TerminalId: id,
		}); err == nil {
			b.mu.Lock()
			b.releaseCount++
			b.mu.Unlock()
		}
	}
}

// RequestPermission consults ApprovalStore cache first, then delegates approval to the
// IDE client via session/request_permission (supporting automatic re-delivery across WS
// reconnects within disconnect_grace) and records the decision back into ApprovalStore.
func (b *ClientBridge) RequestPermission(ctx context.Context, in PermissionRequestInput) (PermissionDecision, error) {
	tainted := len(in.TaintSources) > 0
	highRisk := strings.EqualFold(in.RiskLevel, "high") || strings.EqualFold(in.RiskLevel, "critical")

	if b.approvalStore != nil {
		if hit, ok := b.approvalStore.Lookup(in.ToolCallID, in.ToolName, in.Target, tainted, highRisk); ok {
			return PermissionDecision{
				Allowed:  hit.Effect == policy.EffectAllow,
				Cached:   true,
				Kind:     hit.Decision,
				OptionID: sdk.PermissionOptionId(hit.Decision),
			}, nil
		}
	}

	var reqID string
	if b.approvalStore != nil {
		created := b.approvalStore.CreateRequest(in.ToolCallID, in.ToolName, in.Target, in.Reason, in.RiskLevel, in.TaintSources)
		reqID = created.RequestID
	} else {
		reqID = "perm-" + in.ToolCallID
	}

	kind := in.Kind
	if kind == "" {
		kind = ClassifyToolKind(in.ToolName)
	}
	title := in.Title
	if title == "" {
		title = in.ToolName
		if in.Target != "" {
			title = title + ": " + in.Target
		}
	}

	tcUpdate := sdk.ToolCallUpdate{
		ToolCallId: sdk.ToolCallId(in.ToolCallID),
		Title:      sdk.PatchSet(title),
		Kind:       sdk.PatchSet(kind),
		Status:     sdk.PatchSet(sdk.ToolCallStatusPending),
	}
	if in.ToolName != "" {
		tcUpdate.Name = sdk.PatchSet(in.ToolName)
	}
	if len(in.Content) > 0 {
		tcUpdate.Content = sdk.PatchSet(in.Content)
	}
	if len(in.Locations) > 0 {
		tcUpdate.Locations = sdk.PatchSet(in.Locations)
	}
	if in.RawInput != nil {
		if raw := marshalRawJSON(in.RawInput); len(raw) > 0 {
			tcUpdate.RawInput = sdk.PatchSet(raw)
		}
	}

	req := sdk.RequestPermissionRequest{
		SessionId: sdk.SessionId(b.sessionID),
		ToolCall:  tcUpdate,
		Options: []sdk.PermissionOption{
			{OptionId: "allow_once", Name: "Allow Once", Kind: sdk.PermissionOptionKindAllowOnce},
			{OptionId: "allow_always", Name: "Allow for Session", Kind: sdk.PermissionOptionKindAllowAlways},
			{OptionId: "reject_once", Name: "Reject Once", Kind: sdk.PermissionOptionKindRejectOnce},
			{OptionId: "reject_always", Name: "Reject Always", Kind: sdk.PermissionOptionKindRejectAlways},
		},
		Meta: makeMeta(map[string]any{
			"requestId": reqID,
			"target":    in.Target,
		}),
	}

	b.mu.Lock()
	b.pendingPerms[reqID] = req
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		delete(b.pendingPerms, reqID)
		b.mu.Unlock()
	}()

	var resp sdk.RequestPermissionResponse
	for {
		cb, _ := b.currentState()
		if cb == nil {
			return PermissionDecision{Allowed: false}, ErrUnauthorized
		}
		var err error
		resp, err = cb.RequestPermission(ctx, req)
		if err == nil {
			break
		}
		if ctx.Err() != nil {
			return PermissionDecision{Allowed: false, Cancelled: true}, ctx.Err()
		}
		// Re-fetch current callbacks in case the session router was bound dynamically during the request.
		latestCB, _ := b.currentState()
		if latestCB != nil {
			cb = latestCB
		}
		if rc, ok := cb.(ReconnectableCallbacks); ok && errors.Is(err, ErrPeerDisconnected) && rc.CanReconnect() {
			if wErr := rc.WaitReconnect(ctx); wErr != nil {
				return PermissionDecision{Allowed: false, Cancelled: true}, wErr
			}
			continue
		}
		return PermissionDecision{Allowed: false, Cancelled: errors.Is(err, context.Canceled)}, err
	}

	if resp.Outcome.Cancelled != nil {
		return PermissionDecision{Allowed: false, Cancelled: true}, nil
	}
	if resp.Outcome.Selected == nil {
		return PermissionDecision{Allowed: false}, nil
	}

	selected := resp.Outcome.Selected.OptionId
	decision := PermissionDecision{OptionID: selected}
	var scope policy.CacheScope
	switch selected {
	case "allow_once":
		decision.Allowed = true
		decision.Kind = policy.ApprovalAllowOnce
		scope = policy.ScopeOnce
	case "allow_always":
		decision.Allowed = true
		decision.Kind = policy.ApprovalAllowSession
		scope = policy.ScopeSession
	case "reject_always":
		decision.Allowed = false
		decision.Kind = policy.ApprovalDeny
		scope = policy.ScopeSession
	default:
		decision.Allowed = false
		decision.Kind = policy.ApprovalDeny
		scope = policy.ScopeOnce
	}

	if b.approvalStore != nil {
		_ = b.approvalStore.Record(ctx, policy.ApprovalResolution{
			RequestID:  reqID,
			ToolCallID: in.ToolCallID,
			ToolName:   in.ToolName,
			Target:     in.Target,
			Surface:    "acp",
			SessionID:  b.sessionID,
			Decision:   decision.Kind,
			Scope:      scope,
			TaintAware: tainted,
		})
	}
	return decision, nil
}

// PreviewAndApplyDiff renders an isolated subagent/sandbox WorkspaceDiff preview
// via tool_call_update (diff + locations), awaits user approval via session/request_permission,
// and atomically commits changes ONLY upon approval (leaving host files untouched on rejection).
func (b *ClientBridge) PreviewAndApplyDiff(
	ctx context.Context,
	toolCallID string,
	title string,
	diff *spi.WorkspaceDiff,
	oldContentFn func(relPath string) (string, error),
	newContentFn func(relPath string) (string, error),
	applyFn func(ctx context.Context) error,
) (DiffApprovalResult, error) {
	var result DiffApprovalResult
	if diff == nil {
		return result, nil
	}

	type plannedWrite struct {
		absPath string
		relPath string
		kind    spi.DiffFileKind
		newText string
	}

	writes := make([]plannedWrite, 0, len(diff.Files))
	for _, f := range diff.Files {
		absPath := b.resolvePath(f.Path)
		var oldText, newText string
		if oldContentFn != nil {
			if txt, err := oldContentFn(f.Path); err == nil {
				oldText = txt
			}
		} else if f.FileKind != spi.DiffFileAdded {
			if raw, err := os.ReadFile(absPath); err == nil {
				oldText = string(raw)
			}
		}
		if newContentFn != nil {
			if txt, err := newContentFn(f.Path); err == nil {
				newText = txt
			}
		}

		if f.FileKind == spi.DiffFileAdded {
			result.Diffs = append(result.Diffs, sdk.ToolDiffContent(absPath, newText))
		} else {
			result.Diffs = append(result.Diffs, sdk.ToolDiffContent(absPath, newText, oldText))
		}

		if len(f.Hunks) > 0 {
			for _, h := range f.Hunks {
				line := int64(h.NewStart)
				if line <= 0 {
					line = 1
				}
				result.Locations = append(result.Locations, sdk.ToolCallLocation{
					Path: absPath,
					Line: &line,
				})
			}
		} else {
			line := int64(1)
			result.Locations = append(result.Locations, sdk.ToolCallLocation{
				Path: absPath,
				Line: &line,
			})
		}
		writes = append(writes, plannedWrite{
			absPath: absPath,
			relPath: f.Path,
			kind:    f.FileKind,
			newText: newText,
		})
	}

	if title == "" {
		title = "Apply isolated workspace changes"
	}

	// Step 1: Push diff preview & file locations to IDE before requesting permission.
	_ = b.EmitUpdate(ctx, sdk.UpdateToolCall(
		sdk.ToolCallId(toolCallID),
		sdk.WithUpdateTitle(title),
		sdk.WithUpdateKind(sdk.ToolKindEdit),
		sdk.WithUpdateStatus(sdk.ToolCallStatusPending),
		sdk.WithUpdateContent(result.Diffs),
		sdk.WithUpdateLocations(result.Locations),
	))

	// Step 2: Request explicit user permission to commit isolated diff to host workspace.
	permTarget := diff.HeadTreeHash
	if permTarget == "" {
		permTarget = toolCallID
	}
	decision, err := b.RequestPermission(ctx, PermissionRequestInput{
		ToolCallID: toolCallID,
		ToolName:   "apply_isolated_diff",
		Title:      title,
		Target:     permTarget,
		Kind:       sdk.ToolKindEdit,
		Reason:     "Review and apply isolated workspace diff",
		Content:    result.Diffs,
		Locations:  result.Locations,
	})
	if err != nil {
		result.Cancelled = errors.Is(err, context.Canceled)
		_ = b.EmitUpdate(context.Background(), sdk.UpdateToolCall(
			sdk.ToolCallId(toolCallID),
			sdk.WithUpdateStatus(sdk.ToolCallStatusFailed),
		))
		return result, err
	}
	if !decision.Allowed {
		result.Approved = false
		result.Applied = false
		result.Cancelled = decision.Cancelled
		_ = b.EmitUpdate(ctx, sdk.UpdateToolCall(
			sdk.ToolCallId(toolCallID),
			sdk.WithUpdateStatus(sdk.ToolCallStatusFailed),
			sdk.WithUpdateContent([]sdk.ToolCallContent{
				sdk.ToolContent(sdk.TextBlock("Isolated workspace diff rejected; host workspace unchanged.")),
			}),
		))
		return result, nil
	}

	result.Approved = true

	// Step 3: Commit atomically to host workspace.
	if applyFn != nil {
		if err := applyFn(ctx); err != nil {
			_ = b.EmitUpdate(ctx, sdk.UpdateToolCall(
				sdk.ToolCallId(toolCallID),
				sdk.WithUpdateStatus(sdk.ToolCallStatusFailed),
			))
			return result, err
		}
	} else {
		for _, w := range writes {
			if w.kind == spi.DiffFileDeleted {
				if err := os.Remove(w.absPath); err != nil && !errors.Is(err, os.ErrNotExist) {
					return result, err
				}
				continue
			}
			if _, err := b.WriteTextFile(ctx, w.absPath, w.newText); err != nil {
				return result, err
			}
		}
	}

	result.Applied = true
	_ = b.EmitUpdate(ctx, sdk.UpdateToolCall(
		sdk.ToolCallId(toolCallID),
		sdk.WithUpdateStatus(sdk.ToolCallStatusCompleted),
		sdk.WithUpdateContent(result.Diffs),
		sdk.WithUpdateLocations(result.Locations),
	))
	return result, nil
}

func (b *ClientBridge) resolvePath(p string) string {
	if filepath.IsAbs(p) || b.cwd == "" {
		return filepath.Clean(p)
	}
	return filepath.Join(b.cwd, p)
}

func (b *ClientBridge) relWorkDir(dir string) string {
	if dir == "" || b.cwd == "" {
		return ""
	}
	cleanDir := filepath.Clean(dir)
	cleanCwd := filepath.Clean(b.cwd)
	if cleanDir == cleanCwd {
		return ""
	}
	if rel, err := filepath.Rel(cleanCwd, cleanDir); err == nil && !strings.HasPrefix(rel, "..") {
		return rel
	}
	return ""
}

func buildWorkspaceExecParams(req TerminalRunRequest, workDir string) workspace.ExecParams {
	p := workspace.ExecParams{
		WorkDir:  workDir,
		Timeout:  req.Timeout,
		ExtraEnv: req.Env,
	}
	if len(req.Args) > 0 {
		p.Args = append([]string{req.Command}, req.Args...)
	} else {
		p.Command = req.Command
	}
	return p
}

func (b *ClientBridge) fallbackReadFile(ctx context.Context, absPath string, line, limit int) (string, error) {
	if b.workspace != nil && b.cwd != "" {
		if rel, err := filepath.Rel(b.cwd, absPath); err == nil && !strings.HasPrefix(rel, "..") {
			res, err := b.workspace.ReadFile(ctx, workspace.ReadFileParams{
				Path:      rel,
				StartLine: line,
				Limit:     limit,
			})
			if err == nil {
				return res.Content, nil
			}
		}
	}
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", absPath, err)
	}
	text := string(raw)
	if line > 1 || limit > 0 {
		lines := strings.Split(text, "\n")
		start := 0
		if line > 1 {
			start = line - 1
		}
		if start > len(lines) {
			return "", nil
		}
		end := len(lines)
		if limit > 0 && start+limit < end {
			end = start + limit
		}
		text = strings.Join(lines[start:end], "\n")
	}
	return text, nil
}

func (b *ClientBridge) fallbackWriteFile(ctx context.Context, absPath, content string) error {
	if b.workspace != nil && b.cwd != "" {
		if rel, err := filepath.Rel(b.cwd, absPath); err == nil && !strings.HasPrefix(rel, "..") {
			_, err := b.workspace.WriteFile(ctx, workspace.WriteFileParams{
				Path:    rel,
				Content: content,
			})
			return err
		}
	}
	if err := os.MkdirAll(filepath.Dir(absPath), 0o755); err != nil {
		return err
	}
	tmp := absPath + ".acp-tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, absPath)
}

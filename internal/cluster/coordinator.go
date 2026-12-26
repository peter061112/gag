package cluster

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/security/netguard"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/security/taint"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/subagent/roles"
	"github.com/peter061112/gag/pkg/telemetry"
)

const (
	defaultHeartbeatTTL      = 30 * time.Second
	defaultAssignmentLease   = 30 * time.Second
	defaultReconnectGrace    = 60 * time.Second
	defaultCoordinatorMCPEnd = "/mcp"
)

// CoordinatorConfig configures a multi-machine cluster Coordinator.
type CoordinatorConfig struct {
	NodeID             string
	MCPEndpoint        string
	Store              StateStore
	Registry           *telemetry.Registry
	StandardMetrics    *telemetry.StandardMetrics
	Tracer             telemetry.Tracer
	AuditSink          audit.Sink
	Redactor           *redactor.Redactor
	NetguardPolicy     netguard.Policy
	Executor           WorkerExecutor
	StaticWorkers      []WorkerSpec
	HeartbeatTTL       time.Duration
	AssignmentLeaseTTL time.Duration
	ReconnectGrace     time.Duration
	MaxQueueSize       int
	MaxTeamSlotShare    float64 // (0, 1) enables per-team fair-share slot ceiling; <=0 or >=1 disables
	AdminToken          string
	AllowInsecureNoAuth bool // explicit opt-in for local tests without AdminToken/MCP auth; defaults false (fail closed)
	Clock               func() time.Time
}

// Coordinator is the dual-plane multi-machine subagent orchestration control plane (FUN-121).
type Coordinator struct {
	nodeID             string
	mcpEndpoint        string
	store              StateStore
	metrics            *Metrics
	tracer             telemetry.Tracer
	auditSink          audit.Sink
	redactor           *redactor.Redactor
	netguardPolicy      netguard.Policy
	auth                *AuthManager
	allowInsecureNoAuth bool
	heartbeatTTL        time.Duration
	assignmentLeaseTTL time.Duration
	reconnectGrace     time.Duration
	maxQueueSize       int
	maxTeamSlotShare   float64
	clock              func() time.Time

	seq atomic.Uint64

	mu             sync.RWMutex
	executor       WorkerExecutor
	nextEpoch      uint64
	workers        map[string]*WorkerSpec
	assignments    map[string]*Assignment
	waitChans      map[string]chan struct{}
	stopParentCtx  map[string]func() bool
	queue          []*queuedDispatch
	teamBoards     map[string]*roles.TaskBoard
	teamArtifacts  map[string][]ArtifactExchange
	sessionTaints  map[string]*taint.Tracker
	drainWaiters   map[string][]chan struct{}
	reconnectSince map[string]time.Time
}

// NewCoordinator creates a Coordinator, restores any persisted state from cfg.Store,
// and registers any statically configured [[workers]].
func NewCoordinator(cfg CoordinatorConfig) (*Coordinator, error) {
	if cfg.Clock == nil {
		cfg.Clock = func() time.Time { return time.Now().UTC() }
	}
	if cfg.Store == nil {
		cfg.Store = NewMemStateStore()
	}
	if cfg.Redactor == nil {
		cfg.Redactor = redactor.New()
	}
	if cfg.Tracer == nil {
		cfg.Tracer = telemetry.NoopTracer()
	}
	if cfg.HeartbeatTTL <= 0 {
		cfg.HeartbeatTTL = defaultHeartbeatTTL
	}
	if cfg.AssignmentLeaseTTL <= 0 {
		cfg.AssignmentLeaseTTL = defaultAssignmentLease
	}
	if cfg.ReconnectGrace <= 0 {
		cfg.ReconnectGrace = defaultReconnectGrace
	}
	if cfg.MaxQueueSize <= 0 {
		cfg.MaxQueueSize = defaultMaxQueueSize
	}
	if strings.TrimSpace(cfg.NodeID) == "" {
		cfg.NodeID = "coordinator-0"
	}
	if strings.TrimSpace(cfg.MCPEndpoint) == "" {
		cfg.MCPEndpoint = defaultCoordinatorMCPEnd
	}

	metrics, err := NewMetrics(cfg.Registry, cfg.StandardMetrics)
	if err != nil {
		return nil, fmt.Errorf("cluster: register metrics: %w", err)
	}

	authMgr := NewAuthManager(cfg.AdminToken, cfg.Clock)
	if cfg.AllowInsecureNoAuth {
		authMgr.SetAllowInsecureNoAuth(true)
	}

	c := &Coordinator{
		nodeID:              cfg.NodeID,
		mcpEndpoint:         cfg.MCPEndpoint,
		store:               cfg.Store,
		metrics:             metrics,
		tracer:              cfg.Tracer,
		auditSink:           cfg.AuditSink,
		redactor:            cfg.Redactor,
		netguardPolicy:      cfg.NetguardPolicy,
		auth:                authMgr,
		allowInsecureNoAuth: cfg.AllowInsecureNoAuth,
		heartbeatTTL:        cfg.HeartbeatTTL,
		assignmentLeaseTTL: cfg.AssignmentLeaseTTL,
		reconnectGrace:     cfg.ReconnectGrace,
		maxQueueSize:       cfg.MaxQueueSize,
		maxTeamSlotShare:   cfg.MaxTeamSlotShare,
		clock:              cfg.Clock,
		executor:           cfg.Executor,
		workers:            make(map[string]*WorkerSpec),
		assignments:        make(map[string]*Assignment),
		waitChans:          make(map[string]chan struct{}),
		stopParentCtx:      make(map[string]func() bool),
		teamBoards:         make(map[string]*roles.TaskBoard),
		teamArtifacts:      make(map[string][]ArtifactExchange),
		sessionTaints:      make(map[string]*taint.Tracker),
		drainWaiters:       make(map[string][]chan struct{}),
		reconnectSince:     make(map[string]time.Time),
	}

	// Restore persisted state (workers, CRL, assignment_epoch watermark, in-flight assignments).
	if st, ok, err := cfg.Store.LoadState(context.Background()); err != nil {
		return nil, fmt.Errorf("cluster: load persisted state: %w", err)
	} else if ok {
		c.nextEpoch = st.NextEpoch
		c.auth.ImportCRL(st.RevokedWorkers, st.RevokedJTIs)
		for id, w := range st.Workers {
			wc := w.Clone()
			c.workers[id] = &wc
		}
		for id, a := range st.Assignments {
			ac := a.Clone()
			c.assignments[id] = &ac
			ch := make(chan struct{})
			if ac.Status.IsTerminal() {
				close(ch)
			}
			c.waitChans[id] = ch
		}
		for tid, arts := range st.TeamArtifacts {
			c.teamArtifacts[tid] = slices.Clone(arts)
		}
	}

	for _, sw := range cfg.StaticWorkers {
		if err := c.RegisterStaticWorker(sw); err != nil {
			return nil, err
		}
	}

	c.mu.Lock()
	c.syncMetricsLocked()
	c.mu.Unlock()

	return c, nil
}

// Auth returns the Coordinator's zero-trust AuthManager.
func (c *Coordinator) Auth() *AuthManager { return c.auth }

// Metrics returns the Coordinator's cluster Prometheus metrics bundle.
func (c *Coordinator) Metrics() *Metrics { return c.metrics }

// SetExecutor sets or replaces the WorkerExecutor used for remote dispatch.
func (c *Coordinator) SetExecutor(exec WorkerExecutor) {
	c.mu.Lock()
	c.executor = exec
	c.mu.Unlock()
}

// SessionTaintTracker returns (creating if needed) the monotonic taint.Tracker for sessionID.
func (c *Coordinator) SessionTaintTracker(sessionID string) *taint.Tracker {
	c.mu.Lock()
	defer c.mu.Unlock()
	tr, ok := c.sessionTaints[sessionID]
	if !ok {
		tr = taint.NewTracker()
		c.sessionTaints[sessionID] = tr
	}
	return tr
}

// RegisterStaticWorker registers a statically configured [[workers]] entry.
func (c *Coordinator) RegisterStaticWorker(spec WorkerSpec) error {
	id := strings.TrimSpace(spec.ID)
	if id == "" {
		return fmt.Errorf("%w: static worker id is required", ErrInvalidArgument)
	}
	if c.auth.IsWorkerRevoked(id) {
		return fmt.Errorf("%w: worker %q is revoked", ErrWorkerRevoked, id)
	}
	if spec.CallbackURL != "" {
		if err := ValidateCallbackURL(context.Background(), spec.CallbackURL, nil, "", c.netguardPolicy); err != nil {
			c.metrics.RecordSecurityBlock("static_callback_ssrf")
			return err
		}
	}
	now := c.clock().UTC()
	wc := spec.Clone()
	wc.ID = id
	wc.Static = true
	if wc.SlotsCapacity <= 0 {
		if wc.Telemetry.MaxConcurrency > 0 {
			wc.SlotsCapacity = wc.Telemetry.MaxConcurrency
		} else {
			wc.SlotsCapacity = 1
		}
	}
	wc.Telemetry.MaxConcurrency = wc.SlotsCapacity
	if wc.Status == "" {
		wc.Status = WorkerStatusOnline
	}
	if wc.RegisteredAt.IsZero() {
		wc.RegisteredAt = now
	}
	if wc.LastHeartbeatAt.IsZero() {
		wc.LastHeartbeatAt = now
	}
	if wc.LeaseDeadline.IsZero() {
		wc.LeaseDeadline = now.Add(c.heartbeatTTL)
	}
	if wc.Labels == nil {
		wc.Labels = make(map[string]string)
	}

	c.mu.Lock()
	c.workers[id] = &wc
	c.syncMetricsLocked()
	c.persistLocked(context.Background())
	c.mu.Unlock()

	c.recordAudit(context.Background(), "cluster.worker.register_static", id, "", "", fmt.Sprintf("slots=%d", wc.SlotsCapacity), false)
	return nil
}

// RegisterWorker dynamically registers a Worker using a one-time JoinToken (or pre-verified mTLS/OIDC identity),
// enforces SAN + netguard SSRF gates on callback_url / mcp_endpoint, and issues a short-lived rotating credential.
func (c *Coordinator) RegisterWorker(
	ctx context.Context,
	req RegisterWorkerRequest,
	peerCert *x509.Certificate,
	authenticatedIdentity bool,
) (RegisterWorkerResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, span := c.tracer.Start(ctx, "cluster.register_worker", telemetry.StringAttr("worker_id", req.WorkerID))
	defer span.End()

	workerID := strings.TrimSpace(req.WorkerID)
	if workerID == "" {
		return RegisterWorkerResponse{}, fmt.Errorf("%w: worker_id is required", ErrInvalidArgument)
	}
	if c.auth.IsWorkerRevoked(workerID) {
		c.metrics.RecordSecurityBlock("worker_revoked")
		c.recordAudit(ctx, "cluster.worker.register_denied", workerID, "", "", "worker_revoked", true)
		return RegisterWorkerResponse{}, fmt.Errorf("%w: worker %q is revoked", ErrWorkerRevoked, workerID)
	}

	// Dual-gate callback / MCP URL check BEFORE consuming JoinToken or performing any outbound action.
	for _, rawEndpoint := range []string{req.CallbackURL, req.MCPEndpoint} {
		if strings.TrimSpace(rawEndpoint) == "" {
			continue
		}
		if err := ValidateCallbackURL(ctx, rawEndpoint, peerCert, req.OIDCClaimHost, c.netguardPolicy); err != nil {
			reason := "callback_ssrf"
			if errors.Is(err, ErrCallbackSANMismatch) {
				reason = "callback_san_mismatch"
			}
			c.metrics.RecordSecurityBlock(reason)
			c.recordAudit(ctx, "cluster.worker.register_ssrf_blocked", workerID, "", "", redactor.SanitizeURL(rawEndpoint)+" "+reason, true)
			return RegisterWorkerResponse{}, err
		}
	}

	// Authenticate enrollment: either single-use JoinToken OR already-verified mTLS/OIDC identity.
	var (
		cred WorkerCredential
		err  error
	)
	switch {
	case strings.TrimSpace(req.JoinToken) != "":
		cred, err = c.auth.ConsumeJoinToken(req.JoinToken, workerID)
		if err != nil {
			c.metrics.RecordSecurityBlock("invalid_join_token")
			return RegisterWorkerResponse{}, err
		}
	case authenticatedIdentity:
		cred, err = c.auth.IssueCredentialForWorker(workerID)
		if err != nil {
			return RegisterWorkerResponse{}, err
		}
	default:
		c.metrics.RecordSecurityBlock("unauthenticated_register")
		return RegisterWorkerResponse{}, ErrUnauthorized
	}

	now := c.clock().UTC()
	slots := req.SlotsCapacity
	if slots <= 0 {
		slots = req.Telemetry.MaxConcurrency
	}
	if slots <= 0 {
		slots = 1
	}

	c.mu.Lock()
	existingActive := 0
	if prev, ok := c.workers[workerID]; ok {
		existingActive = prev.ActiveSlots
	}
	w := &WorkerSpec{
		ID:                    workerID,
		Name:                  strings.TrimSpace(req.Name),
		Static:                false,
		CallbackURL:           strings.TrimSpace(req.CallbackURL),
		MCPEndpoint:           strings.TrimSpace(req.MCPEndpoint),
		Labels:                cloneStringMap(req.Labels),
		Tools:                 slices.Clone(req.Tools),
		MCPServers:            slices.Clone(req.MCPServers),
		SlotsCapacity:         slots,
		ActiveSlots:           existingActive,
		Status:                WorkerStatusOnline,
		Telemetry:             req.Telemetry,
		CredentialFingerprint: cred.Fingerprint,
		RegisteredAt:          now,
		LastHeartbeatAt:       now,
		LeaseDeadline:         now.Add(c.heartbeatTTL),
	}
	w.Telemetry.MaxConcurrency = slots
	w.Telemetry.ActiveSlots = existingActive
	c.workers[workerID] = w
	delete(c.reconnectSince, workerID)
	c.syncMetricsLocked()
	c.persistLocked(ctx)
	c.dispatchQueuedLocked()
	snap := w.Clone()
	c.mu.Unlock()

	c.recordAudit(ctx, "cluster.worker.registered", workerID, "", "", fmt.Sprintf("slots=%d fp=%s", slots, cred.Fingerprint), false)
	return RegisterWorkerResponse{Worker: snap, Credential: cred}, nil
}

// RotateWorkerCredential rotates an active worker's short-lived credential seamlessly.
func (c *Coordinator) RotateWorkerCredential(ctx context.Context, rawToken string) (WorkerCredential, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cred, err := c.auth.RotateCredential(rawToken)
	if err != nil {
		return WorkerCredential{}, err
	}
	c.mu.Lock()
	if w, ok := c.workers[cred.WorkerID]; ok {
		w.CredentialFingerprint = cred.Fingerprint
		c.persistLocked(ctx)
	}
	c.mu.Unlock()
	c.recordAudit(ctx, "cluster.worker.credential_rotated", cred.WorkerID, "", "", fmt.Sprintf("jti=%s fp=%s", cred.JTI, cred.Fingerprint), false)
	return cred, nil
}

// Heartbeat refreshes a worker's lease TTL, telemetry, and active assignment leases.
// Any reported active assignment carrying a stale assignment_epoch is hard-rejected with ErrStaleAssignmentEpoch (HTTP 409).
func (c *Coordinator) Heartbeat(ctx context.Context, req HeartbeatRequest) (HeartbeatResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	workerID := strings.TrimSpace(req.WorkerID)
	if workerID == "" {
		return HeartbeatResponse{}, fmt.Errorf("%w: worker_id is required", ErrInvalidArgument)
	}
	if c.auth.IsWorkerRevoked(workerID) {
		return HeartbeatResponse{}, fmt.Errorf("%w: worker %q is revoked", ErrWorkerRevoked, workerID)
	}

	now := c.clock().UTC()

	c.mu.Lock()
	defer c.mu.Unlock()

	w, ok := c.workers[workerID]
	if !ok {
		return HeartbeatResponse{}, ErrWorkerNotFound
	}
	if w.Status == WorkerStatusRevoked {
		return HeartbeatResponse{}, fmt.Errorf("%w: worker %q is revoked", ErrWorkerRevoked, workerID)
	}

	// Enforce fencing epoch across all active assignments reported in this heartbeat.
	renewed := make(map[string]time.Time)
	var cancelIDs []string
	for _, st := range req.ActiveAssignments {
		a, exists := c.assignments[st.AssignmentID]
		if !exists {
			cancelIDs = append(cancelIDs, st.AssignmentID)
			continue
		}
		if st.AssignmentEpoch != a.AssignmentEpoch || (st.AttemptID != "" && st.AttemptID != a.AttemptID) {
			if c.metrics != nil && c.metrics.StaleEpochRejectionsTotal != nil {
				c.metrics.StaleEpochRejectionsTotal.Inc()
			}
			c.recordAudit(ctx, "cluster.assignment.stale_epoch_rejected", workerID, a.SessionID, a.RunID,
				fmt.Sprintf("assignment=%s got_epoch=%d cur_epoch=%d", a.ID, st.AssignmentEpoch, a.AssignmentEpoch), true)
			return HeartbeatResponse{}, formatEpochError(a.AssignmentEpoch, st.AssignmentEpoch, a.ID)
		}
		if a.Status == AssignmentStatusCancelled {
			cancelIDs = append(cancelIDs, a.ID)
			continue
		}
		if a.Status == AssignmentStatusRunning && a.WorkerID == workerID {
			a.LeaseDeadline = now.Add(c.assignmentLeaseTTL)
			renewed[a.ID] = a.LeaseDeadline
		}
	}

	w.LastHeartbeatAt = now
	w.LeaseDeadline = now.Add(c.heartbeatTTL)
	if req.Telemetry.MaxConcurrency > 0 {
		w.SlotsCapacity = req.Telemetry.MaxConcurrency
	}
	w.Telemetry = req.Telemetry
	w.Telemetry.MaxConcurrency = w.SlotsCapacity
	w.Telemetry.ActiveSlots = w.ActiveSlots
	if w.Status == WorkerStatusOffline || w.Status == WorkerStatusReconnecting {
		w.Status = WorkerStatusOnline
		delete(c.reconnectSince, workerID)
	}

	if req.Telemetry.HeartbeatRTTMS >= 0 && c.metrics != nil && c.metrics.HeartbeatRTTSeconds != nil {
		c.metrics.HeartbeatRTTSeconds.Observe(req.Telemetry.HeartbeatRTTMS / 1000.0)
	}

	c.syncMetricsLocked()
	c.persistLocked(ctx)
	c.dispatchQueuedLocked()

	return HeartbeatResponse{
		WorkerStatus:     w.Status,
		LeaseDeadline:    w.LeaseDeadline,
		RenewedDeadlines: renewed,
		CancelIDs:        cancelIDs,
	}, nil
}

// RenewAssignmentLease renews a single assignment's lease deadline after strict epoch verification.
func (c *Coordinator) RenewAssignmentLease(ctx context.Context, workerID, assignmentID, attemptID string, epoch uint64) (time.Time, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if c.auth.IsWorkerRevoked(workerID) {
		return time.Time{}, fmt.Errorf("%w: worker %q is revoked", ErrWorkerRevoked, workerID)
	}

	now := c.clock().UTC()
	c.mu.Lock()
	defer c.mu.Unlock()

	a, ok := c.assignments[assignmentID]
	if !ok {
		return time.Time{}, ErrAssignmentNotFound
	}
	if a.AssignmentEpoch != epoch || (attemptID != "" && a.AttemptID != attemptID) || a.WorkerID != workerID {
		if c.metrics != nil && c.metrics.StaleEpochRejectionsTotal != nil {
			c.metrics.StaleEpochRejectionsTotal.Inc()
		}
		return time.Time{}, formatEpochError(a.AssignmentEpoch, epoch, assignmentID)
	}
	if a.Status != AssignmentStatusRunning {
		return time.Time{}, fmt.Errorf("%w: status=%s", ErrAssignmentNotRunning, a.Status)
	}
	a.LeaseDeadline = now.Add(c.assignmentLeaseTTL)
	if w, ok := c.workers[workerID]; ok {
		w.LastHeartbeatAt = now
		w.LeaseDeadline = now.Add(c.heartbeatTTL)
	}
	return a.LeaseDeadline, nil
}

// SpawnRemoteSubagent schedules and dispatches a remote subagent matching req.Selector.
// Supports hard/soft label affinity, bounded priority queue with team fair-share & aging,
// monotonic assignment_epoch fencing, W3C trace propagation, taint propagation, and automatic
// parent context cancellation cascade.
func (c *Coordinator) SpawnRemoteSubagent(ctx context.Context, req RemoteSubagentRequest) (*Assignment, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.Prompt) == "" {
		return nil, fmt.Errorf("%w: prompt is required", ErrInvalidArgument)
	}

	// Propagate W3C traceparent from ctx or req.TraceParent.
	if req.TraceParent != "" {
		if tc, err := telemetry.ParseTraceParent(req.TraceParent); err == nil {
			tc.TraceState = req.TraceState
			ctx = telemetry.ContextWithTrace(ctx, tc)
		}
	}
	ctx, span := c.tracer.Start(ctx, "cluster.spawn_remote_subagent",
		telemetry.StringAttr("role", req.Role),
		telemetry.StringAttr("team_id", req.TeamID),
	)
	defer span.End()

	if tc, ok := telemetry.TraceFromContext(ctx); ok {
		req.TraceParent = tc.TraceParent()
		req.TraceState = tc.TraceState
	}

	if req.Isolation == "" {
		req.Isolation = spi.IsolationRemote
	}
	req.Priority = NormalizePriority(req.Priority)
	if req.LeaseTTL <= 0 {
		req.LeaseTTL = c.assignmentLeaseTTL
	}
	req.TaintLabels = sanitizeTaintLabels(req.TaintLabels)

	// Merge any existing session taint labels into outgoing remote dispatch.
	if req.SessionID != "" {
		c.mu.RLock()
		tr := c.sessionTaints[req.SessionID]
		c.mu.RUnlock()
		if tr != nil && tr.IsTainted() {
			req.TaintLabels = MergeTaintLabels(tr.Snapshot().Labels, req.TaintLabels)
		}
	}

	c.mu.Lock()
	assign, err := c.tryScheduleLocked(ctx, req)
	if err == nil {
		worker := c.workers[assign.WorkerID].Clone()
		exec := c.executor
		aSnap := assign.Clone()
		c.mu.Unlock()
		return c.finalizeSpawn(ctx, exec, worker, aSnap, req)
	}

	if errors.Is(err, ErrNoMatchingWorker) {
		c.metrics.DispatchTotal.Inc("no_matching_worker")
		c.mu.Unlock()
		return nil, err
	}

	// All matching workers are currently at capacity (or team fair share reached):
	// if QueueTimeout <= 0, fail closed immediately.
	if req.QueueTimeout <= 0 {
		c.metrics.DispatchTotal.Inc("capacity_rejected")
		c.mu.Unlock()
		return nil, err
	}
	if len(c.queue) >= c.maxQueueSize {
		c.metrics.DispatchTotal.Inc("queue_full")
		c.mu.Unlock()
		return nil, ErrQueueFull
	}

	now := c.clock().UTC()
	qd := &queuedDispatch{
		id:         fmt.Sprintf("q-%d", c.seq.Add(1)),
		req:        req,
		priority:   req.Priority,
		teamID:     req.TeamID,
		enqueuedAt: now,
		deadline:   now.Add(req.QueueTimeout),
		notifyCh:   make(chan queuedResult, 1),
	}
	c.queue = append(c.queue, qd)
	c.syncMetricsLocked()
	c.mu.Unlock()

	timer := time.NewTimer(req.QueueTimeout)
	defer timer.Stop()

	select {
	case res := <-qd.notifyCh:
		if res.err != nil {
			return nil, res.err
		}
		waitDur := c.clock().UTC().Sub(qd.enqueuedAt).Seconds()
		if waitDur < 0 {
			waitDur = 0
		}
		if c.metrics != nil && c.metrics.QueueWaitSeconds != nil {
			c.metrics.QueueWaitSeconds.Observe(waitDur, string(qd.priority))
		}
		c.mu.RLock()
		wSpec := c.workers[res.assign.WorkerID].Clone()
		exec := c.executor
		c.mu.RUnlock()
		return c.finalizeSpawn(ctx, exec, wSpec, res.assign.Clone(), req)

	case <-timer.C:
		c.removeQueued(qd)
		c.metrics.DispatchTotal.Inc("queue_timeout")
		return nil, fmt.Errorf("%w: waited %s", ErrQueueTimeout, req.QueueTimeout)

	case <-ctx.Done():
		c.removeQueued(qd)
		c.metrics.DispatchTotal.Inc("cancelled_in_queue")
		return nil, ctx.Err()
	}
}

func (c *Coordinator) removeQueued(target *queuedDispatch) {
	c.mu.Lock()
	defer c.mu.Unlock()
	target.cancelled = true
	for i, item := range c.queue {
		if item == target {
			c.queue = append(c.queue[:i], c.queue[i+1:]...)
			break
		}
	}
	c.syncMetricsLocked()
}

func (c *Coordinator) finalizeSpawn(
	ctx context.Context,
	exec WorkerExecutor,
	worker WorkerSpec,
	assign Assignment,
	req RemoteSubagentRequest,
) (*Assignment, error) {
	if exec != nil {
		if err := exec.Spawn(ctx, worker, assign, req); err != nil {
			c.mu.Lock()
			c.failAssignmentLocked(ctx, assign.ID, "spawn dispatch failed: "+err.Error())
			c.metrics.DispatchTotal.Inc("exec_error")
			c.mu.Unlock()
			return nil, err
		}
	}

	// Register zero-goroutine-leak parent context cancellation cascade.
	if ctx.Done() != nil {
		assignID := assign.ID
		stopFn := context.AfterFunc(ctx, func() {
			_ = c.CancelRemoteSubagent(context.Background(), assignID, "parent_context_cancelled")
		})
		c.mu.Lock()
		if cur, ok := c.assignments[assignID]; ok && !cur.Status.IsTerminal() {
			c.stopParentCtx[assignID] = stopFn
		} else {
			stopFn()
		}
		c.mu.Unlock()
	}

	c.metrics.DispatchTotal.Inc("dispatched")
	c.recordAudit(ctx, "cluster.subagent.spawned", worker.ID, assign.SessionID, assign.RunID,
		fmt.Sprintf("id=%s epoch=%d attempt=%s", assign.ID, assign.AssignmentEpoch, assign.AttemptID), false)
	cp := assign.Clone()
	return &cp, nil
}

// tryScheduleLocked attempts to immediately select a worker and allocate an assignment record.
// Must be called with c.mu held.
func (c *Coordinator) tryScheduleLocked(ctx context.Context, req RemoteSubagentRequest) (*Assignment, error) {
	workersSlice := make([]WorkerSpec, 0, len(c.workers))
	totalOnlineCap := 0
	for _, w := range c.workers {
		workersSlice = append(workersSlice, *w)
		if w.Status == WorkerStatusOnline {
			totalOnlineCap += w.SlotsCapacity
		}
	}

	chosen, ok, err := SelectBestWorker(workersSlice, req.Selector)
	if !ok {
		return nil, err
	}

	// Enforce per-team fair-share cap if configured (0 < MaxTeamSlotShare < 1) and cluster has > 1 slot.
	if req.TeamID != "" && c.maxTeamSlotShare > 0 && c.maxTeamSlotShare < 1 && totalOnlineCap > 1 {
		teamMax := int(math.Floor(float64(totalOnlineCap) * c.maxTeamSlotShare))
		if teamMax < 1 {
			teamMax = 1
		}
		if c.activeSlotsForTeamLocked(req.TeamID) >= teamMax {
			return nil, ErrTeamQuotaExceeded
		}
	}

	now := c.clock().UTC()
	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = fmt.Sprintf("rsub-%d", c.seq.Add(1))
	}
	c.nextEpoch++
	epoch := c.nextEpoch
	attemptID := fmt.Sprintf("att-%s-%d", id, epoch)
	leaseTTL := req.LeaseTTL
	if leaseTTL <= 0 {
		leaseTTL = c.assignmentLeaseTTL
	}

	assign := &Assignment{
		ID:              id,
		AttemptID:       attemptID,
		AssignmentEpoch: epoch,
		WorkerID:        chosen.ID,
		SessionID:       req.SessionID,
		TeamID:          req.TeamID,
		RunID:           req.RunID,
		Role:            req.Role,
		Prompt:          req.Prompt,
		Isolation:       req.Isolation,
		Priority:        NormalizePriority(req.Priority),
		Status:          AssignmentStatusRunning,
		LeaseDeadline:   now.Add(leaseTTL),
		CreatedAt:       now,
		StartedAt:       now,
		TaintLabels:     slices.Clone(req.TaintLabels),
		TraceParent:     req.TraceParent,
		TraceState:      req.TraceState,
		LogTailRef:      fmt.Sprintf("/v1/cluster/subagents/%s/logs", id),
	}

	w := c.workers[chosen.ID]
	w.ActiveSlots++
	w.Telemetry.ActiveSlots = w.ActiveSlots
	c.assignments[id] = assign
	c.waitChans[id] = make(chan struct{})
	c.syncMetricsLocked()
	c.persistLocked(ctx)
	return assign, nil
}

// RescheduleAssignment allocates a strictly higher monotonic assignment_epoch + new attempt_id
// for an existing assignment (e.g., after the original worker partitioned/lost lease) and
// dispatches it onto a healthy worker. Any subsequent report from the old epoch is rejected 409.
func (c *Coordinator) RescheduleAssignment(ctx context.Context, assignmentID string, sel LabelSelector) (*Assignment, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	c.mu.Lock()
	old, ok := c.assignments[assignmentID]
	if !ok {
		c.mu.Unlock()
		return nil, ErrAssignmentNotFound
	}
	// Release slot on old worker if still running there.
	if old.Status == AssignmentStatusRunning {
		c.decrementWorkerSlotLocked(old.WorkerID)
	}

	workersSlice := make([]WorkerSpec, 0, len(c.workers))
	for _, w := range c.workers {
		workersSlice = append(workersSlice, *w)
	}
	chosen, found, err := SelectBestWorker(workersSlice, sel)
	if !found {
		c.mu.Unlock()
		return nil, err
	}

	now := c.clock().UTC()
	c.nextEpoch++
	old.AssignmentEpoch = c.nextEpoch
	old.AttemptID = fmt.Sprintf("att-%s-%d", old.ID, old.AssignmentEpoch)
	old.WorkerID = chosen.ID
	old.Status = AssignmentStatusRunning
	old.Error = ""
	old.LeaseDeadline = now.Add(c.assignmentLeaseTTL)
	old.StartedAt = now
	old.FinishedAt = time.Time{}

	// Recreate wait channel if previous attempt had closed it (e.g., worker_lost).
	if ch, exists := c.waitChans[assignmentID]; exists {
		select {
		case <-ch:
			c.waitChans[assignmentID] = make(chan struct{})
		default:
		}
	} else {
		c.waitChans[assignmentID] = make(chan struct{})
	}

	w := c.workers[chosen.ID]
	w.ActiveSlots++
	w.Telemetry.ActiveSlots = w.ActiveSlots
	c.syncMetricsLocked()
	c.persistLocked(ctx)
	exec := c.executor
	wSnap := w.Clone()
	aSnap := old.Clone()
	req := RemoteSubagentRequest{
		ID:          old.ID,
		SessionID:   old.SessionID,
		TeamID:      old.TeamID,
		RunID:       old.RunID,
		Role:        old.Role,
		Prompt:      old.Prompt,
		Isolation:   old.Isolation,
		Selector:    sel,
		Priority:    old.Priority,
		TaintLabels: slices.Clone(old.TaintLabels),
		TraceParent: old.TraceParent,
		TraceState:  old.TraceState,
	}
	c.mu.Unlock()

	if exec != nil {
		if err := exec.Spawn(ctx, wSnap, aSnap, req); err != nil {
			c.mu.Lock()
			c.failAssignmentLocked(ctx, aSnap.ID, "reschedule dispatch failed: "+err.Error())
			c.mu.Unlock()
			return nil, err
		}
	}
	c.recordAudit(ctx, "cluster.subagent.rescheduled", wSnap.ID, aSnap.SessionID, aSnap.RunID,
		fmt.Sprintf("id=%s epoch=%d attempt=%s", aSnap.ID, aSnap.AssignmentEpoch, aSnap.AttemptID), false)
	return &aSnap, nil
}

// SteerRemoteSubagent injects a live steering instruction into a running remote subagent.
func (c *Coordinator) SteerRemoteSubagent(ctx context.Context, assignmentID, msg string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, span := c.tracer.Start(ctx, "cluster.steer_remote_subagent", telemetry.StringAttr("assignment_id", assignmentID))
	defer span.End()

	cleanMsg, _ := c.redactor.RedactString(strings.TrimSpace(msg))
	if cleanMsg == "" {
		return fmt.Errorf("%w: steer message is required", ErrInvalidArgument)
	}

	c.mu.Lock()
	a, ok := c.assignments[assignmentID]
	if !ok {
		c.mu.Unlock()
		return ErrAssignmentNotFound
	}
	if a.Status != AssignmentStatusRunning {
		c.mu.Unlock()
		return fmt.Errorf("%w: status=%s", ErrAssignmentNotRunning, a.Status)
	}
	w, wOK := c.workers[a.WorkerID]
	if !wOK {
		c.mu.Unlock()
		return ErrWorkerNotFound
	}
	a.SteerHistory = append(a.SteerHistory, cleanMsg)
	aSnap := a.Clone()
	wSnap := w.Clone()
	exec := c.executor
	c.persistLocked(ctx)
	c.mu.Unlock()

	if exec != nil {
		if err := exec.Steer(ctx, wSnap, aSnap, cleanMsg); err != nil {
			return err
		}
	}
	c.recordAudit(ctx, "cluster.subagent.steered", wSnap.ID, aSnap.SessionID, aSnap.RunID, "id="+assignmentID, false)
	return nil
}

// ReportProgress accepts streaming progress/logs from a Worker, verifying assignment_epoch,
// double-redacting output, propagating taint_labels, and keeping verbose stdout strictly off parent summaries.
func (c *Coordinator) ReportProgress(ctx context.Context, rep ProgressReport) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if c.auth.IsWorkerRevoked(rep.WorkerID) {
		return fmt.Errorf("%w: worker %q is revoked", ErrWorkerRevoked, rep.WorkerID)
	}

	cleanActivity, _ := c.redactor.RedactString(rep.Activity)
	cleanStdout, _ := c.redactor.RedactString(rep.RawStdout)
	cleanTaints := sanitizeTaintLabels(rep.TaintLabels)

	c.mu.Lock()
	defer c.mu.Unlock()

	a, ok := c.assignments[rep.AssignmentID]
	if !ok {
		return ErrAssignmentNotFound
	}
	if rep.AssignmentEpoch != a.AssignmentEpoch || (rep.AttemptID != "" && rep.AttemptID != a.AttemptID) || (rep.WorkerID != "" && rep.WorkerID != a.WorkerID) {
		if c.metrics != nil && c.metrics.StaleEpochRejectionsTotal != nil {
			c.metrics.StaleEpochRejectionsTotal.Inc()
		}
		c.recordAudit(ctx, "cluster.progress.stale_epoch_rejected", rep.WorkerID, a.SessionID, a.RunID,
			fmt.Sprintf("assignment=%s got_epoch=%d cur_epoch=%d", a.ID, rep.AssignmentEpoch, a.AssignmentEpoch), true)
		return formatEpochError(a.AssignmentEpoch, rep.AssignmentEpoch, a.ID)
	}
	if a.Status.IsTerminal() {
		return fmt.Errorf("%w: assignment %q already terminal (%s)", ErrStaleAssignmentEpoch, a.ID, a.Status)
	}

	if rep.Seq > a.LastProgressSeq {
		a.LastProgressSeq = rep.Seq
	}
	if cleanActivity != "" {
		a.ControlLogs = append(a.ControlLogs, cleanActivity)
	}
	if cleanStdout != "" {
		a.ControlLogs = append(a.ControlLogs, cleanStdout)
	}
	if len(cleanTaints) > 0 {
		a.TaintLabels = MergeTaintLabels(a.TaintLabels, cleanTaints)
		c.propagateSessionTaintLocked(a.SessionID, a.WorkerID, cleanTaints)
	}
	a.LeaseDeadline = c.clock().UTC().Add(c.assignmentLeaseTTL)
	return nil
}

// CompleteAssignment records a remote subagent's terminal submit_summary after strict fencing
// epoch verification, monotonic taint propagation, and Coordinator-side double redaction.
func (c *Coordinator) CompleteAssignment(ctx context.Context, rep CompletionReport) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if c.auth.IsWorkerRevoked(rep.WorkerID) {
		return fmt.Errorf("%w: worker %q is revoked", ErrWorkerRevoked, rep.WorkerID)
	}

	// Coordinator-side double redaction (defense-in-depth over worker outputs).
	cleanSummary, _ := c.redactor.RedactString(rep.Summary)
	cleanErr, _ := c.redactor.RedactString(rep.Error)
	cleanStdout, _ := c.redactor.RedactString(rep.RawStdout)
	cleanTaints := sanitizeTaintLabels(rep.TaintLabels)
	cleanArtifacts := c.redactArtifacts(rep.Artifacts)

	c.mu.Lock()
	a, ok := c.assignments[rep.AssignmentID]
	if !ok {
		c.mu.Unlock()
		return ErrAssignmentNotFound
	}
	if rep.AssignmentEpoch != a.AssignmentEpoch || (rep.AttemptID != "" && rep.AttemptID != a.AttemptID) || (rep.WorkerID != "" && rep.WorkerID != a.WorkerID) {
		if c.metrics != nil && c.metrics.StaleEpochRejectionsTotal != nil {
			c.metrics.StaleEpochRejectionsTotal.Inc()
		}
		c.recordAudit(ctx, "cluster.complete.stale_epoch_rejected", rep.WorkerID, a.SessionID, a.RunID,
			fmt.Sprintf("assignment=%s got_epoch=%d cur_epoch=%d", a.ID, rep.AssignmentEpoch, a.AssignmentEpoch), true)
		c.mu.Unlock()
		return formatEpochError(a.AssignmentEpoch, rep.AssignmentEpoch, a.ID)
	}
	if a.Status.IsTerminal() {
		c.mu.Unlock()
		return nil
	}

	now := c.clock().UTC()
	status := rep.Status
	if status == "" || !status.IsTerminal() {
		if cleanErr != "" {
			status = AssignmentStatusFailed
		} else {
			status = AssignmentStatusCompleted
		}
	}

	a.Status = status
	a.Summary = cleanSummary
	a.Error = cleanErr
	if cleanStdout != "" {
		a.ControlLogs = append(a.ControlLogs, cleanStdout)
	}
	a.Artifacts = cleanArtifacts
	a.TaintLabels = MergeTaintLabels(a.TaintLabels, cleanTaints)
	if len(a.TaintLabels) > 0 {
		c.propagateSessionTaintLocked(a.SessionID, a.WorkerID, a.TaintLabels)
	}
	if rep.Usage != nil {
		u := *rep.Usage
		a.Usage = &u
	}
	if rep.Diff != nil {
		d := *rep.Diff
		a.Diff = &d
	}
	a.FinishedAt = now
	if !a.StartedAt.IsZero() {
		a.DurationMS = now.Sub(a.StartedAt).Milliseconds()
	}

	// Register artifacts into shared team artifact exchange if part of a team.
	if a.TeamID != "" && len(cleanArtifacts) > 0 {
		for _, art := range cleanArtifacts {
			art.TaintLabels = MergeTaintLabels(art.TaintLabels, a.TaintLabels)
			if art.ProducerID == "" {
				art.ProducerID = a.ID
			}
			c.teamArtifacts[a.TeamID] = append(c.teamArtifacts[a.TeamID], art)
		}
	}

	c.decrementWorkerSlotLocked(a.WorkerID)
	c.closeWaitLocked(a.ID)
	c.syncMetricsLocked()
	c.persistLocked(ctx)
	c.dispatchQueuedLocked()
	c.mu.Unlock()

	c.recordAudit(ctx, "cluster.subagent.completed", rep.WorkerID, a.SessionID, a.RunID,
		fmt.Sprintf("id=%s status=%s epoch=%d", a.ID, status, a.AssignmentEpoch), false)
	return nil
}

// WaitRemoteSubagent blocks until assignmentID terminates or ctx expires, returning ONLY the
// strictly clean SubagentSubmitSummary (excluding verbose raw stdout).
func (c *Coordinator) WaitRemoteSubagent(ctx context.Context, assignmentID string) (SubagentSubmitSummary, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	c.mu.RLock()
	ch, ok := c.waitChans[assignmentID]
	c.mu.RUnlock()
	if !ok {
		return SubagentSubmitSummary{}, ErrAssignmentNotFound
	}

	select {
	case <-ch:
		c.mu.RLock()
		a := c.assignments[assignmentID]
		sum := a.SubmitSummary()
		c.mu.RUnlock()
		return sum, nil
	case <-ctx.Done():
		return SubagentSubmitSummary{}, ctx.Err()
	}
}

// WaitRemoteSubagents concurrently waits for multiple remote subagents and aggregates clean summaries.
func (c *Coordinator) WaitRemoteSubagents(ctx context.Context, ids []string) (map[string]SubagentSubmitSummary, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	results := make(map[string]SubagentSubmitSummary, len(ids))
	var (
		mu       sync.Mutex
		wg       sync.WaitGroup
		firstErr error
	)
	for _, id := range ids {
		wg.Add(1)
		go func(aid string) {
			defer wg.Done()
			sum, err := c.WaitRemoteSubagent(ctx, aid)
			mu.Lock()
			if err != nil && firstErr == nil {
				firstErr = err
			} else if err == nil {
				results[aid] = sum
			}
			mu.Unlock()
		}(id)
	}
	wg.Wait()
	return results, firstErr
}

// CancelRemoteSubagent cascades cancellation end-to-end to the owning Worker (triggering cgroup.kill /
// process-group teardown) and immediately reclaims the worker's slot capacity.
func (c *Coordinator) CancelRemoteSubagent(ctx context.Context, assignmentID, reason string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, span := c.tracer.Start(ctx, "cluster.cancel_remote_subagent", telemetry.StringAttr("assignment_id", assignmentID))
	defer span.End()

	c.mu.Lock()
	a, ok := c.assignments[assignmentID]
	if !ok {
		c.mu.Unlock()
		return ErrAssignmentNotFound
	}
	if a.Status.IsTerminal() {
		c.mu.Unlock()
		return nil
	}

	now := c.clock().UTC()
	a.Status = AssignmentStatusCancelled
	if reason == "" {
		reason = "cancelled"
	}
	a.Error = reason
	a.FinishedAt = now
	if !a.StartedAt.IsZero() {
		a.DurationMS = now.Sub(a.StartedAt).Milliseconds()
	}

	var wSnap WorkerSpec
	if w, exists := c.workers[a.WorkerID]; exists {
		wSnap = w.Clone()
	}
	aSnap := a.Clone()
	exec := c.executor

	c.decrementWorkerSlotLocked(a.WorkerID)
	c.closeWaitLocked(a.ID)
	c.syncMetricsLocked()
	c.persistLocked(ctx)
	c.dispatchQueuedLocked()
	c.mu.Unlock()

	if exec != nil && wSnap.ID != "" {
		_ = exec.Cancel(ctx, wSnap, aSnap, reason)
	}
	c.recordAudit(ctx, "cluster.subagent.cancelled", wSnap.ID, aSnap.SessionID, aSnap.RunID,
		fmt.Sprintf("id=%s reason=%s", assignmentID, reason), true)
	return nil
}

// MarkWorkerReconnecting transitions a worker into reconnecting state (used by FUN-138 reverse tunnel
// transient drops) so in-flight assignments are NOT falsely killed during reconnect_grace.
func (c *Coordinator) MarkWorkerReconnecting(workerID string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	w, ok := c.workers[workerID]
	if !ok {
		return ErrWorkerNotFound
	}
	if w.Status == WorkerStatusRevoked {
		return ErrWorkerRevoked
	}
	now := c.clock().UTC()
	w.Status = WorkerStatusReconnecting
	if _, exists := c.reconnectSince[workerID]; !exists {
		c.reconnectSince[workerID] = now
	}
	c.syncMetricsLocked()
	return nil
}

// SweepExpiredLeases checks worker heartbeat TTLs, reconnect grace windows, and assignment lease deadlines.
// Expired workers become offline, their in-flight assignments become worker_lost, and slots are reclaimed cleanly.
func (c *Coordinator) SweepExpiredLeases(ctx context.Context) (evictedWorkers []string, lostAssignments []string) {
	if ctx == nil {
		ctx = context.Background()
	}
	now := c.clock().UTC()

	c.mu.Lock()
	defer c.mu.Unlock()

	changed := false
	for id, w := range c.workers {
		if w.Status == WorkerStatusOffline || w.Status == WorkerStatusRevoked {
			continue
		}
		if w.Status == WorkerStatusReconnecting {
			since := c.reconnectSince[id]
			if !since.IsZero() && now.Sub(since) < c.reconnectGrace {
				continue
			}
			// Reconnect grace exceeded -> evict to offline.
			w.Status = WorkerStatusOffline
			delete(c.reconnectSince, id)
			evictedWorkers = append(evictedWorkers, id)
			changed = true
			continue
		}
		if !w.Static && !w.LeaseDeadline.IsZero() && !now.Before(w.LeaseDeadline) {
			w.Status = WorkerStatusOffline
			evictedWorkers = append(evictedWorkers, id)
			changed = true
		}
	}

	evictedSet := make(map[string]struct{}, len(evictedWorkers))
	for _, id := range evictedWorkers {
		evictedSet[id] = struct{}{}
	}

	for _, a := range c.assignments {
		if a.Status != AssignmentStatusRunning {
			continue
		}
		_, workerEvicted := evictedSet[a.WorkerID]
		// Do not mark worker_lost if worker is inside reconnect_grace!
		if w, ok := c.workers[a.WorkerID]; ok && w.Status == WorkerStatusReconnecting {
			continue
		}
		leaseExpired := !a.LeaseDeadline.IsZero() && !now.Before(a.LeaseDeadline)
		if workerEvicted || leaseExpired {
			a.Status = AssignmentStatusWorkerLost
			a.Error = ErrWorkerLost.Error()
			a.FinishedAt = now
			if !a.StartedAt.IsZero() {
				a.DurationMS = now.Sub(a.StartedAt).Milliseconds()
			}
			c.decrementWorkerSlotLocked(a.WorkerID)
			c.closeWaitLocked(a.ID)
			lostAssignments = append(lostAssignments, a.ID)
			changed = true
		}
	}

	if changed {
		c.syncMetricsLocked()
		c.persistLocked(ctx)
		c.dispatchQueuedLocked()
	}
	slices.Sort(evictedWorkers)
	slices.Sort(lostAssignments)
	return evictedWorkers, lostAssignments
}

// DrainWorker puts workerID into draining status (rejecting new dispatches while keeping
// in-flight assignments alive). If timeout > 0, waits up to timeout for active slots to drain;
// if force is true and active assignments remain at timeout, cancels them to converge.
func (c *Coordinator) DrainWorker(ctx context.Context, workerID string, timeout time.Duration, force bool) error {
	if ctx == nil {
		ctx = context.Background()
	}
	c.mu.Lock()
	w, ok := c.workers[workerID]
	if !ok {
		c.mu.Unlock()
		return ErrWorkerNotFound
	}
	if w.Status == WorkerStatusRevoked {
		c.mu.Unlock()
		return ErrWorkerRevoked
	}
	w.Status = WorkerStatusDraining
	active := w.ActiveSlots
	var waitCh chan struct{}
	if active > 0 && timeout > 0 {
		waitCh = make(chan struct{})
		c.drainWaiters[workerID] = append(c.drainWaiters[workerID], waitCh)
	}
	c.syncMetricsLocked()
	c.persistLocked(ctx)
	c.mu.Unlock()

	c.recordAudit(ctx, "cluster.worker.drain", workerID, "", "", fmt.Sprintf("active=%d force=%v", active, force), false)

	if active == 0 {
		return nil
	}
	if timeout <= 0 {
		if force {
			return c.forceCancelWorkerAssignments(ctx, workerID, "drain_force")
		}
		return nil
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-waitCh:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		if force {
			return c.forceCancelWorkerAssignments(ctx, workerID, "drain_timeout_force")
		}
		return nil
	}
}

func (c *Coordinator) forceCancelWorkerAssignments(ctx context.Context, workerID, reason string) error {
	c.mu.RLock()
	var ids []string
	for _, a := range c.assignments {
		if a.WorkerID == workerID && a.Status == AssignmentStatusRunning {
			ids = append(ids, a.ID)
		}
	}
	c.mu.RUnlock()
	for _, id := range ids {
		_ = c.CancelRemoteSubagent(ctx, id, reason)
	}
	return nil
}

// UndrainWorker smoothly returns a draining worker to online status and dispatches queued work.
func (c *Coordinator) UndrainWorker(ctx context.Context, workerID string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	c.mu.Lock()
	w, ok := c.workers[workerID]
	if !ok {
		c.mu.Unlock()
		return ErrWorkerNotFound
	}
	if w.Status == WorkerStatusRevoked {
		c.mu.Unlock()
		return ErrWorkerRevoked
	}
	if w.Status != WorkerStatusDraining {
		c.mu.Unlock()
		return fmt.Errorf("%w: status=%s", ErrWorkerNotDrainRecover, w.Status)
	}
	w.Status = WorkerStatusOnline
	w.LastHeartbeatAt = c.clock().UTC()
	w.LeaseDeadline = w.LastHeartbeatAt.Add(c.heartbeatTTL)
	c.syncMetricsLocked()
	c.persistLocked(ctx)
	c.dispatchQueuedLocked()
	c.mu.Unlock()

	c.recordAudit(ctx, "cluster.worker.undrain", workerID, "", "", "status=online", false)
	return nil
}

// RevokeWorker immediately adds workerID + all its JTIs to the persistent CRL, severs active
// control-plane connections via Executor.Disconnect, cancels in-flight tasks, and reclaims slots.
func (c *Coordinator) RevokeWorker(ctx context.Context, workerID string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	c.mu.Lock()
	w, ok := c.workers[workerID]
	if !ok {
		c.mu.Unlock()
		return ErrWorkerNotFound
	}
	now := c.clock().UTC()
	c.auth.RevokeWorker(workerID)
	w.Status = WorkerStatusRevoked
	w.RevokedAt = &now
	delete(c.reconnectSince, workerID)

	var activeIDs []string
	for _, a := range c.assignments {
		if a.WorkerID == workerID && a.Status == AssignmentStatusRunning {
			activeIDs = append(activeIDs, a.ID)
		}
	}
	exec := c.executor
	c.syncMetricsLocked()
	c.persistLocked(ctx)
	c.mu.Unlock()

	for _, id := range activeIDs {
		_ = c.CancelRemoteSubagent(ctx, id, "worker_revoked")
	}
	if exec != nil {
		_ = exec.Disconnect(ctx, workerID, "worker_revoked")
	}

	c.recordAudit(ctx, "cluster.worker.revoked", workerID, "", "", "crl_written=true", true)
	return nil
}

// DeregisterWorker safely removes a drained, offline, or revoked worker with zero active tasks.
func (c *Coordinator) DeregisterWorker(ctx context.Context, workerID string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	c.mu.Lock()
	w, ok := c.workers[workerID]
	if !ok {
		c.mu.Unlock()
		return ErrWorkerNotFound
	}
	if w.ActiveSlots > 0 {
		c.mu.Unlock()
		return fmt.Errorf("%w: worker %q has %d active slots", ErrWorkerActiveTasks, workerID, w.ActiveSlots)
	}
	delete(c.workers, workerID)
	delete(c.reconnectSince, workerID)
	c.syncMetricsLocked()
	c.persistLocked(ctx)
	c.mu.Unlock()

	c.recordAudit(ctx, "cluster.worker.deregistered", workerID, "", "", "removed", false)
	return nil
}

// ReconcileAssignments reconciles in-flight assignments between Coordinator and a reconnecting
// Worker (or after Coordinator restart from StateStore), achieving zero zombie tasks.
func (c *Coordinator) ReconcileAssignments(ctx context.Context, req ReconcileAssignmentsRequest) (ReconcileAssignmentsResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	workerID := strings.TrimSpace(req.WorkerID)
	if workerID == "" {
		return ReconcileAssignmentsResponse{}, fmt.Errorf("%w: worker_id is required", ErrInvalidArgument)
	}
	if c.auth.IsWorkerRevoked(workerID) {
		return ReconcileAssignmentsResponse{}, fmt.Errorf("%w: worker %q is revoked", ErrWorkerRevoked, workerID)
	}

	now := c.clock().UTC()
	var resp ReconcileAssignmentsResponse

	c.mu.Lock()
	w, ok := c.workers[workerID]
	if !ok {
		c.mu.Unlock()
		return ReconcileAssignmentsResponse{}, ErrWorkerNotFound
	}
	if w.Status == WorkerStatusRevoked {
		c.mu.Unlock()
		return ReconcileAssignmentsResponse{}, ErrWorkerRevoked
	}

	w.Status = WorkerStatusOnline
	w.LastHeartbeatAt = now
	w.LeaseDeadline = now.Add(c.heartbeatTTL)
	delete(c.reconnectSince, workerID)

	reported := make(map[string]WorkerAssignmentState, len(req.Active))
	for _, st := range req.Active {
		reported[st.AssignmentID] = st
	}

	// 1. Check all assignments Coordinator expects to be running on this worker.
	recomputedSlots := 0
	for _, a := range c.assignments {
		if a.WorkerID != workerID || a.Status != AssignmentStatusRunning {
			continue
		}
		st, found := reported[a.ID]
		if !found {
			// Worker lost or crashed this assignment -> mark worker_lost immediately.
			a.Status = AssignmentStatusWorkerLost
			a.Error = ErrWorkerLost.Error()
			a.FinishedAt = now
			c.closeWaitLocked(a.ID)
			resp.Lost = append(resp.Lost, a.ID)
			continue
		}
		if st.AssignmentEpoch != a.AssignmentEpoch || (st.AttemptID != "" && st.AttemptID != a.AttemptID) {
			// Partitioned worker holds stale epoch -> order orphan kill!
			resp.CancelOrphans = append(resp.CancelOrphans, a.ID)
			continue
		}
		if st.Status.IsTerminal() {
			// Worker finished while disconnected -> absorb terminal summary cleanly.
			cleanSum, _ := c.redactor.RedactString(st.Summary)
			cleanErr, _ := c.redactor.RedactString(st.Error)
			a.Status = st.Status
			a.Summary = cleanSum
			a.Error = cleanErr
			a.Artifacts = c.redactArtifacts(st.Artifacts)
			a.TaintLabels = MergeTaintLabels(a.TaintLabels, sanitizeTaintLabels(st.TaintLabels))
			if len(a.TaintLabels) > 0 {
				c.propagateSessionTaintLocked(a.SessionID, workerID, a.TaintLabels)
			}
			a.FinishedAt = now
			if !a.StartedAt.IsZero() {
				a.DurationMS = now.Sub(a.StartedAt).Milliseconds()
			}
			c.closeWaitLocked(a.ID)
			resp.Completed = append(resp.Completed, a.ID)
			continue
		}
		// Active on both sides -> renew lease and instruct worker to resume from LastProgressSeq.
		a.LeaseDeadline = now.Add(c.assignmentLeaseTTL)
		recomputedSlots++
		resp.Resume = append(resp.Resume, ResumeDirective{
			AssignmentID:    a.ID,
			AttemptID:       a.AttemptID,
			AssignmentEpoch: a.AssignmentEpoch,
			AfterSeq:        a.LastProgressSeq,
			LeaseDeadline:   a.LeaseDeadline,
		})
	}

	// 2. Any assignment worker reports that Coordinator cancelled/reassigned/does not know -> cancel_orphan!
	for _, st := range req.Active {
		a, exists := c.assignments[st.AssignmentID]
		if !exists || a.WorkerID != workerID || a.Status == AssignmentStatusCancelled || a.AssignmentEpoch != st.AssignmentEpoch {
			if !slices.Contains(resp.CancelOrphans, st.AssignmentID) {
				resp.CancelOrphans = append(resp.CancelOrphans, st.AssignmentID)
			}
		}
	}

	w.ActiveSlots = recomputedSlots
	w.Telemetry.ActiveSlots = recomputedSlots
	c.notifyDrainWaitersLocked(workerID, recomputedSlots)
	c.syncMetricsLocked()
	c.persistLocked(ctx)
	c.dispatchQueuedLocked()
	c.mu.Unlock()

	slices.Sort(resp.CancelOrphans)
	slices.Sort(resp.Lost)
	slices.Sort(resp.Completed)
	c.recordAudit(ctx, "cluster.worker.reconciled", workerID, "", "",
		fmt.Sprintf("resume=%d orphans=%d lost=%d completed=%d", len(resp.Resume), len(resp.CancelOrphans), len(resp.Lost), len(resp.Completed)), false)
	return resp, nil
}

// ListWorkers returns all workers matching filter in deterministic ID order.
func (c *Coordinator) ListWorkers(filter WorkerFilter) []WorkerSpec {
	c.mu.RLock()
	all := make([]WorkerSpec, 0, len(c.workers))
	for _, w := range c.workers {
		all = append(all, *w)
	}
	c.mu.RUnlock()
	return filterWorkers(all, filter)
}

// GetWorker retrieves a single worker snapshot by id.
func (c *Coordinator) GetWorker(id string) (WorkerSpec, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	w, ok := c.workers[id]
	if !ok {
		return WorkerSpec{}, ErrWorkerNotFound
	}
	return w.Clone(), nil
}

// ListAssignments returns all assignments sorted deterministically by CreatedAt then ID.
func (c *Coordinator) ListAssignments() []Assignment {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]Assignment, 0, len(c.assignments))
	for _, a := range c.assignments {
		out = append(out, a.Clone())
	}
	slices.SortFunc(out, func(a, b Assignment) int {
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

// GetAssignment returns an immutable snapshot of a single assignment.
func (c *Coordinator) GetAssignment(id string) (Assignment, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	a, ok := c.assignments[id]
	if !ok {
		return Assignment{}, ErrAssignmentNotFound
	}
	return a.Clone(), nil
}

// TeamBoard returns (creating if needed) the shared optimistic-lock roles.TaskBoard for teamID.
func (c *Coordinator) TeamBoard(teamID, sessionID string) *roles.TaskBoard {
	c.mu.Lock()
	defer c.mu.Unlock()
	tb, ok := c.teamBoards[teamID]
	if !ok {
		tb = roles.NewTaskBoard(roles.TaskBoardConfig{
			SessionID: sessionID,
			TeamID:    teamID,
			Redactor:  c.redactor,
			Clock:     c.clock,
		})
		c.teamBoards[teamID] = tb
	}
	return tb
}

// AddTeamArtifact appends a redacted content-addressed artifact to the team's shared artifact exchange.
func (c *Coordinator) AddTeamArtifact(teamID string, art ArtifactExchange) {
	cleaned := c.redactArtifacts([]ArtifactExchange{art})
	c.mu.Lock()
	c.teamArtifacts[teamID] = append(c.teamArtifacts[teamID], cleaned[0])
	c.persistLocked(context.Background())
	c.mu.Unlock()
}

// GetTeamView returns the aggregated orchestration view (taskboard, artifacts, assignments) for teamID.
func (c *Coordinator) GetTeamView(teamID string) (TeamView, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	var assigns []Assignment
	for _, a := range c.assignments {
		if a.TeamID == teamID {
			assigns = append(assigns, a.Clone())
		}
	}
	tb := c.teamBoards[teamID]
	arts := slices.Clone(c.teamArtifacts[teamID])
	if tb == nil && len(arts) == 0 && len(assigns) == 0 {
		return TeamView{}, ErrTeamNotFound
	}

	var tasks []events.TaskItem
	if tb != nil {
		for _, t := range tb.List() {
			tasks = append(tasks, events.TaskItem{
				ID:     t.ID,
				Title:  t.Title,
				Status: string(t.Status),
				Note:   t.Note,
			})
		}
	}
	slices.SortFunc(assigns, func(a, b Assignment) int {
		return strings.Compare(a.ID, b.ID)
	})
	return TeamView{
		TeamID:      teamID,
		Tasks:       tasks,
		Artifacts:   arts,
		Assignments: assigns,
	}, nil
}

// ExportMCPDirectory aggregates /mcp endpoints and tool catalogs across Coordinator and Workers.
func (c *Coordinator) ExportMCPDirectory() []MCPDirectoryEntry {
	c.mu.RLock()
	defer c.mu.RUnlock()

	entries := []MCPDirectoryEntry{
		{
			NodeID:      c.nodeID,
			Role:        "coordinator",
			MCPEndpoint: c.mcpEndpoint,
			Status:      "online",
			Tools: []string{
				"agent_run",
				"agent_session_start",
				"agent_session_prompt",
				"agent_session_status",
				"agent_session_cancel",
				"subagent_spawn",
				"subagent_status",
				"subagent_query",
				"subagent_steer",
				"subagent_cancel",
			},
		},
	}

	ids := make([]string, 0, len(c.workers))
	for id := range c.workers {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		w := c.workers[id]
		ep := w.MCPEndpoint
		if ep == "" && w.CallbackURL != "" {
			ep = strings.TrimRight(w.CallbackURL, "/") + "/mcp"
		}
		entries = append(entries, MCPDirectoryEntry{
			NodeID:      w.ID,
			Role:        "worker",
			MCPEndpoint: ep,
			Status:      string(w.Status),
			Tools:       slices.Clone(w.Tools),
		})
	}
	return entries
}

// --- Internal helpers (caller holds c.mu) ---

func (c *Coordinator) dispatchQueuedLocked() {
	if len(c.queue) == 0 {
		return
	}
	now := c.clock().UTC()

	// Sort queued tasks by effective priority score (tier + anti-starvation aging) descending,
	// breaking ties FIFO by enqueuedAt then id.
	slices.SortFunc(c.queue, func(a, b *queuedDispatch) int {
		sa := a.effectiveScore(now)
		sb := b.effectiveScore(now)
		if sa > sb {
			return -1
		}
		if sa < sb {
			return 1
		}
		if a.enqueuedAt.Before(b.enqueuedAt) {
			return -1
		}
		if a.enqueuedAt.After(b.enqueuedAt) {
			return 1
		}
		return strings.Compare(a.id, b.id)
	})

	remaining := c.queue[:0]
	for _, qd := range c.queue {
		if qd.cancelled {
			continue
		}
		if !now.Before(qd.deadline) {
			qd.cancelled = true
			select {
			case qd.notifyCh <- queuedResult{err: ErrQueueTimeout}:
			default:
			}
			continue
		}
		assign, err := c.tryScheduleLocked(context.Background(), qd.req)
		if err == nil {
			qd.cancelled = true
			aCopy := assign.Clone()
			select {
			case qd.notifyCh <- queuedResult{assign: &aCopy}:
			default:
			}
			continue
		}
		if errors.Is(err, ErrNoMatchingWorker) {
			qd.cancelled = true
			select {
			case qd.notifyCh <- queuedResult{err: err}:
			default:
			}
			continue
		}
		remaining = append(remaining, qd)
	}
	c.queue = remaining
	c.syncMetricsLocked()
}

func (c *Coordinator) activeSlotsForTeamLocked(teamID string) int {
	n := 0
	for _, a := range c.assignments {
		if a.TeamID == teamID && a.Status == AssignmentStatusRunning {
			n++
		}
	}
	return n
}

func (c *Coordinator) decrementWorkerSlotLocked(workerID string) {
	w, ok := c.workers[workerID]
	if !ok {
		return
	}
	if w.ActiveSlots > 0 {
		w.ActiveSlots--
	}
	w.Telemetry.ActiveSlots = w.ActiveSlots
	c.notifyDrainWaitersLocked(workerID, w.ActiveSlots)
}

func (c *Coordinator) notifyDrainWaitersLocked(workerID string, active int) {
	if active != 0 {
		return
	}
	waiters := c.drainWaiters[workerID]
	if len(waiters) == 0 {
		return
	}
	for _, ch := range waiters {
		close(ch)
	}
	delete(c.drainWaiters, workerID)
}

func (c *Coordinator) failAssignmentLocked(ctx context.Context, assignmentID, errMsg string) {
	a, ok := c.assignments[assignmentID]
	if !ok || a.Status.IsTerminal() {
		return
	}
	a.Status = AssignmentStatusFailed
	a.Error = errMsg
	a.FinishedAt = c.clock().UTC()
	c.decrementWorkerSlotLocked(a.WorkerID)
	c.closeWaitLocked(assignmentID)
	c.syncMetricsLocked()
	c.persistLocked(ctx)
	c.dispatchQueuedLocked()
}

func (c *Coordinator) closeWaitLocked(assignmentID string) {
	if stopFn, ok := c.stopParentCtx[assignmentID]; ok {
		stopFn()
		delete(c.stopParentCtx, assignmentID)
	}
	if ch, ok := c.waitChans[assignmentID]; ok {
		select {
		case <-ch:
		default:
			close(ch)
		}
	}
}

func (c *Coordinator) syncMetricsLocked() {
	if c.metrics == nil {
		return
	}
	var used, capacity int
	statusCounts := make(map[WorkerStatus]int)
	for _, w := range c.workers {
		statusCounts[w.Status]++
		used += w.ActiveSlots
		if w.Status == WorkerStatusOnline || w.Status == WorkerStatusDraining || w.Status == WorkerStatusReconnecting {
			capacity += w.SlotsCapacity
		}
	}
	queueCounts := make(map[Priority]int)
	for _, q := range c.queue {
		queueCounts[q.priority]++
	}
	c.metrics.SyncSlots(used, capacity)
	c.metrics.SyncWorkerCounts(statusCounts)
	c.metrics.SyncQueueDepths(queueCounts)
}

func (c *Coordinator) persistLocked(ctx context.Context) {
	if c.store == nil {
		return
	}
	revWorkers, revJTIs := c.auth.ExportCRL()
	st := PersistedState{
		NextEpoch:      c.nextEpoch,
		Workers:        make(map[string]WorkerSpec, len(c.workers)),
		Assignments:    make(map[string]Assignment, len(c.assignments)),
		RevokedWorkers: revWorkers,
		RevokedJTIs:    revJTIs,
		TeamArtifacts:  make(map[string][]ArtifactExchange, len(c.teamArtifacts)),
	}
	for id, w := range c.workers {
		st.Workers[id] = w.Clone()
	}
	for id, a := range c.assignments {
		st.Assignments[id] = a.Clone()
	}
	for tid, arts := range c.teamArtifacts {
		st.TeamArtifacts[tid] = slices.Clone(arts)
	}
	_ = c.store.SaveState(ctx, st)
}

func (c *Coordinator) propagateSessionTaintLocked(sessionID, workerID string, labels []string) {
	if sessionID == "" || len(labels) == 0 {
		return
	}
	tr, ok := c.sessionTaints[sessionID]
	if !ok {
		tr = taint.NewTracker()
		c.sessionTaints[sessionID] = tr
	}
	for _, lbl := range labels {
		tr.MarkTainted(lbl, "remote_worker:"+workerID)
	}
}

func (c *Coordinator) redactArtifacts(in []ArtifactExchange) []ArtifactExchange {
	if len(in) == 0 {
		return nil
	}
	out := make([]ArtifactExchange, len(in))
	for i, art := range in {
		cp := art
		cp.URI = redactor.SanitizeURL(art.URI)
		if cp.URI == "" && art.URI != "" {
			cp.URI, _ = c.redactor.RedactString(art.URI)
		}
		cp.TaintLabels = sanitizeTaintLabels(art.TaintLabels)
		out[i] = cp
	}
	return out
}

func (c *Coordinator) recordAudit(ctx context.Context, eventType, actorID, sessionID, runID, summary string, highRisk bool) {
	if c.auditSink == nil {
		return
	}
	var traceID string
	if tc, ok := telemetry.TraceFromContext(ctx); ok {
		traceID = tc.TraceID
	}
	cleanSummary, _ := c.redactor.RedactString(summary)
	_ = c.auditSink.Record(ctx, audit.Event{
		EventType:           eventType,
		ActorID:             actorID,
		SessionID:           sessionID,
		RunID:               runID,
		TraceID:             traceID,
		RedactedArgsSummary: cleanSummary,
	}, highRisk)
}

func sanitizeTaintLabels(labels []string) []string {
	if len(labels) == 0 {
		return nil
	}
	out := make([]string, 0, len(labels))
	seen := make(map[string]struct{}, len(labels))
	for _, lbl := range labels {
		cleaned, _ := taint.StripHiddenUnicode(strings.TrimSpace(lbl))
		if cleaned == "" {
			continue
		}
		if _, ok := seen[cleaned]; !ok {
			seen[cleaned] = struct{}{}
			out = append(out, cleaned)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func cloneStringMap(m map[string]string) map[string]string {
	if m == nil {
		return make(map[string]string)
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

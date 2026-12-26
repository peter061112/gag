package gag

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/blob"
	"github.com/peter061112/gag/pkg/capability"
	"github.com/peter061112/gag/pkg/compaction"
	"github.com/peter061112/gag/pkg/hooks"
	"github.com/peter061112/gag/pkg/llm"
	"github.com/peter061112/gag/pkg/mcp"
	"github.com/peter061112/gag/pkg/policy"
	"github.com/peter061112/gag/pkg/react"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
	"github.com/peter061112/gag/pkg/tools"
	"github.com/peter061112/gag/pkg/workspace"
)

type protocolProvider interface {
	Protocol() llm.Protocol
}

type namedProvider interface {
	ProviderName() string
}

// Runtime is the embedded, zero-hop in-process agent runtime handle (FUN-117).
// It owns session handles, active dual-key runs, persistence, coordination, telemetry,
// security hooks, and graceful drain lifecycle without spawning daemons or HTTP hops.
type Runtime struct {
	cfg                Config
	provider           llm.Provider
	protocol           llm.Protocol
	providerName       string
	store              RuntimeStore
	spiStore           spi.Store
	coordinator        spi.RunCoordinator
	initialTools       []tools.Tool
	baseToolRegistry   *tools.Registry
	policyEngine       *policy.Engine
	metricsReg         *telemetry.Registry
	stdMetrics         *telemetry.StandardMetrics
	sdkMetrics         *SDKMetrics
	tracer             telemetry.Tracer
	auditSink          audit.Sink
	finishGuards       []react.NamedFinishGuard
	workspace          *workspace.Workspace
	subagentDispatcher spi.SubagentDispatcher
	redactor           *redactor.Redactor
	principalAuth      PrincipalAuthFunc
	steerSource        react.SteerSource
	leaseChecker       LeaseChecker
	customEventEmitter CustomEventEmitter
	toolAuthProvider   ToolAuthProvider
	compactor          *compaction.Compactor
	capabilityRegistry *capability.Registry
	mcpManager         *mcp.ClientManager
	blobStore          *blob.BlobStore
	hooksEngine        *hooks.Engine
	interceptors       *hooks.InterceptorChain
	clock              func() time.Time
	fakeTurnHandler    FakeTurnHandler

	shutdownCtx    context.Context
	shutdownCancel context.CancelFunc

	mu         sync.RWMutex
	closed     bool
	sessions   map[spi.RunKey]*Session
	activeRuns map[spi.RunKey]*RunHandle
	runsByID   map[string]*RunHandle
	proxies    map[*SubprocessGatewayProxy]struct{}
	idSeq      atomic.Uint64
	runWG      sync.WaitGroup
}

// NewRuntime constructs an embedded in-process Runtime using functional options.
func NewRuntime(opts ...Option) (*Runtime, error) {
	return Start(context.Background(), Config{}, opts...)
}

// Start initializes and returns an embedded in-process Runtime (FUN-117 §1).
// It opens ZERO network listeners and spawns ZERO background helper processes.
func Start(ctx context.Context, cfg Config, opts ...Option) (*Runtime, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}

	ro := runtimeOptions{cfg: cfg}
	for _, opt := range opts {
		if opt != nil {
			opt(&ro)
		}
	}

	c := ro.cfg
	if strings.TrimSpace(c.Model) == "" {
		c.Model = DefaultModelName
	}
	if strings.TrimSpace(c.Surface) == "" {
		c.Surface = "sdk"
	}
	if strings.TrimSpace(c.NodeID) == "" {
		c.NodeID = DefaultNodeID
	}
	if c.DefaultEffort == "" {
		c.DefaultEffort = spi.EffortMedium
	}
	if c.LeaseTTL <= 0 {
		c.LeaseTTL = spi.DefaultLeaseTTL
	}

	proto := c.Protocol
	if proto == "" && ro.provider != nil {
		if pp, ok := ro.provider.(protocolProvider); ok {
			proto = pp.Protocol()
		}
	}
	if proto == "" {
		proto = llm.ProtocolOpenAIChat
	}
	c.Protocol = proto

	provName := strings.TrimSpace(c.ProviderName)
	if provName == "" && ro.provider != nil {
		if np, ok := ro.provider.(namedProvider); ok {
			provName = np.ProviderName()
		}
	}
	if provName == "" {
		if proto == llm.ProtocolAnthropic {
			provName = "anthropic"
		} else {
			provName = "openai"
		}
	}
	c.ProviderName = provName

	if c.WorkspaceDir == "" && ro.workspace != nil {
		c.WorkspaceDir = ro.workspace.Backend()
	}

	var rStore RuntimeStore
	switch {
	case ro.runtimeStore != nil:
		rStore = ro.runtimeStore
	case ro.spiStore != nil:
		rStore = NewSPIStoreAdapter(ro.spiStore)
	case strings.TrimSpace(c.DataDir) != "":
		js, err := NewJSONLRuntimeStore(c.DataDir)
		if err != nil {
			return nil, err
		}
		rStore = js
	default:
		rStore = NewMemRuntimeStore()
	}

	coord := ro.coordinator
	if coord == nil {
		coord = spi.NewMemCoordinator()
	}
	subDisp := ro.subagentDispatcher
	if subDisp == nil {
		subDisp = spi.NewMemSubagentDispatcher(nil)
	}
	red := ro.redactor
	if red == nil {
		red = redactor.New()
	}
	if js, ok := rStore.(*JSONLRuntimeStore); ok {
		js.SetRedactor(red)
	}
	tr := ro.tracer
	if tr == nil {
		tr = telemetry.NoopTracer()
	}
	clk := ro.clock
	if clk == nil {
		clk = func() time.Time { return time.Now().UTC() }
	}

	reg := ro.metricsRegistry
	if reg == nil {
		reg = telemetry.NewRegistry()
	}
	stdMetrics := ro.standardMetrics
	if stdMetrics == nil {
		if sm, err := telemetry.NewStandardMetrics(reg); err == nil {
			stdMetrics = sm
		}
	}
	sdkMetrics, _ := RegisterSDKMetrics(reg)

	shutdownCtx, shutdownCancel := context.WithCancel(context.Background())

	comp := ro.compactor
	if comp == nil {
		comp = compaction.NewCompactor(compaction.CompactorConfig{})
	}

	rt := &Runtime{
		cfg:                c,
		provider:           ro.provider,
		protocol:           proto,
		providerName:       provName,
		store:              rStore,
		spiStore:           ro.spiStore,
		coordinator:        coord,
		initialTools:       slices.Clone(ro.tools),
		baseToolRegistry:   ro.toolRegistry,
		policyEngine:       ro.policyEngine,
		metricsReg:         reg,
		stdMetrics:         stdMetrics,
		sdkMetrics:         sdkMetrics,
		tracer:             tr,
		auditSink:          ro.auditSink,
		finishGuards:       slices.Clone(ro.finishGuards),
		workspace:          ro.workspace,
		subagentDispatcher: subDisp,
		redactor:           red,
		principalAuth:      ro.principalAuth,
		steerSource:        ro.steerSource,
		leaseChecker:       ro.leaseChecker,
		customEventEmitter: ro.customEventEmitter,
		toolAuthProvider:   ro.toolAuthProvider,
		compactor:          comp,
		capabilityRegistry: ro.capabilityRegistry,
		mcpManager:         ro.mcpManager,
		blobStore:          ro.blobStore,
		hooksEngine:        ro.hooksEngine,
		interceptors:       ro.interceptors,
		clock:              clk,
		fakeTurnHandler:    ro.fakeTurnHandler,
		shutdownCtx:        shutdownCtx,
		shutdownCancel:     shutdownCancel,
		sessions:           make(map[spi.RunKey]*Session),
		activeRuns:         make(map[spi.RunKey]*RunHandle),
		runsByID:           make(map[string]*RunHandle),
		proxies:            make(map[*SubprocessGatewayProxy]struct{}),
	}

	return rt, nil
}

// Config returns a copy of the Runtime's effective configuration.
func (r *Runtime) Config() Config { return r.cfg }

// MetricsRegistry returns the telemetry.Registry bound to this Runtime.
func (r *Runtime) MetricsRegistry() *telemetry.Registry { return r.metricsReg }

// StandardMetrics returns the canonical telemetry.StandardMetrics bound to this Runtime.
func (r *Runtime) StandardMetrics() *telemetry.StandardMetrics { return r.stdMetrics }

// SDKMetrics returns the SDK extension metrics (RunTyped / CompleteOnce).
func (r *Runtime) SDKMetrics() *SDKMetrics { return r.sdkMetrics }

// Redactor returns the Runtime's credential Redactor.
func (r *Runtime) Redactor() *redactor.Redactor { return r.redactor }

// BlobStore returns the Runtime's optional BlobStore.
func (r *Runtime) BlobStore() *blob.BlobStore { return r.blobStore }

// Coordinator returns the Runtime's spi.RunCoordinator.
func (r *Runtime) Coordinator() spi.RunCoordinator { return r.coordinator }

// ActiveRunCount returns the number of currently live active runs across all owners.
func (r *Runtime) ActiveRunCount() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.activeRuns)
}

func (r *Runtime) nextID(prefix string) string {
	return fmt.Sprintf("%s-%d-%d", prefix, r.clock().UnixNano(), r.idSeq.Add(1))
}

func (r *Runtime) resolveOwner(ctx context.Context) (string, *spi.Principal, error) {
	if r.principalAuth != nil {
		p, err := r.principalAuth(ctx)
		if err != nil {
			return "", nil, err
		}
		if p.OwnerID() == "" {
			return "", nil, fmt.Errorf("%w: principal owner_id is empty", ErrInvalidArgument)
		}
		cp := p.Clone()
		return cp.OwnerID(), &cp, nil
	}
	if p, ok := spi.PrincipalFromContext(ctx); ok && p.OwnerID() != "" {
		cp := p.Clone()
		return cp.OwnerID(), &cp, nil
	}
	return DefaultOwnerID, nil, nil
}

func (r *Runtime) ctxWithOwner(ctx context.Context, ownerID string, p *spi.Principal) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if p != nil {
		return spi.ContextWithPrincipal(ctx, *p)
	}
	if _, ok := spi.PrincipalFromContext(ctx); ok {
		return ctx
	}
	if ownerID != "" && ownerID != DefaultOwnerID {
		return contextWithOwnerID(ctx, ownerID)
	}
	return ctx
}

// CreateSession creates and persists a new Session handle bound to the caller's OwnerID.
func (r *Runtime) CreateSession(ctx context.Context, spec SessionSpec) (*Session, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ownerID, principal, err := r.resolveOwner(ctx)
	if err != nil {
		return nil, err
	}
	if principal != nil && principal.IsReadOnly() {
		return nil, ErrReadOnlyContext
	}

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil, ErrRuntimeClosed
	}

	sid := strings.TrimSpace(spec.ID)
	if sid == "" {
		sid = r.nextID("sess")
	}
	key := spi.RunKey{OwnerID: ownerID, SessionID: sid}
	if _, exists := r.sessions[key]; exists {
		r.mu.Unlock()
		return nil, fmt.Errorf("%w: session %q already exists", spi.ErrConflict, sid)
	}

	now := r.clock().UTC()
	vis := spec.Visibility
	if vis == "" {
		vis = SessionVisibilityPrivate
	}
	if !vis.Valid() {
		r.mu.Unlock()
		return nil, fmt.Errorf("%w: invalid visibility %q", ErrInvalidArgument, vis)
	}
	wsDir := strings.TrimSpace(spec.WorkspaceDir)
	if wsDir == "" {
		wsDir = r.cfg.WorkspaceDir
	}
	model := strings.TrimSpace(spec.Model)
	if model == "" {
		model = r.cfg.Model
	}
	meta := SessionMeta{
		ID:           sid,
		OwnerID:      ownerID,
		Title:        strings.TrimSpace(spec.Title),
		WorkspaceDir: wsDir,
		Model:        model,
		ContentRev:   1,
		IsPublic:     vis == SessionVisibilityPublic,
		Tags:         nonNilStrings(spec.Tags),
		Intent:       strings.TrimSpace(spec.Intent),
		Visibility:   vis,
		Metadata:     maps.Clone(spec.Metadata),
		CreatedAt:    now,
		UpdatedAt:    now,
		LastActiveAt: now,
	}
	meta.normalize()

	sess := newSession(r, key, meta, sessionOpenOptions{})
	storeCtx := r.ctxWithOwner(ctx, ownerID, principal)
	if err := r.store.SaveSessionMeta(storeCtx, meta); err != nil {
		r.mu.Unlock()
		_ = sess.broker.Close()
		return nil, err
	}

	r.sessions[key] = sess
	r.mu.Unlock()
	return sess, nil
}

// OpenSession opens an existing live or persisted Session (restoring full DAG and run state
// for restart parity), or creates a new session when sessionID is empty or WithCreateIfMissing(true) is passed.
func (r *Runtime) OpenSession(ctx context.Context, sessionID string, opts ...SessionOption) (*Session, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ownerID, principal, err := r.resolveOwner(ctx)
	if err != nil {
		return nil, err
	}

	var o sessionOpenOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}

	sid := strings.TrimSpace(sessionID)
	if sid == "" {
		sid = strings.TrimSpace(o.spec.ID)
	}
	if sid == "" {
		spec := o.spec
		sess, err := r.CreateSession(ctx, spec)
		if err != nil {
			return nil, err
		}
		if err := applySessionOpenOverrides(sess, o); err != nil {
			return nil, err
		}
		return sess, nil
	}

	key := spi.RunKey{OwnerID: ownerID, SessionID: sid}

	r.mu.RLock()
	if r.closed {
		r.mu.RUnlock()
		return nil, ErrRuntimeClosed
	}
	if existing, ok := r.sessions[key]; ok && !existing.IsClosed() {
		r.mu.RUnlock()
		if err := applySessionOpenOverrides(existing, o); err != nil {
			return nil, err
		}
		return existing, nil
	}
	r.mu.RUnlock()

	storeCtx := r.ctxWithOwner(ctx, ownerID, principal)
	meta, err := r.store.LoadSessionMeta(storeCtx, sid)
	if err != nil {
		if errors.Is(err, ErrSessionNotFound) || errors.Is(err, spi.ErrNotFound) {
			if o.createIfMissing {
				spec := o.spec
				spec.ID = sid
				sess, cerr := r.CreateSession(ctx, spec)
				if cerr != nil {
					return nil, cerr
				}
				if err := applySessionOpenOverrides(sess, o); err != nil {
					return nil, err
				}
				return sess, nil
			}
			return nil, ErrSessionNotFound
		}
		return nil, err
	}
	// Anti-enumeration owner isolation check.
	if meta.OwnerID != "" && meta.OwnerID != ownerID {
		return nil, ErrSessionNotFound
	}

	nodes, _ := r.store.ListDAGNodes(storeCtx, sid)
	runs, _ := r.store.ListSessionRuns(storeCtx, sid)

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil, ErrRuntimeClosed
	}
	if existing, ok := r.sessions[key]; ok && !existing.IsClosed() {
		r.mu.Unlock()
		return existing, nil
	}
	sess := newSession(r, key, meta, o)
	sess.hydrateFromStore(nodes, runs)
	r.sessions[key] = sess
	r.mu.Unlock()
	return sess, nil
}

func applySessionOpenOverrides(sess *Session, o sessionOpenOptions) error {
	if o.steerSource != nil {
		sess.mu.Lock()
		sess.steerSource = o.steerSource
		sess.mu.Unlock()
	}
	if o.leaseChecker != nil {
		sess.mu.Lock()
		sess.leaseChecker = o.leaseChecker
		sess.mu.Unlock()
	}
	if o.toolAuth != nil {
		sess.mu.Lock()
		sess.toolAuth = o.toolAuth
		sess.mu.Unlock()
	}
	if len(o.extraTools) > 0 {
		return sess.AddTools(o.extraTools...)
	}
	return nil
}

// ListSessions lists sessions owned by the caller matching filter.
func (r *Runtime) ListSessions(ctx context.Context, filter SessionFilter) ([]SessionMeta, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.mu.RLock()
	if r.closed {
		r.mu.RUnlock()
		return nil, ErrRuntimeClosed
	}
	r.mu.RUnlock()

	ownerID, principal, err := r.resolveOwner(ctx)
	if err != nil {
		return nil, err
	}
	storeCtx := r.ctxWithOwner(ctx, ownerID, principal)
	metas, err := r.store.ListSessionMetas(storeCtx, ownerID, filter)
	if err != nil {
		return nil, err
	}
	if metas == nil {
		return make([]SessionMeta, 0), nil
	}
	return metas, nil
}

// AllSessionMetas returns persisted SessionMeta records across all owners for server-side
// visibility index hydration after restarts (requires either no principal or RoleGlobalAdmin).
func (r *Runtime) AllSessionMetas(ctx context.Context) ([]SessionMeta, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if p, ok := spi.PrincipalFromContext(ctx); ok && !p.HasRole(spi.RoleGlobalAdmin) {
		return nil, ErrReadOnlyContext
	}
	r.mu.RLock()
	if r.closed {
		r.mu.RUnlock()
		return nil, ErrRuntimeClosed
	}
	r.mu.RUnlock()
	metas, err := r.store.ListSessionMetas(ctx, "", SessionFilter{})
	if err != nil {
		return nil, err
	}
	if metas == nil {
		return make([]SessionMeta, 0), nil
	}
	return metas, nil
}

// DeleteSession cancels any active run for the caller's session, closes the handle,
// and soft-deletes the session from persistence. Foreign owners receive ErrSessionNotFound.
func (r *Runtime) DeleteSession(ctx context.Context, sessionID string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	ownerID, principal, err := r.resolveOwner(ctx)
	if err != nil {
		return err
	}
	if principal != nil && principal.IsReadOnly() {
		return ErrReadOnlyContext
	}
	key := spi.RunKey{OwnerID: ownerID, SessionID: sessionID}

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return ErrRuntimeClosed
	}
	sess := r.sessions[key]
	activeRun := r.activeRuns[key]
	delete(r.sessions, key)
	r.mu.Unlock()

	if activeRun != nil {
		activeRun.Cancel()
		_, _ = activeRun.Wait(ctx)
	}
	if sess != nil {
		_ = sess.Close()
	}

	storeCtx := r.ctxWithOwner(ctx, ownerID, principal)
	err = r.store.DeleteSessionMeta(storeCtx, ownerID, sessionID)
	if errors.Is(err, spi.ErrNotFound) {
		return ErrSessionNotFound
	}
	return err
}

// GetRunSnapshot returns an isomorphic RunSnapshot for either an active live run
// or a persisted historical run (including after Runtime restart). Foreign owners receive ErrRunNotFound.
func (r *Runtime) GetRunSnapshot(ctx context.Context, runID string) (RunSnapshot, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return RunSnapshot{}, err
	}
	ownerID, principal, err := r.resolveOwner(ctx)
	if err != nil {
		return RunSnapshot{}, err
	}

	r.mu.RLock()
	if r.closed {
		r.mu.RUnlock()
		return RunSnapshot{}, ErrRuntimeClosed
	}
	live := r.runsByID[runID]
	r.mu.RUnlock()

	if live != nil {
		snap := live.Snapshot()
		if snap.OwnerID != "" && snap.OwnerID != ownerID {
			return RunSnapshot{}, ErrRunNotFound
		}
		return snap, nil
	}

	storeCtx := r.ctxWithOwner(ctx, ownerID, principal)
	snap, err := r.store.LoadRunSnapshot(storeCtx, runID)
	if err != nil {
		if errors.Is(err, spi.ErrNotFound) {
			return RunSnapshot{}, ErrRunNotFound
		}
		return RunSnapshot{}, err
	}
	if snap.OwnerID != "" && snap.OwnerID != ownerID {
		return RunSnapshot{}, ErrRunNotFound
	}
	snap.Normalize()
	return snap, nil
}

// StartSubprocessGatewayProxy starts an ephemeral 127.0.0.1:0 loopback gateway proxy
// tracked by Runtime so it is automatically torn down on Runtime.Shutdown.
func (r *Runtime) StartSubprocessGatewayProxy(cfg SubprocessGatewayProxyConfig) (*SubprocessGatewayProxy, error) {
	if cfg.AuthProvider == nil {
		cfg.AuthProvider = r.toolAuthProvider
	}
	proxy, err := StartSubprocessGatewayProxy(cfg)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		_ = proxy.Close()
		return nil, ErrRuntimeClosed
	}
	r.proxies[proxy] = struct{}{}
	r.mu.Unlock()
	return proxy, nil
}

// Close is an alias for Shutdown.
func (r *Runtime) Close(ctx context.Context) error {
	return r.Shutdown(ctx)
}

// Shutdown gracefully cancels all active runs, waits up to ctx deadline for drain,
// closes all sessions, loopback proxies, MCP managers, workspaces, and releases leases.
func (r *Runtime) Shutdown(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	runs := make([]*RunHandle, 0, len(r.activeRuns))
	for _, rh := range r.activeRuns {
		runs = append(runs, rh)
	}
	sessions := make([]*Session, 0, len(r.sessions))
	for _, s := range r.sessions {
		sessions = append(sessions, s)
	}
	proxies := make([]*SubprocessGatewayProxy, 0, len(r.proxies))
	for p := range r.proxies {
		proxies = append(proxies, p)
	}
	r.proxies = make(map[*SubprocessGatewayProxy]struct{})
	r.mu.Unlock()

	// 1. Signal shutdown context and cancel all active runs.
	r.shutdownCancel()
	for _, rh := range runs {
		rh.Cancel()
	}

	// 2. Wait for all run goroutines to drain within ctx deadline.
	doneCh := make(chan struct{})
	go func() {
		r.runWG.Wait()
		close(doneCh)
	}()

	var drainErr error
	select {
	case <-doneCh:
	case <-ctx.Done():
		drainErr = ctx.Err()
	}

	// 3. Close all proxies, sessions, MCP clients, workspace, and audit sink.
	var firstErr error
	if drainErr != nil {
		firstErr = drainErr
	}
	for _, p := range proxies {
		if err := p.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	for _, s := range sessions {
		if err := s.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if r.mcpManager != nil {
		if err := r.mcpManager.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if r.workspace != nil {
		if err := r.workspace.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// CompleteOnce executes a lightweight single-shot LLM completion directly through the
// Runtime's Provider without creating a Session, DAG, or ToolRegistry (FUN-141 §2.2.2).
func (r *Runtime) CompleteOnce(ctx context.Context, req CompleteRequest) (CompleteResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return CompleteResponse{}, err
	}
	r.mu.RLock()
	closed := r.closed
	r.mu.RUnlock()
	if closed {
		return CompleteResponse{}, ErrRuntimeClosed
	}
	if r.provider == nil {
		return CompleteResponse{}, ErrProviderRequired
	}

	start := r.clock()
	spanCtx, span := r.tracer.Start(ctx, "gag.complete_once",
		telemetry.BoolAttr("gag.stream", false),
	)
	defer span.End()

	llmReq := r.buildCompleteLLMRequest(req)
	ch, err := r.provider.Stream(spanCtx, llmReq)
	if err != nil {
		span.RecordError(err)
		return CompleteResponse{}, err
	}
	collected, err := llm.CollectStream(spanCtx, ch)
	if err != nil {
		span.RecordError(err)
		return CompleteResponse{}, err
	}

	dur := r.clock().Sub(start)
	if r.sdkMetrics != nil && r.sdkMetrics.CompleteOnceDuration != nil {
		r.sdkMetrics.CompleteOnceDuration.Observe(dur.Seconds(), "false")
	}

	return CompleteResponse{
		Text:              collected.Text,
		Thinking:          collected.Thinking,
		Model:             llmReq.Model,
		StopReason:        collected.StopReason,
		Usage:             collected.Usage,
		DurationMS:        dur.Milliseconds(),
		GatewayRequestID:  collected.GatewayRequestID,
		UpstreamRequestID: collected.UpstreamRequestID,
	}, nil
}

// CompleteStreamOnce executes a lightweight single-shot streaming completion directly through
// the Runtime's Provider without creating a Session, DAG, or ToolRegistry (FUN-141 §2.2.2).
func (r *Runtime) CompleteStreamOnce(ctx context.Context, req CompleteRequest) (<-chan CompleteChunk, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.mu.RLock()
	closed := r.closed
	r.mu.RUnlock()
	if closed {
		return nil, ErrRuntimeClosed
	}
	if r.provider == nil {
		return nil, ErrProviderRequired
	}

	start := r.clock()
	spanCtx, span := r.tracer.Start(ctx, "gag.complete_stream_once",
		telemetry.BoolAttr("gag.stream", true),
	)

	llmReq := r.buildCompleteLLMRequest(req)
	inCh, err := r.provider.Stream(spanCtx, llmReq)
	if err != nil {
		span.RecordError(err)
		span.End()
		return nil, err
	}

	out := make(chan CompleteChunk, 32)
	r.runWG.Add(1)
	go func() {
		defer r.runWG.Done()
		defer close(out)
		defer span.End()
		defer func() {
			if r.sdkMetrics != nil && r.sdkMetrics.CompleteOnceDuration != nil {
				r.sdkMetrics.CompleteOnceDuration.Observe(r.clock().Sub(start).Seconds(), "true")
			}
		}()

		for {
			select {
			case <-spanCtx.Done():
				select {
				case out <- CompleteChunk{Err: spanCtx.Err(), Done: true}:
				default:
				}
				return
			case ev, ok := <-inCh:
				if !ok {
					return
				}
				var chunk CompleteChunk
				send := false
				switch ev.Kind {
				case llm.EventContentDelta:
					chunk = CompleteChunk{Delta: ev.Delta}
					send = true
				case llm.EventThinkDelta:
					chunk = CompleteChunk{ThinkDelta: ev.Delta}
					send = true
				case llm.EventUsage:
					if ev.Usage != nil {
						u := *ev.Usage
						chunk = CompleteChunk{Usage: &u}
						send = true
					}
				case llm.EventDone:
					chunk = CompleteChunk{Done: true, StopReason: ev.StopReason}
					send = true
				case llm.EventError:
					span.RecordError(ev.Err)
					chunk = CompleteChunk{Done: true, Err: ev.Err}
					send = true
				}
				if send {
					select {
					case out <- chunk:
					case <-spanCtx.Done():
						return
					}
				}
			}
		}
	}()
	return out, nil
}

// CompleteOnce is the package-level convenience helper invoking rt.CompleteOnce.
func CompleteOnce(ctx context.Context, rt *Runtime, req CompleteRequest) (CompleteResponse, error) {
	if rt == nil {
		return CompleteResponse{}, fmt.Errorf("%w: runtime is nil", ErrInvalidArgument)
	}
	return rt.CompleteOnce(ctx, req)
}

// CompleteStreamOnce is the package-level convenience helper invoking rt.CompleteStreamOnce.
func CompleteStreamOnce(ctx context.Context, rt *Runtime, req CompleteRequest) (<-chan CompleteChunk, error) {
	if rt == nil {
		return nil, fmt.Errorf("%w: runtime is nil", ErrInvalidArgument)
	}
	return rt.CompleteStreamOnce(ctx, req)
}

func (r *Runtime) buildCompleteLLMRequest(req CompleteRequest) llm.Request {
	model := strings.TrimSpace(req.Model)
	if model == "" {
		model = r.cfg.Model
	}
	var sysBlocks []llm.SystemBlock
	if strings.TrimSpace(req.SystemPrompt) != "" {
		sysBlocks = []llm.SystemBlock{{Text: req.SystemPrompt}}
	}
	msgs := make([]llm.Message, 0, len(req.Messages)+1)
	msgs = append(msgs, req.Messages...)
	if strings.TrimSpace(req.Prompt) != "" {
		msgs = append(msgs, llm.Message{
			Role:    "user",
			Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: req.Prompt}},
		})
	}
	effort := req.Effort
	if effort == "" {
		effort = spi.EffortNone
	}
	caps := r.cfg.ModelCapabilities
	return llm.Request{
		Model:           model,
		SystemBlocks:    sysBlocks,
		Messages:        msgs,
		Effort:          effort,
		MaxOutputTokens: req.MaxOutputTokens,
		Temperature:     req.Temperature,
		ExtraHeaders:    maps.Clone(req.ExtraHeaders),
		Capabilities:    &caps,
		StartedAt:       r.clock(),
	}
}

type providerSummarizer struct {
	provider llm.Provider
	caps     llm.ModelCapabilities
}

// NewProviderSummarizer adapts an llm.Provider into a compaction.Summarizer that
// preserves Fork-Prefix KV-cache reuse (system prompt + history + prompt_cache_key)
// and disables reasoning effort during fast summary generation.
func NewProviderSummarizer(provider llm.Provider, caps llm.ModelCapabilities) compaction.Summarizer {
	return &providerSummarizer{provider: provider, caps: caps}
}

func (s *providerSummarizer) Summarize(ctx context.Context, req compaction.SummaryRequest) (compaction.SummaryResponse, error) {
	if s == nil || s.provider == nil {
		return compaction.SummaryResponse{}, errors.New("gag: nil summarizer provider")
	}
	msgs := make([]llm.Message, 0, len(req.History)+1)
	for _, m := range req.History {
		parts := make([]llm.ContentPart, 0, len(m.Parts))
		for _, p := range m.Parts {
			switch p.Type {
			case "tool_use":
				parts = append(parts, llm.ContentPart{Kind: llm.PartKindToolUse, ToolCallID: p.ToolUseID, ToolName: p.ToolName, ToolInput: json.RawMessage(p.ToolInput)})
			case "tool_result":
				parts = append(parts, llm.ContentPart{Kind: llm.PartKindToolResult, ToolCallID: p.ToolUseID, ToolName: p.ToolName, ToolResultContent: p.Text, IsError: p.IsError})
			default:
				if p.Text != "" {
					parts = append(parts, llm.ContentPart{Kind: llm.PartKindText, Text: p.Text})
				}
			}
		}
		if len(parts) > 0 {
			msgs = append(msgs, llm.Message{Role: m.Role, Content: parts})
		}
	}
	prompt := strings.TrimSpace(req.Instruction)
	if strings.TrimSpace(req.Focus) != "" {
		prompt = prompt + "\nFocus: " + strings.TrimSpace(req.Focus)
	}
	msgs = append(msgs, llm.Message{
		Role:    "user",
		Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: prompt}},
	})
	var sysBlocks []llm.SystemBlock
	if strings.TrimSpace(req.SystemPrompt) != "" {
		sysBlocks = []llm.SystemBlock{{Text: req.SystemPrompt}}
	}
	maxTok := int(req.MaxTokens)
	if maxTok <= 0 {
		maxTok = 16384
	}
	capsCopy := s.caps
	evCh, err := s.provider.Stream(ctx, llm.Request{
		Model:           req.Model,
		SystemBlocks:    sysBlocks,
		Messages:        msgs,
		Effort:          spi.EffortNone,
		MaxOutputTokens: maxTok,
		PromptCacheKey:  req.PromptCacheKey,
		Capabilities:    &capsCopy,
	})
	if err != nil {
		return compaction.SummaryResponse{}, err
	}
	var out strings.Builder
	var usage compaction.CanonicalUsage
	for ev := range evCh {
		switch ev.Kind {
		case llm.EventContentDelta:
			out.WriteString(ev.Delta)
		case llm.EventUsage:
			if ev.Usage != nil {
				usage = compaction.CanonicalUsage{
					InputTokens:         ev.Usage.InputTokens,
					OutputTokens:        ev.Usage.OutputTokens,
					CacheReadTokens:     ev.Usage.CacheReadTokens,
					CacheCreationTokens: ev.Usage.CacheWriteTokens,
					CacheKnown:          ev.Usage.CacheKnown,
				}
			}
		case llm.EventError:
			if ev.Err != nil {
				return compaction.SummaryResponse{}, ev.Err
			}
		}
	}
	var cacheRatio float64
	if totalIn := usage.InputTokens + usage.CacheReadTokens; totalIn > 0 {
		cacheRatio = float64(usage.CacheReadTokens) / float64(totalIn)
	}
	return compaction.SummaryResponse{
		Summary:        strings.TrimSpace(out.String()),
		Usage:          usage,
		CacheReadRatio: cacheRatio,
	}, nil
}

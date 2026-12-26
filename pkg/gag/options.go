package gag

import (
	"context"
	"net/http"
	"time"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/blob"
	"github.com/peter061112/gag/pkg/capability"
	"github.com/peter061112/gag/pkg/compaction"
	"github.com/peter061112/gag/pkg/events"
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

// LeaseChecker verifies that the current process still holds an active distributed
// lease before every LLM call and mutating tool execution (FUN-117 §6).
type LeaseChecker interface {
	CheckLease(ctx context.Context, key spi.RunKey, runID string) error
}

// LeaseCheckerFunc adapts a plain function into a LeaseChecker.
type LeaseCheckerFunc func(ctx context.Context, key spi.RunKey, runID string) error

// CheckLease invokes f.
func (f LeaseCheckerFunc) CheckLease(ctx context.Context, key spi.RunKey, runID string) error {
	return f(ctx, key, runID)
}

// CustomEventEmitter receives validated custom.<ns>.<name> business extension events
// emitted from tools, plugins, or host services (FUN-117 §6).
type CustomEventEmitter interface {
	EmitCustomEvent(ctx context.Context, sessionID, runID string, eventType events.EventType, payload any) error
}

// CustomEventEmitterFunc adapts a plain function into a CustomEventEmitter.
type CustomEventEmitterFunc func(ctx context.Context, sessionID, runID string, eventType events.EventType, payload any) error

// EmitCustomEvent invokes f.
func (f CustomEventEmitterFunc) EmitCustomEvent(ctx context.Context, sessionID, runID string, eventType events.EventType, payload any) error {
	return f(ctx, sessionID, runID, eventType, payload)
}

// ToolAuthProvider dynamically supplies legitimate upstream authentication headers
// for SubprocessGatewayProxy AFTER stripping forged client headers (FUN-117 §6).
type ToolAuthProvider interface {
	AuthHeaders(ctx context.Context, req *http.Request) (http.Header, error)
}

// ToolAuthProviderFunc adapts a plain function into a ToolAuthProvider.
type ToolAuthProviderFunc func(ctx context.Context, req *http.Request) (http.Header, error)

// AuthHeaders invokes f.
func (f ToolAuthProviderFunc) AuthHeaders(ctx context.Context, req *http.Request) (http.Header, error) {
	return f(ctx, req)
}

// PrincipalAuthFunc optionally resolves or validates a caller Principal from ctx.
type PrincipalAuthFunc func(ctx context.Context) (spi.Principal, error)

// FakeTurnContext exposes controlled run hooks to deterministic test engines (e.g. sdk/gagtest ModeFake).
type FakeTurnContext struct {
	SessionID          string
	RunID              string
	OwnerID            string
	Model              string
	Title              string
	WorkspaceDir       string
	Prompt             string
	Emit               func(typ events.EventType, payload any) error
	WaitApproval       func(ctx context.Context, req events.ApprovalRequestPayload) (ApprovalDecision, error)
	WaitAskUser        func(ctx context.Context, req events.AskUserRequestPayload) (AskUserAnswers, error)
	UpdateSubagent     func(view SubagentView)
	UpdateTasks        func(tasks []events.TaskItem)
	AddArtifact        func(art events.ArtifactUpsertPayload)
	RecordCompaction   func(tokensBefore, tokensAfter int64, stage, summaryHash string)
	RecordUsage        func(u events.UsageUpdatePayload)
	SetFinalText       func(text string)
}

// FakeTurnHandler is an optional deterministic execution handler used by zero-network test kits.
type FakeTurnHandler func(ctx context.Context, tc FakeTurnContext) (react.StopReason, error)

type runtimeOptions struct {
	cfg                Config
	provider           llm.Provider
	spiStore           spi.Store
	runtimeStore       RuntimeStore
	coordinator        spi.RunCoordinator
	tools              []tools.Tool
	toolRegistry       *tools.Registry
	policyEngine       *policy.Engine
	metricsRegistry    *telemetry.Registry
	standardMetrics    *telemetry.StandardMetrics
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
}

// Option customizes a Runtime during NewRuntime / Start.
type Option func(*runtimeOptions)

// WithConfig sets baseline runtime configuration.
func WithConfig(cfg Config) Option {
	return func(o *runtimeOptions) { o.cfg = cfg }
}

// WithProvider injects the upstream LLM Provider.
func WithProvider(p llm.Provider) Option {
	return func(o *runtimeOptions) { o.provider = p }
}

// WithProtocol explicitly selects the upstream wire protocol (OpenAI Chat, OpenAI Responses, Anthropic).
func WithProtocol(proto llm.Protocol) Option {
	return func(o *runtimeOptions) { o.cfg.Protocol = proto }
}

// WithModel sets the default model identifier.
func WithModel(model string) Option {
	return func(o *runtimeOptions) { o.cfg.Model = model }
}

// WithStore injects a Layer 0 spi.Store adapted as RuntimeStore.
func WithStore(s spi.Store) Option {
	return func(o *runtimeOptions) { o.spiStore = s }
}

// WithRuntimeStore injects a custom RuntimeStore directly (FUN-117 §4).
func WithRuntimeStore(s RuntimeStore) Option {
	return func(o *runtimeOptions) { o.runtimeStore = s }
}

// WithCoordinator injects a distributed spi.RunCoordinator for run leases.
func WithCoordinator(c spi.RunCoordinator) Option {
	return func(o *runtimeOptions) { o.coordinator = c }
}

// WithTools registers initial SDK tools on sessions created by the Runtime.
func WithTools(ts ...tools.Tool) Option {
	return func(o *runtimeOptions) { o.tools = append(o.tools, ts...) }
}

// WithToolRegistry injects a prebuilt dynamic tools.Registry.
func WithToolRegistry(reg *tools.Registry) Option {
	return func(o *runtimeOptions) { o.toolRegistry = reg }
}

// WithPolicy injects a Layer 1 permission policy.Engine.
func WithPolicy(pe *policy.Engine) Option {
	return func(o *runtimeOptions) { o.policyEngine = pe }
}

// WithTelemetry injects a Prometheus telemetry.Registry and optional StandardMetrics.
func WithTelemetry(reg *telemetry.Registry, std *telemetry.StandardMetrics) Option {
	return func(o *runtimeOptions) {
		o.metricsRegistry = reg
		o.standardMetrics = std
	}
}

// WithMetricsRegistry injects a host Prometheus/OpenMetrics telemetry.Registry (FUN-117 §6).
func WithMetricsRegistry(reg *telemetry.Registry) Option {
	return func(o *runtimeOptions) { o.metricsRegistry = reg }
}

// WithTracer injects a W3C distributed telemetry.Tracer (FUN-117 §6).
func WithTracer(tr telemetry.Tracer) Option {
	return func(o *runtimeOptions) { o.tracer = tr }
}

// WithAuditSink injects an immutable audit.Sink.
func WithAuditSink(sink audit.Sink) Option {
	return func(o *runtimeOptions) { o.auditSink = sink }
}

// WithFinishGuard registers a named OnBeforeFinish guard executed before clean run completion.
func WithFinishGuard(name string, fn react.FinishGuardFunc) Option {
	return func(o *runtimeOptions) {
		if fn != nil {
			o.finishGuards = append(o.finishGuards, react.NamedFinishGuard{Name: name, Fn: fn})
		}
	}
}

// WithWorkspace attaches a workspace.Workspace to the Runtime.
func WithWorkspace(ws *workspace.Workspace) Option {
	return func(o *runtimeOptions) { o.workspace = ws }
}

// WithSubagentDispatcher injects an spi.SubagentDispatcher for lightweight/isolated/remote subagents.
func WithSubagentDispatcher(d spi.SubagentDispatcher) Option {
	return func(o *runtimeOptions) { o.subagentDispatcher = d }
}

// WithRedactor injects a custom credential Redactor (FUN-117 §6).
func WithRedactor(r *redactor.Redactor) Option {
	return func(o *runtimeOptions) { o.redactor = r }
}

// WithPrincipalAuth installs an optional caller Principal resolver/validator hook.
func WithPrincipalAuth(fn PrincipalAuthFunc) Option {
	return func(o *runtimeOptions) { o.principalAuth = fn }
}

// WithSteerSource injects an external SteerSource for live mid-run steering (FUN-117 §6).
func WithSteerSource(src react.SteerSource) Option {
	return func(o *runtimeOptions) { o.steerSource = src }
}

// WithLeaseChecker injects a distributed lease verifier invoked before model calls & mutating tools (FUN-117 §6).
func WithLeaseChecker(checker LeaseChecker) Option {
	return func(o *runtimeOptions) { o.leaseChecker = checker }
}

// WithCustomEventEmitter injects a host sink notified of custom.<ns>.<name> extension events (FUN-117 §6).
func WithCustomEventEmitter(emitter CustomEventEmitter) Option {
	return func(o *runtimeOptions) { o.customEventEmitter = emitter }
}

// WithToolAuthProvider injects dynamic internal header signing for SubprocessGatewayProxy (FUN-117 §6).
func WithToolAuthProvider(provider ToolAuthProvider) Option {
	return func(o *runtimeOptions) { o.toolAuthProvider = provider }
}

// WithCompactor injects a context Compactor engine.
func WithCompactor(c *compaction.Compactor) Option {
	return func(o *runtimeOptions) { o.compactor = c }
}

// WithCapabilityRegistry injects an L0/L1 capability.Registry.
func WithCapabilityRegistry(reg *capability.Registry) Option {
	return func(o *runtimeOptions) { o.capabilityRegistry = reg }
}

// WithMCPManager attaches an MCP ClientManager whose lifecycle is drained on Runtime.Shutdown.
func WithMCPManager(mgr *mcp.ClientManager) Option {
	return func(o *runtimeOptions) { o.mcpManager = mgr }
}

// WithBlobStore attaches a BlobStore for session attachments and artifact downloads.
func WithBlobStore(bs *blob.BlobStore) Option {
	return func(o *runtimeOptions) { o.blobStore = bs }
}

// WithHooksEngine attaches a lifecycle hooks.Engine.
func WithHooksEngine(he *hooks.Engine) Option {
	return func(o *runtimeOptions) { o.hooksEngine = he }
}

// WithInterceptors attaches a Go SDK hooks.InterceptorChain.
func WithInterceptors(ic *hooks.InterceptorChain) Option {
	return func(o *runtimeOptions) { o.interceptors = ic }
}

// WithClock overrides the UTC wall clock for deterministic tests.
func WithClock(clock func() time.Time) Option {
	return func(o *runtimeOptions) { o.clock = clock }
}

// WithModeFake attaches a deterministic fake turn handler (used by sdk/gagtest ModeFake).
func WithModeFake(handler FakeTurnHandler) Option {
	return func(o *runtimeOptions) { o.fakeTurnHandler = handler }
}

// SessionOption customizes OpenSession behavior.
type SessionOption func(*sessionOpenOptions)

type sessionOpenOptions struct {
	createIfMissing bool
	spec            SessionSpec
	extraTools      []tools.Tool
	steerSource     react.SteerSource
	leaseChecker    LeaseChecker
	toolAuth        ToolAuthProvider
}

// WithCreateIfMissing creates the session if OpenSession cannot find an existing record.
func WithCreateIfMissing(v bool) SessionOption {
	return func(o *sessionOpenOptions) { o.createIfMissing = v }
}

// WithSessionSpec supplies initial metadata when OpenSession creates a new session.
func WithSessionSpec(spec SessionSpec) SessionOption {
	return func(o *sessionOpenOptions) { o.spec = spec }
}

// WithSessionTools adds session-scoped tools when opening a session.
func WithSessionTools(ts ...tools.Tool) SessionOption {
	return func(o *sessionOpenOptions) { o.extraTools = append(o.extraTools, ts...) }
}

// WithSessionSteerSource overrides the SteerSource for this session.
func WithSessionSteerSource(src react.SteerSource) SessionOption {
	return func(o *sessionOpenOptions) { o.steerSource = src }
}

// WithSessionLeaseChecker overrides the LeaseChecker for this session.
func WithSessionLeaseChecker(c LeaseChecker) SessionOption {
	return func(o *sessionOpenOptions) { o.leaseChecker = c }
}

// WithSessionToolAuthProvider overrides the ToolAuthProvider for this session.
func WithSessionToolAuthProvider(p ToolAuthProvider) SessionOption {
	return func(o *sessionOpenOptions) { o.toolAuth = p }
}

// ForkOption customizes Session.Fork behavior.
type ForkOption func(*forkOptions)

type forkOptions struct {
	branchLabel   string
	createSession bool
	newSessionID  string
	newTitle      string
}

// WithForkBranchLabel assigns a human-readable branch label on the forked DAG node.
func WithForkBranchLabel(label string) ForkOption {
	return func(o *forkOptions) { o.branchLabel = label }
}

// WithForkNewSession creates a derived child Session with copied ancestry up to entryID.
func WithForkNewSession(newSessionID, newTitle string) ForkOption {
	return func(o *forkOptions) {
		o.createSession = true
		o.newSessionID = newSessionID
		o.newTitle = newTitle
	}
}

// TypedOption customizes RunTyped[T] or SessionRunTyped[T].
type TypedOption func(*TypedRequest)

// WithMaxValidationRetries overrides the schema self-repair retry count (0 disables retries; hard cap 5).
func WithMaxValidationRetries(n int) TypedOption {
	return func(r *TypedRequest) {
		v := n
		r.MaxValidationRetries = &v
	}
}

// WithTypedSchemaName sets the schema identifier transmitted in OpenAI json_schema responses.
func WithTypedSchemaName(name string) TypedOption {
	return func(r *TypedRequest) { r.SchemaName = name }
}

// WithTypedProtocol overrides the wire protocol used for RunTyped[T].
func WithTypedProtocol(proto llm.Protocol) TypedOption {
	return func(r *TypedRequest) { r.Protocol = proto }
}

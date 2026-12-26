package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/resilience"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
	"github.com/peter061112/gag/pkg/tools"
)

// Orchestration request/response contracts for the 9 canonical MCP server orchestration tools
// (aligned with FUN-112 §2.3 & FUN-121 multi-node /mcp surface).

type AgentRunRequest struct {
	SessionID string `json:"session_id,omitempty"`
	Prompt    string `json:"prompt"`
	Model     string `json:"model,omitempty"`
	Async     bool   `json:"async,omitempty"`
}

type AgentRunResponse struct {
	RunID        string `json:"run_id"`
	SessionID    string `json:"session_id,omitempty"`
	Status       string `json:"status"`
	Output       string `json:"output,omitempty"`
	InputTokens  int64  `json:"input_tokens,omitempty"`
	OutputTokens int64  `json:"output_tokens,omitempty"`
	TaskID       string `json:"task_id,omitempty"`
}

type SessionStartRequest struct {
	Title        string `json:"title,omitempty"`
	WorkspaceDir string `json:"workspace_dir,omitempty"`
	IsPublic     bool   `json:"is_public,omitempty"`
}

type SessionStartResponse struct {
	SessionID string `json:"session_id"`
	Status    string `json:"status"`
	OwnerID   string `json:"owner_id,omitempty"`
}

type SessionPromptRequest struct {
	SessionID string `json:"session_id"`
	Prompt    string `json:"prompt"`
	Steer     bool   `json:"steer,omitempty"`
}

type SessionPromptResponse struct {
	SessionID string `json:"session_id"`
	RunID     string `json:"run_id,omitempty"`
	Status    string `json:"status"`
	Output    string `json:"output,omitempty"`
}

type SessionStatusRequest struct {
	SessionID string `json:"session_id"`
}

type SessionStatusResponse struct {
	SessionID       string   `json:"session_id"`
	Status          string   `json:"status"`
	OwnerID         string   `json:"owner_id,omitempty"`
	ActiveSubagents []string `json:"active_subagents,omitempty"`
	ContextPressure float64  `json:"context_pressure,omitempty"`
	TurnCount       int      `json:"turn_count,omitempty"`
	IsPublic        bool     `json:"is_public,omitempty"`
}

type SessionCancelRequest struct {
	SessionID string `json:"session_id"`
	Reason    string `json:"reason,omitempty"`
}

type SessionCancelResponse struct {
	SessionID string `json:"session_id"`
	Cancelled bool   `json:"cancelled"`
	Status    string `json:"status"`
}

type SubagentSpawnRequest struct {
	SessionID string `json:"session_id,omitempty"`
	Name      string `json:"name,omitempty"`
	Role      string `json:"role,omitempty"`
	Prompt    string `json:"prompt"`
	Isolation string `json:"isolation,omitempty"` // lightweight|isolated|remote
	Async     bool   `json:"async,omitempty"`
}

type SubagentSpawnResponse struct {
	SubagentID string `json:"subagent_id"`
	SessionID  string `json:"session_id,omitempty"`
	Isolation  string `json:"isolation"`
	Status     string `json:"status"`
	Summary    string `json:"summary,omitempty"`
	TaskID     string `json:"task_id,omitempty"`
}

type SubagentStatusRequest struct {
	SubagentID string `json:"subagent_id"`
}

type SubagentStatusResponse struct {
	SubagentID string   `json:"subagent_id"`
	SessionID  string   `json:"session_id,omitempty"`
	Status     string   `json:"status"`
	Steps      int      `json:"steps,omitempty"`
	Logs       []string `json:"logs,omitempty"`
	Summary    string   `json:"summary,omitempty"`
	Error      string   `json:"error,omitempty"`
}

type SubagentSteerRequest struct {
	SubagentID  string `json:"subagent_id"`
	Instruction string `json:"instruction"`
}

type SubagentSteerResponse struct {
	SubagentID string `json:"subagent_id"`
	Accepted   bool   `json:"accepted"`
	Status     string `json:"status"`
}

type SubagentCancelRequest struct {
	SubagentID string `json:"subagent_id"`
	Reason     string `json:"reason,omitempty"`
}

type SubagentCancelResponse struct {
	SubagentID        string `json:"subagent_id"`
	Cancelled         bool   `json:"cancelled"`
	ResourcesReclaimed bool  `json:"resources_reclaimed"`
	Status            string `json:"status"`
}

// OrchestrationBackend supplies the runtime execution implementation for the 9 canonical
// MCP orchestration tools. Wave 3 wires this to pkg/react + pkg/subagent; Wave 2 provides
// MemOrchestrationBackend as a complete multi-tenant reference implementation.
type OrchestrationBackend interface {
	AgentRun(ctx context.Context, req AgentRunRequest) (AgentRunResponse, error)
	SessionStart(ctx context.Context, req SessionStartRequest) (SessionStartResponse, error)
	SessionPrompt(ctx context.Context, req SessionPromptRequest) (SessionPromptResponse, error)
	SessionStatus(ctx context.Context, req SessionStatusRequest) (SessionStatusResponse, error)
	SessionCancel(ctx context.Context, req SessionCancelRequest) (SessionCancelResponse, error)
	SubagentSpawn(ctx context.Context, req SubagentSpawnRequest) (SubagentSpawnResponse, error)
	SubagentStatus(ctx context.Context, req SubagentStatusRequest) (SubagentStatusResponse, error)
	SubagentSteer(ctx context.Context, req SubagentSteerRequest) (SubagentSteerResponse, error)
	SubagentCancel(ctx context.Context, req SubagentCancelRequest) (SubagentCancelResponse, error)
}

// SessionArtifact represents a read-only artifact exposed at gag://sessions/{id}/artifacts/{aid}.
type SessionArtifact struct {
	SessionID   string
	ArtifactID  string
	Name        string
	Description string
	MimeType    string
	Text        string
	Blob        []byte
	OwnerID     string
	TenantID    string
	IsPublic    bool
}

// URI returns the canonical gag://sessions/{id}/artifacts/{aid} URI.
func (a SessionArtifact) URI() string {
	return fmt.Sprintf("%s://sessions/%s/artifacts/%s", ArtifactURIScheme, a.SessionID, a.ArtifactID)
}

// ArtifactProvider supplies session artifacts for MCP Resources exposure.
type ArtifactProvider interface {
	GetArtifact(ctx context.Context, sessionID, artifactID string) (SessionArtifact, error)
	ListArtifacts(ctx context.Context) ([]SessionArtifact, error)
}

// MemArtifactProvider is a thread-safe in-memory ArtifactProvider enforcing multi-tenant isolation.
type MemArtifactProvider struct {
	mu        sync.RWMutex
	artifacts map[string]SessionArtifact
}

// NewMemArtifactProvider constructs an empty MemArtifactProvider.
func NewMemArtifactProvider() *MemArtifactProvider {
	return &MemArtifactProvider{
		artifacts: make(map[string]SessionArtifact),
	}
}

// Put registers or updates a session artifact.
func (p *MemArtifactProvider) Put(a SessionArtifact) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if a.MimeType == "" {
		a.MimeType = "text/plain"
	}
	p.artifacts[a.SessionID+"\x00"+a.ArtifactID] = a
}

// GetArtifact looks up a session artifact and enforces anti-enum 404 for cross-tenant private resources.
func (p *MemArtifactProvider) GetArtifact(ctx context.Context, sessionID, artifactID string) (SessionArtifact, error) {
	p.mu.RLock()
	a, ok := p.artifacts[sessionID+"\x00"+artifactID]
	p.mu.RUnlock()
	if !ok {
		return SessionArtifact{}, newNotFoundError("artifact")
	}
	if err := authorizeAccess(ctx, false, a.OwnerID, a.TenantID, a.IsPublic, false, ""); err != nil {
		return SessionArtifact{}, err
	}
	return a, nil
}

// ListArtifacts lists all artifacts visible to the caller Principal in ctx.
func (p *MemArtifactProvider) ListArtifacts(ctx context.Context) ([]SessionArtifact, error) {
	pr, hasP := spi.PrincipalFromContext(ctx)
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]SessionArtifact, 0, len(p.artifacts))
	for _, a := range p.artifacts {
		if hasP && !canViewResource(pr, a.OwnerID, a.TenantID, a.IsPublic) {
			continue
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].URI() < out[j].URI() })
	return out, nil
}

// MemOrchestrationBackend is a thread-safe, multi-tenant, cancellation-aware in-memory
// implementation of OrchestrationBackend suitable for standalone server mode and tests.
type MemOrchestrationBackend struct {
	mu         sync.RWMutex
	seq        atomic.Uint64
	sessions   map[string]*memSession
	subagents  map[string]*memSubagent
	enforceAuth bool

	// Optional hooks for testing cancellation, long-running work, and resource cleanup assertions.
	OnAgentRun      func(ctx context.Context, req AgentRunRequest) (AgentRunResponse, error)
	OnSubagentSpawn func(ctx context.Context, req SubagentSpawnRequest) (SubagentSpawnResponse, error)
	OnResourceCleanup func(id string)
}

type memSession struct {
	id         string
	ownerID    string
	tenantID   string
	isPublic   bool
	status     string
	turns      int
	cancelFn   context.CancelFunc
	subagents  []string
}

type memSubagent struct {
	id         string
	sessionID  string
	ownerID    string
	tenantID   string
	isPublic   bool
	isolation  string
	status     string
	steps      int
	logs       []string
	summary    string
	errMsg     string
	cancelFn   context.CancelFunc
	reclaimed  bool
}

// NewMemOrchestrationBackend constructs a MemOrchestrationBackend.
func NewMemOrchestrationBackend(enforceAuth bool) *MemOrchestrationBackend {
	return &MemOrchestrationBackend{
		sessions:    make(map[string]*memSession),
		subagents:   make(map[string]*memSubagent),
		enforceAuth: enforceAuth,
	}
}

func (b *MemOrchestrationBackend) AgentRun(ctx context.Context, req AgentRunRequest) (AgentRunResponse, error) {
	if err := authorizeAccess(ctx, b.enforceAuth, "", "", false, true, "agent:write"); err != nil {
		return AgentRunResponse{}, err
	}
	if req.SessionID != "" {
		b.mu.RLock()
		s, ok := b.sessions[req.SessionID]
		b.mu.RUnlock()
		if !ok {
			return AgentRunResponse{}, newNotFoundError("session")
		}
		if err := authorizeAccess(ctx, b.enforceAuth, s.ownerID, s.tenantID, s.isPublic, true, "agent:write"); err != nil {
			return AgentRunResponse{}, err
		}
	}
	if b.OnAgentRun != nil {
		return b.OnAgentRun(ctx, req)
	}
	if err := ctx.Err(); err != nil {
		return AgentRunResponse{}, err
	}
	runID := fmt.Sprintf("run-%d", b.seq.Add(1))
	return AgentRunResponse{
		RunID:        runID,
		SessionID:    req.SessionID,
		Status:       "completed",
		Output:       "completed: " + req.Prompt,
		InputTokens:  int64(len(req.Prompt) + 1),
		OutputTokens: 16,
	}, nil
}

func (b *MemOrchestrationBackend) SessionStart(ctx context.Context, req SessionStartRequest) (SessionStartResponse, error) {
	if err := authorizeAccess(ctx, b.enforceAuth, "", "", false, true, "session:write"); err != nil {
		return SessionStartResponse{}, err
	}
	p, _ := spi.PrincipalFromContext(ctx)
	id := fmt.Sprintf("sess-%d", b.seq.Add(1))
	b.mu.Lock()
	b.sessions[id] = &memSession{
		id:       id,
		ownerID:  p.OwnerID(),
		tenantID: p.TenantID,
		isPublic: req.IsPublic,
		status:   "idle",
	}
	b.mu.Unlock()
	return SessionStartResponse{
		SessionID: id,
		Status:    "idle",
		OwnerID:   p.OwnerID(),
	}, nil
}

func (b *MemOrchestrationBackend) SessionPrompt(ctx context.Context, req SessionPromptRequest) (SessionPromptResponse, error) {
	b.mu.RLock()
	s, ok := b.sessions[req.SessionID]
	if !ok {
		b.mu.RUnlock()
		return SessionPromptResponse{}, newNotFoundError("session")
	}
	ownerID, tenantID, isPublic := s.ownerID, s.tenantID, s.isPublic
	b.mu.RUnlock()

	if err := authorizeAccess(ctx, b.enforceAuth, ownerID, tenantID, isPublic, true, "session:write"); err != nil {
		return SessionPromptResponse{}, err
	}
	if err := ctx.Err(); err != nil {
		return SessionPromptResponse{}, err
	}

	runID := fmt.Sprintf("run-%d", b.seq.Add(1))
	b.mu.Lock()
	s.turns++
	s.status = "completed"
	b.mu.Unlock()

	action := "prompted"
	if req.Steer {
		action = "steered"
	}
	return SessionPromptResponse{
		SessionID: req.SessionID,
		RunID:     runID,
		Status:    "completed",
		Output:    action + ": " + req.Prompt,
	}, nil
}

func (b *MemOrchestrationBackend) SessionStatus(ctx context.Context, req SessionStatusRequest) (SessionStatusResponse, error) {
	b.mu.RLock()
	s, ok := b.sessions[req.SessionID]
	if !ok {
		b.mu.RUnlock()
		return SessionStatusResponse{}, newNotFoundError("session")
	}
	ownerID, tenantID, isPublic := s.ownerID, s.tenantID, s.isPublic
	resp := SessionStatusResponse{
		SessionID:       s.id,
		Status:          s.status,
		OwnerID:         s.ownerID,
		ActiveSubagents: append([]string(nil), s.subagents...),
		TurnCount:       s.turns,
		IsPublic:        s.isPublic,
	}
	b.mu.RUnlock()

	if err := authorizeAccess(ctx, b.enforceAuth, ownerID, tenantID, isPublic, false, ""); err != nil {
		return SessionStatusResponse{}, err
	}
	return resp, nil
}

func (b *MemOrchestrationBackend) SessionCancel(ctx context.Context, req SessionCancelRequest) (SessionCancelResponse, error) {
	b.mu.RLock()
	s, ok := b.sessions[req.SessionID]
	if !ok {
		b.mu.RUnlock()
		return SessionCancelResponse{}, newNotFoundError("session")
	}
	ownerID, tenantID, isPublic := s.ownerID, s.tenantID, s.isPublic
	b.mu.RUnlock()

	if err := authorizeAccess(ctx, b.enforceAuth, ownerID, tenantID, isPublic, true, "session:write"); err != nil {
		return SessionCancelResponse{}, err
	}

	b.mu.Lock()
	cancelFn := s.cancelFn
	s.status = "cancelled"
	b.mu.Unlock()
	if cancelFn != nil {
		cancelFn()
	}
	return SessionCancelResponse{
		SessionID: req.SessionID,
		Cancelled: true,
		Status:    "cancelled",
	}, nil
}

func (b *MemOrchestrationBackend) SubagentSpawn(ctx context.Context, req SubagentSpawnRequest) (SubagentSpawnResponse, error) {
	if err := authorizeAccess(ctx, b.enforceAuth, "", "", false, true, "subagent:write"); err != nil {
		return SubagentSpawnResponse{}, err
	}
	if req.SessionID != "" {
		b.mu.RLock()
		s, ok := b.sessions[req.SessionID]
		b.mu.RUnlock()
		if !ok {
			return SubagentSpawnResponse{}, newNotFoundError("session")
		}
		if err := authorizeAccess(ctx, b.enforceAuth, s.ownerID, s.tenantID, s.isPublic, true, "subagent:write"); err != nil {
			return SubagentSpawnResponse{}, err
		}
	}

	iso := strings.TrimSpace(req.Isolation)
	if iso == "" {
		iso = string(spi.IsolationLightweight)
	}
	if parsed, err := spi.ParseSubagentIsolation(iso); err == nil {
		iso = string(parsed)
	}

	p, _ := spi.PrincipalFromContext(ctx)
	id := fmt.Sprintf("sub-%d", b.seq.Add(1))

	if b.OnSubagentSpawn != nil {
		resp, err := b.OnSubagentSpawn(ctx, req)
		if resp.SubagentID == "" {
			resp.SubagentID = id
		}
		if resp.Isolation == "" {
			resp.Isolation = iso
		}
		b.mu.Lock()
		b.subagents[resp.SubagentID] = &memSubagent{
			id:        resp.SubagentID,
			sessionID: req.SessionID,
			ownerID:   p.OwnerID(),
			tenantID:  p.TenantID,
			isolation: resp.Isolation,
			status:    resp.Status,
			summary:   resp.Summary,
		}
		b.mu.Unlock()
		return resp, err
	}

	if err := ctx.Err(); err != nil {
		if b.OnResourceCleanup != nil {
			b.OnResourceCleanup(id)
		}
		return SubagentSpawnResponse{}, err
	}

	sub := &memSubagent{
		id:        id,
		sessionID: req.SessionID,
		ownerID:   p.OwnerID(),
		tenantID:  p.TenantID,
		isolation: iso,
		status:    string(spi.SubagentStatusCompleted),
		steps:     1,
		logs:      []string{"spawned " + req.Prompt},
		summary:   "subagent completed: " + req.Prompt,
	}
	b.mu.Lock()
	b.subagents[id] = sub
	if req.SessionID != "" {
		if s, ok := b.sessions[req.SessionID]; ok {
			s.subagents = append(s.subagents, id)
		}
	}
	b.mu.Unlock()

	return SubagentSpawnResponse{
		SubagentID: id,
		SessionID:  req.SessionID,
		Isolation:  iso,
		Status:     sub.status,
		Summary:    sub.summary,
	}, nil
}

func (b *MemOrchestrationBackend) SubagentStatus(ctx context.Context, req SubagentStatusRequest) (SubagentStatusResponse, error) {
	b.mu.RLock()
	sub, ok := b.subagents[req.SubagentID]
	if !ok {
		b.mu.RUnlock()
		return SubagentStatusResponse{}, newNotFoundError("subagent")
	}
	ownerID, tenantID, isPublic := sub.ownerID, sub.tenantID, sub.isPublic
	resp := SubagentStatusResponse{
		SubagentID: sub.id,
		SessionID:  sub.sessionID,
		Status:     sub.status,
		Steps:      sub.steps,
		Logs:       append([]string(nil), sub.logs...),
		Summary:    sub.summary,
		Error:      sub.errMsg,
	}
	b.mu.RUnlock()

	if err := authorizeAccess(ctx, b.enforceAuth, ownerID, tenantID, isPublic, false, ""); err != nil {
		return SubagentStatusResponse{}, err
	}
	return resp, nil
}

func (b *MemOrchestrationBackend) SubagentSteer(ctx context.Context, req SubagentSteerRequest) (SubagentSteerResponse, error) {
	b.mu.RLock()
	sub, ok := b.subagents[req.SubagentID]
	if !ok {
		b.mu.RUnlock()
		return SubagentSteerResponse{}, newNotFoundError("subagent")
	}
	ownerID, tenantID, isPublic := sub.ownerID, sub.tenantID, sub.isPublic
	b.mu.RUnlock()

	if err := authorizeAccess(ctx, b.enforceAuth, ownerID, tenantID, isPublic, true, "subagent:write"); err != nil {
		return SubagentSteerResponse{}, err
	}

	b.mu.Lock()
	sub.logs = append(sub.logs, "steer: "+req.Instruction)
	st := sub.status
	b.mu.Unlock()
	return SubagentSteerResponse{
		SubagentID: req.SubagentID,
		Accepted:   true,
		Status:     st,
	}, nil
}

func (b *MemOrchestrationBackend) SubagentCancel(ctx context.Context, req SubagentCancelRequest) (SubagentCancelResponse, error) {
	b.mu.RLock()
	sub, ok := b.subagents[req.SubagentID]
	if !ok {
		b.mu.RUnlock()
		return SubagentCancelResponse{}, newNotFoundError("subagent")
	}
	ownerID, tenantID, isPublic := sub.ownerID, sub.tenantID, sub.isPublic
	b.mu.RUnlock()

	if err := authorizeAccess(ctx, b.enforceAuth, ownerID, tenantID, isPublic, true, "subagent:write"); err != nil {
		return SubagentCancelResponse{}, err
	}

	b.mu.Lock()
	cancelFn := sub.cancelFn
	sub.status = string(spi.SubagentStatusCancelled)
	sub.reclaimed = true
	b.mu.Unlock()
	if cancelFn != nil {
		cancelFn()
	}
	if b.OnResourceCleanup != nil {
		b.OnResourceCleanup(req.SubagentID)
	}
	return SubagentCancelResponse{
		SubagentID:         req.SubagentID,
		Cancelled:          true,
		ResourcesReclaimed: true,
		Status:             string(spi.SubagentStatusCancelled),
	}, nil
}

// ServerOptions configures the gag MCP Server exposed via stdio, standalone HTTP, or /mcp mount.
type ServerOptions struct {
	Implementation      *sdkmcp.Implementation
	Instructions        string
	ListenAddr          string
	InsecureNoAuth      bool
	Authenticator       func(r *http.Request) (spi.Principal, error)
	DefaultPrincipal    *spi.Principal
	AllowedHosts        []string
	AllowedOrigins      []string
	ProtocolMode        string // "dual" (default) | "stateful" | "stateless"
	EventStore          sdkmcp.EventStore
	EventStoreMaxEvents int
	SessionTimeout      time.Duration
	Registry            *tools.Registry
	Executor            *tools.Executor
	ExposeTools         ToolFilterConfig
	ExposeOrchestration *bool // default true when Orchestrator != nil
	ExposeResources     bool
	EnableAsyncTasks    bool
	Orchestrator        OrchestrationBackend
	Artifacts           ArtifactProvider
	Metrics             *Metrics
	Tracer              telemetry.Tracer
	AuditSink           audit.Sink
	Redactor            *redactor.Redactor
	CompletionHandler   func(context.Context, *sdkmcp.CompleteRequest) (*sdkmcp.CompleteResult, error)
	SubscribeHandler    func(context.Context, *sdkmcp.SubscribeRequest) error
	UnsubscribeHandler  func(context.Context, *sdkmcp.UnsubscribeRequest) error
}

// Server wraps the official go-sdk MCP Server with gag business tool pass-through,
// the 9 canonical orchestration tools, gag:// artifact resources, 2025-11-25+ async tasks/*,
// multi-tenant 404/403 isolation, DNS-rebinding Host/Origin protection, non-loopback auth guard,
// W3C trace propagation, and low-cardinality Prometheus metrics.
type Server struct {
	cfg        ServerOptions
	sdkServer  *sdkmcp.Server
	eventStore sdkmcp.EventStore
	tasks      *TaskManager
	redactor   *redactor.Redactor
	tracer     telemetry.Tracer

	mu           sync.Mutex
	exposedTools map[string]struct{}
	httpServer   *http.Server
}

// ValidateListenAddress enforces the mandatory fail-closed rule:
// binding any non-loopback address (such as 0.0.0.0, ::, :8080, or LAN IPs) without an explicit
// Authenticator MUST fail closed with ErrAuthRequiredForNonLoopback unless insecureNoAuth is explicitly set.
func ValidateListenAddress(addr string, hasAuth bool, insecureNoAuth bool) error {
	if hasAuth || insecureNoAuth {
		return nil
	}
	if IsLoopbackListenAddr(addr) {
		return nil
	}
	return fmt.Errorf("%w: refuse to bind %q without authenticator", ErrAuthRequiredForNonLoopback, addr)
}

// IsLoopbackListenAddr reports whether addr binds strictly to a loopback interface (localhost, 127.0.0.0/8, ::1).
func IsLoopbackListenAddr(addr string) bool {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return false
	}
	host := trimmed
	if h, _, err := net.SplitHostPort(trimmed); err == nil {
		host = h
	}
	host = strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]")
	if host == "" {
		// Wildcard ":port" binds all interfaces (0.0.0.0 / ::) -> non-loopback!
		return false
	}
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return ip.Unmap().IsLoopback()
}

// NewServer constructs a fully wired MCP Server.
func NewServer(cfg ServerOptions) (*Server, error) {
	if cfg.Implementation == nil {
		cfg.Implementation = &sdkmcp.Implementation{Name: "gag-mcp-server", Version: "dev"}
	}
	if cfg.ProtocolMode == "" {
		cfg.ProtocolMode = ProtocolModeDual
	}
	red := cfg.Redactor
	if red == nil {
		red = redactor.New()
	}
	tracer := cfg.Tracer
	if tracer == nil {
		tracer = telemetry.NoopTracer()
	}
	es := cfg.EventStore
	if es == nil {
		es = NewRingEventStore(cfg.EventStoreMaxEvents, cfg.Metrics)
	}

	s := &Server{
		cfg:          cfg,
		eventStore:   es,
		tasks:        NewTaskManager(cfg.Metrics),
		redactor:     red,
		tracer:       tracer,
		exposedTools: make(map[string]struct{}),
	}

	sdkOpts := &sdkmcp.ServerOptions{
		Instructions:       cfg.Instructions,
		CompletionHandler:  cfg.CompletionHandler,
		SubscribeHandler:   cfg.SubscribeHandler,
		UnsubscribeHandler: cfg.UnsubscribeHandler,
	}
	switch cfg.ProtocolMode {
	case ProtocolModeStateful:
		sdkOpts.SupportedProtocolVersions = []string{ProtocolVersion20251125}
	case ProtocolModeStateless:
		sdkOpts.SupportedProtocolVersions = []string{ProtocolVersion20260728, ProtocolVersion20251125}
	}

	s.sdkServer = sdkmcp.NewServer(cfg.Implementation, sdkOpts)

	// Install server receiving middleware: DefaultPrincipal fallback -> W3C Trace extraction ->
	// dynamic multi-tenant resources/list -> Prometheus request metrics.
	s.sdkServer.AddReceivingMiddleware(s.serverReceivingMiddleware())

	// Register business tools from pkg/tools.Registry.
	if cfg.Registry != nil {
		s.SyncRegistryTools()
	}

	// Register the 9 canonical orchestration tools (10 tool names including subagent_query alias).
	exposeOrch := cfg.Orchestrator != nil
	if cfg.ExposeOrchestration != nil {
		exposeOrch = *cfg.ExposeOrchestration
	}
	if exposeOrch {
		if s.cfg.Orchestrator == nil {
			s.cfg.Orchestrator = NewMemOrchestrationBackend(cfg.Authenticator != nil)
		}
		s.registerOrchestrationTools()
	}

	// Register gag://sessions/{id}/artifacts/{aid} resource template.
	if cfg.ExposeResources || cfg.Artifacts != nil {
		if s.cfg.Artifacts == nil {
			s.cfg.Artifacts = NewMemArtifactProvider()
		}
		s.registerArtifactResources()
	}

	// Register 2025-11-25+ async tasks/* custom JSON-RPC methods.
	if cfg.EnableAsyncTasks {
		if err := s.tasks.RegisterServerMethods(s.sdkServer, cfg.Authenticator != nil); err != nil {
			return nil, fmt.Errorf("mcp: register async task methods: %w", err)
		}
	}

	return s, nil
}

// SDKServer exposes the underlying official *sdkmcp.Server for custom prompts/resources/tools registration.
func (s *Server) SDKServer() *sdkmcp.Server { return s.sdkServer }

// EventStore returns the server's SSE resumption EventStore.
func (s *Server) EventStore() sdkmcp.EventStore { return s.eventStore }

// TaskManager returns the server's async tasks/* manager.
func (s *Server) TaskManager() *TaskManager { return s.tasks }

// Close gracefully stops background async tasks and any active HTTP server.
func (s *Server) Close() error {
	s.tasks.Close()
	s.mu.Lock()
	hs := s.httpServer
	s.mu.Unlock()
	if hs != nil {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		return hs.Shutdown(ctx)
	}
	return nil
}

// ServeStdio runs the MCP server over standard input/output (g mcp serve --stdio).
func (s *Server) ServeStdio(ctx context.Context) error {
	return s.sdkServer.Run(ctx, &sdkmcp.StdioTransport{})
}

// ServeTransport runs the MCP server over any official sdkmcp.Transport (e.g. InMemoryTransport).
func (s *Server) ServeTransport(ctx context.Context, t sdkmcp.Transport) error {
	return s.sdkServer.Run(ctx, t)
}

// ListenAndServeHTTP validates the non-loopback auth guard, binds addr, and serves Streamable HTTP MCP.
func (s *Server) ListenAndServeHTTP(ctx context.Context, addr string) error {
	if err := ValidateListenAddress(addr, s.cfg.Authenticator != nil, s.cfg.InsecureNoAuth); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	handler, err := s.NewHTTPHandler()
	if err != nil {
		_ = ln.Close()
		return err
	}
	hs := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	s.mu.Lock()
	s.httpServer = hs
	s.mu.Unlock()

	errCh := make(chan error, 1)
	go func() {
		errCh <- hs.Serve(ln)
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = hs.Shutdown(shutCtx)
		return ctx.Err()
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

// NewHTTPHandler constructs an embeddable Streamable HTTP http.Handler (suitable for standalone
// HTTP mode or mounting at /mcp in gag serve). It enforces DNS-Rebinding Host/Origin checks (403),
// non-loopback fail-closed config validation when ListenAddr is configured, Authenticator (401),
// W3C traceparent extraction, and dual-version (2025-11-25 stateful + 2026-07-28 stateless) dispatch.
func (s *Server) NewHTTPHandler() (http.Handler, error) {
	if strings.TrimSpace(s.cfg.ListenAddr) != "" {
		if err := ValidateListenAddress(s.cfg.ListenAddr, s.cfg.Authenticator != nil, s.cfg.InsecureNoAuth); err != nil {
			return nil, err
		}
	}

	stateful := sdkmcp.NewStreamableHTTPHandler(
		func(*http.Request) *sdkmcp.Server { return s.sdkServer },
		&sdkmcp.StreamableHTTPOptions{
			Stateless:                  false,
			EventStore:                 s.eventStore,
			SessionTimeout:             s.cfg.SessionTimeout,
			DisableLocalhostProtection: true, // Enforced strictly by our outer Host/Origin guard below.
		},
	)
	stateless := sdkmcp.NewStreamableHTTPHandler(
		func(*http.Request) *sdkmcp.Server { return s.sdkServer },
		&sdkmcp.StreamableHTTPOptions{
			Stateless:                    true,
			PropagateRequestCancellation: true,
			DisableLocalhostProtection:   true,
		},
	)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 1. Localhost DNS-Rebinding Host & Origin guard (returns HTTP 403 on violation).
		if err := s.validateHostHeader(r.Host); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		if err := s.validateOriginHeader(r.Header.Get("Origin")); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}

		// 2. Extract W3C Trace Context from HTTP headers into request context.
		ctx := telemetry.ExtractHTTP(r.Context(), r.Header)

		// 3. Authenticate caller when Authenticator is configured (HTTP 401 on failure).
		if s.cfg.Authenticator != nil {
			p, err := s.cfg.Authenticator(r)
			if err != nil {
				http.Error(w, newUnauthorizedError(err.Error()).Error(), http.StatusUnauthorized)
				return
			}
			ctx = spi.ContextWithPrincipal(ctx, p)
		} else if s.cfg.DefaultPrincipal != nil {
			ctx = spi.ContextWithPrincipal(ctx, *s.cfg.DefaultPrincipal)
		}

		r = r.WithContext(ctx)

		// 4. Dual-version protocol dispatch:
		//    - 2025-11-25 stateful (Mcp-Session-Id, GET/DELETE, EventStore Last-Event-ID replay)
		//    - 2026-07-28 stateless (_meta self-describing, server/discover)
		switch s.cfg.ProtocolMode {
		case ProtocolModeStateful:
			stateful.ServeHTTP(w, r)
		case ProtocolModeStateless:
			stateless.ServeHTTP(w, r)
		default:
			if shouldRouteStateless(r) {
				stateless.ServeHTTP(w, r)
			} else {
				stateful.ServeHTTP(w, r)
			}
		}
	}), nil
}

func shouldRouteStateless(r *http.Request) bool {
	if r.Method != http.MethodPost {
		return false
	}
	if r.Header.Get(HeaderSessionID) != "" {
		return false
	}
	if ver := strings.TrimSpace(r.Header.Get(HeaderProtocolVersion)); ver != "" {
		return ver >= ProtocolVersion20260728
	}
	if r.Body == nil {
		return false
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, sdkmcp.DefaultMaxRequestBodyBytes+1))
	_ = r.Body.Close()
	r.Body = io.NopCloser(bytes.NewReader(body))
	if err != nil || len(body) == 0 || int64(len(body)) > sdkmcp.DefaultMaxRequestBodyBytes {
		return false
	}
	return bodyRequestsStatelessProtocol(body)
}

func bodyRequestsStatelessProtocol(body []byte) bool {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return false
	}
	var msgs []json.RawMessage
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &msgs); err != nil {
			return false
		}
	} else {
		msgs = []json.RawMessage{trimmed}
	}
	for _, raw := range msgs {
		var envelope struct {
			Method string `json:"method"`
			Params struct {
				Meta map[string]any `json:"_meta"`
			} `json:"params"`
		}
		if err := json.Unmarshal(raw, &envelope); err != nil {
			continue
		}
		if envelope.Method == "server/discover" || envelope.Method == "subscriptions/listen" {
			return true
		}
		if ver, ok := envelope.Params.Meta[sdkmcp.MetaKeyProtocolVersion].(string); ok && ver >= ProtocolVersion20260728 {
			return true
		}
	}
	return false
}

func (s *Server) validateHostHeader(hostHeader string) error {
	host := extractHostOnly(hostHeader)
	if host == "" {
		return fmt.Errorf("%w: empty Host header", ErrForbiddenHost)
	}
	if len(s.cfg.AllowedHosts) > 0 {
		for _, allowed := range s.cfg.AllowedHosts {
			if hostMatchesAllowed(host, allowed) {
				return nil
			}
		}
		return fmt.Errorf("%w: host %q not in allowlist", ErrForbiddenHost, hostHeader)
	}
	if isLoopbackHostName(host) {
		return nil
	}
	return fmt.Errorf("%w: non-loopback host %q rejected", ErrForbiddenHost, hostHeader)
}

func (s *Server) validateOriginHeader(originHeader string) error {
	origin := strings.TrimSpace(originHeader)
	if origin == "" {
		return nil
	}
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%w: malformed origin %q", ErrForbiddenOrigin, originHeader)
	}
	normOrigin := strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
	if len(s.cfg.AllowedOrigins) > 0 {
		for _, allowed := range s.cfg.AllowedOrigins {
			a := strings.TrimRight(strings.ToLower(strings.TrimSpace(allowed)), "/")
			if a == "*" || a == normOrigin || hostMatchesAllowed(u.Hostname(), a) {
				return nil
			}
		}
		return fmt.Errorf("%w: origin %q not in allowlist", ErrForbiddenOrigin, originHeader)
	}
	if isLoopbackHostName(u.Hostname()) {
		return nil
	}
	return fmt.Errorf("%w: cross-site origin %q rejected", ErrForbiddenOrigin, originHeader)
}

func extractHostOnly(hostPort string) string {
	trimmed := strings.TrimSpace(hostPort)
	if trimmed == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(trimmed); err == nil {
		return strings.Trim(strings.ToLower(h), "[]")
	}
	return strings.Trim(strings.ToLower(trimmed), "[]")
}

func hostMatchesAllowed(host, pattern string) bool {
	h := extractHostOnly(host)
	p := extractHostOnly(pattern)
	if h == "" || p == "" {
		return false
	}
	if strings.HasPrefix(p, "*.") {
		suffix := p[1:]
		if !strings.HasSuffix(h, suffix) {
			return false
		}
		prefix := h[:len(h)-len(suffix)]
		return prefix != "" && !strings.ContainsRune(prefix, '.')
	}
	return h == p
}

func (s *Server) serverReceivingMiddleware() sdkmcp.Middleware {
	return func(next sdkmcp.MethodHandler) sdkmcp.MethodHandler {
		return func(ctx context.Context, method string, req sdkmcp.Request) (sdkmcp.Result, error) {
			// Inject DefaultPrincipal for stdio/in-memory callers when no Principal is present.
			if _, ok := spi.PrincipalFromContext(ctx); !ok && s.cfg.DefaultPrincipal != nil {
				ctx = spi.ContextWithPrincipal(ctx, *s.cfg.DefaultPrincipal)
			}

			// Extract W3C traceparent/tracestate from _meta (or HTTP headers) and start child span.
			ctx = ExtractMetaTrace(ctx, req)
			ctx, span := s.tracer.Start(ctx, "mcp.server."+method, telemetry.StringAttr("mcp.method", method))
			defer span.End()

			protoVer := detectRequestProtocolVersion(req)

			var res sdkmcp.Result
			var err error

			// Dynamic multi-tenant resources/list filtering so private artifacts never leak across tenants.
			if method == "resources/list" && s.cfg.Artifacts != nil {
				res, err = s.handleDynamicListResources(ctx, next, method, req)
			} else {
				res, err = next(ctx, method, req)
			}

			status := "ok"
			if err != nil {
				status = "error"
				span.RecordError(err)
			}
			s.cfg.Metrics.RecordServerRequest(protoVer, method, status)
			return res, err
		}
	}
}

func (s *Server) handleDynamicListResources(
	ctx context.Context,
	next sdkmcp.MethodHandler,
	method string,
	req sdkmcp.Request,
) (sdkmcp.Result, error) {
	baseRes, err := next(ctx, method, req)
	if err != nil {
		return nil, err
	}
	listRes, ok := baseRes.(*sdkmcp.ListResourcesResult)
	if !ok || listRes == nil {
		listRes = &sdkmcp.ListResourcesResult{}
	}
	artifacts, aErr := s.cfg.Artifacts.ListArtifacts(ctx)
	if aErr != nil {
		return nil, toWireError(aErr)
	}
	seen := make(map[string]struct{}, len(listRes.Resources))
	for _, r := range listRes.Resources {
		if r != nil {
			seen[r.URI] = struct{}{}
		}
	}
	for _, a := range artifacts {
		uri := a.URI()
		if _, dup := seen[uri]; dup {
			continue
		}
		name := a.Name
		if name == "" {
			name = a.ArtifactID
		}
		listRes.Resources = append(listRes.Resources, &sdkmcp.Resource{
			URI:         uri,
			Name:        name,
			Description: a.Description,
			MIMEType:    a.MimeType,
		})
	}
	return listRes, nil
}

func detectRequestProtocolVersion(req sdkmcp.Request) string {
	if req == nil {
		return "unknown"
	}
	if p := req.GetParams(); p != nil {
		if meta := p.GetMeta(); meta != nil {
			if v, ok := meta[sdkmcp.MetaKeyProtocolVersion].(string); ok && v != "" {
				return v
			}
		}
	}
	if extra := req.GetExtra(); extra != nil && extra.Header != nil {
		if v := strings.TrimSpace(extra.Header.Get(HeaderProtocolVersion)); v != "" {
			return v
		}
	}
	if ss, ok := req.GetSession().(*sdkmcp.ServerSession); ok && ss != nil {
		if ip := ss.InitializeParams(); ip != nil && ip.ProtocolVersion != "" {
			return ip.ProtocolVersion
		}
	}
	return ProtocolVersion20251125
}

// SyncRegistryTools synchronizes eligible business tools from cfg.Registry onto the MCP server.
func (s *Server) SyncRegistryTools() {
	if s.cfg.Registry == nil {
		return
	}
	snap := s.cfg.Registry.Snapshot()
	results := s.cfg.Registry.Search("", "", 10000)

	s.mu.Lock()
	defer s.mu.Unlock()

	latest := make(map[string]struct{}, len(results))
	for _, r := range results {
		spec := r.Spec
		if spec.Name == "tool_search" || spec.Name == "tool_call" {
			continue
		}
		if !s.cfg.ExposeTools.Allows(spec.Name) {
			continue
		}
		t, ok := snap.GetTool(spec.Name)
		if !ok {
			continue
		}
		latest[spec.Name] = struct{}{}
		s.registerBusinessToolLocked(t)
	}

	var toRemove []string
	for name := range s.exposedTools {
		if _, keep := latest[name]; !keep {
			toRemove = append(toRemove, name)
		}
	}
	if len(toRemove) > 0 {
		s.sdkServer.RemoveTools(toRemove...)
		for _, n := range toRemove {
			delete(s.exposedTools, n)
		}
	}
}

func (s *Server) registerBusinessToolLocked(t tools.Tool) {
	spec := t.Spec()
	var schemaObj any = map[string]any{"type": "object", "properties": map[string]any{}}
	if len(spec.Parameters) > 0 {
		var parsed any
		if json.Unmarshal(spec.Parameters, &parsed) == nil && parsed != nil {
			schemaObj = parsed
		}
	}
	destructive := spec.Destructive
	mcpTool := &sdkmcp.Tool{
		Name:        spec.Name,
		Description: spec.Description,
		InputSchema: schemaObj,
		Annotations: &sdkmcp.ToolAnnotations{
			ReadOnlyHint:    spec.ReadOnly,
			DestructiveHint: &destructive,
		},
	}

	s.sdkServer.AddTool(mcpTool, func(ctx context.Context, req *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
		isMutating := !spec.ReadOnly || spec.IsHighRisk()
		if err := authorizeAccess(ctx, s.cfg.Authenticator != nil, "", "", false, isMutating, "tools:execute"); err != nil {
			return nil, toWireError(err)
		}

		args := json.RawMessage(`{}`)
		if req != nil && req.Params != nil && len(req.Params.Arguments) > 0 {
			args = req.Params.Arguments
		}

		var tr tools.ToolResult
		var execErr error
		if s.cfg.Executor != nil {
			p, _ := spi.PrincipalFromContext(ctx)
			tr, execErr = s.cfg.Executor.Execute(ctx, s.cfg.Registry, tools.ToolCallRequest{
				CallID:   fmt.Sprintf("mcp-srv-%s", spec.Name),
				ToolName: spec.Name,
				Args:     args,
				ActorID:  p.OwnerID(),
				TenantID: p.TenantID,
			})
		} else {
			tr, execErr = t.Execute(ctx, args)
		}

		if execErr != nil && tr.Text == "" {
			return &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: execErr.Error()}},
			}, nil
		}
		return toolResultToMCP(tr), nil
	})
	s.exposedTools[spec.Name] = struct{}{}
}

func toolResultToMCP(tr tools.ToolResult) *sdkmcp.CallToolResult {
	res := &sdkmcp.CallToolResult{
		IsError: tr.IsError,
	}
	if tr.Text != "" {
		res.Content = append(res.Content, &sdkmcp.TextContent{Text: tr.Text})
	}
	for _, part := range tr.ContentParts {
		switch part.Type {
		case resilience.ContentPartText:
			if part.Text != "" {
				res.Content = append(res.Content, &sdkmcp.TextContent{Text: part.Text})
			}
		case resilience.ContentPartImage:
			res.Content = append(res.Content, &sdkmcp.ImageContent{
				MIMEType: part.MimeType,
				Data:     append([]byte(nil), part.Data...),
			})
		case resilience.ContentPartDocument:
			res.Content = append(res.Content, &sdkmcp.EmbeddedResource{
				Resource: &sdkmcp.ResourceContents{
					URI:      "gag://inline/document",
					MIMEType: part.MimeType,
					Blob:     append([]byte(nil), part.Data...),
				},
			})
		}
	}
	if len(res.Content) == 0 {
		res.Content = []sdkmcp.Content{&sdkmcp.TextContent{Text: ""}}
	}
	return res
}

func (s *Server) registerOrchestrationTools() {
	orch := s.cfg.Orchestrator

	// 1. agent_run (supports async tasks/* via async=true)
	sdkmcp.AddTool(s.sdkServer, &sdkmcp.Tool{
		Name:        "agent_run",
		Description: "Run a single-shot agent task and return the final output and usage summary (supports async:true for tasks/*).",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in AgentRunRequest) (*sdkmcp.CallToolResult, AgentRunResponse, error) {
		if in.Async && s.cfg.EnableAsyncTasks {
			if err := authorizeAccess(ctx, s.cfg.Authenticator != nil, "", "", false, true, "agent:write"); err != nil {
				return nil, AgentRunResponse{}, toWireError(err)
			}
			task := s.tasks.Start(ctx, "agent_run", func(taskCtx context.Context, _ func(float64, float64, string)) (any, error) {
				reqCopy := in
				reqCopy.Async = false
				return orch.AgentRun(taskCtx, reqCopy)
			})
			return nil, AgentRunResponse{
				SessionID: in.SessionID,
				Status:    string(task.Status),
				TaskID:    task.TaskID,
			}, nil
		}
		out, err := orch.AgentRun(ctx, in)
		if err != nil {
			return nil, AgentRunResponse{}, toWireError(err)
		}
		return nil, out, nil
	})

	// 2. agent_session_start
	sdkmcp.AddTool(s.sdkServer, &sdkmcp.Tool{
		Name:        "agent_session_start",
		Description: "Create a persistent agent session and return its session_id.",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in SessionStartRequest) (*sdkmcp.CallToolResult, SessionStartResponse, error) {
		out, err := orch.SessionStart(ctx, in)
		if err != nil {
			return nil, SessionStartResponse{}, toWireError(err)
		}
		return nil, out, nil
	})

	// 3. agent_session_prompt
	sdkmcp.AddTool(s.sdkServer, &sdkmcp.Tool{
		Name:        "agent_session_prompt",
		Description: "Send a new user prompt or steer instruction to an existing agent session.",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in SessionPromptRequest) (*sdkmcp.CallToolResult, SessionPromptResponse, error) {
		out, err := orch.SessionPrompt(ctx, in)
		if err != nil {
			return nil, SessionPromptResponse{}, toWireError(err)
		}
		return nil, out, nil
	})

	// 4. agent_session_status
	sdkmcp.AddTool(s.sdkServer, &sdkmcp.Tool{
		Name:        "agent_session_status",
		Description: "Query real-time session status, active subagents, and context pressure.",
		Annotations: &sdkmcp.ToolAnnotations{ReadOnlyHint: true},
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in SessionStatusRequest) (*sdkmcp.CallToolResult, SessionStatusResponse, error) {
		out, err := orch.SessionStatus(ctx, in)
		if err != nil {
			return nil, SessionStatusResponse{}, toWireError(err)
		}
		return nil, out, nil
	})

	// 5. agent_session_cancel
	sdkmcp.AddTool(s.sdkServer, &sdkmcp.Tool{
		Name:        "agent_session_cancel",
		Description: "Cooperatively cancel a running agent session.",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in SessionCancelRequest) (*sdkmcp.CallToolResult, SessionCancelResponse, error) {
		out, err := orch.SessionCancel(ctx, in)
		if err != nil {
			return nil, SessionCancelResponse{}, toWireError(err)
		}
		return nil, out, nil
	})

	// 6. subagent_spawn (supports async tasks/* via async=true)
	sdkmcp.AddTool(s.sdkServer, &sdkmcp.Tool{
		Name:        "subagent_spawn",
		Description: "Spawn a lightweight, isolated, or remote subagent for a subtask (supports async:true for tasks/*).",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in SubagentSpawnRequest) (*sdkmcp.CallToolResult, SubagentSpawnResponse, error) {
		if in.Async && s.cfg.EnableAsyncTasks {
			if err := authorizeAccess(ctx, s.cfg.Authenticator != nil, "", "", false, true, "subagent:write"); err != nil {
				return nil, SubagentSpawnResponse{}, toWireError(err)
			}
			task := s.tasks.Start(ctx, "subagent_spawn", func(taskCtx context.Context, _ func(float64, float64, string)) (any, error) {
				reqCopy := in
				reqCopy.Async = false
				return orch.SubagentSpawn(taskCtx, reqCopy)
			})
			return nil, SubagentSpawnResponse{
				SessionID: in.SessionID,
				Isolation: in.Isolation,
				Status:    string(task.Status),
				TaskID:    task.TaskID,
			}, nil
		}
		out, err := orch.SubagentSpawn(ctx, in)
		if err != nil {
			return nil, SubagentSpawnResponse{}, toWireError(err)
		}
		return nil, out, nil
	})

	// 7. subagent_status (+ compatibility alias subagent_query)
	subStatusHandler := func(ctx context.Context, _ *sdkmcp.CallToolRequest, in SubagentStatusRequest) (*sdkmcp.CallToolResult, SubagentStatusResponse, error) {
		out, err := orch.SubagentStatus(ctx, in)
		if err != nil {
			return nil, SubagentStatusResponse{}, toWireError(err)
		}
		return nil, out, nil
	}
	sdkmcp.AddTool(s.sdkServer, &sdkmcp.Tool{
		Name:        "subagent_status",
		Description: "Query progress, incremental logs, and summary of a subagent.",
		Annotations: &sdkmcp.ToolAnnotations{ReadOnlyHint: true},
	}, subStatusHandler)
	sdkmcp.AddTool(s.sdkServer, &sdkmcp.Tool{
		Name:        "subagent_query",
		Description: "Compatibility alias for subagent_status: query progress and summary of a subagent.",
		Annotations: &sdkmcp.ToolAnnotations{ReadOnlyHint: true},
	}, subStatusHandler)

	// 8. subagent_steer
	sdkmcp.AddTool(s.sdkServer, &sdkmcp.Tool{
		Name:        "subagent_steer",
		Description: "Inject a live steering instruction into a running subagent.",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in SubagentSteerRequest) (*sdkmcp.CallToolResult, SubagentSteerResponse, error) {
		out, err := orch.SubagentSteer(ctx, in)
		if err != nil {
			return nil, SubagentSteerResponse{}, toWireError(err)
		}
		return nil, out, nil
	})

	// 9. subagent_cancel
	sdkmcp.AddTool(s.sdkServer, &sdkmcp.Tool{
		Name:        "subagent_cancel",
		Description: "Cooperatively cancel a running subagent and cascade sandbox/lease cleanup.",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in SubagentCancelRequest) (*sdkmcp.CallToolResult, SubagentCancelResponse, error) {
		out, err := orch.SubagentCancel(ctx, in)
		if err != nil {
			return nil, SubagentCancelResponse{}, toWireError(err)
		}
		return nil, out, nil
	})
}

func (s *Server) registerArtifactResources() {
	s.sdkServer.AddResourceTemplate(&sdkmcp.ResourceTemplate{
		Name:        "session_artifact",
		Title:       "Session Read-Only Artifact",
		Description: "Read-only artifact produced during an agent session.",
		URITemplate: ArtifactURITemplate,
	}, func(ctx context.Context, req *sdkmcp.ReadResourceRequest) (*sdkmcp.ReadResourceResult, error) {
		if req == nil || req.Params == nil {
			return nil, toWireError(newNotFoundError("artifact"))
		}
		sessionID, artifactID, ok := ParseArtifactURI(req.Params.URI)
		if !ok {
			return nil, toWireError(newNotFoundError("artifact"))
		}
		art, err := s.cfg.Artifacts.GetArtifact(ctx, sessionID, artifactID)
		if err != nil {
			return nil, toWireError(err)
		}
		if err := authorizeAccess(ctx, s.cfg.Authenticator != nil, art.OwnerID, art.TenantID, art.IsPublic, false, ""); err != nil {
			return nil, toWireError(err)
		}

		rc := &sdkmcp.ResourceContents{
			URI:      req.Params.URI,
			MIMEType: art.MimeType,
		}
		if len(art.Blob) > 0 {
			rc.Blob = append([]byte(nil), art.Blob...)
		} else {
			redacted, _ := s.redactor.RedactString(art.Text)
			rc.Text = redacted
		}
		return &sdkmcp.ReadResourceResult{
			Contents: []*sdkmcp.ResourceContents{rc},
		}, nil
	})
}

// ParseArtifactURI parses "gag://sessions/{id}/artifacts/{aid}" into (sessionID, artifactID, true).
func ParseArtifactURI(rawURI string) (sessionID, artifactID string, ok bool) {
	prefix := ArtifactURIScheme + "://sessions/"
	if !strings.HasPrefix(rawURI, prefix) {
		return "", "", false
	}
	rest := strings.TrimPrefix(rawURI, prefix)
	sid, aid, found := strings.Cut(rest, "/artifacts/")
	if !found || sid == "" || aid == "" || strings.Contains(sid, "/") || strings.Contains(aid, "/") {
		return "", "", false
	}
	return sid, aid, true
}

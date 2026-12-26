package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/security/netguard"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/spi"
)

// Canonical isolation backend names.
const (
	BackendAuto       = "auto"
	BackendLocalOS    = "local-os"
	BackendContainer  = "container"
	BackendK8sSandbox = "k8s-sandbox"
	BackendRemote     = "remote"
)

// DefaultAutoOrder defines the canonical AutoSelect probe priority order.
var DefaultAutoOrder = []string{
	BackendLocalOS,
	BackendContainer,
	BackendK8sSandbox,
	BackendRemote,
}

// DiffApplyMode enumerates the 6 standard sandbox diff-back governance actions.
type DiffApplyMode string

const (
	DiffModeDiscard     DiffApplyMode = "discard"
	DiffModePatchOnly   DiffApplyMode = "patch_only"
	DiffModeMergeBack   DiffApplyMode = "merge_back"
	DiffModeMergeSelect DiffApplyMode = "merge_select"
	DiffModeBranchOut   DiffApplyMode = "branch_out"
	DiffModePatchExport DiffApplyMode = "patch_export"
)

// BackendFactory instantiates a pluggable spi.SandboxBackend.
type BackendFactory func() (spi.SandboxBackend, error)

// EventSink receives canonical pkg/events wire payloads (notice, approval.request, artifact.upsert).
type EventSink func(ctx context.Context, typ events.EventType, payload any)

// ApprovalDecision captures the outcome of an interactive or policy-backed approval gate.
type ApprovalDecision struct {
	Approved   bool   `json:"approved"`
	ApprovalID string `json:"approval_id,omitempty"`
	ActorID    string `json:"actor_id,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

// ApprovalGate authorizes high-risk sandbox operations such as network_policy="host".
type ApprovalGate interface {
	RequestApproval(ctx context.Context, req events.ApprovalRequestPayload) (ApprovalDecision, error)
}

// ApprovalGateFunc adapts a plain function to ApprovalGate.
type ApprovalGateFunc func(ctx context.Context, req events.ApprovalRequestPayload) (ApprovalDecision, error)

// RequestApproval invokes f.
func (f ApprovalGateFunc) RequestApproval(ctx context.Context, req events.ApprovalRequestPayload) (ApprovalDecision, error) {
	return f(ctx, req)
}

// Registry maintains pluggable SandboxBackend factories and implements Fail-Closed AutoSelect.
type Registry struct {
	mu        sync.RWMutex
	factories map[string]BackendFactory
	instances map[string]spi.SandboxBackend
}

var defaultRegistry = NewRegistry()

// DefaultRegistry returns the package-level backend registry used by global RegisterBackend plugins.
func DefaultRegistry() *Registry {
	return defaultRegistry
}

// RegisterBackend registers an external or built-in SandboxBackend factory on the default registry.
func RegisterBackend(name string, factory BackendFactory) error {
	return defaultRegistry.RegisterBackend(name, factory)
}

// NewRegistry creates an empty, thread-safe SandboxBackend Registry.
func NewRegistry() *Registry {
	return &Registry{
		factories: make(map[string]BackendFactory),
		instances: make(map[string]spi.SandboxBackend),
	}
}

// Clone copies all currently registered factories into an independent Registry.
func (r *Registry) Clone() *Registry {
	r.mu.RLock()
	defer r.mu.RUnlock()
	cp := NewRegistry()
	for name, fac := range r.factories {
		cp.factories[name] = fac
	}
	return cp
}

// RegisterBackend registers a new backend factory under name, rejecting duplicate registrations.
func (r *Registry) RegisterBackend(name string, factory BackendFactory) error {
	norm := strings.ToLower(strings.TrimSpace(name))
	if norm == "" || norm == BackendAuto {
		return fmt.Errorf("%w: invalid backend name %q", spi.ErrInvalidArgument, name)
	}
	if factory == nil {
		return fmt.Errorf("%w: factory for backend %q is nil", spi.ErrInvalidArgument, name)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.factories[norm]; exists {
		return fmt.Errorf("%w: %s", ErrBackendAlreadyRegistered, norm)
	}
	r.factories[norm] = factory
	delete(r.instances, norm)
	return nil
}

// SetBackend registers or replaces a backend factory under name.
func (r *Registry) SetBackend(name string, factory BackendFactory) error {
	norm := strings.ToLower(strings.TrimSpace(name))
	if norm == "" || norm == BackendAuto {
		return fmt.Errorf("%w: invalid backend name %q", spi.ErrInvalidArgument, name)
	}
	if factory == nil {
		return fmt.Errorf("%w: factory for backend %q is nil", spi.ErrInvalidArgument, name)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.factories[norm] = factory
	delete(r.instances, norm)
	return nil
}

// UnregisterBackend removes a registered backend from the registry.
func (r *Registry) UnregisterBackend(name string) {
	norm := strings.ToLower(strings.TrimSpace(name))
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.factories, norm)
	delete(r.instances, norm)
}

// Names returns a sorted slice of all registered backend names.
func (r *Registry) Names() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, 0, len(r.factories))
	for name := range r.factories {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

// Get returns (instantiating once via its BackendFactory) the backend registered under name.
func (r *Registry) Get(name string) (spi.SandboxBackend, error) {
	norm := strings.ToLower(strings.TrimSpace(name))
	r.mu.RLock()
	if inst, ok := r.instances[norm]; ok {
		r.mu.RUnlock()
		return inst, nil
	}
	fac, ok := r.factories[norm]
	r.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("%w: backend %q not registered", spi.ErrNotFound, name)
	}

	inst, err := fac()
	if err != nil {
		return nil, err
	}
	if inst == nil {
		return nil, fmt.Errorf("%w: backend factory %q returned nil", spi.ErrSandboxBackendUnavailable, name)
	}

	r.mu.Lock()
	if existing, ok := r.instances[norm]; ok {
		r.mu.Unlock()
		return existing, nil
	}
	r.instances[norm] = inst
	r.mu.Unlock()
	return inst, nil
}

// AutoSelect probes backends in order (defaulting to ["local-os", "container", "k8s-sandbox", "remote"])
// and selects the first healthy backend.
// STRICT FAIL-CLOSED: if zero backends pass Probe, returns *BackendUnavailableError
// (ERR_SANDBOX_BACKEND_UNAVAILABLE) with per-backend probe diagnostics and NEVER falls back to bare exec.
func (r *Registry) AutoSelect(ctx context.Context, order []string) (string, spi.SandboxBackend, []spi.ProbeResult, error) {
	if ctx != nil && ctx.Err() != nil {
		return "", nil, nil, ctx.Err()
	}
	candidates := order
	if len(candidates) == 0 {
		candidates = DefaultAutoOrder
	}

	probes := make([]spi.ProbeResult, 0, len(candidates))
	for _, rawName := range candidates {
		name := strings.ToLower(strings.TrimSpace(rawName))
		if name == "" {
			continue
		}
		backend, err := r.Get(name)
		if err != nil {
			probes = append(probes, spi.ProbeResult{
				Backend:   name,
				Available: false,
				Reason:    "not_registered",
			})
			continue
		}
		res, probeErr := safeProbe(ctx, name, backend)
		probes = append(probes, res)
		if probeErr == nil && res.Available {
			return name, backend, probes, nil
		}
	}

	return "", nil, probes, &BackendUnavailableError{
		Code:        ErrCodeBackendUnavailable,
		Requested:   BackendAuto,
		Probes:      probes,
		Suggestions: defaultUnavailableSuggestions(probes),
	}
}

// Select chooses either AutoSelect (when requested is "" or "auto") or probes the explicitly
// requested backend strictly Fail-Closed.
func (r *Registry) Select(ctx context.Context, requested string, order []string) (string, spi.SandboxBackend, []spi.ProbeResult, error) {
	if ctx != nil && ctx.Err() != nil {
		return "", nil, nil, ctx.Err()
	}
	req := strings.ToLower(strings.TrimSpace(requested))
	if req == "" || req == BackendAuto {
		return r.AutoSelect(ctx, order)
	}

	backend, err := r.Get(req)
	if err != nil {
		probes := []spi.ProbeResult{{
			Backend:   req,
			Available: false,
			Reason:    "not_registered",
		}}
		return "", nil, probes, &BackendUnavailableError{
			Code:        ErrCodeBackendUnavailable,
			Requested:   req,
			Probes:      probes,
			Suggestions: defaultUnavailableSuggestions(probes),
		}
	}
	res, probeErr := safeProbe(ctx, req, backend)
	probes := []spi.ProbeResult{res}
	if probeErr != nil || !res.Available {
		return "", nil, probes, &BackendUnavailableError{
			Code:        ErrCodeBackendUnavailable,
			Requested:   req,
			Probes:      probes,
			Suggestions: defaultUnavailableSuggestions(probes),
		}
	}
	return req, backend, probes, nil
}

func safeProbe(ctx context.Context, name string, backend spi.SandboxBackend) (res spi.ProbeResult, err error) {
	defer func() {
		if rec := recover(); rec != nil {
			res = spi.ProbeResult{
				Backend:   name,
				Available: false,
				Reason:    fmt.Sprintf("probe_panic: %v", rec),
			}
			err = fmt.Errorf("probe panic: %v", rec)
		}
	}()
	res, err = backend.Probe(ctx)
	if res.Backend == "" {
		res.Backend = name
	}
	if err != nil {
		res.Available = false
		if res.Reason == "" {
			res.Reason = err.Error()
		}
	}
	if !res.Available && res.Reason == "" {
		res.Reason = "unavailable"
	}
	return res, err
}

func defaultUnavailableSuggestions(probes []spi.ProbeResult) []string {
	suggestions := []string{
		"Enable an isolated backend (local-os with userns/cgroup v2, rootless podman/docker, k8s-sandbox WarmPoolClaimer, or remote worker).",
	}
	for _, p := range probes {
		if strings.Contains(p.Reason, "eperm") {
			suggestions = append(suggestions, "Detected EPERM on local-os (likely unprivileged Pod): configure container, k8s-sandbox, or remote backend.")
			break
		}
	}
	return suggestions
}

// Config configures the sandbox Manager.
type Config struct {
	Backend               string            `json:"backend"`
	AutoOrder             []string          `json:"auto_order,omitempty"`
	NetworkPolicy         spi.NetworkPolicy `json:"network_policy"`
	AllowHostNetwork      bool              `json:"allow_host_network"`
	Proxy                 ProxyConfig       `json:"-"`
	AllowExternalSymlinks bool              `json:"allow_external_symlinks"`
	StateDir              string            `json:"state_dir,omitempty"`
}

// ManagerOption customizes a sandbox Manager.
type ManagerOption func(*Manager)

// WithMetrics attaches Prometheus sandbox metrics to Manager.
func WithMetrics(m *Metrics) ManagerOption {
	return func(mgr *Manager) { mgr.metrics = m }
}

// WithAuditSink attaches a tamper-proof audit.Sink to Manager and its AllowlistProxies.
func WithAuditSink(sink audit.Sink) ManagerOption {
	return func(mgr *Manager) { mgr.auditSink = sink }
}

// WithEventSink attaches a canonical wire event emitter (notice, approval.request, artifact.upsert).
func WithEventSink(fn EventSink) ManagerOption {
	return func(mgr *Manager) { mgr.onEvent = fn }
}

// WithApprovalGate attaches the approval gate required for network_policy="host".
func WithApprovalGate(gate ApprovalGate) ManagerOption {
	return func(mgr *Manager) { mgr.approvalGate = gate }
}

// WithRedactor attaches a credential redactor to Manager and its AllowlistProxies.
func WithRedactor(r *redactor.Redactor) ManagerOption {
	return func(mgr *Manager) { mgr.redactor = r }
}

// WithProxyResolver overrides DNS resolution for managed AllowlistProxies.
func WithProxyResolver(res netguard.HostResolver) ManagerOption {
	return func(mgr *Manager) { mgr.proxyResolver = res }
}

// WithProxyDialValidated overrides dial-after-netguard-check for deterministic tests.
func WithProxyDialValidated(fn func(ctx context.Context, network, addr string) (net.Conn, error)) ManagerOption {
	return func(mgr *Manager) { mgr.proxyDialValidated = fn }
}

// WithClock overrides Manager's UTC clock.
func WithClock(clock func() time.Time) ManagerOption {
	return func(mgr *Manager) { mgr.clock = clock }
}

type managedLease struct {
	leaseID       string
	sessionID     string
	ownerID       string
	backendName   string
	backend       spi.SandboxBackend
	handle        spi.SandboxHandle
	spec          spi.SandboxSpec
	parentDir     string
	proxy         *AllowlistProxy
	leaseFilePath string
	diff          *spi.WorkspaceDiff
	createdAt     time.Time
}

type persistedLeaseRecord struct {
	LeaseID         string    `json:"lease_id"`
	SessionID       string    `json:"session_id"`
	OwnerID         string    `json:"owner_id"`
	Backend         string    `json:"backend"`
	ProxySocketPath string    `json:"proxy_socket_path,omitempty"`
	PID             int       `json:"pid"`
	CreatedAt       time.Time `json:"created_at"`
}

// ApplyDiffRequest specifies a diff-back action for ApplyDiff or REST control plane.
// OutputDir and BaseDir are strictly server-managed (json:"-") and never accepted from HTTP clients.
type ApplyDiffRequest struct {
	Mode           DiffApplyMode       `json:"mode"`
	Files          []string            `json:"files,omitempty"`
	HunkIDs        map[string][]string `json:"hunk_ids,omitempty"`
	BranchName     string              `json:"branch_name,omitempty"`
	ConflictPolicy string              `json:"conflict_policy,omitempty"`
	CommitMessage  string              `json:"commit_message,omitempty"`
	OutputDir      string              `json:"-"`
	BaseDir        string              `json:"-"`
}

// applyDiffHTTPRequest is the strict HTTP wire DTO for POST /v1/sessions/{id}/sandboxes/{lid}/apply.
// It captures caller-supplied output_dir / base_dir solely to reject them fail-closed with HTTP 400.
type applyDiffHTTPRequest struct {
	Mode           DiffApplyMode       `json:"mode"`
	Files          []string            `json:"files,omitempty"`
	HunkIDs        map[string][]string `json:"hunk_ids,omitempty"`
	BranchName     string              `json:"branch_name,omitempty"`
	ConflictPolicy string              `json:"conflict_policy,omitempty"`
	CommitMessage  string              `json:"commit_message,omitempty"`
	OutputDir      string              `json:"output_dir,omitempty"`
	BaseDir        string              `json:"base_dir,omitempty"`
}

// ApplyDiffResult reports the outcome of one of the 6 canonical diff-back actions.
type ApplyDiffResult struct {
	Mode      DiffApplyMode      `json:"mode"`
	Merge     *MergeResult       `json:"merge,omitempty"`
	Branch    *BranchOutResult   `json:"branch,omitempty"`
	Patch     *PatchExportResult `json:"patch,omitempty"`
	Discarded bool               `json:"discarded,omitempty"`
}

// Manager orchestrates backend selection, network policy enforcement, managed AllowlistProxy
// lifecycle, orphan reaping, and tenant-isolated interactive Diff-Back governance.
type Manager struct {
	reg                *Registry
	cfg                Config
	metrics            *Metrics
	auditSink          audit.Sink
	onEvent            EventSink
	approvalGate       ApprovalGate
	redactor           *redactor.Redactor
	proxyResolver      netguard.HostResolver
	proxyDialValidated func(ctx context.Context, network, addr string) (net.Conn, error)
	clock              func() time.Time

	mu     sync.RWMutex
	leases map[string]*managedLease
}

// NewManager creates a Manager wired with reg, cfg, and optional telemetry/audit/approval hooks.
func NewManager(reg *Registry, cfg Config, opts ...ManagerOption) *Manager {
	if reg == nil {
		reg = DefaultRegistry()
	}
	if cfg.Backend == "" {
		cfg.Backend = BackendAuto
	}
	if len(cfg.AutoOrder) == 0 {
		cfg.AutoOrder = slices.Clone(DefaultAutoOrder)
	}
	if cfg.NetworkPolicy == "" {
		cfg.NetworkPolicy = spi.NetworkPolicyNone
	}
	m := &Manager{
		reg:      reg,
		cfg:      cfg,
		redactor: redactor.New(),
		clock:    func() time.Time { return time.Now().UTC() },
		leases:   make(map[string]*managedLease),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(m)
		}
	}
	return m
}

func (m *Manager) emitEvent(ctx context.Context, typ events.EventType, payload any) {
	if m.onEvent != nil {
		m.onEvent(ctx, typ, payload)
	}
}

// SelectBackend runs Registry.Select, records probe status metrics, and on Fail-Closed
// unavailability emits a canonical events.NoticePayload with ERR_SANDBOX_BACKEND_UNAVAILABLE.
func (m *Manager) SelectBackend(ctx context.Context, requested string) (string, spi.SandboxBackend, []spi.ProbeResult, error) {
	if strings.TrimSpace(requested) == "" {
		requested = m.cfg.Backend
	}
	name, backend, probes, err := m.reg.Select(ctx, requested, m.cfg.AutoOrder)
	for _, p := range probes {
		m.metrics.recordProbe(p.Backend, p.Available)
	}
	if err != nil {
		m.metrics.recordProvision(requested, "unavailable")
		if bErr, ok := errors.AsType[*BackendUnavailableError](err); ok {
			m.emitEvent(ctx, events.EventNotice, events.NoticePayload{
				Level:   "error",
				Code:    bErr.Code,
				Message: bErr.Error(),
				Details: map[string]any{
					"requested":   bErr.Requested,
					"probes":      bErr.Probes,
					"suggestions": bErr.Suggestions,
				},
			})
		}
		return "", nil, probes, err
	}
	return name, backend, probes, nil
}

// Provision enforces 3-level network policy (including host approval gate), Fail-Closed backend
// selection, managed per-sandbox 0600 UDS AllowlistProxy creation, lease recording, and atomic
// rollback on any partial failure.
func (m *Manager) Provision(ctx context.Context, spec spi.SandboxSpec) (spi.SandboxHandle, error) {
	if ctx != nil && ctx.Err() != nil {
		return spi.SandboxHandle{}, ctx.Err()
	}
	if spec.LeaseID == "" {
		spec.LeaseID = "sbox-" + shortRandHex(6)
	} else if err := ValidateLeaseID(spec.LeaseID); err != nil {
		return spi.SandboxHandle{}, err
	}
	if spec.NetworkPolicy == "" {
		spec.NetworkPolicy = m.cfg.NetworkPolicy
	}
	if !spec.NetworkPolicy.Valid() {
		return spi.SandboxHandle{}, fmt.Errorf("%w: %q", ErrInvalidNetworkPolicy, spec.NetworkPolicy)
	}

	// Gate high-risk network_policy="host" before allocating any backend resources.
	if spec.NetworkPolicy == spi.NetworkPolicyHost {
		if err := m.enforceHostNetworkGate(ctx, spec); err != nil {
			m.metrics.recordProvision(spec.IsolationBackend, "denied")
			return spi.SandboxHandle{}, err
		}
	}

	requestedBackend := spec.IsolationBackend
	if strings.TrimSpace(requestedBackend) == "" {
		requestedBackend = m.cfg.Backend
	}
	backendName, backend, _, err := m.SelectBackend(ctx, requestedBackend)
	if err != nil {
		return spi.SandboxHandle{}, err
	}

	var proxy *AllowlistProxy
	var proxySock string
	if spec.NetworkPolicy == spi.NetworkPolicyAllowlistProxy {
		stateDir := m.effectiveStateDir()
		if err := os.MkdirAll(stateDir, 0o700); err != nil {
			return spi.SandboxHandle{}, fmt.Errorf("sandbox manager: mkdir state dir: %w", err)
		}
		proxySock = filepath.Join(stateDir, fmt.Sprintf("p-%s.sock", shortRandHex(4)))
		pCfg := m.buildProxyConfig(spec, proxySock)
		proxy, err = NewAllowlistProxy(pCfg)
		if err != nil {
			m.metrics.recordProvision(backendName, "error")
			return spi.SandboxHandle{}, err
		}
	}

	provCtx := ctx
	if proxySock != "" {
		provCtx = WithProxySocket(ctx, proxySock)
	}
	handle, provErr := backend.Provision(provCtx, spec)
	if provErr != nil {
		if proxy != nil {
			_ = proxy.Close()
		}
		m.metrics.recordProvision(backendName, "error")
		return spi.SandboxHandle{}, provErr
	}
	if handle.LeaseID == "" {
		handle.LeaseID = spec.LeaseID
	}
	handle.Backend = backendName
	if proxySock != "" {
		handle.ProxySocketPath = proxySock
	}
	if handle.CreatedAt.IsZero() {
		handle.CreatedAt = m.clock()
	}

	leaseFile := ""
	if m.cfg.StateDir != "" {
		if err := os.MkdirAll(m.cfg.StateDir, 0o700); err == nil {
			leaseFile = filepath.Join(m.cfg.StateDir, handle.LeaseID+".lease.json")
			rec := persistedLeaseRecord{
				LeaseID:         handle.LeaseID,
				SessionID:       spec.SessionID,
				OwnerID:         spec.OwnerID,
				Backend:         backendName,
				ProxySocketPath: proxySock,
				PID:             os.Getpid(),
				CreatedAt:       handle.CreatedAt,
			}
			if raw, merr := json.Marshal(rec); merr == nil {
				_ = atomicWriteFile(leaseFile, raw, 0o600)
			}
		}
	}

	m.mu.Lock()
	m.leases[handle.LeaseID] = &managedLease{
		leaseID:       handle.LeaseID,
		sessionID:     spec.SessionID,
		ownerID:       spec.OwnerID,
		backendName:   backendName,
		backend:       backend,
		handle:        handle,
		spec:          spec,
		parentDir:     spec.WorkspaceDir,
		proxy:         proxy,
		leaseFilePath: leaseFile,
		createdAt:     handle.CreatedAt,
	}
	m.mu.Unlock()

	m.metrics.recordProvision(backendName, "ok")
	if m.auditSink != nil {
		_ = m.auditSink.Record(ctx, audit.Event{
			EventType:           "sandbox.provision",
			ActorID:             spec.OwnerID,
			SessionID:           spec.SessionID,
			ToolName:            "sandbox." + backendName,
			RedactedArgsSummary: fmt.Sprintf("lease=%s backend=%s network_policy=%s", handle.LeaseID, backendName, spec.NetworkPolicy),
		}, false)
	}
	return handle, nil
}

func (m *Manager) enforceHostNetworkGate(ctx context.Context, spec spi.SandboxSpec) error {
	reqPayload := events.ApprovalRequestPayload{
		RequestID: "appr-net-host-" + shortRandHex(4),
		ToolName:  "sandbox.provision",
		Reason:    "network_policy=host shares host network namespace and bypasses netns isolation",
		RiskLevel: "high",
		Items: []events.ApprovalItem{{
			ID:        spec.LeaseID,
			Resource:  "network_policy:host",
			Action:    "provision_host_network",
			Scope:     spec.SessionID,
			RiskLevel: "high",
			Summary:   "Allow isolated sandbox to share host network namespace",
		}},
	}

	if !m.cfg.AllowHostNetwork {
		m.emitEvent(ctx, events.EventApprovalRequest, reqPayload)
		m.emitEvent(ctx, events.EventNotice, events.NoticePayload{
			Level:   "warning",
			Code:    ErrCodeNetworkApprovalRequired,
			Message: "network_policy=host blocked: explicit allow_host_network configuration is disabled",
			Details: map[string]any{"lease_id": spec.LeaseID, "session_id": spec.SessionID},
		})
		if m.auditSink != nil {
			_ = m.auditSink.Record(ctx, audit.Event{
				EventType:           "sandbox.network_host.denied",
				ActorID:             spec.OwnerID,
				SessionID:           spec.SessionID,
				ToolName:            "sandbox.network_policy",
				ApprovalID:          reqPayload.RequestID,
				ApprovalDecision:    "denied:not_configured",
				RedactedArgsSummary: fmt.Sprintf("lease=%s policy=host blocked by config", spec.LeaseID),
			}, true)
		}
		return &HostNetworkApprovalError{
			Code:            ErrCodeNetworkApprovalRequired,
			LeaseID:         spec.LeaseID,
			Reason:          "network_policy=host requires explicit AllowHostNetwork configuration and approval",
			ApprovalRequest: &reqPayload,
		}
	}

	m.emitEvent(ctx, events.EventApprovalRequest, reqPayload)
	if m.approvalGate == nil {
		if m.auditSink != nil {
			_ = m.auditSink.Record(ctx, audit.Event{
				EventType:           "sandbox.network_host.denied",
				ActorID:             spec.OwnerID,
				SessionID:           spec.SessionID,
				ToolName:            "sandbox.network_policy",
				ApprovalID:          reqPayload.RequestID,
				ApprovalDecision:    "denied:no_approval_gate",
				RedactedArgsSummary: fmt.Sprintf("lease=%s policy=host blocked (no approval gate)", spec.LeaseID),
			}, true)
		}
		return &HostNetworkApprovalError{
			Code:            ErrCodeNetworkApprovalRequired,
			LeaseID:         spec.LeaseID,
			Reason:          "network_policy=host requires approval via ApprovalGate",
			ApprovalRequest: &reqPayload,
		}
	}

	dec, err := m.approvalGate.RequestApproval(ctx, reqPayload)
	if err != nil || !dec.Approved {
		reason := dec.Reason
		if err != nil {
			reason = err.Error()
		}
		if reason == "" {
			reason = "host network approval denied"
		}
		if m.auditSink != nil {
			_ = m.auditSink.Record(ctx, audit.Event{
				EventType:           "sandbox.network_host.denied",
				ActorID:             spec.OwnerID,
				SessionID:           spec.SessionID,
				ToolName:            "sandbox.network_policy",
				ApprovalID:          reqPayload.RequestID,
				ApprovalActor:       dec.ActorID,
				ApprovalDecision:    "denied:" + reason,
				RedactedArgsSummary: fmt.Sprintf("lease=%s policy=host denied", spec.LeaseID),
			}, true)
		}
		return &HostNetworkApprovalError{
			Code:            ErrCodeNetworkApprovalRequired,
			LeaseID:         spec.LeaseID,
			Reason:          reason,
			ApprovalRequest: &reqPayload,
		}
	}

	// Approved: mandatory immutable high-risk audit record (fail-closed if audit sink fails) + notice event.
	approvalID := dec.ApprovalID
	if approvalID == "" {
		approvalID = reqPayload.RequestID
	}
	if m.auditSink != nil {
		if aerr := m.auditSink.Record(ctx, audit.Event{
			EventType:           "sandbox.network_host.approved",
			ActorID:             spec.OwnerID,
			SessionID:           spec.SessionID,
			ToolName:            "sandbox.network_policy",
			ApprovalID:          approvalID,
			ApprovalActor:       dec.ActorID,
			ApprovalDecision:    "approved",
			RedactedArgsSummary: fmt.Sprintf("lease=%s policy=host explicitly approved", spec.LeaseID),
		}, true); aerr != nil {
			return fmt.Errorf("sandbox manager: fail-closed high-risk audit failed: %w", aerr)
		}
	}
	m.emitEvent(ctx, events.EventNotice, events.NoticePayload{
		Level:   "warning",
		Code:    "SANDBOX_HOST_NETWORK_ENABLED",
		Message: fmt.Sprintf("sandbox %s provisioned with approved network_policy=host", spec.LeaseID),
		Details: map[string]any{
			"lease_id":    spec.LeaseID,
			"session_id":  spec.SessionID,
			"approval_id": approvalID,
			"actor_id":    dec.ActorID,
		},
	})
	return nil
}

func (m *Manager) buildProxyConfig(spec spi.SandboxSpec, sockPath string) ProxyConfig {
	pCfg := m.cfg.Proxy
	pCfg.SandboxID = spec.LeaseID
	pCfg.SessionID = spec.SessionID
	pCfg.SocketPath = sockPath
	if len(spec.AllowDomains) > 0 {
		pCfg.AllowDomains = slices.Clone(spec.AllowDomains)
	}
	if len(spec.AllowCIDRs) > 0 {
		pCfg.AllowCIDRs = slices.Clone(spec.AllowCIDRs)
	}
	if spec.MaxEgressBytes > 0 {
		pCfg.MaxEgressBytes = spec.MaxEgressBytes
	}
	if spec.MaxIngressBytes > 0 {
		pCfg.MaxIngressBytes = spec.MaxIngressBytes
	}
	if pCfg.Resolver == nil {
		pCfg.Resolver = m.proxyResolver
	}
	if pCfg.DialValidated == nil {
		pCfg.DialValidated = m.proxyDialValidated
	}
	if pCfg.AuditSink == nil {
		pCfg.AuditSink = m.auditSink
	}
	if pCfg.Redactor == nil {
		pCfg.Redactor = m.redactor
	}
	if pCfg.Metrics == nil {
		pCfg.Metrics = m.metrics
	}
	if pCfg.OnEvent == nil {
		pCfg.OnEvent = m.onEvent
	}
	if pCfg.Clock == nil {
		pCfg.Clock = m.clock
	}
	return pCfg
}

func (m *Manager) effectiveStateDir() string {
	if strings.TrimSpace(m.cfg.StateDir) != "" {
		return m.cfg.StateDir
	}
	return filepath.Join(os.TempDir(), "gag-sandbox-state")
}

// ProxyFor returns the active AllowlistProxy attached to leaseID, if any.
func (m *Manager) ProxyFor(leaseID string) *AllowlistProxy {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if l, ok := m.leases[leaseID]; ok {
		return l.proxy
	}
	return nil
}

// Exec delegates execution to the lease's backend.
func (m *Manager) Exec(ctx context.Context, handle spi.SandboxHandle, req spi.ExecRequest) (spi.ExecResult, error) {
	m.mu.RLock()
	l, ok := m.leases[handle.LeaseID]
	m.mu.RUnlock()
	if !ok {
		return spi.ExecResult{}, fmt.Errorf("%w: unknown lease %q", spi.ErrNotFound, handle.LeaseID)
	}
	return l.backend.Exec(ctx, handle, req)
}

// SyncIn delegates workspace sync to the lease's backend.
func (m *Manager) SyncIn(ctx context.Context, handle spi.SandboxHandle, src spi.WorkspaceSource) error {
	m.mu.RLock()
	l, ok := m.leases[handle.LeaseID]
	m.mu.RUnlock()
	if !ok {
		return fmt.Errorf("%w: unknown lease %q", spi.ErrNotFound, handle.LeaseID)
	}
	return l.backend.SyncIn(ctx, handle, src)
}

// DiffOut extracts the deterministic WorkspaceDiff from the lease's backend and caches it on the lease.
func (m *Manager) DiffOut(ctx context.Context, handle spi.SandboxHandle) (*spi.WorkspaceDiff, error) {
	m.mu.RLock()
	l, ok := m.leases[handle.LeaseID]
	m.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("%w: unknown lease %q", spi.ErrNotFound, handle.LeaseID)
	}
	diff, err := l.backend.DiffOut(ctx, handle)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	if cur, exists := m.leases[handle.LeaseID]; exists {
		cur.diff = diff
	}
	m.mu.Unlock()
	return diff, nil
}

// Teardown idempotently stops the managed AllowlistProxy, removes the lease record,
// and tears down the backend sandbox instance.
func (m *Manager) Teardown(ctx context.Context, handle spi.SandboxHandle) error {
	m.mu.Lock()
	l, ok := m.leases[handle.LeaseID]
	delete(m.leases, handle.LeaseID)
	m.mu.Unlock()
	if !ok {
		return nil
	}
	var firstErr error
	if l.proxy != nil {
		if err := l.proxy.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if err := l.backend.Teardown(ctx, l.handle); err != nil && firstErr == nil {
		firstErr = err
	}
	if l.leaseFilePath != "" {
		_ = os.Remove(l.leaseFilePath)
	}
	return firstErr
}

// ReapOrphans scans all registered backends AND local StateDir proxy UDS / lease files,
// reaping orphaned instances and returning per-backend reports.
func (m *Manager) ReapOrphans(ctx context.Context, policy spi.ReapPolicy) ([]spi.ReapReport, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	names := m.reg.Names()
	reports := make([]spi.ReapReport, 0, len(names)+1)

	for _, name := range names {
		backend, err := m.reg.Get(name)
		if err != nil {
			continue
		}
		rep, rerr := backend.ReapOrphans(ctx, policy)
		if rep.Backend == "" {
			rep.Backend = name
		}
		if rerr != nil {
			rep.Errors = append(rep.Errors, rerr.Error())
		}
		m.metrics.recordOrphansReaped(rep.Backend, len(rep.ReapedIDs))
		reports = append(reports, rep)
	}

	// Reap orphaned proxy UDS sockets and stale lease files in StateDir.
	if stateDir := strings.TrimSpace(m.cfg.StateDir); stateDir != "" {
		udsRep := m.reapStateDirOrphans(stateDir, policy)
		m.metrics.recordOrphansReaped(udsRep.Backend, len(udsRep.ReapedIDs))
		reports = append(reports, udsRep)
	}
	return reports, nil
}

func (m *Manager) reapStateDirOrphans(stateDir string, policy spi.ReapPolicy) spi.ReapReport {
	rep := spi.ReapReport{Backend: "proxy-uds"}
	entries, err := os.ReadDir(stateDir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			rep.Errors = append(rep.Errors, err.Error())
		}
		return rep
	}

	m.mu.RLock()
	activeSocks := make(map[string]struct{}, len(m.leases))
	activeLeases := make(map[string]struct{}, len(m.leases))
	for id, l := range m.leases {
		activeLeases[id] = struct{}{}
		if l.handle.ProxySocketPath != "" {
			activeSocks[filepath.Clean(l.handle.ProxySocketPath)] = struct{}{}
		}
	}
	m.mu.RUnlock()

	now := m.clock()
	for _, de := range entries {
		name := de.Name()
		fullPath := filepath.Join(stateDir, name)
		fi, err := os.Lstat(fullPath)
		if err != nil {
			continue
		}
		if policy.MaxAge > 0 && now.Sub(fi.ModTime().UTC()) < policy.MaxAge {
			continue
		}
		if strings.HasSuffix(name, ".sock") {
			if _, active := activeSocks[filepath.Clean(fullPath)]; active {
				continue
			}
			if !policy.DryRun {
				if rerr := os.Remove(fullPath); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
					rep.Errors = append(rep.Errors, rerr.Error())
					continue
				}
			}
			rep.ReapedIDs = append(rep.ReapedIDs, name)
		} else if strings.HasSuffix(name, ".lease.json") {
			leaseID := strings.TrimSuffix(name, ".lease.json")
			if _, active := activeLeases[leaseID]; active {
				continue
			}
			if !policy.DryRun {
				// Also clean referenced proxy socket if still on disk.
				if raw, rerr := os.ReadFile(fullPath); rerr == nil {
					var rec persistedLeaseRecord
					if json.Unmarshal(raw, &rec) == nil && rec.ProxySocketPath != "" {
						_ = os.Remove(rec.ProxySocketPath)
					}
				}
				if rerr := os.Remove(fullPath); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
					rep.Errors = append(rep.Errors, rerr.Error())
					continue
				}
			}
			rep.ReapedIDs = append(rep.ReapedIDs, leaseID)
		}
	}
	return rep
}

func (m *Manager) lookupTenantLease(ownerID, sessionID, leaseID string) (*managedLease, error) {
	m.mu.RLock()
	l, ok := m.leases[leaseID]
	m.mu.RUnlock()
	// Anti-enumeration: identical spi.ErrNotFound for missing lease, wrong session, or wrong owner.
	if !ok || l.ownerID == "" || l.ownerID != ownerID || l.sessionID != sessionID {
		return nil, spi.ErrNotFound
	}
	return l, nil
}

// GetDiff returns the structured WorkspaceDiff for (ownerID, sessionID, leaseID),
// enforcing strict tenant isolation (anti-enumeration spi.ErrNotFound on cross-tenant access).
func (m *Manager) GetDiff(ctx context.Context, ownerID, sessionID, leaseID string) (*spi.WorkspaceDiff, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	l, err := m.lookupTenantLease(ownerID, sessionID, leaseID)
	if err != nil {
		return nil, err
	}
	m.mu.RLock()
	cached := l.diff
	m.mu.RUnlock()
	if cached != nil {
		return cached, nil
	}
	return m.DiffOut(ctx, l.handle)
}

// ApplyDiff executes one of the 6 canonical diff-back governance modes with strict owner isolation.
func (m *Manager) ApplyDiff(ctx context.Context, ownerID, sessionID, leaseID string, req ApplyDiffRequest) (*ApplyDiffResult, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	l, err := m.lookupTenantLease(ownerID, sessionID, leaseID)
	if err != nil {
		return nil, err
	}

	if strings.TrimSpace(req.OutputDir) != "" || strings.TrimSpace(req.BaseDir) != "" {
		return nil, fmt.Errorf("%w: output_dir and base_dir are server-managed and cannot be specified by callers", spi.ErrInvalidArgument)
	}

	mode := req.Mode
	switch mode {
	case DiffModeDiscard:
		if err := m.Teardown(ctx, l.handle); err != nil {
			m.metrics.recordDiffApply(string(mode), "error")
			return nil, err
		}
		m.metrics.recordDiffApply(string(mode), "ok")
		return &ApplyDiffResult{Mode: mode, Discarded: true}, nil

	case DiffModePatchOnly, DiffModePatchExport:
		diff, err := m.GetDiff(ctx, ownerID, sessionID, leaseID)
		if err != nil {
			m.metrics.recordDiffApply(string(mode), "error")
			return nil, err
		}
		var outDir string
		if mode == DiffModePatchExport && strings.TrimSpace(m.cfg.StateDir) != "" {
			outDir = filepath.Join(m.cfg.StateDir, "patches", sanitizeStatePathSegment(l.sessionID), sanitizeStatePathSegment(l.leaseID))
		}
		pRes, err := PatchExport(diff, PatchExportOptions{
			OutputDir: outDir,
			OnEvent:   m.onEvent,
			Context:   ctx,
		})
		if err != nil {
			m.metrics.recordDiffApply(string(mode), "error")
			return nil, err
		}
		m.metrics.recordDiffApply(string(mode), "ok")
		return &ApplyDiffResult{Mode: mode, Patch: pRes}, nil

	case DiffModeMergeBack, DiffModeMergeSelect:
		diff, err := m.GetDiff(ctx, ownerID, sessionID, leaseID)
		if err != nil {
			m.metrics.recordDiffApply(string(mode), "error")
			return nil, err
		}
		sel := Selection{
			Files:   req.Files,
			HunkIDs: req.HunkIDs,
			All:     mode == DiffModeMergeBack,
		}
		var baseDir string
		if strings.TrimSpace(m.cfg.StateDir) != "" {
			if cand := strings.TrimSpace(l.handle.Metadata["base_dir"]); cand != "" && isPathContainedIn(cand, m.cfg.StateDir) {
				baseDir = cand
			}
		}
		mRes, err := MergeSelect(ctx, l.parentDir, l.handle.WorkspacePath, diff, sel, MergeOptions{
			AllowExternalSymlinks: m.cfg.AllowExternalSymlinks,
			BaseDir:               baseDir,
		})
		if err != nil {
			m.metrics.recordDiffApply(string(mode), "conflict")
			return nil, err
		}
		m.metrics.recordDiffApply(string(mode), "ok")
		return &ApplyDiffResult{Mode: mode, Merge: mRes}, nil

	case DiffModeBranchOut:
		diff, err := m.GetDiff(ctx, ownerID, sessionID, leaseID)
		if err != nil {
			m.metrics.recordDiffApply(string(mode), "error")
			return nil, err
		}
		var selPtr *Selection
		if len(req.Files) > 0 || len(req.HunkIDs) > 0 {
			selPtr = &Selection{Files: req.Files, HunkIDs: req.HunkIDs}
		}
		bName := req.BranchName
		if bName == "" {
			bName = "gag/subagent/" + leaseID
		}
		bRes, err := BranchOut(ctx, l.parentDir, diff, bName, BranchOutOptions{
			SandboxDir:            l.handle.WorkspacePath,
			Selection:             selPtr,
			ConflictPolicy:        req.ConflictPolicy,
			CommitMessage:         req.CommitMessage,
			AllowExternalSymlinks: m.cfg.AllowExternalSymlinks,
		})
		if err != nil {
			m.metrics.recordDiffApply(string(mode), "error")
			return nil, err
		}
		m.metrics.recordDiffApply(string(mode), "ok")
		return &ApplyDiffResult{Mode: mode, Branch: bRes}, nil

	default:
		return nil, fmt.Errorf("%w: unknown diff apply mode %q", spi.ErrInvalidArgument, mode)
	}
}

// Discard discards sandbox diffs and idempotently releases the lease under tenant isolation.
func (m *Manager) Discard(ctx context.Context, ownerID, sessionID, leaseID string) error {
	_, err := m.ApplyDiff(ctx, ownerID, sessionID, leaseID, ApplyDiffRequest{Mode: DiffModeDiscard})
	return err
}

// RESTHandler exposes the frozen control-plane diff endpoints:
//   - GET  /v1/sessions/{id}/sandboxes/{lid}/diff
//   - POST /v1/sessions/{id}/sandboxes/{lid}/apply
//   - POST /v1/sessions/{id}/sandboxes/{lid}/discard
//
// Enforces Cache-Control: private, no-store and anti-enumeration HTTP 404 on cross-tenant access.
func (m *Manager) RESTHandler(ownerFromRequest func(*http.Request) string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("Content-Type", "application/json; charset=utf-8")

		sessionID, leaseID, action, ok := parseSandboxRESTPath(r.URL.Path)
		if !ok {
			writeJSONError(w, http.StatusNotFound, "not_found", "resource not found")
			return
		}
		ownerID := ""
		if ownerFromRequest != nil {
			ownerID = strings.TrimSpace(ownerFromRequest(r))
		}
		if ownerID == "" {
			writeJSONError(w, http.StatusNotFound, "not_found", "resource not found")
			return
		}

		switch {
		case r.Method == http.MethodGet && action == "diff":
			diff, err := m.GetDiff(r.Context(), ownerID, sessionID, leaseID)
			if err != nil {
				writeSandboxHTTPError(w, err)
				return
			}
			_ = json.NewEncoder(w).Encode(diff)

		case r.Method == http.MethodPost && action == "apply":
			var wire applyDiffHTTPRequest
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&wire); err != nil {
				writeJSONError(w, http.StatusBadRequest, "invalid_request", err.Error())
				return
			}
			if strings.TrimSpace(wire.OutputDir) != "" || strings.TrimSpace(wire.BaseDir) != "" {
				writeJSONError(w, http.StatusBadRequest, "invalid_argument", "caller-supplied output_dir and base_dir are forbidden")
				return
			}
			req := ApplyDiffRequest{
				Mode:           wire.Mode,
				Files:          wire.Files,
				HunkIDs:        wire.HunkIDs,
				BranchName:     wire.BranchName,
				ConflictPolicy: wire.ConflictPolicy,
				CommitMessage:  wire.CommitMessage,
			}
			res, err := m.ApplyDiff(r.Context(), ownerID, sessionID, leaseID, req)
			if err != nil {
				writeSandboxHTTPError(w, err)
				return
			}
			_ = json.NewEncoder(w).Encode(res)

		case r.Method == http.MethodPost && action == "discard":
			if err := m.Discard(r.Context(), ownerID, sessionID, leaseID); err != nil {
				writeSandboxHTTPError(w, err)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"discarded": true, "lease_id": leaseID})

		default:
			writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		}
	})
}

func parseSandboxRESTPath(path string) (sessionID, leaseID, action string, ok bool) {
	trimmed := strings.Trim(path, "/")
	parts := strings.Split(trimmed, "/")
	// Expected: v1 / sessions / {id} / sandboxes / {lid} / {diff|apply|discard}
	if len(parts) != 6 || parts[0] != "v1" || parts[1] != "sessions" || parts[3] != "sandboxes" {
		return "", "", "", false
	}
	if parts[2] == "" || parts[4] == "" {
		return "", "", "", false
	}
	switch parts[5] {
	case "diff", "apply", "discard":
		return parts[2], parts[4], parts[5], true
	default:
		return "", "", "", false
	}
}

func writeSandboxHTTPError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, spi.ErrNotFound):
		writeJSONError(w, http.StatusNotFound, "not_found", "resource not found")
	case errors.Is(err, spi.ErrSymlinkEscape):
		writeJSONError(w, http.StatusUnprocessableEntity, ErrCodeSymlinkEscape, err.Error())
	case errors.Is(err, spi.ErrNotGitRepo):
		writeJSONError(w, http.StatusUnprocessableEntity, ErrCodeNotGitRepo, err.Error())
	case errors.Is(err, spi.ErrConflict):
		writeJSONError(w, http.StatusConflict, ErrCodeMergeConflict, err.Error())
	case errors.Is(err, spi.ErrInvalidArgument), errors.Is(err, ErrBinaryHunkSelectionUnsupported):
		writeJSONError(w, http.StatusBadRequest, "invalid_argument", err.Error())
	default:
		writeJSONError(w, http.StatusInternalServerError, "internal_error", err.Error())
	}
}

func writeJSONError(w http.ResponseWriter, status int, code, msg string) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"code":    code,
		"message": msg,
	})
}

func sanitizeStatePathSegment(raw string) string {
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "default"
	}
	return b.String()
}

func isPathContainedIn(target, root string) bool {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return false
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return false
	}
	realRoot := evalSymlinksBestEffort(absRoot)
	realTarget := evalSymlinksBestEffort(absTarget)
	rel, err := filepath.Rel(realRoot, realTarget)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

package workspace

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/peter061112/gag/pkg/security/netguard"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/telemetry"
)

// Metrics registers canonical workspace Prometheus metrics onto a telemetry.Registry.
type Metrics struct {
	ToolCallsTotal      *telemetry.CounterVec
	SecurityBlocksTotal *telemetry.CounterVec
	ExecPGIDKillsTotal  *telemetry.CounterVec
	LSPIdleShutdowns    *telemetry.CounterVec
}

// RegisterMetrics registers all workspace metric families onto reg.
func RegisterMetrics(reg *telemetry.Registry) (*Metrics, error) {
	if reg == nil {
		return nil, nil
	}
	m := &Metrics{}
	var err error
	m.ToolCallsTotal, err = reg.RegisterCounterVec(telemetry.MetricOpts{
		Name:   "gag_workspace_tool_calls_total",
		Help:   "Total workspace tool invocations by tool, backend, and status.",
		Labels: []string{"tool", "backend", "status"},
	})
	if err != nil {
		return nil, err
	}
	m.SecurityBlocksTotal, err = reg.RegisterCounterVec(telemetry.MetricOpts{
		Name:   "gag_workspace_security_blocks_total",
		Help:   "Total workspace security guardrail blocks by reason.",
		Labels: []string{"reason"},
	})
	if err != nil {
		return nil, err
	}
	m.ExecPGIDKillsTotal, err = reg.RegisterCounterVec(telemetry.MetricOpts{
		Name:   "gag_exec_pgid_kills_total",
		Help:   "Total exec process-group kills by trigger (timeout|cancel).",
		Labels: []string{"trigger"},
	})
	if err != nil {
		return nil, err
	}
	m.LSPIdleShutdowns, err = reg.RegisterCounterVec(telemetry.MetricOpts{
		Name:   "gag_lsp_idle_shutdowns_total",
		Help:   "Total idle LSP server shutdowns by language.",
		Labels: []string{"lang"},
	})
	if err != nil {
		return nil, err
	}
	return m, nil
}

// Config configures a Workspace tool engine.
type Config struct {
	// RootDir opens an OSRootFS backed by Go 1.27 os.Root when FS is nil.
	RootDir string
	// FS optionally provides a prebuilt WorkspaceFS (e.g., VirtualFS).
	FS WorkspaceFS

	// Profile controls which tool tiers are active (default ProfileCodeRW for OS, ProfileCodeRO for read-only/virtual).
	Profile Profile
	// ReadOnly forces fail-closed rejection on mutating tools even for OSRootFS.
	ReadOnly bool

	// SessionID and SpillDir mount an isolated read-only os.Root for the current
	// session's spill artifacts (accessible via "spill://<path>" or ".gag-spill/<path>").
	SessionID string
	SpillDir  string

	MaxReadLines           int
	MaxOutputBytes         int
	MaxScanLineBytes       int
	SensitiveDenylistExtra []string
	// SensitiveAllowlist is host-code-only (never exposed to tool arguments).
	SensitiveAllowlist []string
	SourceURLTemplate  string

	// Exec settings.
	ReadOnlyExecGuard bool
	ExecEnvAllowlist  map[string]string
	ExecKillGrace     time.Duration

	// NetGuard policy for sync_repo SSRF enforcement.
	NetGuardPolicy *netguard.Policy

	// Redactor for output credential scrubbing.
	Redactor *redactor.Redactor

	// LSP opt-in configuration (disabled by default).
	LSPEnabled     bool
	LSPIdleTimeout time.Duration
	LSPServers     []LSPServerConfig

	// Optional telemetry registry or pre-registered metrics.
	Registry *telemetry.Registry
	Metrics  *Metrics
}

// Workspace provides the 3-tier workspace toolset over an OS or virtual fs.FS backend.
type Workspace struct {
	mu        sync.RWMutex
	fs        WorkspaceFS
	spillFS   *OSRootFS
	ownsFS    bool
	cfg       Config
	sensitive *SensitivePolicy
	stamps    *stampTracker
	redactor  *redactor.Redactor
	roGuard   *ReadOnlyExecGuard
	netPolicy netguard.Policy
	metrics   *Metrics
	lsp       *LSPManager
}

// New constructs a Workspace from cfg.
func New(cfg Config) (*Workspace, error) {
	var wfs WorkspaceFS
	var ownsFS bool
	if cfg.FS != nil {
		wfs = cfg.FS
	} else if strings.TrimSpace(cfg.RootDir) != "" {
		osfs, err := OpenOSRootFS(cfg.RootDir, cfg.ReadOnly)
		if err != nil {
			return nil, err
		}
		wfs = osfs
		ownsFS = true
	} else {
		return nil, newCodeErr(CodeInvalidArgument, ErrInvalidArgument, "", "either RootDir or FS must be provided", nil)
	}

	if cfg.Profile == "" {
		if cfg.ReadOnly || wfs.ReadOnly() {
			cfg.Profile = ProfileCodeRO
		} else {
			cfg.Profile = ProfileCodeRW
		}
	}
	if cfg.MaxReadLines <= 0 {
		cfg.MaxReadLines = DefaultMaxReadLines
	}
	if cfg.MaxOutputBytes <= 0 {
		cfg.MaxOutputBytes = DefaultMaxOutputBytes
	}
	if cfg.MaxScanLineBytes <= 0 {
		cfg.MaxScanLineBytes = DefaultMaxScanLineBytes
	}
	if cfg.ExecKillGrace <= 0 {
		cfg.ExecKillGrace = 2 * time.Second
	}
	if cfg.LSPIdleTimeout <= 0 {
		cfg.LSPIdleTimeout = 5 * time.Minute
	}

	var spillFS *OSRootFS
	if strings.TrimSpace(cfg.SpillDir) != "" {
		sfs, err := OpenOSRootFS(cfg.SpillDir, true)
		if err != nil {
			if ownsFS {
				_ = wfs.Close()
			}
			return nil, fmt.Errorf("workspace: open spill root: %w", err)
		}
		spillFS = sfs
	}

	red := cfg.Redactor
	if red == nil {
		red = redactor.New()
	}

	netPol := netguard.Policy{
		Consumer: "workspace_sync_repo",
	}
	if cfg.NetGuardPolicy != nil {
		netPol = *cfg.NetGuardPolicy
		if netPol.Consumer == "" {
			netPol.Consumer = "workspace_sync_repo"
		}
	}

	metrics := cfg.Metrics
	if metrics == nil && cfg.Registry != nil {
		var err error
		metrics, err = RegisterMetrics(cfg.Registry)
		if err != nil {
			if spillFS != nil {
				_ = spillFS.Close()
			}
			if ownsFS {
				_ = wfs.Close()
			}
			return nil, err
		}
	}

	w := &Workspace{
		fs:        wfs,
		spillFS:   spillFS,
		ownsFS:    ownsFS,
		cfg:       cfg,
		sensitive: NewSensitivePolicy(cfg.SensitiveDenylistExtra, cfg.SensitiveAllowlist),
		stamps:    newStampTracker(),
		redactor:  red,
		roGuard:   NewReadOnlyExecGuard(),
		netPolicy: netPol,
		metrics:   metrics,
	}

	if cfg.LSPEnabled {
		w.lsp = NewLSPManager(LSPManagerConfig{
			RootDir:     wfs.RootDir(),
			Servers:     cfg.LSPServers,
			IdleTimeout: cfg.LSPIdleTimeout,
			EnvAllow:    cfg.ExecEnvAllowlist,
			Metrics:     metrics,
		})
	}
	return w, nil
}

// Close releases underlying os.Root handles and shuts down any active LSP servers.
func (w *Workspace) Close() error {
	if w == nil {
		return nil
	}
	var firstErr error
	if w.lsp != nil {
		if err := w.lsp.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.spillFS != nil {
		if err := w.spillFS.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		w.spillFS = nil
	}
	if w.ownsFS && w.fs != nil {
		if err := w.fs.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		w.fs = nil
	}
	return firstErr
}

// Backend returns "os" or "virtual".
func (w *Workspace) Backend() string {
	w.mu.RLock()
	defer w.mu.RUnlock()
	if w.fs == nil {
		return ""
	}
	return w.fs.Backend()
}

// Profile returns the workspace profile.
func (w *Workspace) Profile() Profile {
	return w.cfg.Profile
}

// L0Tools returns the tools mounted in L0 Zone 1 for this workspace's profile.
func (w *Workspace) L0Tools() []ToolSpec {
	return L0Zone1ToolsForProfile(w.cfg.Profile)
}

// ActiveTools returns all enabled tools for this workspace.
func (w *Workspace) ActiveTools() []ToolSpec {
	w.mu.RLock()
	ro := w.cfg.ReadOnly || (w.fs != nil && w.fs.ReadOnly())
	w.mu.RUnlock()
	return ActiveToolsForProfile(w.cfg.Profile, ro, w.cfg.LSPEnabled)
}

func (w *Workspace) activeFS() WorkspaceFS {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.fs
}

func (w *Workspace) recordToolCall(tool, status string) {
	if w.metrics != nil && w.metrics.ToolCallsTotal != nil {
		w.metrics.ToolCallsTotal.Inc(tool, w.Backend(), status)
	}
}

func (w *Workspace) recordSecurityBlock(reason string) {
	if w.metrics != nil && w.metrics.SecurityBlocksTotal != nil {
		w.metrics.SecurityBlocksTotal.Inc(reason)
	}
}

func (w *Workspace) recordExecPGIDKill(trigger string) {
	if w.metrics != nil && w.metrics.ExecPGIDKillsTotal != nil {
		w.metrics.ExecPGIDKillsTotal.Inc(trigger)
	}
}

// resolveTargetFS maps spill:// and .gag-spill/ paths to the isolated read-only
// session spill os.Root, rejecting cross-session traversal or mutating access.
func (w *Workspace) resolveTargetFS(rawPath string, mutate bool) (WorkspaceFS, string, bool, error) {
	isSpill := false
	inner := rawPath
	switch {
	case strings.HasPrefix(rawPath, "spill://"):
		isSpill = true
		inner = strings.TrimPrefix(rawPath, "spill://")
	case rawPath == ".gag-spill" || strings.HasPrefix(rawPath, ".gag-spill/"):
		isSpill = true
		inner = strings.TrimPrefix(strings.TrimPrefix(rawPath, ".gag-spill"), "/")
	}
	if !isSpill {
		rel, err := cleanRelPath(rawPath)
		if err != nil {
			w.recordSecurityBlock("path_escape")
			return nil, "", false, err
		}
		return w.activeFS(), rel, false, nil
	}
	if mutate {
		w.recordSecurityBlock("spill_write_blocked")
		return nil, "", true, securityBlockedErr("spill_write_blocked", rawPath, "spill directory is strictly read-only", ErrWorkspaceReadOnly)
	}
	w.mu.RLock()
	sfs := w.spillFS
	w.mu.RUnlock()
	if sfs == nil {
		w.recordSecurityBlock("spill_unconfigured")
		return nil, "", true, securityBlockedErr("spill_unconfigured", rawPath, "no spill directory mounted for current session", nil)
	}
	if inner == "" {
		inner = "."
	}
	rel, err := cleanRelPath(inner)
	if err != nil {
		w.recordSecurityBlock("spill_cross_session")
		return nil, "", true, securityBlockedErr("spill_cross_session", rawPath, "cross-session or escaping spill path blocked", err)
	}
	return sfs, rel, true, nil
}

func (w *Workspace) ensureWritable(tool, path string) error {
	w.mu.RLock()
	ro := w.cfg.ReadOnly || (w.fs != nil && w.fs.ReadOnly())
	w.mu.RUnlock()
	if w.cfg.Profile != ProfileCodeRW {
		w.recordSecurityBlock("profile_read_only")
		return newCodeErr(CodeWorkspaceReadOnly, ErrWorkspaceReadOnly, path, fmt.Sprintf("tool %s is disabled under profile %s", tool, w.cfg.Profile), nil)
	}
	if ro {
		w.recordSecurityBlock("backend_read_only")
		return newCodeErr(CodeWorkspaceReadOnly, ErrWorkspaceReadOnly, path, fmt.Sprintf("tool %s is disabled on read-only backend", tool), nil)
	}
	return nil
}

func (w *Workspace) checkSensitive(relPath string) error {
	if blocked, reason := w.sensitive.IsBlocked(relPath); blocked {
		w.recordSecurityBlock(reason)
		return securityBlockedErr(reason, relPath, "access to sensitive file is blocked", nil)
	}
	return nil
}

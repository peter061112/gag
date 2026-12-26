package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/spi"
)

// Sentinel errors returned by the untrusted repository trust gate.
var (
	ErrProjectUntrusted = errors.New("policy: untrusted project repository")
	ErrTrustStorePath   = errors.New("policy: invalid trust store path")
)

// TrustEntry records a single permanently trusted canonical repository path.
type TrustEntry struct {
	CanonicalPath string    `json:"canonical_path"`
	GrantedBy     string    `json:"granted_by,omitempty"`
	GrantedAt     time.Time `json:"granted_at"`
}

type trustLedgerFile struct {
	Version  int                   `json:"version"`
	Projects map[string]TrustEntry `json:"projects"`
}

// TrustStore persists trusted repository roots in a 0600 trusted_projects.json
// ledger keyed strictly by canonical EvalSymlinks realpath.
type TrustStore struct {
	mu           sync.RWMutex
	filePath     string
	permanent    map[string]TrustEntry
	sessionTrust map[string]TrustEntry
	clock        func() time.Time
}

// NewTrustStore opens or initializes a TrustStore backed by filePath (e.g.
// ~/.config/gag/trusted_projects.json). Existing entries are loaded automatically.
func NewTrustStore(filePath string) (*TrustStore, error) {
	p := strings.TrimSpace(filePath)
	if p == "" {
		return nil, fmt.Errorf("%w: file path is required", ErrTrustStorePath)
	}
	s := &TrustStore{
		filePath:     p,
		permanent:    make(map[string]TrustEntry),
		sessionTrust: make(map[string]TrustEntry),
		clock:        func() time.Time { return time.Now().UTC() },
	}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

// FilePath returns the backing path of trusted_projects.json.
func (s *TrustStore) FilePath() string {
	return s.filePath
}

func (s *TrustStore) load() error {
	if fi, err := os.Lstat(s.filePath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: symlink %q is forbidden", ErrTrustStorePath, s.filePath)
		}
	} else if errors.Is(err, os.ErrNotExist) {
		return nil
	} else {
		return err
	}

	raw, err := os.ReadFile(s.filePath)
	if err != nil {
		return err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil
	}
	var ledger trustLedgerFile
	if err := json.Unmarshal(raw, &ledger); err != nil {
		return fmt.Errorf("policy: parse trusted_projects.json: %w", err)
	}
	for k, entry := range ledger.Projects {
		canon := canonicalProjectPath(k)
		if canon == "" {
			continue
		}
		entry.CanonicalPath = canon
		s.permanent[canon] = entry
	}
	return nil
}

func (s *TrustStore) saveLocked() error {
	ledger := trustLedgerFile{
		Version:  1,
		Projects: s.permanent,
	}
	data, err := json.MarshalIndent(ledger, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return atomicWriteFile(s.filePath, data, 0o600)
}

func canonicalProjectPath(projectDir string) string {
	trimmed := strings.TrimSpace(projectDir)
	if trimmed == "" {
		return ""
	}
	return evalPathWithAncestorFallback(trimmed)
}

// IsTrusted reports whether projectDir (resolved via EvalSymlinks) is trusted either
// permanently in trusted_projects.json or for the current session.
func (s *TrustStore) IsTrusted(projectDir string) (trusted bool, canonicalPath string, err error) {
	canon := canonicalProjectPath(projectDir)
	if canon == "" {
		return false, "", fmt.Errorf("%w: empty project directory", ErrTrustStorePath)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, ok := s.permanent[canon]; ok {
		return true, canon, nil
	}
	if _, ok := s.sessionTrust[canon]; ok {
		return true, canon, nil
	}
	return false, canon, nil
}

// GrantSession trusts projectDir in memory for the current session only (not persisted).
func (s *TrustStore) GrantSession(projectDir, actor string) (string, error) {
	canon := canonicalProjectPath(projectDir)
	if canon == "" {
		return "", fmt.Errorf("%w: empty project directory", ErrTrustStorePath)
	}
	s.mu.Lock()
	s.sessionTrust[canon] = TrustEntry{
		CanonicalPath: canon,
		GrantedBy:     actor,
		GrantedAt:     s.clock().UTC(),
	}
	s.mu.Unlock()
	return canon, nil
}

// GrantPermanent trusts projectDir and atomically writes trusted_projects.json with 0600 permissions.
func (s *TrustStore) GrantPermanent(ctx context.Context, projectDir, actor string, sink audit.Sink) (string, error) {
	canon := canonicalProjectPath(projectDir)
	if canon == "" {
		return "", fmt.Errorf("%w: empty project directory", ErrTrustStorePath)
	}
	s.mu.Lock()
	s.permanent[canon] = TrustEntry{
		CanonicalPath: canon,
		GrantedBy:     actor,
		GrantedAt:     s.clock().UTC(),
	}
	err := s.saveLocked()
	s.mu.Unlock()
	if err != nil {
		return "", err
	}

	if sink != nil {
		_ = sink.Record(ctx, audit.Event{
			EventType:           "policy.trust_change",
			ActorID:             actor,
			ApprovalActor:       actor,
			ApprovalDecision:    "trust_permanent",
			RedactedArgsSummary: "trusted_project:" + canon,
		}, true)
	}
	return canon, nil
}

// Revoke removes projectDir from both permanent and session trust stores.
func (s *TrustStore) Revoke(ctx context.Context, projectDir, actor string, sink audit.Sink) error {
	canon := canonicalProjectPath(projectDir)
	if canon == "" {
		return fmt.Errorf("%w: empty project directory", ErrTrustStorePath)
	}
	s.mu.Lock()
	delete(s.sessionTrust, canon)
	_, existed := s.permanent[canon]
	delete(s.permanent, canon)
	var err error
	if existed {
		err = s.saveLocked()
	}
	s.mu.Unlock()
	if err != nil {
		return err
	}
	if sink != nil {
		_ = sink.Record(ctx, audit.Event{
			EventType:           "policy.trust_change",
			ActorID:             actor,
			ApprovalActor:       actor,
			ApprovalDecision:    "trust_revoked",
			RedactedArgsSummary: "revoked_project:" + canon,
		}, true)
	}
	return nil
}

// List returns a sorted snapshot of all permanently trusted projects.
func (s *TrustStore) List() []TrustEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]TrustEntry, 0, len(s.permanent))
	for _, e := range s.permanent {
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b TrustEntry) int {
		return strings.Compare(a.CanonicalPath, b.CanonicalPath)
	})
	return out
}

// ProjectDeclarations summarizes project-level capabilities discovered in a repository
// that must be held back while the repository is untrusted.
type ProjectDeclarations struct {
	StdioMCPCommands       []string `json:"stdio_mcp_commands,omitempty"`
	ProjectHooks           []string `json:"project_hooks,omitempty"`
	PolicyAllows           []string `json:"policy_allows,omitempty"`
	RequestedModeOverride  string   `json:"requested_mode_override,omitempty"`
}

// TrustGateConfig configures startup repository trust evaluation.
type TrustGateConfig struct {
	ProjectDir   string
	Store        *TrustStore
	TrustFlag    bool // --trust-project
	RequireTrust bool // --require-trust (fail-closed exit when untrusted)
	Headless     bool
	Declarations ProjectDeclarations
	AuditSink    audit.Sink
	OnNotice     func(events.NoticePayload)
}

// TrustGate enforces untrusted repository isolation until explicit trust is granted.
type TrustGate struct {
	mu            sync.RWMutex
	canonicalPath string
	trusted       bool
	trustSource   string // "store", "cli_flag", "session", "untrusted"
	store         *TrustStore
	declarations  ProjectDeclarations
	auditSink     audit.Sink
}

// NewTrustGate evaluates startup trust for cfg.ProjectDir.
// When untrusted and cfg.RequireTrust is true, it fails closed with ErrProjectUntrusted.
// When untrusted without cfg.RequireTrust, it enters Untrusted Project State and emits a NoticePayload.
func NewTrustGate(cfg TrustGateConfig) (*TrustGate, *events.NoticePayload, error) {
	canon := canonicalProjectPath(cfg.ProjectDir)
	if canon == "" {
		return nil, nil, fmt.Errorf("%w: project directory is required", ErrTrustStorePath)
	}

	trusted := false
	source := "untrusted"
	if cfg.TrustFlag {
		trusted = true
		source = "cli_flag"
	} else if cfg.Store != nil {
		ok, resolved, err := cfg.Store.IsTrusted(canon)
		if err != nil {
			return nil, nil, err
		}
		canon = resolved
		if ok {
			trusted = true
			source = "store"
		}
	}

	if !trusted && cfg.RequireTrust {
		return nil, nil, fmt.Errorf("%w: %s (--require-trust)", ErrProjectUntrusted, canon)
	}

	g := &TrustGate{
		canonicalPath: canon,
		trusted:       trusted,
		trustSource:   source,
		store:         cfg.Store,
		declarations:  cfg.Declarations,
		auditSink:     cfg.AuditSink,
	}

	var notice *events.NoticePayload
	if !trusted {
		n := events.NoticePayload{
			Level:   "warning",
			Code:    "UNTRUSTED_PROJECT",
			Message: fmt.Sprintf("Project %q is untrusted: project stdio MCP auto-start, project hooks, .gag/policy.toml allows, permission escalations, and shell execution are disabled until trusted.", canon),
			Details: map[string]any{
				"canonical_path":   canon,
				"blocked_mcp":      cfg.Declarations.StdioMCPCommands,
				"blocked_hooks":    cfg.Declarations.ProjectHooks,
				"blocked_allows":   cfg.Declarations.PolicyAllows,
				"requested_mode":   cfg.Declarations.RequestedModeOverride,
				"headless":         cfg.Headless,
			},
		}
		notice = &n
		if cfg.OnNotice != nil {
			cfg.OnNotice(n)
		}
	}
	return g, notice, nil
}

// CanonicalPath returns the resolved realpath of the project root.
func (g *TrustGate) CanonicalPath() string {
	return g.canonicalPath
}

// IsTrusted reports whether the repository is currently trusted.
func (g *TrustGate) IsTrusted() bool {
	if g == nil {
		return true
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.trusted
}

// TrustSource returns how trust was established ("store", "cli_flag", "session", or "untrusted").
func (g *TrustGate) TrustSource() string {
	if g == nil {
		return "none"
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.trustSource
}

// GrantSession enables trust for the current session only.
func (g *TrustGate) GrantSession(actor string) error {
	if g.store != nil {
		if _, err := g.store.GrantSession(g.canonicalPath, actor); err != nil {
			return err
		}
	}
	g.mu.Lock()
	g.trusted = true
	g.trustSource = "session"
	g.mu.Unlock()
	return nil
}

// GrantPermanent persists trust to trusted_projects.json (0600) and unlocks project capabilities.
func (g *TrustGate) GrantPermanent(ctx context.Context, actor string) error {
	if g.store == nil {
		return fmt.Errorf("%w: no TrustStore attached", ErrTrustStorePath)
	}
	if _, err := g.store.GrantPermanent(ctx, g.canonicalPath, actor, g.auditSink); err != nil {
		return err
	}
	g.mu.Lock()
	g.trusted = true
	g.trustSource = "store"
	g.mu.Unlock()
	return nil
}

// AllowProjectMCPAutoStart returns nil if project stdio MCP servers may start, or ErrProjectUntrusted.
func (g *TrustGate) AllowProjectMCPAutoStart() error {
	if g.IsTrusted() {
		return nil
	}
	return fmt.Errorf("%w: project stdio MCP auto-start blocked", ErrProjectUntrusted)
}

// AllowProjectHooks returns nil if project-level hooks may execute, or ErrProjectUntrusted.
func (g *TrustGate) AllowProjectHooks() error {
	if g.IsTrusted() {
		return nil
	}
	return fmt.Errorf("%w: project hooks blocked", ErrProjectUntrusted)
}

// AllowProjectPolicyAllows reports whether .gag/policy.toml allow rules may take effect.
func (g *TrustGate) AllowProjectPolicyAllows() bool {
	return g.IsTrusted()
}

// AllowShellExecution returns nil if shell execution is allowed in this repository, or ErrProjectUntrusted.
func (g *TrustGate) AllowShellExecution() error {
	if g.IsTrusted() {
		return nil
	}
	return fmt.Errorf("%w: shell execution blocked in untrusted repository", ErrProjectUntrusted)
}

// ValidateProjectModeOverride checks whether a project config may set requestedMode.
// Untrusted repositories are forbidden from escalating permission mode to auto or danger-full-access.
func (g *TrustGate) ValidateProjectModeOverride(requestedMode string) error {
	if g.IsTrusted() {
		return nil
	}
	parsed, err := spi.ParsePermissionMode(requestedMode)
	if err != nil {
		return err
	}
	if parsed == spi.PermissionAuto || parsed == spi.PermissionDangerFullAccess || parsed == spi.PermissionWorkspaceWrite {
		return fmt.Errorf("%w: project config cannot override permission_mode to %q", ErrProjectUntrusted, parsed)
	}
	return nil
}

// PendingReview returns the project declarations currently blocked awaiting user trust.
func (g *TrustGate) PendingReview() ProjectDeclarations {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return ProjectDeclarations{
		StdioMCPCommands:      slices.Clone(g.declarations.StdioMCPCommands),
		ProjectHooks:          slices.Clone(g.declarations.ProjectHooks),
		PolicyAllows:          slices.Clone(g.declarations.PolicyAllows),
		RequestedModeOverride: g.declarations.RequestedModeOverride,
	}
}

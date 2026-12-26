package policy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/security/taint"
)

// Sentinel errors returned by approval workflows and headless enforcement.
var (
	ErrPermissionDenied       = errors.New("policy: PERMISSION_DENIED")
	ErrHeadlessApprovalDenied = errors.New("policy: APPROVAL_REQUIRED_HEADLESS")
	ErrApprovalNotFound       = errors.New("policy: approval request not found")
	ErrProjectRuleRejected    = errors.New("policy: allow_project_rule rejected")
)

// CacheScope defines the lifetime and matching breadth of a cached approval decision.
type CacheScope string

const (
	ScopeOnce    CacheScope = "once"
	ScopeSession CacheScope = "session"
	ScopePrefix  CacheScope = "prefix"
	ScopeTool    CacheScope = "tool"
	ScopeNever   CacheScope = "never"
)

// Valid reports whether s is one of the 5 canonical CacheScope values.
func (s CacheScope) Valid() bool {
	switch s {
	case ScopeOnce, ScopeSession, ScopePrefix, ScopeTool, ScopeNever:
		return true
	default:
		return false
	}
}

// ApprovalDecisionKind enumerates the 5 cross-surface approval resolutions (FUN-127 §2.4).
type ApprovalDecisionKind string

const (
	ApprovalAllowOnce        ApprovalDecisionKind = "allow_once"
	ApprovalAllowSession     ApprovalDecisionKind = "allow_session"
	ApprovalAllowProjectRule ApprovalDecisionKind = "allow_project_rule"
	ApprovalDeny             ApprovalDecisionKind = "deny"
	ApprovalDenyWithFeedback ApprovalDecisionKind = "deny_with_feedback"
)

// Valid reports whether k is one of the 5 canonical approval decision kinds.
func (k ApprovalDecisionKind) Valid() bool {
	switch k {
	case ApprovalAllowOnce, ApprovalAllowSession, ApprovalAllowProjectRule, ApprovalDeny, ApprovalDenyWithFeedback:
		return true
	default:
		return false
	}
}

// HeadlessApprovalError is returned fail-closed when headless mode encounters an
// uncached ask decision or a taint-escalated high-risk action.
type HeadlessApprovalError struct {
	Code         string
	ToolName     string
	ToolCallID   string
	Reason       string
	TaintSources []string
	TaintBlocked bool
}

func (e *HeadlessApprovalError) Error() string {
	if e.TaintBlocked {
		return fmt.Sprintf("%s: tool %q blocked in headless mode (%s)", e.Code, e.ToolName, e.Reason)
	}
	return fmt.Sprintf("%s: tool %q requires interactive approval (%s)", e.Code, e.ToolName, e.Reason)
}

// Unwrap supports errors.Is against ErrHeadlessApprovalDenied and taint.ErrTaintEscalationBlocked.
func (e *HeadlessApprovalError) Unwrap() []error {
	if e.TaintBlocked {
		return []error{ErrHeadlessApprovalDenied, taint.ErrTaintEscalationBlocked, ErrPermissionDenied}
	}
	return []error{ErrHeadlessApprovalDenied, ErrPermissionDenied}
}

// ApprovalResolution records a user or programmatic resolution to an approval request
// originating from TUI, Go SDK, ACP, or Web UI.
type ApprovalResolution struct {
	RequestID   string
	ToolCallID  string
	ToolName    string
	Target      string // canonical path, command, command prefix, or host
	Surface     string // "tui", "sdk", "acp", "web", "cli"
	ActorID     string
	TenantID    string
	SessionID   string
	RunID       string
	Decision    ApprovalDecisionKind
	Scope       CacheScope // optional override (e.g. ScopePrefix / ScopeTool / ScopeNever)
	Feedback    string     // populated for deny_with_feedback
	TaintAware  bool       // true when user explicitly confirmed after reviewing taint sources
	ProjectRule *Rule      // optional explicit rule for allow_project_rule
}

// ApprovalLookupResult captures a matching decision from ApprovalStore.
type ApprovalLookupResult struct {
	Effect     Effect
	Scope      CacheScope
	Decision   ApprovalDecisionKind
	Feedback   string
	RequestID  string
	Surface    string
	Revoked    bool // true when an existing session/prefix/tool approval was revoked by taint
	RevokeNote string
}

type cachedApproval struct {
	requestID  string
	toolName   string
	target     string
	scope      CacheScope
	decision   ApprovalDecisionKind
	feedback   string
	surface    string
	actorID    string
	taintAware bool
	createdAt  time.Time
}

// ApprovalStore is a thread-safe cross-surface approval cache and request registry
// shared across TUI, Go SDK, ACP, and Web UI surfaces.
type ApprovalStore struct {
	mu       sync.Mutex
	seq      atomic.Uint64
	pending  map[string]events.ApprovalRequestPayload
	once     map[string]cachedApproval // keyed by tool_call_id
	session  map[string]cachedApproval // keyed by tool|canonical_target
	prefixes []cachedApproval          // ScopePrefix entries (command/path prefixes)
	tools    map[string]cachedApproval // ScopeTool entries keyed by toolName
	never    map[string]cachedApproval // ScopeNever deny entries keyed by tool|target or tool|*
	denials  map[string]cachedApproval // explicit deny/deny_with_feedback by tool_call_id
	sink     audit.Sink
	clock    func() time.Time
}

// NewApprovalStore constructs an empty cross-surface ApprovalStore.
func NewApprovalStore(sink audit.Sink) *ApprovalStore {
	return &ApprovalStore{
		pending: make(map[string]events.ApprovalRequestPayload),
		once:    make(map[string]cachedApproval),
		session: make(map[string]cachedApproval),
		tools:   make(map[string]cachedApproval),
		never:   make(map[string]cachedApproval),
		denials: make(map[string]cachedApproval),
		sink:    sink,
		clock:   func() time.Time { return time.Now().UTC() },
	}
}

// CreateRequest registers a new canonical events.ApprovalRequestPayload and returns it.
func (s *ApprovalStore) CreateRequest(toolCallID, toolName, target, reason, riskLevel string, taintSources []string) events.ApprovalRequestPayload {
	reqID := fmt.Sprintf("appr-%d", s.seq.Add(1))
	if riskLevel == "" {
		riskLevel = "medium"
	}
	payload := events.ApprovalRequestPayload{
		RequestID:    reqID,
		ToolCallID:   toolCallID,
		ToolName:     toolName,
		Reason:       reason,
		RiskLevel:    riskLevel,
		TaintSources: append([]string(nil), taintSources...),
		Items: []events.ApprovalItem{
			{
				ID:        reqID + "-1",
				Resource:  target,
				Action:    toolName,
				RiskLevel: riskLevel,
				Summary:   reason,
			},
		},
	}

	s.mu.Lock()
	s.pending[reqID] = payload
	s.mu.Unlock()
	return payload
}

// Pending returns a copy of the pending approval request for reqID, if present.
func (s *ApprovalStore) Pending(reqID string) (events.ApprovalRequestPayload, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.pending[reqID]
	return p, ok
}

// Record stores an approval resolution in the appropriate scope cache and writes an
// audit event when an audit.Sink is configured.
// For ApprovalAllowProjectRule, callers should use Engine.ResolveApproval so repository
// trust and enterprise non-weakening invariants are enforced before persisting .gag/policy.local.toml.
func (s *ApprovalStore) Record(ctx context.Context, res ApprovalResolution) error {
	if !res.Decision.Valid() {
		return fmt.Errorf("policy: invalid approval decision %q", res.Decision)
	}

	s.mu.Lock()
	if res.RequestID != "" {
		if pend, ok := s.pending[res.RequestID]; ok {
			if res.ToolCallID == "" {
				res.ToolCallID = pend.ToolCallID
			}
			if res.ToolName == "" {
				res.ToolName = pend.ToolName
			}
			if res.Target == "" && len(pend.Items) > 0 {
				res.Target = pend.Items[0].Resource
			}
			delete(s.pending, res.RequestID)
		}
	}

	scope := res.Scope
	if scope == "" {
		switch res.Decision {
		case ApprovalAllowOnce:
			scope = ScopeOnce
		case ApprovalAllowSession, ApprovalAllowProjectRule:
			scope = ScopeSession
		case ApprovalDeny, ApprovalDenyWithFeedback:
			scope = ScopeOnce
		}
	}
	if !scope.Valid() {
		s.mu.Unlock()
		return fmt.Errorf("policy: invalid approval cache scope %q", scope)
	}

	entry := cachedApproval{
		requestID:  res.RequestID,
		toolName:   res.ToolName,
		target:     res.Target,
		scope:      scope,
		decision:   res.Decision,
		feedback:   res.Feedback,
		surface:    res.Surface,
		actorID:    res.ActorID,
		taintAware: res.TaintAware,
		createdAt:  s.clock().UTC(),
	}

	switch res.Decision {
	case ApprovalAllowOnce:
		key := res.ToolCallID
		if key == "" {
			key = approvalSessionKey(res.ToolName, res.Target)
		}
		s.once[key] = entry
	case ApprovalAllowSession, ApprovalAllowProjectRule:
		switch scope {
		case ScopePrefix:
			s.prefixes = append(s.prefixes, entry)
		case ScopeTool:
			s.tools[res.ToolName] = entry
		case ScopeOnce:
			key := res.ToolCallID
			if key == "" {
				key = approvalSessionKey(res.ToolName, res.Target)
			}
			s.once[key] = entry
		default:
			s.session[approvalSessionKey(res.ToolName, res.Target)] = entry
		}
	case ApprovalDeny, ApprovalDenyWithFeedback:
		if scope == ScopeNever {
			k := approvalSessionKey(res.ToolName, res.Target)
			if res.Target == "" {
				k = approvalSessionKey(res.ToolName, "*")
			}
			s.never[k] = entry
		}
		if res.ToolCallID != "" {
			s.denials[res.ToolCallID] = entry
		}
	}
	sink := s.sink
	s.mu.Unlock()

	if sink != nil {
		summary := fmt.Sprintf("approval:%s scope=%s surface=%s tool=%s target=%s",
			res.Decision, scope, res.Surface, res.ToolName, res.Target)
		if res.Feedback != "" {
			summary += " feedback=" + res.Feedback
		}
		_ = sink.Record(ctx, audit.Event{
			EventType:           "policy.approval",
			ActorID:             res.ActorID,
			TenantID:            res.TenantID,
			SessionID:           res.SessionID,
			RunID:               res.RunID,
			ToolName:            res.ToolName,
			ApprovalID:          res.RequestID,
			ApprovalDecision:    string(res.Decision),
			ApprovalActor:       res.ActorID,
			RedactedArgsSummary: summary,
		}, true)
	}
	return nil
}

// Lookup inspects cached approvals for (toolCallID, toolName, target).
// When tainted && highRisk is true, session/prefix/tool cached auto-approvals are
// revoked and Lookup reports Revoked=true so the caller escalates to explicit ask/deny;
// only a taint-aware allow_once entry for the exact toolCallID may pass.
func (s *ApprovalStore) Lookup(toolCallID, toolName, target string, tainted, highRisk bool) (ApprovalLookupResult, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	// 1. Check explicit per-call denial (deny / deny_with_feedback).
	if toolCallID != "" {
		if entry, ok := s.denials[toolCallID]; ok {
			delete(s.denials, toolCallID)
			return ApprovalLookupResult{
				Effect:    EffectDeny,
				Scope:     entry.scope,
				Decision:  entry.decision,
				Feedback:  entry.feedback,
				RequestID: entry.requestID,
				Surface:   entry.surface,
			}, true
		}
	}

	// 2. Check ScopeNever cached denials (never allow).
	if entry, ok := s.never[approvalSessionKey(toolName, target)]; ok {
		return ApprovalLookupResult{
			Effect:    EffectDeny,
			Scope:     ScopeNever,
			Decision:  entry.decision,
			Feedback:  entry.feedback,
			RequestID: entry.requestID,
			Surface:   entry.surface,
		}, true
	}
	if entry, ok := s.never[approvalSessionKey(toolName, "*")]; ok {
		return ApprovalLookupResult{
			Effect:    EffectDeny,
			Scope:     ScopeNever,
			Decision:  entry.decision,
			Feedback:  entry.feedback,
			RequestID: entry.requestID,
			Surface:   entry.surface,
		}, true
	}

	// 3. Check exact one-shot allow_once (consumed atomically on use!).
	if toolCallID != "" {
		if entry, ok := s.once[toolCallID]; ok {
			if tainted && highRisk && !entry.taintAware {
				delete(s.once, toolCallID)
				return ApprovalLookupResult{
					Revoked:    true,
					Scope:      ScopeOnce,
					RevokeNote: "allow_once revoked by untrusted taint state",
				}, false
			}
			delete(s.once, toolCallID)
			return ApprovalLookupResult{
				Effect:    EffectAllow,
				Scope:     ScopeOnce,
				Decision:  entry.decision,
				RequestID: entry.requestID,
				Surface:   entry.surface,
			}, true
		}
	}

	// 4. Check reusable scopes: session, prefix, tool.
	var matched *cachedApproval
	if entry, ok := s.session[approvalSessionKey(toolName, target)]; ok {
		e := entry
		matched = &e
	}
	if matched == nil && target != "" {
		for i := range s.prefixes {
			pe := s.prefixes[i]
			if pe.toolName != "" && pe.toolName != toolName {
				continue
			}
			if matchesApprovalPrefix(pe.target, target) {
				e := pe
				matched = &e
				break
			}
		}
	}
	if matched == nil {
		if entry, ok := s.tools[toolName]; ok {
			e := entry
			matched = &e
		}
	}

	if matched == nil {
		return ApprovalLookupResult{}, false
	}

	// Taint revocation: session/prefix/tool cached approvals for high-risk actions
	// MUST be revoked when the session is tainted!
	if tainted && highRisk {
		return ApprovalLookupResult{
			Revoked:    true,
			Scope:      matched.scope,
			Decision:   matched.decision,
			RequestID:  matched.requestID,
			Surface:    matched.surface,
			RevokeNote: fmt.Sprintf("cached %s approval revoked due to tainted session state", matched.scope),
		}, false
	}

	return ApprovalLookupResult{
		Effect:    EffectAllow,
		Scope:     matched.scope,
		Decision:  matched.decision,
		RequestID: matched.requestID,
		Surface:   matched.surface,
	}, true
}

// ClearSession removes all reusable session/prefix/tool approvals.
func (s *ApprovalStore) ClearSession() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.session = make(map[string]cachedApproval)
	s.prefixes = nil
	s.tools = make(map[string]cachedApproval)
}

func approvalSessionKey(toolName, target string) string {
	return strings.TrimSpace(toolName) + "\x00" + strings.TrimSpace(target)
}

func matchesApprovalPrefix(prefix, target string) bool {
	p := strings.TrimSpace(prefix)
	t := strings.TrimSpace(target)
	if p == "" || t == "" {
		return false
	}
	if t == p {
		return true
	}
	if strings.HasSuffix(p, "/") {
		return strings.HasPrefix(t, p)
	}
	return strings.HasPrefix(t, p+" ") || strings.HasPrefix(t, p+"/")
}

// appendLocalProjectRule atomically appends rule to <workspaceRoot>/.gag/policy.local.toml
// using a temp file + 0600 chmod + fsync + rename (rejecting symlinks).
func appendLocalProjectRule(workspaceRoot string, rule Rule) (string, error) {
	if strings.TrimSpace(workspaceRoot) == "" {
		return "", fmt.Errorf("%w: empty workspace root", ErrProjectRuleRejected)
	}
	gagDir := filepath.Join(workspaceRoot, ".gag")
	if err := os.MkdirAll(gagDir, 0o700); err != nil {
		return "", fmt.Errorf("policy: create .gag dir: %w", err)
	}

	localPath := filepath.Join(gagDir, "policy.local.toml")
	if fi, err := os.Lstat(localPath); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: symlink %q is forbidden", ErrProjectRuleRejected, localPath)
	}

	var doc PolicyDocument
	if raw, err := os.ReadFile(localPath); err == nil {
		if _, decErr := toml.Decode(string(raw), &doc); decErr != nil {
			return "", fmt.Errorf("policy: decode existing policy.local.toml: %w", decErr)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}

	if rule.ID == "" {
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%s|%s", rule.Tool, rule.EffectivePathGlob(), rule.Command, rule.CommandPrefix, rule.Host)))
		rule.ID = "local-" + hex.EncodeToString(sum[:4])
	}
	doc.Rules = append(doc.Rules, rule)

	var buf bytes.Buffer
	if err := toml.NewEncoder(&buf).Encode(doc); err != nil {
		return "", fmt.Errorf("policy: encode policy.local.toml: %w", err)
	}

	if err := atomicWriteFile(localPath, buf.Bytes(), 0o600); err != nil {
		return "", err
	}
	return localPath, nil
}

func atomicWriteFile(dest string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(dest)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if fi, err := os.Lstat(dest); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("policy: refusing to write symlink target %q", dest)
	}

	tmp, err := os.CreateTemp(dir, ".gag-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	// Verify destination did not become a symlink before rename.
	if fi, err := os.Lstat(dest); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("policy: refusing to overwrite symlink %q", dest)
	}
	if err := os.Rename(tmpName, dest); err != nil {
		return err
	}
	cleanup = false

	// Best-effort enforce exact permissions without following symlinks.
	if f, err := os.OpenFile(dest, os.O_RDONLY|openNoFollowFlag(), 0); err == nil {
		_ = f.Chmod(perm)
		_ = f.Close()
	}
	return nil
}

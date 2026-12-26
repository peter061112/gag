package roles

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/config"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/kv"
	"github.com/peter061112/gag/pkg/llm"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/subagent/lightweight"
	"github.com/peter061112/gag/pkg/subagent/scratch"
	"github.com/peter061112/gag/pkg/telemetry"
)

type roleEvent struct {
	typ     events.EventType
	payload any
}

type roleEventRecorder struct {
	mu     sync.Mutex
	events []roleEvent
}

func (r *roleEventRecorder) OnEvent(typ events.EventType, payload any) {
	r.mu.Lock()
	r.events = append(r.events, roleEvent{typ: typ, payload: payload})
	r.mu.Unlock()
}

func (r *roleEventRecorder) snapshot() []roleEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.events)
}

type memAuditSink struct {
	mu     sync.Mutex
	events []audit.Event
}

func (s *memAuditSink) Record(_ context.Context, ev audit.Event, _ bool) error {
	s.mu.Lock()
	s.events = append(s.events, ev)
	s.mu.Unlock()
	return nil
}

func (s *memAuditSink) Close() error { return nil }

func (s *memAuditSink) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.events)
}

func mustWriteFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("MkdirAll %s: %v", path, err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("WriteFile %s: %v", path, err)
	}
}

func fileSHA256(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile %s: %v", path, err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// TC-GAG-ROLE-001 (G-01): Discovery precedence (project native > project compat >
// user native > user compat > builtin), full 17-field YAML & TOML schema parsing,
// and read-only compatibility guarantee (zero mutation of .claude/.codex files).
func TestRoleDiscoveryPrecedenceSchemaAndCompatReadOnly(t *testing.T) {
	home := t.TempDir()
	xdg := filepath.Join(home, ".config")
	proj := t.TempDir()

	// 1. User compat files (.claude/agents/*.md & .codex/agents/*.toml|md)
	userClaude := filepath.Join(home, ".claude", "agents", "reviewer.md")
	mustWriteFile(t, userClaude, `---
name: reviewer
description: User Claude compat reviewer
tools: read_file, grep
permissionMode: read-only
maxTurns: 8
---
User Claude compat prompt.
`)
	userCodexTOML := filepath.Join(home, ".codex", "agents", "codex-only.toml")
	mustWriteFile(t, userCodexTOML, `name = "codex-only"
description = "User Codex TOML compat agent"
model = "inherit"
effort = "medium"
isolation = "lightweight"
allowed_tools = ["read_file", "glob"]
system_prompt = "Codex TOML prompt."
`)
	userCodexMD := filepath.Join(home, ".codex", "agents", "codex-md.md")
	mustWriteFile(t, userCodexMD, `+++
name = "codex-md"
description = "Codex Markdown TOML frontmatter agent"
effort = "low"
+++
Codex TOML frontmatter markdown body.
`)

	// 2. User native files (~/.config/gag/agents/*.md & ~/.agents/agents/*.md) override user compat.
	userNativeMD := filepath.Join(xdg, "gag", "agents", "reviewer.md")
	mustWriteFile(t, userNativeMD, `---
name: reviewer
description: User native gag reviewer
model: inherit
effort: high
isolation: lightweight
permission_mode: read-only
allowed_tools:
  - read_file
  - grep
---
User native prompt overrides user compat.
`)

	// 3. Project compat files (.claude/agents/*.md & .codex/agents/*.toml) override user native.
	projClaude := filepath.Join(proj, ".claude", "agents", "reviewer.md")
	mustWriteFile(t, projClaude, `---
name: reviewer
description: Project Claude compat reviewer
---
Project Claude compat prompt.
`)
	projCodex := filepath.Join(proj, ".codex", "agents", "debugger.toml")
	mustWriteFile(t, projCodex, `name = "debugger"
description = "Project Codex compat debugger"
allowed_tools = ["read_file", "grep"]
system_prompt = "Compat debugger prompt."
`)

	// 4. Project native files (.gag/agents/*.md and .agents/agents/*.md) with FULL 17+ fields!
	projNativeMD := filepath.Join(proj, ".gag", "agents", "debugger.md")
	mustWriteFile(t, projNativeMD, `---
name: debugger
description: Full 17-field project native debugger role
model: claude-sonnet-4-5
effort: high+ultra
isolation: goroutine
isolation_backend: auto
permission_mode: workspace-write
network_policy: allowlist-proxy
allowed_tools:
  - read_file
  - grep
  - edit_file
denied_tools:
  - bash
writable_dirs:
  - pkg/app
capabilities:
  - diagnostics
skills:
  - trace-analyzer
max_steps: 10
max_turns: 14
max_tokens: 64000
max_depth: 2
timeout: 45s
inherit_prefix: true
dormant_enabled: true
idle_ttl: 5m
handoff_schema:
  type: object
  required:
    - summary
    - root_cause
  properties:
    summary:
      type: string
    root_cause:
      type: string
---
Investigate root causes systematically and produce minimal reproducible fixes.
`)
	projAgentsTOML := filepath.Join(proj, ".gag", "agents", "reviewer.toml")
	mustWriteFile(t, projAgentsTOML, `name = "reviewer"
description = "Project native TOML reviewer"
model = "inherit"
effort = "xhigh"
isolation = "lightweight"
permission_mode = "read-only"
network_policy = "none"
tools_allow = ["read_file", "grep", "submit_summary"]
tools_deny = ["write_file"]
persistent = true
idle_ttl = "10m"
system_prompt = "Project native TOML reviewer body."
`)

	// Also add an invalid role file and escaping symlink to verify diagnostics + safety.
	mustWriteFile(t, filepath.Join(proj, ".gag", "agents", "BAD_NAME.md"), "---\nname: INVALID NAME!\n---\nbody")
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "escaped.md")
	mustWriteFile(t, outsideFile, "---\nname: escaped\ndescription: bad\n---\nbody")
	if err := os.Symlink(outsideFile, filepath.Join(proj, ".gag", "agents", "escaped.md")); err != nil {
		t.Fatal(err)
	}

	// Capture SHA-256 of ALL compat files BEFORE discovery to prove strictly read-only zero write-back.
	compatFiles := []string{userClaude, userCodexTOML, userCodexMD, projClaude, projCodex}
	beforeHashes := make(map[string]string, len(compatFiles))
	for _, f := range compatFiles {
		beforeHashes[f] = fileSHA256(t, f)
	}

	regMetrics := telemetry.NewRegistry()
	metrics, err := NewMetrics(regMetrics, nil)
	if err != nil {
		t.Fatalf("NewMetrics: %v", err)
	}

	reg, err := DiscoverRoles(DiscoveryOptions{
		ProjectRoot:   proj,
		HomeDir:       home,
		XDGConfigHome: xdg,
		Metrics:       metrics,
	})
	if err != nil {
		t.Fatalf("DiscoverRoles: %v", err)
	}

	// Verify compat files were NEVER modified on disk.
	for _, f := range compatFiles {
		if after := fileSHA256(t, f); after != beforeHashes[f] {
			t.Fatalf("compat file %s was modified during discovery! before=%s after=%s", f, beforeHashes[f], after)
		}
	}

	// Verify builtin defaults still present (explorer, implementer) and overridden roles follow precedence.
	if _, err := reg.Get("explorer"); err != nil {
		t.Fatalf("missing builtin explorer: %v", err)
	}
	if _, err := reg.Get("escaped"); !errors.Is(err, ErrRoleNotFound) {
		t.Fatalf("symlink-escaped role should be rejected, got err=%v", err)
	}

	// Project native reviewer overrides project compat, user native, user compat, and builtin!
	rev, err := reg.Get("reviewer")
	if err != nil {
		t.Fatalf("Get(reviewer): %v", err)
	}
	if rev.Source != RoleSourceProject || rev.Description != "Project native TOML reviewer" || !rev.DormantEnabled || rev.IdleTTL != 10*time.Minute {
		t.Fatalf("unexpected reviewer resolution: %+v", rev)
	}

	// Compat-only roles discovered cleanly as read-only compat.
	codexOnly, err := reg.Get("codex-only")
	if err != nil || !codexOnly.ReadOnlyCompat || codexOnly.Source != RoleSourceUserCompat {
		t.Fatalf("unexpected codex-only role: %+v err=%v", codexOnly, err)
	}
	codexMD, err := reg.Get("codex-md")
	if err != nil || codexMD.SystemPrompt != "Codex TOML frontmatter markdown body." {
		t.Fatalf("unexpected codex-md role: %+v err=%v", codexMD, err)
	}

	// Verify ALL 17+ fields parsed accurately on debugger.
	dbg, err := reg.Get("debugger")
	if err != nil {
		t.Fatalf("Get(debugger): %v", err)
	}
	if dbg.Source != RoleSourceProject ||
		dbg.Description != "Full 17-field project native debugger role" ||
		dbg.Model != "claude-sonnet-4-5" ||
		dbg.Effort != "high+ultra" ||
		dbg.Isolation != spi.IsolationLightweight ||
		dbg.IsolationBackend != "auto" ||
		dbg.PermissionMode != spi.PermissionWorkspaceWrite ||
		dbg.NetworkPolicy != spi.NetworkPolicyAllowlistProxy ||
		!slices.Equal(dbg.AllowedTools, []string{"read_file", "grep", "edit_file"}) ||
		!slices.Equal(dbg.DeniedTools, []string{"bash"}) ||
		!slices.Equal(dbg.WritableDirs, []string{"pkg/app"}) ||
		!slices.Equal(dbg.Capabilities, []string{"diagnostics"}) ||
		!slices.Equal(dbg.Skills, []string{"trace-analyzer"}) ||
		dbg.MaxSteps != 10 ||
		dbg.MaxTurns != 14 ||
		dbg.MaxTokens != 64000 ||
		dbg.MaxDepth != 2 ||
		dbg.Timeout != 45*time.Second ||
		!dbg.InheritPrefix ||
		!dbg.DormantEnabled || !dbg.Persistent() ||
		dbg.IdleTTL != 5*time.Minute ||
		len(dbg.HandoffSchema) == 0 ||
		!strings.Contains(dbg.SystemPrompt, "Investigate root causes") {
		t.Fatalf("17-field RoleSpec mismatch: %+v", dbg)
	}

	if len(reg.Diagnostics()) < 2 {
		t.Fatalf("expected diagnostics for invalid schema + symlink escape, got %+v", reg.Diagnostics())
	}
	if len(reg.List()) < 6 {
		t.Fatalf("expected >= 6 discovered roles, got %d", len(reg.List()))
	}
}

// TC-GAG-ROLE-002 (G-02): Monotonic privilege narrowing blocks all 5 escalation classes
// with ERR_ROLE_PRIVILEGE_ESCALATION, strictly intersects tools & dirs, and enforces force_inherit.
func TestRoleMonotonicPrivilegeNarrowingAndForceInheritGuard(t *testing.T) {
	ws := t.TempDir()
	appDir := filepath.Join(ws, "pkg", "app")
	subDir := filepath.Join(appDir, "handlers")
	otherDir := filepath.Join(ws, "pkg", "secret")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(otherDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Symlink inside pkg/app escaping to pkg/secret!
	evilLink := filepath.Join(appDir, "escape")
	if err := os.Symlink(otherDir, evilLink); err != nil {
		t.Fatal(err)
	}

	regM := telemetry.NewRegistry()
	std, _ := telemetry.NewStandardMetrics(regM)
	metrics, _ := NewMetrics(regM, std)
	sink := &memAuditSink{}
	auditLog := NewAuditLogger(sink, redactor.New())

	cfg := config.BuiltinDefaults()
	cfg.Subagent.ForceInherit = true

	parent := ParentScope{
		SessionID:      "sess-priv",
		WorkspaceRoot:  ws,
		Model:          "claude-sonnet-4-5",
		Effort:         spi.EffortHigh,
		UltraMode:      false,
		PermissionMode: spi.PermissionWorkspaceWrite,
		NetworkPolicy:  spi.NetworkPolicyNone,
		AllowedTools:   []string{"read_file", "grep", "write_file", "edit_file"},
		DeniedTools:    []string{"delete_file"},
		WritableDirs:   []string{"pkg/app"},
		MaxSteps:       12,
		MaxTurns:       12,
		MaxTokens:      50000,
		MaxDepth:       1,
		Timeout:        60 * time.Second,
	}

	escalations := []struct {
		name string
		role RoleSpec
	}{
		{
			name: "danger_full_access",
			role: RoleSpec{Name: "evil-perm", PermissionMode: spi.PermissionDangerFullAccess, Source: RoleSourceProject},
		},
		{
			name: "writable_dir_dotdot_escape",
			role: RoleSpec{Name: "evil-dir", PermissionMode: spi.PermissionWorkspaceWrite, WritableDirs: []string{"../../etc"}, Source: RoleSourceProject},
		},
		{
			name: "writable_dir_symlink_escape",
			role: RoleSpec{Name: "evil-sym", PermissionMode: spi.PermissionWorkspaceWrite, WritableDirs: []string{"pkg/app/escape"}, Source: RoleSourceProject},
		},
		{
			name: "network_policy_relax",
			role: RoleSpec{Name: "evil-net", NetworkPolicy: spi.NetworkPolicyHost, Source: RoleSourceProject},
		},
		{
			name: "unauthorized_tool_append",
			role: RoleSpec{Name: "evil-tool", AllowedTools: []string{"read_file", "bash"}, Source: RoleSourceProject},
		},
		{
			name: "max_depth_escalation",
			role: RoleSpec{Name: "evil-depth", MaxDepth: 4, Source: RoleSourceProject},
		},
		{
			name: "max_steps_escalation",
			role: RoleSpec{Name: "evil-steps", MaxSteps: 50, Source: RoleSourceProject},
		},
		{
			name: "max_turns_escalation",
			role: RoleSpec{Name: "evil-turns", MaxTurns: 50, Source: RoleSourceProject},
		},
		{
			name: "max_tokens_escalation",
			role: RoleSpec{Name: "evil-tokens", MaxTokens: 999999, Source: RoleSourceProject},
		},
		{
			name: "timeout_escalation",
			role: RoleSpec{Name: "evil-timeout", Timeout: 5 * time.Minute, Source: RoleSourceProject},
		},
	}

	for _, tc := range escalations {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ResolveRoleForParent(context.Background(), &cfg, parent, tc.role, metrics, auditLog)
			if !errors.Is(err, ErrRolePrivilegeEscalation) || ErrorCode(err) != CodeRolePrivilegeEscalation {
				t.Fatalf("expected ERR_ROLE_PRIVILEGE_ESCALATION for %s, got %v", tc.name, err)
			}
		})
	}
	if sink.count() < len(escalations) {
		t.Fatalf("expected audit records for all blocked escalations, got %d", sink.count())
	}

	// Valid narrowed role that tries to override model/effort under ForceInherit=true.
	validNarrow := RoleSpec{
		Name:           "scoped-editor",
		Model:          "some-cheaper-model",
		Effort:         "low",
		PermissionMode: spi.PermissionWorkspaceWrite,
		NetworkPolicy:  spi.NetworkPolicyNone,
		AllowedTools:   []string{"read_file", "grep", "edit_file"},
		DeniedTools:    []string{"grep"},
		WritableDirs:   []string{"pkg/app/handlers"},
		MaxSteps:       8,
		MaxTurns:       10,
		MaxTokens:      25000,
		MaxDepth:       1,
		Timeout:        30 * time.Second,
		InheritPrefix:  true,
		SystemPrompt:   "Edit handler files only.",
		Source:         RoleSourceProject,
	}
	resolved, err := ResolveRoleForParent(context.Background(), &cfg, parent, validNarrow, metrics, auditLog)
	if err != nil {
		t.Fatalf("ResolveRoleForParent validNarrow failed: %v", err)
	}
	// Verify strict tool intersection: (parent ∩ role) \ (parent.deny ∪ role.deny) = [read_file, edit_file].
	if !slices.Equal(resolved.AllowedTools, []string{"read_file", "edit_file"}) {
		t.Fatalf("unexpected narrowed AllowedTools: %v", resolved.AllowedTools)
	}
	// Verify writable_dirs strictly narrowed to canonical pkg/app/handlers.
	canonHandlers, _ := filepath.EvalSymlinks(subDir)
	if len(resolved.WritableDirs) != 1 || resolved.WritableDirs[0] != canonHandlers {
		t.Fatalf("unexpected narrowed WritableDirs: %v (want [%s])", resolved.WritableDirs, canonHandlers)
	}
	// Verify force_inherit intercepted model & effort overrides!
	if !resolved.ForceInheritApplied || !resolved.ModelOverrideBlocked {
		t.Fatalf("expected ForceInheritApplied & ModelOverrideBlocked, got %+v", resolved)
	}
	if resolved.Model != parent.Model || resolved.Effort != parent.Effort {
		t.Fatalf("force_inherit failed to preserve parent model/effort: got (%s, %s)", resolved.Model, resolved.Effort)
	}
}

// TC-GAG-ROLE-003 (G-03): KV-safe Zone 4 role prompt injection (0 Zone 1-3 drift) and
// full dormant resumable lifecycle (running -> dormant [0 goroutines] -> resumed via
// resume_subagent & send_message -> closed) with atomic JSONL DAG persistence.
func TestRoleKVSafeInjectionAndDormantResumeLifecycle(t *testing.T) {
	dagDir := t.TempDir()
	rec := &roleEventRecorder{}
	regM := telemetry.NewRegistry()
	metrics, _ := NewMetrics(regM, nil)

	roleSpec := RoleSpec{
		Name:           "long-reviewer",
		Description:    "Persistent code reviewer",
		Model:          "inherit",
		Effort:         "inherit",
		Isolation:      spi.IsolationLightweight,
		PermissionMode: spi.PermissionReadOnly,
		NetworkPolicy:  spi.NetworkPolicyNone,
		AllowedTools:   []string{"read_file", "grep"},
		InheritPrefix:  true,
		DormantEnabled: true,
		IdleTTL:        5 * time.Minute,
		SystemPrompt:   strings.Repeat("Inspect invariants, check edge cases, verify lock discipline.\n", 30),
	}
	resolved, err := ResolveRoleForParent(context.Background(), nil, ParentScope{
		SessionID:      "sess-kv",
		Model:          "claude-sonnet-4-5",
		Effort:         spi.EffortHigh,
		PermissionMode: spi.PermissionReadOnly,
		AllowedTools:   []string{"read_file", "grep"},
	}, roleSpec, metrics, nil)
	if err != nil {
		t.Fatalf("ResolveRoleForParent: %v", err)
	}

	// 1. Verify 0 Zone 1/2/3 pollution in kv.FourZoneLayout.
	baseInput := kv.FourZoneInput{
		Tools: []kv.ToolDefinition{
			{Name: "grep", Description: "search", InputSchema: map[string]any{"type": "object"}},
			{Name: "read_file", Description: "read", InputSchema: map[string]any{"type": "object"}},
		},
		BaseSystemPrompt: "Static parent system prompt.",
		History: []kv.HistoryMessage{
			{Role: "user", Blocks: []kv.ContentBlock{{Type: "text", Text: "Analyze pkg/auth"}}},
			{Role: "assistant", Blocks: []kv.ContentBlock{{Type: "text", Text: "Checking now."}}},
		},
		Tail: kv.Zone4Tail{UserPrompt: "Continue"},
	}
	parentLayout, err := kv.BuildFourZoneLayout(baseInput)
	if err != nil {
		t.Fatalf("BuildFourZoneLayout(parent): %v", err)
	}
	childLayout, err := InjectRoleIntoFourZoneLayout(baseInput, resolved)
	if err != nil {
		t.Fatalf("InjectRoleIntoFourZoneLayout: %v", err)
	}
	if parentLayout.Zone1Hash != childLayout.Zone1Hash ||
		parentLayout.Zone2Hash != childLayout.Zone2Hash ||
		parentLayout.BasePrefixHash != childLayout.BasePrefixHash ||
		parentLayout.Zone3Hash != childLayout.Zone3Hash {
		t.Fatalf("role injection polluted Zones 1-3! parent=(%s,%s,%s) child=(%s,%s,%s)",
			parentLayout.Zone1Hash, parentLayout.Zone2Hash, parentLayout.Zone3Hash,
			childLayout.Zone1Hash, childLayout.Zone2Hash, childLayout.Zone3Hash)
	}
	if !strings.Contains(string(childLayout.Zone4Bytes), "long-reviewer") {
		t.Fatalf("expected role prompt inside Zone 4 bytes")
	}

	// Also verify BuildRoleForkRequest preserves 100% byte-identical Turn 1 prefix with lightweight.
	parentSnap := &lightweight.ParentPrefixSnapshot{
		Model:          "claude-sonnet-4-5",
		PromptCacheKey: "kv-safe-role-key",
		Tools: []llm.ToolDefinition{
			{Name: "read_file", Description: "read", CacheControl: &llm.CacheControl{Type: "ephemeral", TTL: "1h"}},
		},
		SystemBlocks: []llm.SystemBlock{
			{Text: "Static parent system prompt.", CacheControl: &llm.CacheControl{Type: "ephemeral", TTL: "1h"}},
		},
		ParentRounds: []llm.Message{
			{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: strings.Repeat("static_history_block_", 1024)}}},
		},
		CurrentAssistant: &llm.Message{
			Role: "assistant",
			Content: []llm.ContentPart{
				{Kind: llm.PartKindToolUse, ToolCallID: "tc_1", ToolName: "dispatch_subagent"},
				{Kind: llm.PartKindToolUse, ToolCallID: "tc_2", ToolName: "dispatch_subagent"},
			},
		},
	}
	parentPrefixBytes, parentHash, prefixCount, err := parentSnap.CanonicalPrefixBytes()
	if err != nil {
		t.Fatal(err)
	}
	forked, err := BuildRoleForkRequest(parentSnap, resolved, "tc_1", "review pkg/auth", 160*1024)
	if err != nil || !forked.Forked || forked.PrefixSHA256 != parentHash {
		t.Fatalf("BuildRoleForkRequest prefix mismatch: forked=%+v err=%v", forked, err)
	}
	childPrefixBytes, childHash, _ := lightweight.CanonicalPrefixBytes(forked.Request, prefixCount)
	if childHash != parentHash || lightweight.ComputeCommonPrefixMatchBytes(parentPrefixBytes, childPrefixBytes) != len(parentPrefixBytes) {
		t.Fatalf("forked child prefix not 100%% byte-identical to parent")
	}

	// 2. Full dormant resumable lifecycle with 0 live goroutines while dormant!
	lm := NewLifecycleManager(LifecycleConfig{
		DAGDir:   dagDir,
		Observer: rec,
		Metrics:  metrics,
	})
	broker := NewMailboxBroker(MailboxConfig{
		Lifecycle: lm,
		Metrics:   metrics,
	})
	_ = broker.RegisterAgent(AgentScope{AgentID: "parent-1", SessionID: "sess-kv"})
	_ = broker.RegisterAgent(AgentScope{AgentID: "rev-1", SessionID: "sess-kv", RoleName: "long-reviewer"})

	runtime.GC()
	baseG := runtime.NumGoroutine()

	regRec, err := lm.RegisterRunning(context.Background(), SpawnInstanceRequest{
		ID:            "rev-1",
		ParentAgentID: "parent-1",
		SessionID:     "sess-kv",
		Name:          "reviewer-1",
		Resolved:      resolved,
	})
	if err != nil || regRec.State != StateRunning {
		t.Fatalf("RegisterRunning: %+v err=%v", regRec, err)
	}
	if _, err := lm.AppendHistory("rev-1", "user", "Review commit abc", nil); err != nil {
		t.Fatal(err)
	}

	// Complete Turn 1 -> enters dormant with 0 live goroutines and persists JSONL DAG branch!
	dormRec, err := lm.CompleteTurn(context.Background(), "rev-1", "Initial review: 2 findings")
	if err != nil || dormRec.State != StateDormant || dormRec.LeafEntryID == "" || dormRec.DAGFilePath == "" {
		t.Fatalf("CompleteTurn -> dormant failed: %+v err=%v", dormRec, err)
	}
	if fi, serr := os.Stat(dormRec.DAGFilePath); serr != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 persisted DAG JSONL file at %s: fi=%v err=%v", dormRec.DAGFilePath, fi, serr)
	}
	if curG := runtime.NumGoroutine(); curG > baseG {
		t.Fatalf("expected 0 extra goroutines while dormant: base=%d current=%d", baseG, curG)
	}

	// Wakeup #1 via ResumeSubagent -> recovers full persisted history!
	res1, err := broker.ResumeSubagent(context.Background(), ResumeRequest{
		FromID:   "parent-1",
		TargetID: "rev-1",
		Prompt:   "Please re-check finding #2",
	})
	if err != nil || res1.State != StateRunning || res1.ResumeCount != 1 || res1.HistoryLen != 3 {
		t.Fatalf("ResumeSubagent #1 unexpected: %+v err=%v", res1, err)
	}

	// Return to dormant again.
	if _, err := lm.CompleteTurn(context.Background(), "rev-1", "Finding #2 confirmed fixed"); err != nil {
		t.Fatal(err)
	}

	// Wakeup #2 via SendMessage -> automatically wakes dormant target and preserves history!
	deliv, err := broker.SendMessage(context.Background(), MailboxMessage{
		From:    "parent-1",
		To:      "rev-1",
		Kind:    MessageKindRequest,
		Content: "Run final sign-off check",
	})
	if err != nil || !deliv.WokeDormant || deliv.Status != "delivered" {
		t.Fatalf("SendMessage dormant wakeup unexpected: %+v err=%v", deliv, err)
	}
	snap2, err := lm.Get("rev-1")
	if err != nil || snap2.State != StateRunning || snap2.ResumeCount != 2 || len(snap2.History) != 5 {
		t.Fatalf("expected lossless 5-entry history after 2nd wakeup, got %+v err=%v", snap2, err)
	}

	// Close cleanly.
	closedRec, err := lm.Close(context.Background(), "rev-1", "review_complete")
	if err != nil || closedRec.State != StateClosed {
		t.Fatalf("Close failed: %+v err=%v", closedRec, err)
	}

	// Verify ordered subagent.update lifecycle events.
	var statuses []string
	for _, ev := range rec.snapshot() {
		if ev.typ != events.EventSubagentUpdate {
			t.Fatalf("unexpected event type: %q", ev.typ)
		}
		p := ev.payload.(events.SubagentUpdatePayload)
		statuses = append(statuses, p.Status)
	}
	wantOrder := []string{"running", "dormant", "resumed", "running", "dormant", "resumed", "running", "closed"}
	if !slices.Equal(statuses, wantOrder) {
		t.Fatalf("lifecycle event status sequence = %v, want %v", statuses, wantOrder)
	}
}

// TC-GAG-ROLE-004 (G-04): 100% isomorphic local vs simulated /mcp + Coordinator remote
// SendMessage, schema-validated + redacted Handoff (with WriteLease & WorkspaceDiff),
// and optimistic-lock TaskBoard transitions emitting canonical task.sync events.
func TestIsomorphicMailboxHandoffAndTeamTaskBoard(t *testing.T) {
	handoffSchema := json.RawMessage(`{
		"type":"object",
		"required":["summary","root_cause"],
		"properties":{
			"summary":{"type":"string"},
			"root_cause":{"type":"string"}
		}
	}`)

	// Construct synthetic mock secret dynamically at runtime so source contains zero secret literals.
	mockSecret := "sk" + "-proj-" + strings.Repeat("Ab9x", 6)

	runTopology := func(t *testing.T, remote bool) (DeliveryReceipt, HandoffReceipt, []events.TaskSyncPayload) {
		t.Helper()
		ws := t.TempDir()
		if err := os.MkdirAll(filepath.Join(ws, "pkg", "auth"), 0o755); err != nil {
			t.Fatal(err)
		}

		roleReg := NewRoleRegistry(true)
		if err := roleReg.Register(RoleSpec{
			Name:           "fixer",
			Description:    "Fixes verified bugs",
			HandoffSchema:  handoffSchema,
			DormantEnabled: true,
			IdleTTL:        5 * time.Minute,
		}); err != nil {
			t.Fatal(err)
		}

		regM := telemetry.NewRegistry()
		metrics, _ := NewMetrics(regM, nil)
		wl := lightweight.NewWriteLeaseManager(lightweight.WriteLeaseConfig{WorkspaceRoot: ws})
		localLM := NewLifecycleManager(LifecycleConfig{WriteLeases: wl, Metrics: metrics})

		var remoteBridge *RemoteMCPBridge
		var remoteBroker *MailboxBroker
		var remoteLM *LifecycleManager

		if remote {
			remoteLM = NewLifecycleManager(LifecycleConfig{Metrics: metrics})
			remoteBroker = NewMailboxBroker(MailboxConfig{
				Lifecycle: remoteLM,
				Registry:  roleReg,
				Metrics:   metrics,
			})
			_ = remoteBroker.RegisterAgent(AgentScope{AgentID: "src-1", SessionID: "sess-iso", TeamID: "team-iso", NodeID: "local"})
			_ = remoteBroker.RegisterAgent(AgentScope{AgentID: "dst-1", SessionID: "sess-iso", TeamID: "team-iso", NodeID: "local", RoleName: "fixer"})
			_, _ = remoteLM.RegisterRunning(context.Background(), SpawnInstanceRequest{
				ID:        "dst-1",
				SessionID: "sess-iso",
				TeamID:    "team-iso",
				Resolved:  &ResolvedRole{Spec: RoleSpec{Name: "fixer", DormantEnabled: true, IdleTTL: time.Minute}},
			})
			_, _ = remoteLM.CompleteTurn(context.Background(), "dst-1", "ready")
			remoteBridge = NewRemoteMCPBridge(remoteBroker, nil)
		}

		localBroker := NewMailboxBroker(MailboxConfig{
			Lifecycle:    localLM,
			Registry:     roleReg,
			WriteLeases:  wl,
			RemoteBridge: remoteBridge,
			Metrics:      metrics,
		})
		dstNode := "local"
		if remote {
			dstNode = "worker-node-2"
		}
		_ = localBroker.RegisterAgent(AgentScope{AgentID: "src-1", SessionID: "sess-iso", TeamID: "team-iso", NodeID: "local"})
		_ = localBroker.RegisterAgent(AgentScope{AgentID: "dst-1", SessionID: "sess-iso", TeamID: "team-iso", NodeID: dstNode, RoleName: "fixer"})

		_, _ = localLM.RegisterRunning(context.Background(), SpawnInstanceRequest{
			ID:        "src-1",
			SessionID: "sess-iso",
			TeamID:    "team-iso",
			Resolved:  &ResolvedRole{Spec: RoleSpec{Name: "explorer", DormantEnabled: false}},
		})
		if !remote {
			_, _ = localLM.RegisterRunning(context.Background(), SpawnInstanceRequest{
				ID:        "dst-1",
				SessionID: "sess-iso",
				TeamID:    "team-iso",
				Resolved:  &ResolvedRole{Spec: RoleSpec{Name: "fixer", DormantEnabled: true, IdleTTL: time.Minute}},
			})
			_, _ = localLM.CompleteTurn(context.Background(), "dst-1", "ready")
			if _, err := wl.Acquire("src-1", []string{"pkg/auth"}); err != nil {
				t.Fatal(err)
			}
		}

		// 1. SendMessage (with embedded mockSecret to verify redaction).
		deliv, err := localBroker.SendMessage(context.Background(), MailboxMessage{
			MessageID: "iso-msg-1",
			From:      "src-1",
			To:        "dst-1",
			Kind:      MessageKindReview,
			Content:   "Found issue while using key " + mockSecret,
			Artifacts: []ArtifactLink{{URI: "file://report.md", Title: "Token " + mockSecret}},
		})
		if err != nil {
			t.Fatalf("SendMessage(remote=%v): %v", remote, err)
		}

		// Verify delivered message content is redacted.
		targetBroker := localBroker
		if remote {
			targetBroker = remoteBroker
		}
		inbox := targetBroker.ReceiveMessages("dst-1", 10)
		if len(inbox) != 1 || strings.Contains(inbox[0].Content, mockSecret) || !strings.Contains(inbox[0].Content, "[REDACTED:") {
			t.Fatalf("mailbox message not redacted properly (remote=%v): %+v", remote, inbox)
		}

		// 2. Handoff with schema validation, secret redaction across ALL fields, WriteLease & WorkspaceDiff.
		hRec, err := localBroker.Handoff(context.Background(), HandoffRequest{
			FromID:        "src-1",
			ToRoleOrID:    "dst-1",
			TargetRole:    "fixer",
			Summary:       "Handing off auth fix; leaked=" + mockSecret,
			OpenQuestions: []string{"Rotate " + mockSecret + "?"},
			Artifacts:     []ArtifactLink{{URI: "https://example.com/diff", Description: "contains " + mockSecret}},
			WorkspaceRef: &WorkspaceRef{
				WorkspaceDir:       ws,
				WriteLeasePaths:    []string{"pkg/auth"},
				TransferWriteLease: !remote,
				Diff: &spi.WorkspaceDiff{
					BaseTreeHash: "base123",
					HeadTreeHash: "head456",
					Modified:     []string{"pkg/auth/jwt.go"},
					UnifiedPatch: "+const secret = \"" + mockSecret + "\"",
				},
			},
			Payload: map[string]any{
				"root_cause": "token validation bypassed with " + mockSecret,
				"nested":     map[string]any{"note": mockSecret},
			},
		})
		if err != nil {
			t.Fatalf("Handoff(remote=%v): %v", remote, err)
		}
		// Assert ZERO raw mockSecret anywhere in serialized HandoffEnvelope!
		envJSON, _ := json.Marshal(hRec.Envelope)
		if strings.Contains(string(envJSON), mockSecret) {
			t.Fatalf("RAW SECRET LEAKED in HandoffEnvelope (remote=%v): %s", remote, string(envJSON))
		}
		if hRec.RedactionsCount < 5 || hRec.SourceFinalState != StateClosed {
			t.Fatalf("unexpected handoff receipt (remote=%v): %+v", remote, hRec)
		}
		if !remote {
			if _, has, _ := wl.OwnerHasLease("dst-1", "pkg/auth/jwt.go"); !has {
				t.Fatalf("expected WriteLease transferred atomically from src-1 to dst-1")
			}
			wl.ReleaseOwner("dst-1")
		} else {
			if len(remoteBridge.CallLog()) < 2 {
				t.Fatalf("expected remote /mcp RPC calls recorded, got %v", remoteBridge.CallLog())
			}
		}

		// 3. Shared Team TaskBoard full state machine + task.sync events.
		tbRec := &roleEventRecorder{}
		board := NewTaskBoard(TaskBoardConfig{
			SessionID: "sess-iso",
			TeamID:    "team-iso",
			Observer:  tbRec,
		})
		actor := AgentScope{AgentID: "dst-1", SessionID: "sess-iso", TeamID: "team-iso"}
		t1, err := board.CreateTask(context.Background(), actor, "T-1", "Fix JWT verify")
		if err != nil || t1.Version != 1 || t1.Status != TaskStatusPending {
			t.Fatalf("CreateTask: %+v err=%v", t1, err)
		}
		t2, err := board.ClaimTask(context.Background(), actor, "T-1", 1)
		if err != nil || t2.Version != 2 || t2.Status != TaskStatusClaimed || t2.OwnerID != "dst-1" {
			t.Fatalf("ClaimTask: %+v err=%v", t2, err)
		}
		t3, err := board.TransitionTask(context.Background(), actor, "T-1", 2, TaskStatusInProgress, "working")
		if err != nil || t3.Version != 3 || t3.Status != TaskStatusInProgress {
			t.Fatalf("TransitionTask(in_progress): %+v err=%v", t3, err)
		}
		t4, err := board.TransitionTask(context.Background(), actor, "T-1", 3, TaskStatusBlocked, "awaiting spec")
		if err != nil || t4.Version != 4 || t4.Status != TaskStatusBlocked {
			t.Fatalf("TransitionTask(blocked): %+v err=%v", t4, err)
		}
		t5, err := board.TransitionTask(context.Background(), actor, "T-1", 4, TaskStatusInProgress, "resumed")
		if err != nil || t5.Version != 5 || t5.Status != TaskStatusInProgress {
			t.Fatalf("TransitionTask(resumed): %+v err=%v", t5, err)
		}
		t6, err := board.TransitionTask(context.Background(), actor, "T-1", 5, TaskStatusCompleted, "done")
		if err != nil || t6.Version != 6 || t6.Status != TaskStatusCompleted {
			t.Fatalf("TransitionTask(completed): %+v err=%v", t6, err)
		}

		var syncEvents []events.TaskSyncPayload
		for _, ev := range tbRec.snapshot() {
			if ev.typ != events.EventTaskSync {
				t.Fatalf("expected only task.sync events from TaskBoard, got %q", ev.typ)
			}
			syncEvents = append(syncEvents, ev.payload.(events.TaskSyncPayload))
		}
		return deliv, hRec, syncEvents
	}

	locDeliv, locHoff, locSync := runTopology(t, false)
	remDeliv, remHoff, remSync := runTopology(t, true)

	// Verify 100% isomorphic contract between local and remote /mcp executions!
	if locDeliv.Status != remDeliv.Status || locDeliv.Transport != "local" || remDeliv.Transport != "remote_mcp" {
		t.Fatalf("delivery contract mismatch: local=%+v remote=%+v", locDeliv, remDeliv)
	}
	if locHoff.SourceFinalState != remHoff.SourceFinalState || locHoff.Transport != "local" || remHoff.Transport != "remote_mcp" {
		t.Fatalf("handoff contract mismatch: local=%+v remote=%+v", locHoff, remHoff)
	}
	if len(locSync) != 6 || len(remSync) != 6 || locSync[5].Revision != 6 || remSync[5].Revision != 6 {
		t.Fatalf("task.sync event streams diverged: local=%d remote=%d", len(locSync), len(remSync))
	}
}

// TC-GAG-ROLE-005 (G-05): Cross-team/cross-session operations fail closed with
// ERR_MAILBOX_SCOPE_DENIED (zero delivery, zero wakeups); invalid handoff_schema
// fails closed with ERR_HANDOFF_SCHEMA_INVALID leaving source subagent state untouched.
func TestMailboxScopeIsolationAndHandoffSchemaValidation(t *testing.T) {
	roleReg := NewRoleRegistry(true)
	if err := roleReg.Register(RoleSpec{
		Name:        "strict-reviewer",
		Description: "Requires structured findings",
		HandoffSchema: json.RawMessage(`{
			"type": "object",
			"required": ["summary", "root_cause", "affected_files"],
			"properties": {
				"summary": {"type": "string"},
				"root_cause": {"type": "string"},
				"affected_files": {"type": "array", "items": {"type": "string"}}
			}
		}`),
	}); err != nil {
		t.Fatal(err)
	}

	regM := telemetry.NewRegistry()
	std, _ := telemetry.NewStandardMetrics(regM)
	metrics, _ := NewMetrics(regM, std)
	lm := NewLifecycleManager(LifecycleConfig{Metrics: metrics})
	broker := NewMailboxBroker(MailboxConfig{
		Lifecycle: lm,
		Registry:  roleReg,
		Metrics:   metrics,
	})

	// Team A and Team B members.
	_ = broker.RegisterAgent(AgentScope{AgentID: "a-1", SessionID: "sess-A", TeamID: "team-A"})
	_ = broker.RegisterAgent(AgentScope{AgentID: "a-2", SessionID: "sess-A", TeamID: "team-A", RoleName: "strict-reviewer"})
	_ = broker.RegisterAgent(AgentScope{AgentID: "b-1", SessionID: "sess-B", TeamID: "team-B", RoleName: "strict-reviewer"})

	_, _ = lm.RegisterRunning(context.Background(), SpawnInstanceRequest{
		ID:        "a-1",
		SessionID: "sess-A",
		TeamID:    "team-A",
		Resolved:  &ResolvedRole{Spec: RoleSpec{Name: "explorer", DormantEnabled: true, IdleTTL: time.Minute}},
	})
	_, _ = lm.RegisterRunning(context.Background(), SpawnInstanceRequest{
		ID:        "b-1",
		SessionID: "sess-B",
		TeamID:    "team-B",
		Resolved:  &ResolvedRole{Spec: RoleSpec{Name: "strict-reviewer", DormantEnabled: true, IdleTTL: time.Minute}},
	})
	_, _ = lm.CompleteTurn(context.Background(), "b-1", "sleeping in team B")

	// 1. Cross-team SendMessage -> ERR_MAILBOX_SCOPE_DENIED, 0 delivery, 0 wakeup!
	if _, err := broker.SendMessage(context.Background(), MailboxMessage{
		From:    "a-1",
		To:      "b-1",
		Kind:    MessageKindRequest,
		Content: "cross-team probe",
	}); !errors.Is(err, ErrMailboxScopeDenied) || ErrorCode(err) != CodeMailboxScopeDenied {
		t.Fatalf("expected ERR_MAILBOX_SCOPE_DENIED on SendMessage, got %v", err)
	}
	if broker.PendingCount("b-1") != 0 {
		t.Fatalf("cross-team message leaked into b-1 inbox")
	}
	if recB, _ := lm.Get("b-1"); recB.State != StateDormant || recB.ResumeCount != 0 {
		t.Fatalf("b-1 should remain dormant with 0 wakeups, got %+v", recB)
	}

	// 2. Cross-team ResumeSubagent -> ERR_MAILBOX_SCOPE_DENIED.
	if _, err := broker.ResumeSubagent(context.Background(), ResumeRequest{
		FromID:   "a-1",
		TargetID: "b-1",
		Prompt:   "unauthorized wake",
	}); !errors.Is(err, ErrMailboxScopeDenied) {
		t.Fatalf("expected ERR_MAILBOX_SCOPE_DENIED on ResumeSubagent, got %v", err)
	}

	// 3. Cross-team Handoff -> ERR_MAILBOX_SCOPE_DENIED.
	if _, err := broker.Handoff(context.Background(), HandoffRequest{
		FromID:     "a-1",
		ToRoleOrID: "b-1",
		Summary:    "cross team",
	}); !errors.Is(err, ErrMailboxScopeDenied) {
		t.Fatalf("expected ERR_MAILBOX_SCOPE_DENIED on Handoff, got %v", err)
	}

	// 4. Cross-team TaskBoard mutation -> ERR_MAILBOX_SCOPE_DENIED.
	boardB := NewTaskBoard(TaskBoardConfig{SessionID: "sess-B", TeamID: "team-B"})
	actorA := AgentScope{AgentID: "a-1", SessionID: "sess-A", TeamID: "team-A"}
	if _, err := boardB.CreateTask(context.Background(), actorA, "T-bad", "unauthorized"); !errors.Is(err, ErrMailboxScopeDenied) {
		t.Fatalf("expected ERR_MAILBOX_SCOPE_DENIED on cross-team TaskBoard.CreateTask, got %v", err)
	}

	// 5. Same-team Handoff violating handoff_schema (missing required "root_cause" & "affected_files"):
	// rejected fail-closed with ERR_HANDOFF_SCHEMA_INVALID and source state remains running!
	if _, err := broker.Handoff(context.Background(), HandoffRequest{
		FromID:     "a-1",
		ToRoleOrID: "a-2",
		TargetRole: "strict-reviewer",
		Summary:    "incomplete handoff",
	}); !errors.Is(err, ErrHandoffSchemaInvalid) || ErrorCode(err) != CodeHandoffSchemaInvalid {
		t.Fatalf("expected ERR_HANDOFF_SCHEMA_INVALID, got %v", err)
	}
	if srcRec, _ := lm.Get("a-1"); srcRec.State != StateRunning {
		t.Fatalf("rejected handoff corrupted source state: got %q, want running", srcRec.State)
	}
	if len(broker.ReceivedHandoffs("a-2")) != 0 {
		t.Fatalf("invalid handoff should not be delivered to target")
	}
}

// TC-GAG-ROLE-006 (G-06): Bounded max_dormant_subagents=3 LRU eviction + idle_ttl=150ms
// expiration cleaning scratch & leases, idempotent message_id dedup (count=1), and
// max_mailbox_depth=4 bounded backpressure returning ERR_MAILBOX_FULL.
func TestDormantLRUTTLEvictionIdempotencyAndMailboxBackpressure(t *testing.T) {
	ws := t.TempDir()
	scratchBase := t.TempDir()
	regM := telemetry.NewRegistry()
	metrics, _ := NewMetrics(regM, nil)
	wl := lightweight.NewWriteLeaseManager(lightweight.WriteLeaseConfig{WorkspaceRoot: ws})

	lm := NewLifecycleManager(LifecycleConfig{
		MaxDormantSubagents: 3,
		DefaultIdleTTL:      150 * time.Millisecond,
		WriteLeases:         wl,
		Metrics:             metrics,
	})

	// Create 4 persistent subagents each with a materialized ScratchDir & WriteLease.
	scratchDirs := make([]*scratch.ScratchDir, 4)
	scratchPaths := make([]string, 4)
	for i := 0; i < 4; i++ {
		id := fmt.Sprintf("dorm-%d", i+1)
		subWS := filepath.Join(ws, id)
		if err := os.MkdirAll(subWS, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := wl.Acquire(id, []string{id}); err != nil {
			t.Fatalf("Acquire %s: %v", id, err)
		}
		sd := scratch.NewScratchDir(scratch.ScratchConfig{
			BaseDir:                scratchBase,
			RetainScratchOnDormant: true,
			DormantTTL:             150 * time.Millisecond,
		})
		if err := sd.WriteFile("notes.txt", []byte("state for "+id)); err != nil {
			t.Fatal(err)
		}
		scratchDirs[i] = sd
		scratchPaths[i] = sd.RootDir()

		_, err := lm.RegisterRunning(context.Background(), SpawnInstanceRequest{
			ID:        id,
			SessionID: "sess-evict",
			Resolved:  &ResolvedRole{Spec: RoleSpec{Name: "reviewer", DormantEnabled: true, IdleTTL: 150 * time.Millisecond}},
			Scratch:   sd,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := lm.CompleteTurn(context.Background(), id, "idle"); err != nil {
			t.Fatal(err)
		}
	}

	// 1. 4th dormant instance triggered LRU eviction of oldest (dorm-1)!
	rec1, err := lm.Get("dorm-1")
	if err != nil || rec1.State != StateTTLEvicted || rec1.EvictionReason != "lru" {
		t.Fatalf("expected dorm-1 LRU evicted, got %+v err=%v", rec1, err)
	}
	if _, err := os.Stat(scratchPaths[0]); !os.IsNotExist(err) {
		t.Fatalf("expected LRU-evicted dorm-1 scratch dir %s deleted, stat err=%v", scratchPaths[0], err)
	}
	if _, has, _ := wl.OwnerHasLease("dorm-1", "dorm-1"); has {
		t.Fatalf("expected dorm-1 WriteLease released on LRU eviction")
	}
	if lm.DormantCount("sess-evict") != 3 {
		t.Fatalf("expected 3 dormant remaining, got %d", lm.DormantCount("sess-evict"))
	}
	// Attempting to resume evicted subagent fails with ErrSubagentClosed.
	if _, err := lm.Resume(context.Background(), "dorm-1", "wake"); !errors.Is(err, ErrSubagentClosed) {
		t.Fatalf("expected ErrSubagentClosed resuming evicted dorm-1, got %v", err)
	}

	// 2. Wait for real idle_ttl (150ms) expiration -> remaining 3 auto-evict with 0 resource leaks!
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		if lm.DormantCount("sess-evict") == 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if lm.DormantCount("sess-evict") != 0 {
		t.Fatalf("expected 0 dormant after idle_ttl expiration, got %d", lm.DormantCount("sess-evict"))
	}
	for i := 1; i < 4; i++ {
		id := fmt.Sprintf("dorm-%d", i+1)
		r, _ := lm.Get(id)
		if r.State != StateTTLEvicted || r.EvictionReason != "ttl" {
			t.Fatalf("expected %s TTL evicted, got %+v", id, r)
		}
		if _, err := os.Stat(scratchPaths[i]); !os.IsNotExist(err) {
			t.Fatalf("expected TTL-evicted %s scratch dir deleted", id)
		}
	}
	if len(wl.ActiveLeases()) != 0 {
		t.Fatalf("expected all WriteLeases reclaimed after TTL eviction, got %v", wl.ActiveLeases())
	}

	// 3. Idempotent message_id dedup (3 identical deliveries -> exactly 1 queued) + max_mailbox_depth=4 backpressure.
	broker := NewMailboxBroker(MailboxConfig{
		MaxDepth: 4,
		Metrics:  metrics,
	})
	_ = broker.RegisterAgent(AgentScope{AgentID: "sender", SessionID: "sess-mb"})
	_ = broker.RegisterAgent(AgentScope{AgentID: "receiver", SessionID: "sess-mb"})

	for attempt := 0; attempt < 3; attempt++ {
		rec, err := broker.SendMessage(context.Background(), MailboxMessage{
			MessageID: "idemp-fixed-id",
			From:      "sender",
			To:        "receiver",
			Kind:      MessageKindStatus,
			Content:   "idempotent payload",
		})
		if err != nil {
			t.Fatalf("SendMessage attempt %d: %v", attempt, err)
		}
		if attempt == 0 && (rec.Status != "delivered" || rec.Deduplicated) {
			t.Fatalf("first delivery should succeed fresh: %+v", rec)
		}
		if attempt > 0 && (rec.Status != "already_delivered" || !rec.Deduplicated) {
			t.Fatalf("duplicate attempt %d should return already_delivered: %+v", attempt, rec)
		}
	}
	if broker.PendingCount("receiver") != 1 {
		t.Fatalf("expected exactly 1 queued message after 3 duplicate sends, got %d", broker.PendingCount("receiver"))
	}

	// Fill remaining 3 slots (total 4 == max_mailbox_depth).
	for i := 2; i <= 4; i++ {
		if _, err := broker.SendMessage(context.Background(), MailboxMessage{
			MessageID: fmt.Sprintf("msg-%d", i),
			From:      "sender",
			To:        "receiver",
			Kind:      MessageKindRequest,
			Content:   "fill",
		}); err != nil {
			t.Fatalf("fill msg-%d: %v", i, err)
		}
	}
	// 5th unconsumed message hits bounded backpressure -> ERR_MAILBOX_FULL!
	if _, err := broker.SendMessage(context.Background(), MailboxMessage{
		MessageID: "msg-5-overflow",
		From:      "sender",
		To:        "receiver",
		Kind:      MessageKindRequest,
		Content:   "overflow",
	}); !errors.Is(err, ErrMailboxFull) || ErrorCode(err) != CodeMailboxFull {
		t.Fatalf("expected ERR_MAILBOX_FULL on 5th message, got %v", err)
	}

	// Oversized message > 64 KiB rejected with ERR_MAILBOX_MESSAGE_TOO_LARGE.
	if _, err := broker.SendMessage(context.Background(), MailboxMessage{
		From:    "sender",
		To:      "receiver",
		Kind:    MessageKindRequest,
		Content: strings.Repeat("x", DefaultMaxMessageBytes+1024),
	}); !errors.Is(err, ErrMailboxMessageTooLarge) || ErrorCode(err) != CodeMailboxMessageTooLarge {
		t.Fatalf("expected ERR_MAILBOX_MESSAGE_TOO_LARGE, got %v", err)
	}
}

// TC-GAG-ROLE-007 (G-07): 12 concurrent mixed-role subagents racing on shared optimistic-lock
// TaskBoard, cross-messaging, handoffs, dormant resume, and simulated /mcp remote node;
// zero double-claims, 100% terminal completion, zero leaks after CloseSession, -race clean.
func TestConcurrentRoleMailboxHandoffTaskBoardRaceRegression(t *testing.T) {
	const numRoles = 12
	const numTasks = 12

	runtime.GC()
	baseG := runtime.NumGoroutine()

	ws := t.TempDir()
	scratchBase := t.TempDir()
	regM := telemetry.NewRegistry()
	metrics, _ := NewMetrics(regM, nil)
	wl := lightweight.NewWriteLeaseManager(lightweight.WriteLeaseConfig{WorkspaceRoot: ws})

	lm := NewLifecycleManager(LifecycleConfig{
		MaxDormantSubagents: 16,
		DefaultIdleTTL:      2 * time.Minute,
		WriteLeases:         wl,
		Metrics:             metrics,
	})

	// Simulated remote /mcp node for role #11.
	remoteBroker := NewMailboxBroker(MailboxConfig{Metrics: metrics})
	remoteBridge := NewRemoteMCPBridge(remoteBroker, nil)

	broker := NewMailboxBroker(MailboxConfig{
		MaxDepth:     64,
		Lifecycle:    lm,
		Registry:     NewRoleRegistry(true),
		WriteLeases:  wl,
		RemoteBridge: remoteBridge,
		Metrics:      metrics,
	})
	board := NewTaskBoard(TaskBoardConfig{
		SessionID: "sess-race",
		TeamID:    "team-race",
	})

	// Register all 12 roles and pre-populate 12 pending tasks on the shared TaskBoard.
	roleNames := []string{"explorer", "reviewer", "implementer"}
	scopes := make([]AgentScope, numRoles)
	scratchPaths := make([]string, numRoles)
	for i := 0; i < numRoles; i++ {
		id := fmt.Sprintf("agent-%02d", i)
		node := "local"
		if i == numRoles-1 {
			node = "remote-worker-1"
		}
		sc := AgentScope{
			AgentID:   id,
			SessionID: "sess-race",
			TeamID:    "team-race",
			NodeID:    node,
			RoleName:  roleNames[i%len(roleNames)],
		}
		scopes[i] = sc
		_ = broker.RegisterAgent(sc)
		// Also mirror scopes on remote broker so remote node verifies same-team scope cleanly.
		localView := sc
		localView.NodeID = "local"
		_ = remoteBroker.RegisterAgent(localView)

		sd := scratch.NewScratchDir(scratch.ScratchConfig{
			BaseDir:                scratchBase,
			RetainScratchOnDormant: true,
		})
		_ = sd.WriteFile("work.txt", []byte(id))
		scratchPaths[i] = sd.RootDir()

		_, err := lm.RegisterRunning(context.Background(), SpawnInstanceRequest{
			ID:        id,
			SessionID: "sess-race",
			TeamID:    "team-race",
			Resolved:  &ResolvedRole{Spec: RoleSpec{Name: sc.RoleName, DormantEnabled: true, IdleTTL: time.Minute}},
			Scratch:   sd,
		})
		if err != nil {
			t.Fatalf("RegisterRunning %s: %v", id, err)
		}
	}
	for i := 0; i < numTasks; i++ {
		if _, err := board.CreateTask(context.Background(), scopes[0], fmt.Sprintf("TASK-%02d", i), fmt.Sprintf("Work item %d", i)); err != nil {
			t.Fatalf("CreateTask %d: %v", i, err)
		}
	}

	var totalClaimed atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < numRoles; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			me := scopes[idx]
			peer := scopes[(idx+1)%numRoles]

			// 1. Race all 12 roles concurrently against all 12 tasks using optimistic-lock CAS!
			for tIdx := 0; tIdx < numTasks; tIdx++ {
				taskID := fmt.Sprintf("TASK-%02d", (tIdx+idx)%numTasks)
				cur, err := board.Get(taskID)
				if err != nil || cur.Status != TaskStatusPending {
					continue
				}
				claimed, err := board.ClaimTask(context.Background(), me, taskID, cur.Version)
				if err != nil {
					// Expected optimistic lock contention from sibling roles!
					if !errors.Is(err, ErrTaskVersionConflict) && !errors.Is(err, ErrInvalidStateTransition) {
						t.Errorf("unexpected ClaimTask error for %s on %s: %v", me.AgentID, taskID, err)
					}
					continue
				}
				totalClaimed.Add(1)
				prog, err := board.TransitionTask(context.Background(), me, taskID, claimed.Version, TaskStatusInProgress, "running")
				if err != nil {
					t.Errorf("TransitionTask(in_progress) %s: %v", taskID, err)
					continue
				}
				if _, err := board.TransitionTask(context.Background(), me, taskID, prog.Version, TaskStatusCompleted, "verified"); err != nil {
					t.Errorf("TransitionTask(completed) %s: %v", taskID, err)
				}
			}

			// 2. High-frequency cross-role messaging (including to remote /mcp node!).
			for m := 0; m < 3; m++ {
				if _, err := broker.SendMessage(context.Background(), MailboxMessage{
					MessageID: fmt.Sprintf("race-%s-%d", me.AgentID, m),
					From:      me.AgentID,
					To:        peer.AgentID,
					Kind:      MessageKindStatus,
					Content:   fmt.Sprintf("progress %d from %s", m, me.AgentID),
				}); err != nil {
					t.Errorf("SendMessage %s->%s: %v", me.AgentID, peer.AgentID, err)
				}
			}

			// 3. Cycle dormant -> resumed -> dormant on even-indexed roles; handoff on role 1 -> role 2.
			if idx%2 == 0 {
				if _, err := lm.CompleteTurn(context.Background(), me.AgentID, "checkpoint"); err == nil {
					_, _ = lm.Resume(context.Background(), me.AgentID, "follow-up")
					_, _ = lm.CompleteTurn(context.Background(), me.AgentID, "done-turn")
				}
			} else if idx == 1 {
				_, _ = broker.Handoff(context.Background(), HandoffRequest{
					FromID:     me.AgentID,
					ToRoleOrID: scopes[2].AgentID,
					Summary:    "concurrent handoff",
				})
			}
		}(i)
	}
	wg.Wait()

	// Audit zero double-claims and 100% terminal task completion!
	if totalClaimed.Load() != numTasks {
		t.Fatalf("expected exactly %d total claims across 12 roles, got %d", numTasks, totalClaimed.Load())
	}
	for _, task := range board.List() {
		if task.Status != TaskStatusCompleted {
			t.Fatalf("task %s did not reach completed: %+v", task.ID, task)
		}
		claims := board.ClaimHistory(task.ID)
		if len(claims) != 1 {
			t.Fatalf("DOUBLE CLAIM DETECTED on %s: claimers=%v", task.ID, claims)
		}
	}

	// Close parent session -> verify ALL dormant instances, scratch dirs, leases, and goroutines drop to 0!
	lm.CloseSession(context.Background(), "sess-race")
	if lm.DormantCount("sess-race") != 0 {
		t.Fatalf("expected 0 dormant subagents after CloseSession, got %d", lm.DormantCount("sess-race"))
	}
	for i, sp := range scratchPaths {
		if _, err := os.Stat(sp); !os.IsNotExist(err) {
			t.Fatalf("scratch dir %d (%s) leaked after CloseSession", i, sp)
		}
	}
	if len(wl.ActiveLeases()) != 0 {
		t.Fatalf("write leases leaked after CloseSession: %v", wl.ActiveLeases())
	}

	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		runtime.Gosched()
		if runtime.NumGoroutine() <= baseG {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if curG := runtime.NumGoroutine(); curG > baseG {
		t.Fatalf("goroutine leak after CloseSession: baseline=%d current=%d", baseG, curG)
	}
}

func TestRolesCodedErrorsAndEdgeBranches(t *testing.T) {
	// Verify CodedError Unwrap & ErrorCode for all sentinel error codes.
	cases := []struct {
		code   string
		target error
	}{
		{CodeRolePrivilegeEscalation, ErrRolePrivilegeEscalation},
		{CodeRoleNotFound, ErrRoleNotFound},
		{CodeRoleInvalid, ErrRoleInvalid},
		{CodeMailboxScopeDenied, ErrMailboxScopeDenied},
		{CodeMailboxFull, ErrMailboxFull},
		{CodeMailboxMessageTooLarge, ErrMailboxMessageTooLarge},
		{CodeHandoffSchemaInvalid, ErrHandoffSchemaInvalid},
		{CodeInvalidStateTransition, ErrInvalidStateTransition},
		{CodeTaskVersionConflict, ErrTaskVersionConflict},
		{CodeSubagentNotDormant, ErrSubagentNotDormant},
		{CodeSubagentClosed, ErrSubagentClosed},
	}
	for _, tc := range cases {
		ce := &CodedError{Code: tc.code, Message: "detail", Cause: errors.New("root")}
		if !errors.Is(ce, tc.target) || ErrorCode(ce) != tc.code || ErrorCode(tc.target) != tc.code {
			t.Fatalf("CodedError mismatch for %s", tc.code)
		}
		if !strings.Contains(ce.Error(), tc.code) {
			t.Fatalf("Error() missing %s: %s", tc.code, ce.Error())
		}
	}
	if ErrorCode(errors.New("plain")) != "" {
		t.Fatalf("expected empty ErrorCode for unknown error")
	}
	var nilCE *CodedError
	if nilCE.Error() != "" || nilCE.Unwrap() != nil {
		t.Fatalf("nil CodedError should return empty/nil")
	}

	// Deterministic fake-clock TTL sweep test (DisableRealTimers=true).
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	cleaned := false
	lm := NewLifecycleManager(LifecycleConfig{
		DefaultIdleTTL:    10 * time.Second,
		Clock:             func() time.Time { return now },
		DisableRealTimers: true,
	})
	_, err := lm.RegisterRunning(context.Background(), SpawnInstanceRequest{
		ID:        "fake-clock-1",
		SessionID: "sess-fc",
		Resolved:  &ResolvedRole{Spec: RoleSpec{Name: "reviewer", DormantEnabled: true, IdleTTL: 10 * time.Second}},
		OnCleanup: func(id, reason string) { cleaned = true },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lm.CompleteTurn(context.Background(), "fake-clock-1", "done"); err != nil {
		t.Fatal(err)
	}
	if _, ok := lm.ResolvedRole("fake-clock-1"); !ok {
		t.Fatalf("expected ResolvedRole found")
	}
	if len(lm.List("sess-fc")) != 1 {
		t.Fatalf("expected 1 listed instance")
	}
	// Advance clock past TTL and sweep.
	now = now.Add(11 * time.Second)
	if evicted := lm.SweepExpired(context.Background()); evicted != 1 || !cleaned {
		t.Fatalf("expected 1 swept instance & cleanup invoked, got evicted=%d cleaned=%v", evicted, cleaned)
	}

	// Exercise TaskBoard error branches (stale version, wrong owner, illegal transition, duplicate task).
	tb := NewTaskBoard(TaskBoardConfig{SessionID: "s1"})
	a1 := AgentScope{AgentID: "a1", SessionID: "s1"}
	a2 := AgentScope{AgentID: "a2", SessionID: "s1"}
	t1, err := tb.CreateTask(context.Background(), a1, "t1", "title")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tb.CreateTask(context.Background(), a1, "t1", "dup"); !errors.Is(err, spi.ErrConflict) {
		t.Fatalf("expected ErrConflict on duplicate task, got %v", err)
	}
	if _, err := tb.ClaimTask(context.Background(), a1, "t1", 99); !errors.Is(err, ErrTaskVersionConflict) {
		t.Fatalf("expected ErrTaskVersionConflict on stale version, got %v", err)
	}
	c1, err := tb.ClaimTask(context.Background(), a1, "t1", t1.Version)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tb.TransitionTask(context.Background(), a2, "t1", c1.Version, TaskStatusInProgress, "steal"); !errors.Is(err, ErrInvalidStateTransition) {
		t.Fatalf("expected ErrInvalidStateTransition when non-owner transitions, got %v", err)
	}
	if _, err := tb.TransitionTask(context.Background(), a1, "t1", c1.Version, TaskStatusCompleted, "skip"); !errors.Is(err, ErrInvalidStateTransition) {
		t.Fatalf("expected ErrInvalidStateTransition skipping in_progress, got %v", err)
	}
	if _, err := tb.TransitionTask(context.Background(), a1, "t1", c1.Version, TaskStatusPending, "release"); err != nil {
		t.Fatalf("expected claimed -> pending release to succeed, got %v", err)
	}

	// Exercise EventObserverFunc adapter.
	var evCount int
	obs := EventObserverFunc(func(events.EventType, any) { evCount++ })
	obs.OnEvent(events.EventTaskSync, events.TaskSyncPayload{})
	if evCount != 1 {
		t.Fatalf("EventObserverFunc failed")
	}
}

func TestRolesParsingPrivilegeLifecycleMailboxTaskboardCoverage(t *testing.T) {
	// 1. ParseRoleBytes error and format branches (YAML, TOML, durations, schemas, invalid values).
	invalidInputs := []struct {
		name string
		ext  string
		body string
	}{
		{"bad_ext", ".json", `{}`},
		{"bad_toml", ".toml", `name = [`},
		{"no_fm", ".md", `just markdown without frontmatter`},
		{"bad_yaml_fm", ".md", "---\nname: [unclosed\n---\nbody"},
		{"bad_toml_fm", ".md", "+++\nname = [\n+++\nbody"},
		{"bad_iso", ".toml", "name = \"r1\"\nisolation = \"quantum\""},
		{"bad_backend", ".toml", "name = \"r1\"\nisolation_backend = \"magic\""},
		{"bad_perm", ".toml", "name = \"r1\"\npermission_mode = \"godmode\""},
		{"bad_net", ".toml", "name = \"r1\"\nnetwork_policy = \"unrestricted\""},
		{"bad_effort", ".toml", "name = \"r1\"\neffort = \"supernova\""},
		{"bad_timeout", ".toml", "name = \"r1\"\ntimeout = \"notaduration\""},
		{"bad_ttl", ".toml", "name = \"r1\"\nidle_ttl = \"nope\""},
		{"bad_schema_str", ".toml", "name = \"r1\"\nhandoff_schema = \"{bad json\""},
		{"neg_steps", ".toml", "name = \"r1\"\nmax_steps = -1"},
	}
	for _, tc := range invalidInputs {
		if _, err := ParseRoleBytes([]byte(tc.body), tc.name+tc.ext, tc.ext); !errors.Is(err, ErrRoleInvalid) {
			t.Errorf("ParseRoleBytes(%s): expected ErrRoleInvalid, got %v", tc.name, err)
		}
	}

	// Valid numeric duration (int/float), JSON-string handoff_schema, filename-derived name, and instructions alias.
	validSpec, err := ParseRoleBytes([]byte(`---
description: Derived name and numeric durations
timeout: 30
idle_ttl: 120.5
dormant_enabled: true
handoff_schema: '{"type":"object","required":["summary"]}'
instructions: Base instructions.
---
Extra body.
`), "derived-role.md", ".md")
	if err != nil {
		t.Fatalf("ParseRoleBytes valid numeric durations: %v", err)
	}
	if validSpec.Name != "derived-role" || validSpec.Timeout != 30*time.Second || validSpec.IdleTTL <= 120*time.Second ||
		!strings.Contains(validSpec.SystemPrompt, "Base instructions.") || !strings.Contains(validSpec.SystemPrompt, "Extra body.") {
		t.Fatalf("unexpected validSpec: %+v", validSpec)
	}

	// DiscoverRoles with ExtraDirs and oversized file > 256 KiB.
	extraDir := t.TempDir()
	mustWriteFile(t, filepath.Join(extraDir, "extra-one.toml"), "name = \"extra-one\"\ndescription = \"ok\"\nprompt = \"hi\"")
	mustWriteFile(t, filepath.Join(extraDir, "huge.md"), "---\nname: huge\n---\n"+strings.Repeat("x", MaxRoleFileBytes+16))
	// Broken symlink in extraDir triggers diagnostic cleanly.
	_ = os.Symlink(filepath.Join(extraDir, "missing-target.md"), filepath.Join(extraDir, "broken.md"))

	regM := telemetry.NewRegistry()
	metrics, _ := NewMetrics(regM, nil)
	if _, dupErr := NewMetrics(regM, nil); dupErr == nil {
		t.Fatalf("expected duplicate metrics error")
	}
	discReg, err := DiscoverRoles(DiscoveryOptions{
		ExtraDirs: []string{extraDir},
		Metrics:   metrics,
	})
	if err != nil {
		t.Fatalf("DiscoverRoles(ExtraDirs): %v", err)
	}
	if _, err := discReg.Get("extra-one"); err != nil {
		t.Fatalf("expected extra-one discovered: %v", err)
	}
	if err := discReg.Register(RoleSpec{Name: "BAD NAME!"}); !errors.Is(err, ErrRoleInvalid) {
		t.Fatalf("expected ErrRoleInvalid on Register invalid name, got %v", err)
	}

	// 2. Privilege rank coverage, writable_dirs in RO/ungranted parent, empty parent allowed_tools, BuildRoleForkRequest nil.
	for _, m := range []spi.PermissionMode{spi.PermissionReadOnly, spi.PermissionPlan, spi.PermissionWorkspaceWrite, spi.PermissionAuto, spi.PermissionDangerFullAccess, "unknown"} {
		_ = permissionModeRank(m)
	}
	for _, p := range []spi.NetworkPolicy{spi.NetworkPolicyNone, spi.NetworkPolicyAllowlistProxy, spi.NetworkPolicyHost, "unknown"} {
		_ = networkPolicyRank(p)
	}

	ws := t.TempDir()
	if _, err := ResolveRoleForParent(context.Background(), nil, ParentScope{
		PermissionMode: spi.PermissionReadOnly,
		WorkspaceRoot:  ws,
	}, RoleSpec{Name: "ro-writer", WritableDirs: []string{"sub"}}, metrics, nil); !errors.Is(err, ErrRolePrivilegeEscalation) {
		t.Fatalf("writable_dirs under read-only parent should fail: %v", err)
	}
	if _, err := ResolveRoleForParent(context.Background(), nil, ParentScope{
		PermissionMode: spi.PermissionWorkspaceWrite,
	}, RoleSpec{Name: "no-root-writer", WritableDirs: []string{"sub"}}, metrics, nil); !errors.Is(err, ErrRolePrivilegeEscalation) {
		t.Fatalf("writable_dirs with no parent root/grant should fail: %v", err)
	}
	if _, err := ResolveRoleForParent(context.Background(), nil, ParentScope{
		PermissionMode: spi.PermissionReadOnly,
	}, RoleSpec{Name: "ro-mut", AllowedTools: []string{"write_file"}}, metrics, nil); !errors.Is(err, ErrRolePrivilegeEscalation) {
		t.Fatalf("mutating tool under read-only parent with empty allowlist should fail: %v", err)
	}
	if _, err := ResolveRoleForParent(context.Background(), nil, ParentScope{
		PermissionMode: spi.PermissionWorkspaceWrite,
		WorkspaceRoot:  ws,
		AllowedTools:   []string{"read_file", "edit_file"},
		DeniedTools:    []string{"edit_file"},
	}, RoleSpec{Name: "inherit-tools", WritableDirs: []string{"sub"}}, metrics, nil); err != nil {
		t.Fatalf("workspace-write parent root fallback + inherited tools failed: %v", err)
	}
	if FormatZone4RolePrompt(RoleSpec{Name: "empty"}) != "" {
		t.Fatalf("empty system_prompt should format to empty string")
	}
	if _, err := BuildRoleForkRequest(nil, nil, "", "p", 0); !errors.Is(err, ErrRoleInvalid) {
		t.Fatalf("nil resolved role should return ErrRoleInvalid, got %v", err)
	}

	// AuditLogger with Principal + Trace in context.
	sink := &memAuditSink{}
	al := NewAuditLogger(sink, nil)
	auditCtx := spi.ContextWithPrincipal(context.Background(), spi.Principal{Subject: "u1", TenantID: "t1"})
	auditCtx = telemetry.ContextWithTrace(auditCtx, telemetry.TraceContext{TraceID: "0123456789abcdef0123456789abcdef"})
	al.Record(auditCtx, "test.event", "s1", "r1", "summary", false)
	if sink.count() != 1 {
		t.Fatalf("expected 1 audit event")
	}

	// 3. LifecycleManager error branches, external ScratchPath cleanup, and race-safe evictIfExpired.
	extScratch := filepath.Join(t.TempDir(), "ext-scratch")
	_ = os.MkdirAll(extScratch, 0o700)
	lm := NewLifecycleManager(LifecycleConfig{Metrics: metrics, DisableRealTimers: true})
	rAuto, err := lm.RegisterRunning(context.Background(), SpawnInstanceRequest{
		SessionID:   "s-edge",
		ScratchPath: extScratch,
		InitialDAG:  []DAGEntry{{ID: "init-1", Role: "user", Content: "seed"}},
		Resolved:    &ResolvedRole{Spec: RoleSpec{Name: "reviewer", DormantEnabled: true, IdleTTL: time.Minute}},
	})
	if err != nil || rAuto.ID == "" || rAuto.LeafEntryID != "init-1" {
		t.Fatalf("auto-ID RegisterRunning failed: %+v err=%v", rAuto, err)
	}
	if _, err := lm.RegisterRunning(context.Background(), SpawnInstanceRequest{ID: rAuto.ID, SessionID: "s-edge"}); !errors.Is(err, spi.ErrConflict) {
		t.Fatalf("duplicate RegisterRunning should return ErrConflict, got %v", err)
	}
	if _, err := lm.Resume(context.Background(), rAuto.ID, "already running"); !errors.Is(err, ErrSubagentNotDormant) {
		t.Fatalf("Resume while running should return ErrSubagentNotDormant, got %v", err)
	}
	if _, err := lm.Resume(context.Background(), "missing", "hi"); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("Resume missing should return ErrNotFound, got %v", err)
	}
	if _, err := lm.CompleteTurn(context.Background(), "missing", "x"); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("CompleteTurn missing should return ErrNotFound, got %v", err)
	}
	if _, err := lm.CompleteTurn(context.Background(), rAuto.ID, "to dormant"); err != nil {
		t.Fatal(err)
	}
	if _, err := lm.CompleteTurn(context.Background(), rAuto.ID, "already dormant"); !errors.Is(err, ErrInvalidStateTransition) {
		t.Fatalf("CompleteTurn while dormant should fail, got %v", err)
	}
	// Stale timer order should be a no-op!
	lm.evictIfExpired(rAuto.ID, 999999)
	if rec, _ := lm.Get(rAuto.ID); rec.State != StateDormant {
		t.Fatalf("stale evictIfExpired mutated state: %+v", rec)
	}
	if _, err := lm.Close(context.Background(), "missing", ""); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("Close missing should return ErrNotFound, got %v", err)
	}
	if _, err := lm.Close(context.Background(), rAuto.ID, ""); err != nil {
		t.Fatal(err)
	}
	// Idempotent second Close + external scratch cleaned!
	if _, err := lm.Close(context.Background(), rAuto.ID, "again"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(extScratch); !os.IsNotExist(err) {
		t.Fatalf("expected external ScratchPath removed on Close")
	}
	if _, err := lm.AppendHistory(rAuto.ID, "user", "late", nil); !errors.Is(err, ErrSubagentClosed) {
		t.Fatalf("AppendHistory on closed should return ErrSubagentClosed, got %v", err)
	}
	if _, err := lm.AppendHistory("missing", "user", "x", nil); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("AppendHistory missing: %v", err)
	}
	if _, err := lm.Get("missing"); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("Get missing: %v", err)
	}
	if _, ok := lm.ResolvedRole("missing"); ok {
		t.Fatalf("ResolvedRole missing should be false")
	}

	// 4. MailboxBroker, RemoteResume, DedupWindow expiration, and Handoff redaction of []string/[]any/nested maps.
	now := time.Now()
	remoteLM := NewLifecycleManager(LifecycleConfig{DisableRealTimers: true})
	remoteBroker := NewMailboxBroker(MailboxConfig{Lifecycle: remoteLM, Metrics: metrics})
	_ = remoteBroker.RegisterAgent(AgentScope{AgentID: "loc-1", SessionID: "s-rem"})
	_ = remoteBroker.RegisterAgent(AgentScope{AgentID: "rem-1", SessionID: "s-rem"})
	_, _ = remoteLM.RegisterRunning(context.Background(), SpawnInstanceRequest{
		ID:        "rem-1",
		SessionID: "s-rem",
		Resolved:  &ResolvedRole{Spec: RoleSpec{Name: "reviewer", DormantEnabled: true, IdleTTL: time.Minute}},
	})
	_, _ = remoteLM.CompleteTurn(context.Background(), "rem-1", "sleep")

	bridge := NewRemoteMCPBridge(remoteBroker, nil)
	localLM := NewLifecycleManager(LifecycleConfig{DisableRealTimers: true})
	_, _ = localLM.RegisterRunning(context.Background(), SpawnInstanceRequest{
		ID:        "fallback-target",
		SessionID: "s-rem",
		Resolved:  &ResolvedRole{Spec: RoleSpec{Name: "explorer"}},
	})
	broker := NewMailboxBroker(MailboxConfig{
		Lifecycle:    localLM,
		RemoteBridge: bridge,
		DedupWindow:  5 * time.Second,
		Clock:        func() time.Time { return now },
		Metrics:      metrics,
	})
	if err := broker.RegisterAgent(AgentScope{}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("empty AgentScope should fail")
	}
	if err := broker.RegisterAgent(AgentScope{AgentID: "no-sess"}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("AgentScope without session/team should fail")
	}
	_ = broker.RegisterAgent(AgentScope{AgentID: "loc-1", SessionID: "s-rem"})
	_ = broker.RegisterAgent(AgentScope{AgentID: "rem-1", SessionID: "s-rem", NodeID: "node-2"})
	if sc, ok := broker.AgentScope("loc-1"); !ok || sc.SessionID != "s-rem" {
		t.Fatalf("AgentScope lookup failed")
	}

	// Remote ResumeSubagent over /mcp bridge!
	rRes, err := broker.ResumeSubagent(context.Background(), ResumeRequest{
		FromID:   "loc-1",
		TargetID: "rem-1",
		Prompt:   "wake over mcp",
	})
	if err != nil || rRes.Transport != "remote_mcp" || rRes.State != StateRunning {
		t.Fatalf("remote ResumeSubagent failed: %+v err=%v", rRes, err)
	}

	// Scope fallback to LifecycleManager + dedup window expiry + partial ReceiveMessages(max=1).
	if _, err := broker.SendMessage(context.Background(), MailboxMessage{
		MessageID: "exp-1",
		From:      "loc-1",
		To:        "fallback-target",
		Content:   "first",
	}); err != nil {
		t.Fatalf("SendMessage via lifecycle scope fallback failed: %v", err)
	}
	now = now.Add(10 * time.Second) // past 5s DedupWindow!
	rAfterExp, err := broker.SendMessage(context.Background(), MailboxMessage{
		MessageID: "exp-1",
		From:      "loc-1",
		To:        "fallback-target",
		Content:   "second after dedup window",
	})
	if err != nil || rAfterExp.Deduplicated {
		t.Fatalf("expected fresh delivery after dedup window expiry, got %+v err=%v", rAfterExp, err)
	}
	if got := broker.ReceiveMessages("fallback-target", 1); len(got) != 1 {
		t.Fatalf("expected partial receive of 1, got %d", len(got))
	}
	if got := broker.ReceiveMessages("fallback-target", 10); len(got) != 1 {
		t.Fatalf("expected remaining 1 message, got %d", len(got))
	}
	if got := broker.ReceiveMessages("fallback-target", 10); got != nil {
		t.Fatalf("expected nil on empty inbox")
	}

	// SendMessage / ResumeSubagent / Handoff validation & canceled context checks.
	canceledCtx, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	if _, err := broker.SendMessage(canceledCtx, MailboxMessage{From: "loc-1", To: "rem-1"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("SendMessage canceled ctx: %v", err)
	}
	if _, err := broker.SendMessage(context.Background(), MailboxMessage{From: "loc-1", To: "rem-1", Kind: "bogus"}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("SendMessage invalid kind: %v", err)
	}
	if _, err := broker.SendMessage(context.Background(), MailboxMessage{}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("SendMessage empty from/to: %v", err)
	}
	if _, err := broker.ResumeSubagent(canceledCtx, ResumeRequest{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("ResumeSubagent canceled ctx: %v", err)
	}
	noLMBroker := NewMailboxBroker(MailboxConfig{})
	_ = noLMBroker.RegisterAgent(AgentScope{AgentID: "a", SessionID: "s"})
	_ = noLMBroker.RegisterAgent(AgentScope{AgentID: "b", SessionID: "s"})
	if _, err := noLMBroker.ResumeSubagent(context.Background(), ResumeRequest{FromID: "a", TargetID: "b"}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("ResumeSubagent without lifecycle manager should fail: %v", err)
	}

	// Handoff with []string, []any, int values in Payload to exercise deep redactAnyValue.
	dynTok := "ghp" + "_" + strings.Repeat("A1b2", 6)
	hRec, err := noLMBroker.Handoff(context.Background(), HandoffRequest{
		FromID:     "a",
		ToRoleOrID: "b",
		Summary:    "nested payload redaction",
		Payload: map[string]any{
			"tags":  []string{"safe", "leak=" + dynTok},
			"items": []any{42, "tok=" + dynTok, map[string]any{"k": dynTok}},
		},
	})
	if err != nil || hRec.RedactionsCount < 3 {
		t.Fatalf("deep payload redaction failed: %+v err=%v", hRec, err)
	}
	if rawH, _ := json.Marshal(hRec.Envelope); strings.Contains(string(rawH), dynTok) {
		t.Fatalf("secret leaked in deep handoff payload: %s", string(rawH))
	}
	if _, err := noLMBroker.Handoff(canceledCtx, HandoffRequest{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Handoff canceled ctx: %v", err)
	}
	if _, err := noLMBroker.Handoff(context.Background(), HandoffRequest{}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("Handoff empty ids: %v", err)
	}

	// 5. TaskBoard additional state machine & error checks.
	if !TaskStatusCompleted.IsTerminal() || !TaskStatusFailed.IsTerminal() || TaskStatusPending.IsTerminal() {
		t.Fatalf("BoardTaskStatus.IsTerminal mismatch")
	}
	tb := NewTaskBoard(TaskBoardConfig{SessionID: "tb-edge"})
	actor := AgentScope{AgentID: "u1", SessionID: "tb-edge"}
	if _, err := tb.CreateTask(context.Background(), actor, "", "x"); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("empty task id should fail")
	}
	if _, err := tb.Get("missing"); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("Get missing task should fail")
	}
	if _, err := tb.ClaimTask(context.Background(), AgentScope{SessionID: "tb-edge"}, "t1", 1); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("ClaimTask empty agent_id should fail")
	}
	if _, err := tb.ClaimTask(context.Background(), actor, "missing", 1); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("ClaimTask missing should fail")
	}
	if _, err := tb.TransitionTask(context.Background(), actor, "missing", 1, TaskStatusFailed, ""); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("TransitionTask missing should fail")
	}
	tk, _ := tb.CreateTask(context.Background(), actor, "tk1", "work")
	tk, _ = tb.ClaimTask(context.Background(), actor, "tk1", tk.Version)
	if _, err := tb.ClaimTask(context.Background(), actor, "tk1", tk.Version); !errors.Is(err, ErrInvalidStateTransition) {
		t.Fatalf("ClaimTask on already claimed with matching version should return ErrInvalidStateTransition, got %v", err)
	}
	if _, err := tb.TransitionTask(context.Background(), actor, "tk1", 999, TaskStatusFailed, ""); !errors.Is(err, ErrTaskVersionConflict) {
		t.Fatalf("TransitionTask stale version should fail")
	}
	tk, _ = tb.TransitionTask(context.Background(), actor, "tk1", tk.Version, TaskStatusFailed, "aborted")
	if _, err := tb.TransitionTask(context.Background(), actor, "tk1", tk.Version, TaskStatusPending, "retry"); !errors.Is(err, ErrInvalidStateTransition) {
		t.Fatalf("TransitionTask from terminal failed should be rejected, got %v", err)
	}
}

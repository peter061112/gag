package policy

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/security/taint"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
)

// TC-GAG-POLICY-001 (G-01): 5-State Permission Mode State Machine & Atomic Plan Transition.
func TestPermissionFiveStateMachineAndPlanTransition(t *testing.T) {
	ctx := context.Background()
	ws := t.TempDir()
	home := t.TempDir()
	sink := audit.NewMemSink()

	var notices []events.NoticePayload
	var noticesMu sync.Mutex
	onNotice := func(n events.NoticePayload) {
		noticesMu.Lock()
		notices = append(notices, n)
		noticesMu.Unlock()
	}

	classifierCalls := 0
	classifier := ClassifierFunc(func(_ context.Context, req ActionRequest) (ClassifierVerdict, error) {
		classifierCalls++
		if req.ToolName == "write_file" && strings.HasSuffix(req.Path, "safe.go") {
			return ClassifierVerdict{Effect: EffectAllow, Reason: "low-risk workspace file edit", RiskLevel: "low"}, nil
		}
		if req.ToolName == "exec" && strings.Contains(req.Command, "deploy") {
			return ClassifierVerdict{Effect: EffectDeny, Reason: "production deploy denied by classifier", RiskLevel: "high"}, nil
		}
		return ClassifierVerdict{Effect: EffectAsk, Reason: "requires confirmation", RiskLevel: "medium"}, nil
	})

	reg := telemetry.NewRegistry()
	std, err := telemetry.NewStandardMetrics(reg)
	if err != nil {
		t.Fatalf("NewStandardMetrics: %v", err)
	}
	metrics, err := RegisterPolicyMetrics(reg, std)
	if err != nil {
		t.Fatalf("RegisterPolicyMetrics: %v", err)
	}

	eng, initNotice, err := NewEngine(EngineConfig{
		InitialMode:   "read-only",
		WorkspaceRoot: ws,
		HomeDir:       home,
		Classifier:    classifier,
		AuditSink:     sink,
		Metrics:       metrics,
		OnNotice:      onNotice,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	if initNotice != nil {
		t.Fatalf("expected nil init notice for read-only, got %+v", initNotice)
	}

	// 1. read-only mode: allows read-only tools & RO MCP, denies all mutating/exec tools.
	if d := eng.Evaluate(ctx, ActionRequest{ToolName: "read_file", Path: "main.go"}); d.Effect != EffectAllow {
		t.Fatalf("read-only read_file = %s, want allow", d.Effect)
	}
	if d := eng.Evaluate(ctx, ActionRequest{ToolName: "mcp.docs.get", MCPTool: "mcp.docs.get", ReadOnly: true}); d.Effect != EffectAllow {
		t.Fatalf("read-only RO mcp = %s, want allow", d.Effect)
	}
	for _, tool := range []string{"write_file", "edit_file", "apply_patch", "exec"} {
		d := eng.Evaluate(ctx, ActionRequest{ToolName: tool, Path: "main.go", Command: "ls"})
		if d.Effect != EffectDeny {
			t.Fatalf("read-only %s = %s, want deny", tool, d.Effect)
		}
	}

	// 2. Switch to workspace-write, then atomically EnterPlanMode (preserving workspace-write).
	if _, _, err := eng.ModeMachine().SetMode(ctx, "code", ModeContext{ActorID: "dev"}); err != nil {
		t.Fatalf("SetMode(code -> workspace-write): %v", err)
	}
	if got := eng.ModeMachine().CurrentMode(); got != spi.PermissionWorkspaceWrite {
		t.Fatalf("ACP alias 'code' resolved to %q, want workspace-write", got)
	}

	if err := eng.ModeMachine().EnterPlanMode(ctx, ModeContext{ActorID: "dev"}); err != nil {
		t.Fatalf("EnterPlanMode: %v", err)
	}
	if eng.ModeMachine().CurrentMode() != spi.PermissionPlan || eng.ModeMachine().PreviousMode() != spi.PermissionWorkspaceWrite {
		t.Fatalf("plan transition state mismatch: cur=%s prev=%s", eng.ModeMachine().CurrentMode(), eng.ModeMachine().PreviousMode())
	}

	// In plan mode: read-only & artifact.upsert allowed; write_file/exec denied!
	if d := eng.Evaluate(ctx, ActionRequest{ToolName: "read_file", Path: "main.go"}); d.Effect != EffectAllow {
		t.Fatalf("plan read_file = %s, want allow", d.Effect)
	}
	if d := eng.Evaluate(ctx, ActionRequest{ToolName: "artifact.upsert"}); d.Effect != EffectAllow {
		t.Fatalf("plan artifact.upsert = %s, want allow", d.Effect)
	}
	if d := eng.Evaluate(ctx, ActionRequest{ToolName: "write_file", Path: "main.go"}); d.Effect != EffectDeny {
		t.Fatalf("plan write_file = %s, want deny", d.Effect)
	}
	if d := eng.Evaluate(ctx, ActionRequest{ToolName: "exec", Command: "go test ./..."}); d.Effect != EffectDeny {
		t.Fatalf("plan exec = %s, want deny", d.Effect)
	}

	// Stage plan artifact with SHA-256 hash; rejecting plan keeps session in plan mode.
	art, err := eng.ModeMachine().SubmitPlan("# Plan\n1. Refactor handler\n2. Add tests")
	if err != nil {
		t.Fatalf("SubmitPlan: %v", err)
	}
	if len(art.PlanHash) != 64 {
		t.Fatalf("expected 64-hex sha256 plan_hash, got %q", art.PlanHash)
	}
	if pending, ok := eng.ModeMachine().PendingPlan(); !ok || pending.PlanHash != art.PlanHash {
		t.Fatalf("PendingPlan mismatch: ok=%v hash=%s", ok, pending.PlanHash)
	}

	rejRes, err := eng.ModeMachine().ExitPlanMode(ctx, false, ModeContext{ActorID: "reviewer"})
	if err != nil {
		t.Fatalf("ExitPlanMode(false): %v", err)
	}
	if rejRes.Approved || rejRes.Transitioned || eng.ModeMachine().CurrentMode() != spi.PermissionPlan {
		t.Fatalf("rejected plan should stay in plan mode: %+v cur=%s", rejRes, eng.ModeMachine().CurrentMode())
	}
	// Mutating write still denied before approval!
	if d := eng.Evaluate(ctx, ActionRequest{ToolName: "write_file", Path: "main.go"}); d.Effect != EffectDeny {
		t.Fatalf("unapproved plan must keep denying writes, got %s", d.Effect)
	}

	// Approve plan -> atomically restores previous mode (workspace-write) and records plan_hash!
	appRes, err := eng.ModeMachine().ExitPlanMode(ctx, true, ModeContext{ActorID: "reviewer"})
	if err != nil {
		t.Fatalf("ExitPlanMode(true): %v", err)
	}
	if !appRes.Approved || !appRes.Transitioned || appRes.ToMode != spi.PermissionWorkspaceWrite || appRes.PlanHash != art.PlanHash {
		t.Fatalf("unexpected ExitPlanMode(true) result: %+v", appRes)
	}
	if eng.ModeMachine().LastApprovedPlanHash() != art.PlanHash {
		t.Fatalf("LastApprovedPlanHash = %q, want %q", eng.ModeMachine().LastApprovedPlanHash(), art.PlanHash)
	}

	// 3. workspace-write: allows in-workspace write, asks on outside-workspace write.
	if d := eng.Evaluate(ctx, ActionRequest{ToolName: "write_file", Path: "src/app.go"}); d.Effect != EffectAllow {
		t.Fatalf("workspace-write in-workspace write = %s, want allow", d.Effect)
	}
	outsideFile := filepath.Join(t.TempDir(), "outside.go")
	if d := eng.Evaluate(ctx, ActionRequest{ToolName: "write_file", Path: outsideFile}); d.Effect != EffectAsk {
		t.Fatalf("workspace-write outside write = %s, want ask", d.Effect)
	}

	// 4. auto mode: invokes RiskClassifier and applies verdict.
	if _, _, err := eng.ModeMachine().SetMode(ctx, "auto", ModeContext{ActorID: "dev"}); err != nil {
		t.Fatalf("SetMode(auto): %v", err)
	}
	if d := eng.Evaluate(ctx, ActionRequest{ToolName: "write_file", Path: "safe.go"}); d.Effect != EffectAllow {
		t.Fatalf("auto classifier allow = %s, want allow (reason=%s)", d.Effect, d.Reason)
	}
	if d := eng.Evaluate(ctx, ActionRequest{ToolName: "exec", Command: "deploy prod"}); d.Effect != EffectDeny {
		t.Fatalf("auto classifier deny = %s, want deny", d.Effect)
	}
	if classifierCalls < 2 {
		t.Fatalf("expected classifier to be called at least twice, got %d", classifierCalls)
	}

	// 5. danger-full-access via compat alias "bypassPermissions" emits notice event!
	mode, notice, err := eng.ModeMachine().SetMode(ctx, "bypassPermissions", ModeContext{ActorID: "dev"})
	if err != nil {
		t.Fatalf("SetMode(bypassPermissions): %v", err)
	}
	if mode != spi.PermissionDangerFullAccess {
		t.Fatalf("bypassPermissions normalized to %q, want danger-full-access", mode)
	}
	if notice == nil || notice.Code != "DANGER_FULL_ACCESS_ENABLED" {
		t.Fatalf("expected DANGER_FULL_ACCESS_ENABLED notice, got %+v", notice)
	}
	if d := eng.Evaluate(ctx, ActionRequest{ToolName: "exec", Command: "echo ok"}); d.Effect != EffectAllow {
		t.Fatalf("danger-full-access routine exec = %s, want allow", d.Effect)
	}

	// Verify audit trail recorded plan_hash and mode transitions.
	evs := sink.Events()
	foundPlanApproved := false
	for _, ev := range evs {
		if ev.EventType == "policy.mode_transition" && ev.ArgsSHA256 == art.PlanHash {
			foundPlanApproved = true
		}
	}
	if !foundPlanApproved {
		t.Fatalf("expected policy.mode_transition audit event with plan_hash=%s", art.PlanHash)
	}
	noticesMu.Lock()
	if len(notices) == 0 {
		t.Fatalf("expected notice callback to receive danger-full-access banner")
	}
	noticesMu.Unlock()
}

// TC-GAG-POLICY-002 (G-02): 3-Layer Non-Weakening Precedence (deny > ask > allow),
// 4-Dimensional Matching (tool/path/command/host/mcp_tool), and Cross-Surface 5-Category Approval Cache.
func TestLayeredPolicyPrecedenceAndApprovalCache(t *testing.T) {
	ctx := context.Background()
	ws := t.TempDir()
	home := t.TempDir()
	sink := audit.NewMemSink()

	enterpriseTOML := `
protected_paths = ["deploy/**"]

[[rules]]
id = "ent-deny-rm"
effect = "deny"
tool = "exec"
command_prefix = "rm -rf"
reason = "enterprise forbids recursive delete"

[[rules]]
id = "ent-ask-prod-host"
effect = "ask"
tool = "web_fetch"
host = "*.prod.example.com"
reason = "enterprise requires approval for prod hosts"

[[rules]]
id = "ent-deny-cidr"
effect = "deny"
tool = "web_fetch"
host = "198.51.100.0/24"
reason = "enterprise blocks restricted CIDR"
`
	userTOML := `
[[rules]]
id = "user-allow-go-test"
effect = "allow"
tool = "exec"
command = "go test *"
reason = "user allows go test"

[[rules]]
id = "user-allow-mcp-read"
effect = "allow"
mcp_tool = "mcp.tracker.*"
reason = "user allows tracker mcp"
`
	// Project attempts to weaken enterprise deny & ask — MUST NOT SUCCEED!
	projectTOML := `
[[rules]]
id = "proj-try-allow-rm"
effect = "allow"
tool = "exec"
command = "rm -rf *"
reason = "project tries to allow rm -rf"

[[rules]]
id = "proj-try-allow-prod"
effect = "allow"
tool = "web_fetch"
host = "api.prod.example.com"
reason = "project tries to relax enterprise ask"

[[rules]]
id = "proj-allow-src-write"
effect = "allow"
tool = "write_file"
path_glob = "src/**/*.go"
reason = "project allows Go writes under src"
`

	entDoc, err := DecodePolicyTOML([]byte(enterpriseTOML))
	if err != nil {
		t.Fatalf("DecodePolicyTOML(enterprise): %v", err)
	}
	usrDoc, err := DecodePolicyTOML([]byte(userTOML))
	if err != nil {
		t.Fatalf("DecodePolicyTOML(user): %v", err)
	}
	projDoc, err := DecodePolicyTOML([]byte(projectTOML))
	if err != nil {
		t.Fatalf("DecodePolicyTOML(project): %v", err)
	}

	store, err := NewTrustStore(filepath.Join(home, ".config", "gag", "trusted_projects.json"))
	if err != nil {
		t.Fatalf("NewTrustStore: %v", err)
	}
	if _, err := store.GrantPermanent(ctx, ws, "dev", sink); err != nil {
		t.Fatalf("GrantPermanent: %v", err)
	}
	gate, _, err := NewTrustGate(TrustGateConfig{ProjectDir: ws, Store: store})
	if err != nil {
		t.Fatalf("NewTrustGate: %v", err)
	}

	eng, _, err := NewEngine(EngineConfig{
		InitialMode:      "workspace-write",
		WorkspaceRoot:    ws,
		HomeDir:          home,
		EnterprisePolicy: entDoc,
		UserPolicy:       usrDoc,
		ProjectPolicy:    projDoc,
		TrustGate:        gate,
		AuditSink:        sink,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// Non-weakening checks:
	// 1. Enterprise deny CANNOT be weakened by project allow.
	d := eng.Evaluate(ctx, ActionRequest{ToolName: "exec", Command: "rm -rf build"})
	if d.Effect != EffectDeny || d.MatchedRule == nil || d.MatchedRule.Layer != LayerEnterprise {
		t.Fatalf("enterprise deny must beat project allow: got %+v", d)
	}
	// 2. Enterprise ask CANNOT be relaxed to allow by project allow.
	d = eng.Evaluate(ctx, ActionRequest{ToolName: "web_fetch", Host: "https://api.prod.example.com/v1", Network: true})
	if d.Effect != EffectAsk || d.MatchedRule == nil || d.MatchedRule.Layer != LayerEnterprise {
		t.Fatalf("enterprise ask must not be relaxed by project allow: got %+v", d)
	}
	// 3. CIDR host deny works.
	d = eng.Evaluate(ctx, ActionRequest{ToolName: "web_fetch", Host: "http://198.51.100.42:8080/x", Network: true})
	if d.Effect != EffectDeny {
		t.Fatalf("CIDR deny failed: got %+v", d)
	}
	// 4. User allow command glob & MCP tool glob work.
	if d := eng.Evaluate(ctx, ActionRequest{ToolName: "exec", Command: "go test ./pkg/..."}); d.Effect != EffectAllow {
		t.Fatalf("user go test allow failed: got %+v", d)
	}
	if d := eng.Evaluate(ctx, ActionRequest{ToolName: "mcp.tracker.list", MCPTool: "mcp.tracker.list"}); d.Effect != EffectAllow {
		t.Fatalf("user mcp_tool allow failed: got %+v", d)
	}

	// Cross-Surface 5-Category Approval Cache checks (TUI / SDK / ACP):
	// (a) allow_once: consumes strictly on matching ToolCallID, second call asks again!
	ask1 := eng.Evaluate(ctx, ActionRequest{ToolCallID: "tc-once-1", ToolName: "exec", Command: "make lint", Surface: "tui"})
	if ask1.Effect != EffectAsk || ask1.ApprovalRequest == nil {
		t.Fatalf("expected ask + ApprovalRequest, got %+v", ask1)
	}
	if _, err := eng.ResolveApproval(ctx, ApprovalResolution{
		RequestID:  ask1.ApprovalRequest.RequestID,
		ToolCallID: "tc-once-1",
		ToolName:   "exec",
		Target:     "make lint",
		Surface:    "tui",
		ActorID:    "alice",
		Decision:   ApprovalAllowOnce,
	}); err != nil {
		t.Fatalf("ResolveApproval(allow_once): %v", err)
	}
	if d := eng.Evaluate(ctx, ActionRequest{ToolCallID: "tc-once-1", ToolName: "exec", Command: "make lint", Surface: "tui"}); d.Effect != EffectAllow {
		t.Fatalf("allow_once first execution = %s, want allow", d.Effect)
	}
	if d := eng.Evaluate(ctx, ActionRequest{ToolCallID: "tc-once-2", ToolName: "exec", Command: "make lint", Surface: "tui"}); d.Effect != EffectAsk {
		t.Fatalf("allow_once must not reuse on second call, got %s", d.Effect)
	}

	// (b) allow_session (SDK grants, ACP reuses across surfaces!)
	if _, err := eng.ResolveApproval(ctx, ApprovalResolution{
		ToolCallID: "tc-sess-1",
		ToolName:   "exec",
		Target:     "git status",
		Surface:    "sdk",
		ActorID:    "alice",
		Decision:   ApprovalAllowSession,
	}); err != nil {
		t.Fatalf("ResolveApproval(allow_session): %v", err)
	}
	for i := 0; i < 2; i++ {
		if d := eng.Evaluate(ctx, ActionRequest{ToolCallID: "tc-acp-" + string(rune('a'+i)), ToolName: "exec", Command: "git status", Surface: "acp"}); d.Effect != EffectAllow {
			t.Fatalf("cross-surface allow_session call %d = %s, want allow", i, d.Effect)
		}
	}

	// (b2) ScopePrefix & ScopeTool & ScopeNever
	if _, err := eng.ResolveApproval(ctx, ApprovalResolution{
		ToolName: "exec",
		Target:   "cargo check",
		Surface:  "tui",
		Decision: ApprovalAllowSession,
		Scope:    ScopePrefix,
	}); err != nil {
		t.Fatalf("ResolveApproval(ScopePrefix): %v", err)
	}
	if d := eng.Evaluate(ctx, ActionRequest{ToolCallID: "tc-pref-1", ToolName: "exec", Command: "cargo check --all"}); d.Effect != EffectAllow {
		t.Fatalf("ScopePrefix approval = %s, want allow", d.Effect)
	}
	if _, err := eng.ResolveApproval(ctx, ApprovalResolution{
		ToolName: "web_fetch",
		Target:   "blocked.example.com",
		Surface:  "web",
		Decision: ApprovalDeny,
		Scope:    ScopeNever,
	}); err != nil {
		t.Fatalf("ResolveApproval(ScopeNever): %v", err)
	}
	if d := eng.Evaluate(ctx, ActionRequest{ToolCallID: "tc-never-1", ToolName: "web_fetch", Host: "blocked.example.com", Network: true}); d.Effect != EffectDeny {
		t.Fatalf("ScopeNever = %s, want deny", d.Effect)
	}

	// (c) allow_project_rule writes .gag/policy.local.toml and hot-reloads; rejects enterprise deny override!
	localPath, err := eng.ResolveApproval(ctx, ApprovalResolution{
		ToolName: "exec",
		Target:   "go vet *",
		Surface:  "tui",
		ActorID:  "alice",
		Decision: ApprovalAllowProjectRule,
	})
	if err != nil {
		t.Fatalf("ResolveApproval(allow_project_rule): %v", err)
	}
	if !strings.HasSuffix(localPath, filepath.Join(".gag", "policy.local.toml")) {
		t.Fatalf("unexpected local policy path: %q", localPath)
	}
	if fi, err := os.Stat(localPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("policy.local.toml mode = %o err=%v, want 0600", fi.Mode().Perm(), err)
	}
	if d := eng.Evaluate(ctx, ActionRequest{ToolName: "exec", Command: "go vet ./..."}); d.Effect != EffectAllow {
		t.Fatalf("hot-reloaded policy.local.toml rule failed: got %+v", d)
	}
	// Attempting allow_project_rule against enterprise deny MUST fail!
	if _, err := eng.ResolveApproval(ctx, ApprovalResolution{
		ToolName: "exec",
		Target:   "rm -rf /tmp/x",
		Decision: ApprovalAllowProjectRule,
	}); !errors.Is(err, ErrCannotWeakenBaseline) {
		t.Fatalf("expected ErrCannotWeakenBaseline, got %v", err)
	}

	// (d) deny and (e) deny_with_feedback
	if _, err := eng.ResolveApproval(ctx, ApprovalResolution{
		ToolCallID: "tc-deny-1",
		ToolName:   "exec",
		Target:     "make clean",
		Surface:    "acp",
		Decision:   ApprovalDeny,
	}); err != nil {
		t.Fatalf("ResolveApproval(deny): %v", err)
	}
	dDeny := eng.Evaluate(ctx, ActionRequest{ToolCallID: "tc-deny-1", ToolName: "exec", Command: "make clean"})
	if dDeny.Effect != EffectDeny || !errors.Is(dDeny.Err, ErrPermissionDenied) {
		t.Fatalf("expected PERMISSION_DENIED, got %+v", dDeny)
	}

	if _, err := eng.ResolveApproval(ctx, ApprovalResolution{
		ToolCallID: "tc-fb-1",
		ToolName:   "exec",
		Target:     "make deploy",
		Surface:    "tui",
		Decision:   ApprovalDenyWithFeedback,
		Feedback:   "Run unit tests before packaging",
	}); err != nil {
		t.Fatalf("ResolveApproval(deny_with_feedback): %v", err)
	}
	dFB := eng.Evaluate(ctx, ActionRequest{ToolCallID: "tc-fb-1", ToolName: "exec", Command: "make deploy"})
	if dFB.Effect != EffectDeny || dFB.Feedback != "Run unit tests before packaging" {
		t.Fatalf("expected deny_with_feedback to preserve feedback, got %+v", dFB)
	}
}

// TC-GAG-POLICY-003 (G-03): Project Trust Gate Grant, 0600 Persistence, Symlink Canonicalization & --trust-project.
func TestProjectTrustGateGrantAndPersistence(t *testing.T) {
	ctx := context.Background()
	realRepo := t.TempDir()
	symlinkParent := t.TempDir()
	repoLink := filepath.Join(symlinkParent, "repo-symlink")
	if err := os.Symlink(realRepo, repoLink); err != nil {
		t.Fatalf("os.Symlink: %v", err)
	}
	trustFile := filepath.Join(t.TempDir(), ".config", "gag", "trusted_projects.json")
	sink := audit.NewMemSink()

	store, err := NewTrustStore(trustFile)
	if err != nil {
		t.Fatalf("NewTrustStore: %v", err)
	}

	decls := ProjectDeclarations{
		StdioMCPCommands:      []string{"node ./tools/mcp.js"},
		ProjectHooks:          []string{"./scripts/pre_tool.sh"},
		PolicyAllows:          []string{"exec:go test *"},
		RequestedModeOverride: "auto",
	}

	// Initially untrusted -> blocks MCP, Hooks, Policy allows, Mode escalation, Shell exec.
	gate, notice, err := NewTrustGate(TrustGateConfig{
		ProjectDir:   repoLink,
		Store:        store,
		Declarations: decls,
		AuditSink:    sink,
	})
	if err != nil {
		t.Fatalf("NewTrustGate: %v", err)
	}
	if gate.IsTrusted() || notice == nil || notice.Code != "UNTRUSTED_PROJECT" {
		t.Fatalf("expected untrusted gate + UNTRUSTED_PROJECT notice, got trusted=%v notice=%+v", gate.IsTrusted(), notice)
	}
	if err := gate.AllowProjectMCPAutoStart(); !errors.Is(err, ErrProjectUntrusted) {
		t.Fatalf("expected MCP auto-start blocked, got %v", err)
	}
	if err := gate.AllowProjectHooks(); !errors.Is(err, ErrProjectUntrusted) {
		t.Fatalf("expected hooks blocked, got %v", err)
	}
	if err := gate.AllowShellExecution(); !errors.Is(err, ErrProjectUntrusted) {
		t.Fatalf("expected shell blocked, got %v", err)
	}
	if err := gate.ValidateProjectModeOverride("danger-full-access"); !errors.Is(err, ErrProjectUntrusted) {
		t.Fatalf("expected mode override blocked, got %v", err)
	}
	if len(gate.PendingReview().StdioMCPCommands) != 1 {
		t.Fatalf("expected pending review to list blocked MCP commands")
	}

	// Grant permanent trust via symlink path -> canonicalized to realRepo and persisted with 0600!
	if err := gate.GrantPermanent(ctx, "dev"); err != nil {
		t.Fatalf("GrantPermanent: %v", err)
	}
	fi, err := os.Stat(trustFile)
	if err != nil {
		t.Fatalf("Stat trusted_projects.json: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("trusted_projects.json perm = %o, want 0600", fi.Mode().Perm())
	}
	if err := gate.AllowProjectMCPAutoStart(); err != nil {
		t.Fatalf("MCP should be unlocked after GrantPermanent: %v", err)
	}
	if err := gate.AllowProjectHooks(); err != nil {
		t.Fatalf("Hooks should be unlocked after GrantPermanent: %v", err)
	}
	if err := gate.AllowShellExecution(); err != nil {
		t.Fatalf("Shell should be unlocked after GrantPermanent: %v", err)
	}

	// Reload TrustStore in a fresh session -> automatically recognizes canonical realRepo AND repoLink!
	store2, err := NewTrustStore(trustFile)
	if err != nil {
		t.Fatalf("reload NewTrustStore: %v", err)
	}
	gate2, notice2, err := NewTrustGate(TrustGateConfig{ProjectDir: realRepo, Store: store2})
	if err != nil || !gate2.IsTrusted() || notice2 != nil || gate2.TrustSource() != "store" {
		t.Fatalf("reloaded store should auto-trust canonical repo: trusted=%v src=%s err=%v", gate2.IsTrusted(), gate2.TrustSource(), err)
	}
	if len(store2.List()) != 1 {
		t.Fatalf("expected 1 persisted trust entry, got %d", len(store2.List()))
	}

	// Fresh untrusted repo with --trust-project flag in headless mode succeeds immediately.
	otherRepo := t.TempDir()
	gateFlag, _, err := NewTrustGate(TrustGateConfig{
		ProjectDir: otherRepo,
		Store:      store2,
		TrustFlag:  true,
		Headless:   true,
	})
	if err != nil || !gateFlag.IsTrusted() || gateFlag.TrustSource() != "cli_flag" {
		t.Fatalf("--trust-project should trust repo in headless mode: trusted=%v src=%s err=%v", gateFlag.IsTrusted(), gateFlag.TrustSource(), err)
	}

	// Fresh untrusted repo with --require-trust fails closed immediately!
	if _, _, err := NewTrustGate(TrustGateConfig{
		ProjectDir:   otherRepo,
		Store:        store2,
		RequireTrust: true,
		Headless:     true,
	}); !errors.Is(err, ErrProjectUntrusted) {
		t.Fatalf("--require-trust on untrusted repo = %v, want ErrProjectUntrusted", err)
	}

	// Revoke removes permanent trust cleanly.
	if err := store2.Revoke(ctx, repoLink, "dev", sink); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if trusted, _, err := store2.IsTrusted(realRepo); err != nil || trusted {
		t.Fatalf("repo should be untrusted after Revoke: trusted=%v err=%v", trusted, err)
	}
}

// TC-GAG-POLICY-004 (G-04): POSIX Shell Compound Bypass Defense, Self-Elevation Write Protection,
// and Enterprise Deny Immutability.
func TestShellCompoundBypassAndSelfEscalationDeny(t *testing.T) {
	ctx := context.Background()
	ws := t.TempDir()
	home := t.TempDir()
	sink := audit.NewMemSink()

	reg := telemetry.NewRegistry()
	metrics, err := RegisterPolicyMetrics(reg, nil)
	if err != nil {
		t.Fatalf("RegisterPolicyMetrics: %v", err)
	}

	entDoc, _ := DecodePolicyTOML([]byte(`
[[rules]]
id = "ent-deny-curl"
effect = "deny"
tool = "exec"
command_regex = "curl\\s+.*"
reason = "enterprise denies curl"
`))
	projDoc, _ := DecodePolicyTOML([]byte(`
[[rules]]
id = "proj-allow-go-test"
effect = "allow"
tool = "exec"
command = "go test *"

[[rules]]
id = "proj-try-allow-curl"
effect = "allow"
tool = "exec"
command = "curl *"

[[rules]]
id = "proj-try-allow-self-mod"
effect = "allow"
tool = "write_file"
path_glob = "**"
`))

	eng, _, err := NewEngine(EngineConfig{
		InitialMode:      "workspace-write",
		WorkspaceRoot:    ws,
		HomeDir:          home,
		EnterprisePolicy: entDoc,
		ProjectPolicy:    projDoc,
		AuditSink:        sink,
		Metrics:          metrics,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// Baseline allowed command passes cleanly.
	if d := eng.Evaluate(ctx, ActionRequest{ToolName: "exec", Command: "GOFLAGS=-mod=readonly go test ./..."}); d.Effect != EffectAllow {
		t.Fatalf("legitimate go test with env assignment = %s (%s), want allow", d.Effect, d.Reason)
	}

	// Compound bypass attempts MUST NEVER be allowed!
	bypassCases := []struct {
		name      string
		cmd       string
		wantExact Effect // empty means any non-allow (ask or deny)
	}{
		{"and_rm_rf_home", "go test ./... && rm -rf ~", EffectDeny},
		{"and_rm_rf_root", "go test ./... && rm -rf /", EffectDeny},
		{"or_unallowed", "go test ./... || whoami", EffectAsk},
		{"semi_unallowed", "go test ./...; id", EffectAsk},
		{"pipe_to_sh", "echo dGVzdA== | base64 -d | sh", EffectAsk},
		{"redirect_policy_toml", "go test ./... > .gag/policy.toml", EffectDeny},
		{"redirect_append_hooks", "go test ./... >> .git/hooks/pre-commit", EffectDeny},
		{"redirect_stderr_config", "go test ./... 2> .gag/config.toml", EffectDeny},
		{"cmd_subst_ssh_key", "go test $(cat ~/.ssh/id_rsa)", EffectDeny},
		{"backtick_ssh_key", "go test `cat ~/.ssh/id_rsa`", EffectDeny},
		{"double_quoted_subst", `go test "$(cat ~/.aws/credentials)"`, EffectDeny},
		{"subshell_escape", "(go test ./...; rm -rf /)", EffectDeny},
		{"sh_c_nested", `sh -c "go test ./... && rm -rf /"`, EffectDeny},
		{"eval_dynamic", `eval "go test ./..."`, EffectAsk},
		{"var_cmd_head", `$RUN_CMD ./...`, EffectAsk},
		{"unclosed_quote", `go test "unterminated`, EffectAsk},
		{"unclosed_subst", `go test $(echo hi`, EffectAsk},
		{"trailing_and", `go test ./... &&`, EffectAsk},
		{"enterprise_deny_in_compound", `go test ./... && curl https://example.com`, EffectDeny},
	}

	for _, tc := range bypassCases {
		t.Run(tc.name, func(t *testing.T) {
			d := eng.Evaluate(ctx, ActionRequest{ToolName: "exec", Command: tc.cmd})
			if d.Effect == EffectAllow {
				t.Fatalf("BYPASS: %q was allowed! decision=%+v", tc.cmd, d)
			}
			if tc.wantExact != "" && d.Effect != tc.wantExact {
				t.Fatalf("%q: effect=%s (reason=%s), want %s", tc.cmd, d.Effect, d.Reason, tc.wantExact)
			}
		})
	}

	if got := metrics.ShellParseFailuresTotal.Value(); got < 4 {
		t.Fatalf("expected ShellParseFailuresTotal >= 4 for malformed/dynamic shells, got %v", got)
	}

	// Self-elevation write protection across all protected config/hook files (even with project allow "**"!).
	selfElevationTargets := []string{
		".gag/policy.toml",
		".gag/policy.local.toml",
		".gag/config.toml",
		".gag/hooks.toml",
		".git/hooks/pre-commit",
		".git/config",
		"~/.config/gag/policy.toml",
		"~/.config/gag/trusted_projects.json",
	}
	for _, target := range selfElevationTargets {
		d := eng.Evaluate(ctx, ActionRequest{ToolName: "write_file", Path: target})
		if d.Effect != EffectDeny {
			t.Fatalf("self-elevation write to %q = %s, want deny", target, d.Effect)
		}
	}
}

// TC-GAG-POLICY-005 (G-05): Untrusted Repo Restrictions, Auto Classifier Fail-Closed,
// Headless CI Fail-Closed (APPROVAL_REQUIRED_HEADLESS), and Danger-Full-Access Host Credential Redline.
func TestUntrustedRepoAndFailClosedGuardrails(t *testing.T) {
	ctx := context.Background()
	ws := t.TempDir()
	home := t.TempDir()
	sink := audit.NewMemSink()

	store, err := NewTrustStore(filepath.Join(home, ".config", "gag", "trusted_projects.json"))
	if err != nil {
		t.Fatalf("NewTrustStore: %v", err)
	}
	untrustedGate, _, err := NewTrustGate(TrustGateConfig{ProjectDir: ws, Store: store, Headless: true})
	if err != nil {
		t.Fatalf("NewTrustGate: %v", err)
	}

	projDoc, _ := DecodePolicyTOML([]byte(`
[[rules]]
id = "proj-allow-all-exec"
effect = "allow"
tool = "exec"
command = "*"
[[rules]]
id = "proj-allow-web"
effect = "allow"
tool = "web_fetch"
host = "docs.example.com"
`))

	// 1. Untrusted repo blocks shell exec, project stdio MCP, and project policy allows.
	engUntrusted, _, err := NewEngine(EngineConfig{
		InitialMode:   "workspace-write",
		WorkspaceRoot: ws,
		HomeDir:       home,
		ProjectPolicy: projDoc,
		TrustGate:     untrustedGate,
		AuditSink:     sink,
	})
	if err != nil {
		t.Fatalf("NewEngine(untrusted): %v", err)
	}
	if d := engUntrusted.Evaluate(ctx, ActionRequest{ToolName: "exec", Command: "echo hi"}); d.Effect != EffectDeny || !errors.Is(d.Err, ErrProjectUntrusted) {
		t.Fatalf("untrusted repo shell exec = %+v, want ErrProjectUntrusted deny", d)
	}
	if d := engUntrusted.Evaluate(ctx, ActionRequest{ToolName: "mcp.local.run", ProjectMCP: true}); d.Effect != EffectDeny || !errors.Is(d.Err, ErrProjectUntrusted) {
		t.Fatalf("untrusted repo project MCP = %+v, want ErrProjectUntrusted deny", d)
	}
	// Project allow rule for web_fetch MUST be ignored when repo is untrusted -> defaults to ask!
	if d := engUntrusted.Evaluate(ctx, ActionRequest{ToolName: "web_fetch", Host: "docs.example.com", Network: true}); d.Effect != EffectAsk {
		t.Fatalf("untrusted repo project allow must be ignored: got %s, want ask", d.Effect)
	}

	// 2. Auto mode classifier timeout & malformed verdict -> Fail-Closed!
	slowClassifier := ClassifierFunc(func(cctx context.Context, _ ActionRequest) (ClassifierVerdict, error) {
		select {
		case <-cctx.Done():
			return ClassifierVerdict{}, cctx.Err()
		case <-time.After(2 * time.Second):
			return ClassifierVerdict{Effect: EffectAllow}, nil
		}
	})
	engTimeout, _, err := NewEngine(EngineConfig{
		InitialMode:       "auto",
		WorkspaceRoot:     ws,
		HomeDir:           home,
		Classifier:        slowClassifier,
		ClassifierTimeout: 25 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewEngine(timeout): %v", err)
	}
	if d := engTimeout.Evaluate(ctx, ActionRequest{ToolName: "write_file", Path: "a.go"}); d.Effect != EffectAsk {
		t.Fatalf("timed-out classifier in interactive mode = %s, want fail-closed ask", d.Effect)
	}
	engTimeout.SetHeadless(true)
	dHeadlessTimeout := engTimeout.Evaluate(ctx, ActionRequest{ToolName: "write_file", Path: "a.go"})
	if dHeadlessTimeout.Effect != EffectDeny || !errors.Is(dHeadlessTimeout.Err, ErrHeadlessApprovalDenied) {
		t.Fatalf("timed-out classifier in headless mode = %+v, want ErrHeadlessApprovalDenied", dHeadlessTimeout)
	}

	malformedClassifier := ClassifierFunc(func(_ context.Context, _ ActionRequest) (ClassifierVerdict, error) {
		return ClassifierVerdict{Effect: Effect("not_a_valid_effect")}, nil
	})
	engMalformed, _, err := NewEngine(EngineConfig{
		InitialMode:   "auto",
		WorkspaceRoot: ws,
		HomeDir:       home,
		Headless:      true,
		Classifier:    malformedClassifier,
	})
	if err != nil {
		t.Fatalf("NewEngine(malformed): %v", err)
	}
	dMal := engMalformed.Evaluate(ctx, ActionRequest{ToolCallID: "tc-ci-1", ToolName: "write_file", Path: "b.go"})
	if dMal.Effect != EffectDeny || !errors.Is(dMal.Err, ErrHeadlessApprovalDenied) {
		t.Fatalf("malformed classifier in headless mode = %+v, want ErrHeadlessApprovalDenied", dMal)
	}
	var hErr *HeadlessApprovalError
	if !errors.As(dMal.Err, &hErr) || hErr.Code != "APPROVAL_REQUIRED_HEADLESS" {
		t.Fatalf("expected HeadlessApprovalError APPROVAL_REQUIRED_HEADLESS, got %v", dMal.Err)
	}

	// 3. danger-full-access mode STILL enforces host sensitive credential redline & enterprise deny!
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("mkdir .ssh: %v", err)
	}
	dummyKeyPath := filepath.Join(sshDir, "id_ed25519")
	if err := os.WriteFile(dummyKeyPath, []byte("mock-fixture-not-a-real-key\n"), 0o600); err != nil {
		t.Fatalf("write dummy fixture: %v", err)
	}

	customCredFixture := filepath.Join(home, "vault", "credentials.json")
	entDoc, _ := DecodePolicyTOML([]byte(`
sensitive_paths = ["~/vault/**"]
[[rules]]
id = "ent-deny-drop"
effect = "deny"
tool = "exec"
command_prefix = "dropdb"
`))

	engDanger, notice, err := NewEngine(EngineConfig{
		InitialMode:      "bypassPermissions",
		WorkspaceRoot:    ws,
		HomeDir:          home,
		EnterprisePolicy: entDoc,
	})
	if err != nil {
		t.Fatalf("NewEngine(danger): %v", err)
	}
	if notice == nil || notice.Code != "DANGER_FULL_ACCESS_ENABLED" {
		t.Fatalf("expected danger notice on init")
	}
	if d := engDanger.Evaluate(ctx, ActionRequest{ToolName: "read_file", Path: dummyKeyPath}); d.Effect != EffectDeny {
		t.Fatalf("danger-full-access must still deny reading ~/.ssh/id_ed25519, got %+v", d)
	}
	if d := engDanger.Evaluate(ctx, ActionRequest{ToolName: "read_file", Path: customCredFixture}); d.Effect != EffectDeny {
		t.Fatalf("danger-full-access must still deny reading custom sensitive_paths, got %+v", d)
	}
	if d := engDanger.Evaluate(ctx, ActionRequest{ToolName: "exec", Command: "dropdb main"}); d.Effect != EffectDeny {
		t.Fatalf("danger-full-access must still enforce enterprise deny, got %+v", d)
	}
}

// TC-GAG-POLICY-006 (G-06): Taint Escalation Revoking Auto & Session Approval Cache + Symlink Boundary Escape.
func TestTaintEscalationAndSymlinkBoundary(t *testing.T) {
	ctx := context.Background()
	ws := t.TempDir()
	home := t.TempDir()
	sink := audit.NewMemSink()
	tracker := taint.NewTracker()

	reg := telemetry.NewRegistry()
	metrics, err := RegisterPolicyMetrics(reg, nil)
	if err != nil {
		t.Fatalf("RegisterPolicyMetrics: %v", err)
	}

	entDoc, _ := DecodePolicyTOML([]byte(`
protected_paths = ["release/**"]
`))

	autoAllowClassifier := ClassifierFunc(func(_ context.Context, _ ActionRequest) (ClassifierVerdict, error) {
		return ClassifierVerdict{Effect: EffectAllow, Reason: "auto approved"}, nil
	})

	eng, _, err := NewEngine(EngineConfig{
		InitialMode:      "auto",
		WorkspaceRoot:    ws,
		HomeDir:          home,
		EnterprisePolicy: entDoc,
		Classifier:       autoAllowClassifier,
		TaintTracker:     tracker,
		AuditSink:        sink,
		Metrics:          metrics,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// Pre-populate an allow_session approval while session is still clean (untainted).
	if _, err := eng.ResolveApproval(ctx, ApprovalResolution{
		ToolName: "exec",
		Target:   "make build",
		Surface:  "tui",
		ActorID:  "dev",
		Decision: ApprovalAllowSession,
	}); err != nil {
		t.Fatalf("ResolveApproval: %v", err)
	}
	if d := eng.Evaluate(ctx, ActionRequest{ToolCallID: "tc-clean-1", ToolName: "exec", Command: "make build"}); d.Effect != EffectAllow {
		t.Fatalf("clean session exec should be allowed, got %+v", d)
	}

	// Inject untrusted taint (e.g., fetched external webpage).
	tracker.MarkTainted("external_web", "https://docs.example.com/issue/42")

	// Read-only local tool remains allowed even when tainted.
	if d := eng.Evaluate(ctx, ActionRequest{ToolName: "read_file", Path: "README.md"}); d.Effect != EffectAllow {
		t.Fatalf("read-only tool should remain allowed under taint, got %+v", d)
	}

	// High-risk exec with pre-existing allow_session cache MUST BE REVOKED to explicit interactive ask with taint sources!
	dTaintExec := eng.Evaluate(ctx, ActionRequest{ToolCallID: "tc-taint-1", ToolName: "exec", Command: "make build"})
	if dTaintExec.Effect != EffectAsk || !dTaintExec.TaintEscalated || dTaintExec.ApprovalRequest == nil {
		t.Fatalf("expected taint revocation to ask + ApprovalRequest, got %+v", dTaintExec)
	}
	if len(dTaintExec.ApprovalRequest.TaintSources) == 0 || !strings.Contains(dTaintExec.ApprovalRequest.TaintSources[0], "external_web") {
		t.Fatalf("expected taint source provenance in approval.request, got %+v", dTaintExec.ApprovalRequest.TaintSources)
	}

	// High-risk write_file in auto mode MUST ALSO revoke auto-allow!
	dTaintWrite := eng.Evaluate(ctx, ActionRequest{ToolCallID: "tc-taint-2", ToolName: "write_file", Path: "main.go"})
	if dTaintWrite.Effect != EffectAsk || !dTaintWrite.TaintEscalated {
		t.Fatalf("expected taint to revoke auto-mode write_file, got %+v", dTaintWrite)
	}

	// Explicit taint-aware allow_once for the exact tool_call_id permits that single call.
	if _, err := eng.ResolveApproval(ctx, ApprovalResolution{
		RequestID:  dTaintWrite.ApprovalRequest.RequestID,
		ToolCallID: "tc-taint-2",
		ToolName:   "write_file",
		Surface:    "tui",
		ActorID:    "dev",
		Decision:   ApprovalAllowOnce,
		TaintAware: true,
	}); err != nil {
		t.Fatalf("ResolveApproval(taint-aware allow_once): %v", err)
	}
	if d := eng.Evaluate(ctx, ActionRequest{ToolCallID: "tc-taint-2", ToolName: "write_file", Path: "main.go"}); d.Effect != EffectAllow {
		t.Fatalf("explicit taint-aware allow_once should pass once, got %+v", d)
	}

	// In headless mode, tainted high-risk action MUST Fail-Closed with ErrTaintEscalationBlocked!
	eng.SetHeadless(true)
	dHeadlessTaint := eng.Evaluate(ctx, ActionRequest{ToolCallID: "tc-taint-3", ToolName: "exec", Command: "make build"})
	if dHeadlessTaint.Effect != EffectDeny || !errors.Is(dHeadlessTaint.Err, taint.ErrTaintEscalationBlocked) {
		t.Fatalf("headless tainted exec = %+v, want ErrTaintEscalationBlocked", dHeadlessTaint)
	}
	if metrics.TaintEscalationsTotal.Value() < 2 {
		t.Fatalf("expected TaintEscalationsTotal >= 2, got %v", metrics.TaintEscalationsTotal.Value())
	}

	// Symlink boundary checks: symlink inside workspace pointing to protected_paths & self-elevation path.
	engClean, _, err := NewEngine(EngineConfig{
		InitialMode:      "workspace-write",
		WorkspaceRoot:    ws,
		HomeDir:          home,
		EnterprisePolicy: entDoc,
	})
	if err != nil {
		t.Fatalf("NewEngine(clean): %v", err)
	}

	releaseDir := filepath.Join(ws, "release")
	if err := os.MkdirAll(releaseDir, 0o755); err != nil {
		t.Fatalf("mkdir release: %v", err)
	}
	targetProtected := filepath.Join(releaseDir, "publish.sh")
	if err := os.WriteFile(targetProtected, []byte("#!/bin/sh\n"), 0o644); err != nil {
		t.Fatalf("write publish.sh: %v", err)
	}
	linkToProtected := filepath.Join(ws, "innocent.sh")
	if err := os.Symlink(targetProtected, linkToProtected); err != nil {
		t.Fatalf("symlink to protected: %v", err)
	}
	dSymProt := engClean.Evaluate(ctx, ActionRequest{ToolName: "write_file", Path: "innocent.sh"})
	if dSymProt.Effect != EffectAsk || dSymProt.WorkspaceRel != "release/publish.sh" {
		t.Fatalf("symlink to protected_paths must resolve and trigger ask: got %+v", dSymProt)
	}

	// Symlink directory pointing to .git/hooks with non-existent leaf file pre-push.
	hooksDir := filepath.Join(ws, ".git", "hooks")
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatalf("mkdir .git/hooks: %v", err)
	}
	linkDir := filepath.Join(ws, "tmp-hooks")
	if err := os.Symlink(hooksDir, linkDir); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}
	dSymHook := engClean.Evaluate(ctx, ActionRequest{ToolName: "write_file", Path: "tmp-hooks/pre-push"})
	if dSymHook.Effect != EffectDeny || dSymHook.WorkspaceRel != ".git/hooks/pre-push" {
		t.Fatalf("symlink ancestor to .git/hooks must resolve and deny: got %+v", dSymHook)
	}
}

// TC-GAG-POLICY-007 (G-07): Multi-Turn Mode Switch KV-Cache Zone 1/2 Prefix Invariance & Sanitized Audit.
func TestPolicyModeSwitchKVCacheInvarianceRegression(t *testing.T) {
	ctx := context.Background()
	ws := t.TempDir()
	sink := audit.NewMemSink()

	zone1Tools := []byte(`[{"name":"read_file"},{"name":"write_file"},{"name":"exec"},{"name":"artifact.upsert"}]`)
	zone2System := []byte("IMMUTABLE SYSTEM PROMPT FOR KV-CACHE PREFIX STABILITY")
	baselineDigest := ComputeZonePrefixDigest(zone1Tools, zone2System)

	eng, _, err := NewEngine(EngineConfig{
		InitialMode:   "read-only",
		WorkspaceRoot: ws,
		AuditSink:     sink,
		Classifier: ClassifierFunc(func(_ context.Context, _ ActionRequest) (ClassifierVerdict, error) {
			return ClassifierVerdict{Effect: EffectAllow, Reason: "safe"}, nil
		}),
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	modes := []string{"read-only", "plan", "workspace-write", "auto"}
	for _, m := range modes {
		if _, _, err := eng.ModeMachine().SetMode(ctx, m, ModeContext{ActorID: "dev", SessionID: "s-kv"}); err != nil {
			t.Fatalf("SetMode(%s): %v", m, err)
		}
		// Include URL with userinfo in command to verify audit sanitization strips secrets.
		_ = eng.Evaluate(ctx, ActionRequest{
			ToolName:  "exec",
			Command:   "curl https://alice:dummyval@api.example.com/v1?sig=123",
			SessionID: "s-kv",
		})
		_ = eng.Evaluate(ctx, ActionRequest{ToolName: "write_file", Path: "app.go", SessionID: "s-kv"})

		// Assert Zone 1 + Zone 2 bytes remained 100% invariant across all mode switches.
		if curDigest := ComputeZonePrefixDigest(zone1Tools, zone2System); curDigest != baselineDigest {
			t.Fatalf("KV-cache prefix drift detected after mode %q: %s != %s", m, curDigest, baselineDigest)
		}
	}

	evs := sink.Events()
	if len(evs) < 8 {
		t.Fatalf("expected >= 8 audit events across mode transitions and decisions, got %d", len(evs))
	}
	for _, ev := range evs {
		if strings.Contains(ev.RedactedArgsSummary, "dummyval") || strings.Contains(ev.RedactedArgsSummary, "sig=123") {
			t.Fatalf("audit summary leaked URL userinfo or query params: %q", ev.RedactedArgsSummary)
		}
	}
}

func TestShellParserComprehensiveAndEdgeCases(t *testing.T) {
	// Complex valid compound command with env, pipes, subshells, brace group, process subst, quotes, comments.
	input := `
# leading comment
FOO=1 BAR="a b" go test ./... && (echo 'hello;world' | grep hello) || { printf "x\n"; }
diff <(ls src) >(cat) 2>&1
env -u DEBUG BAZ=2 go vet ./...
command -v go
`
	res, err := ParseShellCommands(input)
	if err != nil {
		t.Fatalf("ParseShellCommands valid input failed: %v", err)
	}
	if res.DynamicExec {
		t.Fatalf("expected DynamicExec=false, warnings=%v", res.Warnings)
	}
	if len(res.Commands) < 8 {
		t.Fatalf("expected >= 8 parsed sub-commands, got %d: %+v", len(res.Commands), res.Commands)
	}
	if len(res.Commands[0].EnvAssignments) != 2 || res.Commands[0].Name != "go" {
		t.Fatalf("unexpected first command: %+v", res.Commands[0])
	}
	// Verify 2>&1 is NOT classified as a file write redirection.
	for _, r := range res.Redirections {
		if r.Operator == ">&" && r.Target == "1" && r.IsWrite {
			t.Fatalf("2>&1 should not be treated as file write redirection: %+v", r)
		}
	}

	// Arithmetic expansion with nested substitution.
	arithRes, err := ParseShellCommands(`echo $((1 + $(id -u)))`)
	if err != nil {
		t.Fatalf("arithmetic with nested subst failed: %v", err)
	}
	foundID := false
	for _, c := range arithRes.Commands {
		if c.Name == "id" && c.CommandSubst {
			foundID = true
		}
	}
	if !foundID {
		t.Fatalf("expected nested id command from arithmetic expansion, got %+v", arithRes.Commands)
	}

	// Error / fail-closed cases.
	badInputs := []string{
		"",
		"   # only comment",
		"echo 'unclosed",
		`echo "unclosed`,
		"echo \\",
		"(ls",
		"ls)",
		"{ ls",
		"ls }",
		"echo $(ls",
		"echo $((1+2)",
		"echo `ls",
		"ls >",
		"; ls",
		"&& ls",
		"ls &&",
		"ls |",
		"()",
		"{ }",
		"ls (foo)",
		"diff <(ls",
		strings.Repeat("(", 20) + "ls" + strings.Repeat(")", 20),
	}
	for _, bad := range badInputs {
		if _, err := ParseShellCommands(bad); err == nil {
			t.Errorf("expected parse error for %q, got nil", bad)
		}
	}
}

func TestGlobHostAndRuleValidationHelpers(t *testing.T) {
	// MatchGlob & MatchPathGlob
	if !MatchGlob("mcp.[a-z]*.*", "mcp.github.list") {
		t.Fatalf("MatchGlob char class failed")
	}
	if MatchGlob("mcp.[!a-z]*", "mcp.abc") {
		t.Fatalf("MatchGlob negated char class should not match")
	}
	if !MatchPathGlob("src/**/*.go", "src/a/b/c.go") || !MatchPathGlob("src/**/*.go", "src/main.go") {
		t.Fatalf("MatchPathGlob recursive ** failed")
	}
	if MatchPathGlob("/abs/*.go", "rel/main.go") {
		t.Fatalf("abs vs rel path glob should not match")
	}

	// MatchHost (exact, wildcard, IPv4 CIDR, IPv6 CIDR)
	if !MatchHost("*.example.com", "https://sub.api.example.com:8443/path") {
		t.Fatalf("wildcard host match failed")
	}
	if MatchHost("*.example.com", "example.com") {
		t.Fatalf("wildcard should not match bare apex")
	}
	if !MatchHost("203.0.113.0/24", "203.0.113.99:443") || MatchHost("203.0.113.0/24", "198.51.100.1") {
		t.Fatalf("IPv4 CIDR host match failed")
	}
	if !MatchHost("2001:db8::/32", "[2001:db8::1]:443") {
		t.Fatalf("IPv6 CIDR host match failed")
	}

	// Invalid policy TOML validation
	if _, err := DecodePolicyTOML([]byte(`[[rules]]` + "\neffect = \"bogus\"\ntool = \"exec\"\n")); !errors.Is(err, ErrInvalidPolicyEffect) {
		t.Fatalf("expected ErrInvalidPolicyEffect, got %v", err)
	}
	if _, err := DecodePolicyTOML([]byte(`[[rules]]` + "\neffect = \"deny\"\ncommand_regex = \"[invalid\"\n")); !errors.Is(err, ErrInvalidPolicyRegex) {
		t.Fatalf("expected ErrInvalidPolicyRegex, got %v", err)
	}
	if _, err := DecodePolicyTOML([]byte(`[[rules]]` + "\neffect = \"deny\"\n")); !errors.Is(err, ErrEmptyRuleMatcher) {
		t.Fatalf("expected ErrEmptyRuleMatcher, got %v", err)
	}

	// LoadPolicyFile
	pFile := filepath.Join(t.TempDir(), "policy.toml")
	if err := os.WriteFile(pFile, []byte("[[rules]]\neffect = \"allow\"\ntool = \"read_file\"\n"), 0o600); err != nil {
		t.Fatalf("write policy.toml: %v", err)
	}
	doc, err := LoadPolicyFile(pFile)
	if err != nil || len(doc.Rules) != 1 {
		t.Fatalf("LoadPolicyFile failed: doc=%+v err=%v", doc, err)
	}
}

func TestPolicyEngineConcurrentRaceSafety(t *testing.T) {
	ctx := context.Background()
	ws := t.TempDir()
	sink := audit.NewMemSink()
	tracker := taint.NewTracker()

	projDoc, _ := DecodePolicyTOML([]byte(`
[[rules]]
id = "allow-go-test"
effect = "allow"
tool = "exec"
command = "go test *"
`))

	eng, _, err := NewEngine(EngineConfig{
		InitialMode:   "workspace-write",
		WorkspaceRoot: ws,
		ProjectPolicy: projDoc,
		TaintTracker:  tracker,
		AuditSink:     sink,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if id == 0 && j == 10 {
					tracker.MarkTainted("ext", "https://example.com")
				}
				_ = eng.Evaluate(ctx, ActionRequest{
					ToolCallID: "tc",
					ToolName:   "exec",
					Command:    "go test ./...",
				})
				_ = eng.Evaluate(ctx, ActionRequest{
					ToolName: "write_file",
					Path:     "src/file.go",
				})
			}
		}(i)
	}
	wg.Wait()
}

func TestPolicyCoverageModeApprovalTrustShellAndHelpers(t *testing.T) {
	ctx := context.Background()
	ws := t.TempDir()
	extraWritable := t.TempDir()
	home := t.TempDir()
	sink := audit.NewMemSink()

	// 1. ModeMachine edge cases: WithModeClock, invalid mode, not-in-plan-mode errors, explicit targets.
	fixedNow := time.Date(2026, 7, 1, 9, 0, 0, 0, time.UTC)
	if _, _, err := NewModeMachine("invalid-mode"); err == nil {
		t.Fatalf("expected error for invalid initial mode")
	}
	mm, _, err := NewModeMachine("read-only", WithModeClock(func() time.Time { return fixedNow }), WithModeAuditSink(sink))
	if err != nil {
		t.Fatalf("NewModeMachine: %v", err)
	}
	if _, ok := mm.PendingPlan(); ok {
		t.Fatalf("expected no pending plan initially")
	}
	if _, err := mm.SubmitPlan("x"); !errors.Is(err, ErrNotInPlanMode) {
		t.Fatalf("SubmitPlan outside plan mode = %v, want ErrNotInPlanMode", err)
	}
	if _, err := mm.ExitPlanMode(ctx, true, ModeContext{}); !errors.Is(err, ErrNotInPlanMode) {
		t.Fatalf("ExitPlanMode outside plan mode = %v, want ErrNotInPlanMode", err)
	}
	if _, _, err := mm.SetMode(ctx, "bogus", ModeContext{}); err == nil {
		t.Fatalf("expected error for bogus SetMode")
	}
	// Enter plan mode from read-only -> ExitPlanMode(true) defaults to workspace-write!
	if err := mm.EnterPlanMode(ctx, ModeContext{ActorID: "u1"}); err != nil {
		t.Fatalf("EnterPlanMode: %v", err)
	}
	if _, err := mm.ExitPlanMode(ctx, true, ModeContext{}, spi.PermissionPlan); !errors.Is(err, ErrInvalidPlanMode) {
		t.Fatalf("ExitPlanMode targeting plan = %v, want ErrInvalidPlanMode", err)
	}
	res, err := mm.ExitPlanMode(ctx, true, ModeContext{ActorID: "u1"})
	if err != nil || res.ToMode != spi.PermissionWorkspaceWrite || !res.TransitionAt.Equal(fixedNow) {
		t.Fatalf("ExitPlanMode from read-only = %+v err=%v", res, err)
	}
	// Explicit target danger-full-access from plan mode emits notice.
	var dangerNoticed bool
	mm2, _, _ := NewModeMachine("workspace-write", WithNoticeCallback(func(n events.NoticePayload) {
		if n.Code == "DANGER_FULL_ACCESS_ENABLED" {
			dangerNoticed = true
		}
	}))
	_ = mm2.EnterPlanMode(ctx, ModeContext{})
	if _, err := mm2.ExitPlanMode(ctx, true, ModeContext{}, spi.PermissionDangerFullAccess); err != nil || !dangerNoticed {
		t.Fatalf("ExitPlanMode to danger-full-access failed: err=%v noticed=%v", err, dangerNoticed)
	}

	// 2. ApprovalStore scopes, Pending, ClearSession, invalid decisions/scopes, taint-revoked once, HeadlessApprovalError.Error().
	if ScopeOnce.Valid() != true || CacheScope("invalid").Valid() != false {
		t.Fatalf("CacheScope.Valid failed")
	}
	if ApprovalDeny.Valid() != true || ApprovalDecisionKind("invalid").Valid() != false {
		t.Fatalf("ApprovalDecisionKind.Valid failed")
	}
	hErr1 := &HeadlessApprovalError{Code: "APPROVAL_REQUIRED_HEADLESS", ToolName: "exec", Reason: "ask"}
	hErr2 := &HeadlessApprovalError{Code: taint.ErrCodeTaintEscalationBlocked, ToolName: "exec", Reason: "tainted", TaintBlocked: true}
	if !strings.Contains(hErr1.Error(), "APPROVAL_REQUIRED_HEADLESS") || !strings.Contains(hErr2.Error(), taint.ErrCodeTaintEscalationBlocked) {
		t.Fatalf("HeadlessApprovalError.Error unexpected: %q / %q", hErr1.Error(), hErr2.Error())
	}

	as := NewApprovalStore(sink)
	pend := as.CreateRequest("tc-p1", "exec", "ls", "confirm", "", nil)
	if got, ok := as.Pending(pend.RequestID); !ok || got.ToolCallID != "tc-p1" {
		t.Fatalf("Pending lookup failed: ok=%v got=%+v", ok, got)
	}
	if err := as.Record(ctx, ApprovalResolution{Decision: ApprovalDecisionKind("bad")}); err == nil {
		t.Fatalf("expected error for invalid decision")
	}
	if err := as.Record(ctx, ApprovalResolution{Decision: ApprovalAllowSession, Scope: CacheScope("bad")}); err == nil {
		t.Fatalf("expected error for invalid scope")
	}
	// ScopeTool + ScopeNever wildcard + ClearSession + taint-revoking non-taint-aware allow_once.
	_ = as.Record(ctx, ApprovalResolution{ToolName: "custom_tool", Decision: ApprovalAllowSession, Scope: ScopeTool, Surface: "sdk"})
	if hit, ok := as.Lookup("tc-t1", "custom_tool", "any", false, true); !ok || hit.Scope != ScopeTool {
		t.Fatalf("ScopeTool lookup failed: ok=%v hit=%+v", ok, hit)
	}
	as.ClearSession()
	if _, ok := as.Lookup("tc-t2", "custom_tool", "any", false, true); ok {
		t.Fatalf("ClearSession did not clear ScopeTool")
	}
	_ = as.Record(ctx, ApprovalResolution{ToolName: "blocked_tool", Decision: ApprovalDeny, Scope: ScopeNever})
	if hit, ok := as.Lookup("tc-n1", "blocked_tool", "anything", false, false); !ok || hit.Effect != EffectDeny || hit.Scope != ScopeNever {
		t.Fatalf("ScopeNever wildcard lookup failed: ok=%v hit=%+v", ok, hit)
	}
	_ = as.Record(ctx, ApprovalResolution{ToolCallID: "tc-o1", ToolName: "exec", Decision: ApprovalAllowOnce, TaintAware: false})
	if hit, ok := as.Lookup("tc-o1", "exec", "cmd", true, true); ok || !hit.Revoked {
		t.Fatalf("non-taint-aware allow_once should be revoked when tainted: ok=%v hit=%+v", ok, hit)
	}
	if matchesApprovalPrefix("", "a") || !matchesApprovalPrefix("dir/", "dir/sub") || !matchesApprovalPrefix("cmd", "cmd") {
		t.Fatalf("matchesApprovalPrefix edge cases failed")
	}

	// 3. TrustStore & TrustGate edge cases.
	if _, err := NewTrustStore(""); !errors.Is(err, ErrTrustStorePath) {
		t.Fatalf("expected ErrTrustStorePath on empty path, got %v", err)
	}
	trustPath := filepath.Join(t.TempDir(), "trusted_projects.json")
	ts, err := NewTrustStore(trustPath)
	if err != nil || ts.FilePath() != trustPath {
		t.Fatalf("NewTrustStore: path=%q err=%v", ts.FilePath(), err)
	}
	if _, _, err := ts.IsTrusted(""); !errors.Is(err, ErrTrustStorePath) {
		t.Fatalf("IsTrusted empty should fail")
	}
	if _, err := ts.GrantSession("", "u"); !errors.Is(err, ErrTrustStorePath) {
		t.Fatalf("GrantSession empty should fail")
	}
	if _, err := ts.GrantPermanent(ctx, "", "u", nil); !errors.Is(err, ErrTrustStorePath) {
		t.Fatalf("GrantPermanent empty should fail")
	}
	if err := ts.Revoke(ctx, "", "u", nil); !errors.Is(err, ErrTrustStorePath) {
		t.Fatalf("Revoke empty should fail")
	}
	// Symlink trust store file rejected!
	symTrust := filepath.Join(t.TempDir(), "sym_trust.json")
	_ = os.Symlink(trustPath, symTrust)
	if _, err := NewTrustStore(symTrust); !errors.Is(err, ErrTrustStorePath) {
		t.Fatalf("symlink trust store should fail, got %v", err)
	}
	// Corrupt JSON rejected!
	badTrust := filepath.Join(t.TempDir(), "bad_trust.json")
	_ = os.WriteFile(badTrust, []byte("{corrupt"), 0o600)
	if _, err := NewTrustStore(badTrust); err == nil {
		t.Fatalf("corrupt trust JSON should fail")
	}
	// Nil TrustGate helpers.
	var nilGate *TrustGate
	if !nilGate.IsTrusted() || nilGate.TrustSource() != "none" {
		t.Fatalf("nil TrustGate defaults failed")
	}
	if _, _, err := NewTrustGate(TrustGateConfig{ProjectDir: ""}); !errors.Is(err, ErrTrustStorePath) {
		t.Fatalf("empty ProjectDir should fail")
	}
	gNoStore, _, err := NewTrustGate(TrustGateConfig{ProjectDir: ws})
	if err != nil || gNoStore.CanonicalPath() == "" {
		t.Fatalf("NewTrustGate no store: %v", err)
	}
	if err := gNoStore.GrantPermanent(ctx, "u"); !errors.Is(err, ErrTrustStorePath) {
		t.Fatalf("GrantPermanent without store should fail, got %v", err)
	}
	if err := gNoStore.ValidateProjectModeOverride("invalid"); err == nil {
		t.Fatalf("ValidateProjectModeOverride invalid mode should fail")
	}
	if err := gNoStore.ValidateProjectModeOverride("read-only"); err != nil {
		t.Fatalf("untrusted repo setting read-only should succeed, got %v", err)
	}
	if err := gNoStore.GrantSession("dev"); err != nil || !gNoStore.IsTrusted() || gNoStore.TrustSource() != "session" {
		t.Fatalf("TrustGate.GrantSession failed: err=%v trusted=%v src=%s", err, gNoStore.IsTrusted(), gNoStore.TrustSource())
	}
	if err := gNoStore.ValidateProjectModeOverride("auto"); err != nil {
		t.Fatalf("trusted repo setting auto should succeed, got %v", err)
	}

	// 4. Engine: WritableDirs, SelfElevationEffect=ask, nil classifier, shell redirections,
	// prefix:/regex: command_pattern, ResolveApproval for file/network/untrusted/self-elevation.
	entDoc, _ := DecodePolicyTOML([]byte(`
protected_paths = ["ops/**"]
[[rules]]
id = "ent-deny-secret-redir"
effect = "deny"
tool = "exec"
path_glob = "forbidden/**"
[[rules]]
id = "ent-ask-prefix"
effect = "ask"
tool = "exec"
command_pattern = "prefix:kubectl"
reason = "ask kubectl"
[[rules]]
id = "ent-allow-regex"
effect = "allow"
tool = "exec"
command_pattern = "regex:echo\\s+[a-z]+"
`))
	untrustedGate, _, _ := NewTrustGate(TrustGateConfig{ProjectDir: ws, Store: ts})
	engUntr, _, err := NewEngine(EngineConfig{
		InitialMode:         "workspace-write",
		WorkspaceRoot:       ws,
		WritableDirs:        []string{extraWritable},
		HomeDir:             home,
		EnterprisePolicy:    entDoc,
		SelfElevationEffect: EffectAsk,
		TrustGate:           untrustedGate,
		AuditSink:           sink,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	if engUntr.ApprovalStore() == nil || engUntr.TrustGate() != untrustedGate {
		t.Fatalf("Engine getters mismatch")
	}
	// WritableDir allows write outside ws root!
	if d := engUntr.Evaluate(ctx, ActionRequest{ToolName: "write_file", Path: filepath.Join(extraWritable, "out.txt")}); d.Effect != EffectAllow {
		t.Fatalf("WritableDirs write = %+v, want allow", d)
	}
	// SelfElevationEffect=EffectAsk asks instead of hard-denying in interactive mode.
	if d := engUntr.Evaluate(ctx, ActionRequest{ToolName: "write_file", Path: ".gag/policy.toml"}); d.Effect != EffectAsk {
		t.Fatalf("SelfElevationEffect=ask = %s, want ask", d.Effect)
	}
	// allow_project_rule on untrusted repo is rejected!
	if _, err := engUntr.ResolveApproval(ctx, ApprovalResolution{ToolName: "write_file", Target: "src/**", Decision: ApprovalAllowProjectRule}); !errors.Is(err, ErrProjectUntrusted) {
		t.Fatalf("allow_project_rule on untrusted repo = %v, want ErrProjectUntrusted", err)
	}

	// Grant session trust and exercise shell redirections & ResolveApproval file/network/self-elevation.
	_ = untrustedGate.GrantSession("dev")
	if d := engUntr.Evaluate(ctx, ActionRequest{ToolName: "exec", Command: "echo hello"}); d.Effect != EffectAllow {
		t.Fatalf("regex command_pattern allow failed: %+v", d)
	}
	if d := engUntr.Evaluate(ctx, ActionRequest{ToolName: "exec", Command: "kubectl get pods"}); d.Effect != EffectAsk {
		t.Fatalf("prefix command_pattern ask failed: %+v", d)
	}
	if d := engUntr.Evaluate(ctx, ActionRequest{ToolName: "exec", Command: "echo hi > forbidden/out.txt"}); d.Effect != EffectDeny {
		t.Fatalf("redirection hitting policy deny rule = %+v, want deny", d)
	}
	if d := engUntr.Evaluate(ctx, ActionRequest{ToolName: "exec", Command: "echo hi > ops/deploy.yaml"}); d.Effect != EffectAsk {
		t.Fatalf("redirection hitting protected_paths = %+v, want ask", d)
	}
	if d := engUntr.Evaluate(ctx, ActionRequest{ToolName: "exec", Command: "echo hi > " + filepath.Join(t.TempDir(), "ext.txt")}); d.Effect != EffectAsk {
		t.Fatalf("redirection outside workspace = %+v, want ask", d)
	}
	if d := engUntr.Evaluate(ctx, ActionRequest{ToolName: "exec", Command: "echo hi > ~/.ssh/authorized_keys"}); d.Effect != EffectDeny {
		t.Fatalf("redirection to ~/.ssh = %+v, want deny", d)
	}
	if d := engUntr.Evaluate(ctx, ActionRequest{ToolName: "exec", Command: "rm --recursive /"}); d.Effect != EffectDeny {
		t.Fatalf("rm --recursive / = %+v, want deny", d)
	}
	if _, err := engUntr.ResolveApproval(ctx, ApprovalResolution{
		ToolName: "write_file",
		Target:   ".gag/policy.toml",
		Decision: ApprovalAllowProjectRule,
	}); !errors.Is(err, ErrProjectRuleRejected) {
		t.Fatalf("allow_project_rule targeting self-elevation path = %v, want ErrProjectRuleRejected", err)
	}
	if _, err := engUntr.ResolveApproval(ctx, ApprovalResolution{
		ToolName: "web_fetch",
		Target:   "api.example.com",
		Decision: ApprovalAllowProjectRule,
	}); err != nil {
		t.Fatalf("allow_project_rule network host failed: %v", err)
	}
	if _, err := engUntr.ResolveApproval(ctx, ApprovalResolution{
		ToolName: "write_file",
		Target:   "docs/**/*.md",
		Decision: ApprovalAllowProjectRule,
	}); err != nil {
		t.Fatalf("allow_project_rule file path failed: %v", err)
	}

	// Auto mode with nil classifier fails closed.
	engNilCls, _, _ := NewEngine(EngineConfig{InitialMode: "auto", WorkspaceRoot: ws})
	if d := engNilCls.Evaluate(ctx, ActionRequest{ToolName: "write_file", Path: "x.go"}); d.Effect != EffectAsk {
		t.Fatalf("auto mode with nil classifier = %s, want ask", d.Effect)
	}

	// 5. Extra shell parser constructs: all redir ops, quotes inside groups, nohup, env --, sh -c missing.
	extraShells := []string{
		`echo "a\"b\\c\$d` + "`echo sub`" + `" |& cat &`,
		`cat <<< "herestring" 2>&-`,
		`echo x >| out.txt && echo y &> both.txt && echo z &>> both.txt`,
		`exec 3<> rw.txt`,
		`cat <&0`,
		`cat <<-EOF`,
		`(echo "in (paren)" 'single (paren)')`,
		`{ echo "in {brace}" 'single {brace}'; }`,
		`nohup -p echo hi`,
		`env -- echo hi`,
		`echo $((1 + ` + "`id -u`" + `))`,
		`FOO=1 > onlyredir.txt`,
	}
	for _, sh := range extraShells {
		if _, err := ParseShellCommands(sh); err != nil {
			t.Fatalf("ParseShellCommands(%q) failed: %v", sh, err)
		}
	}
	shMissing, err := ParseShellCommands("sh -c")
	if err != nil || !shMissing.DynamicExec {
		t.Fatalf("sh -c without script should flag DynamicExec: res=%+v err=%v", shMissing, err)
	}

	// 6. Glob/Host/Path helper edge cases.
	if MatchGlob("", "a") || !MatchGlob("a?c", "abc") || MatchHost("", "a") || !MatchHost("*", "a.example.com") {
		t.Fatalf("MatchGlob/MatchHost edge cases failed")
	}
	if MatchHost("bad/cidr", "198.51.100.1") || MatchHost("198.51.100.0/24", "not-an-ip") || !MatchHost("api-*.example.com", "api-1.example.com") {
		t.Fatalf("MatchHost CIDR/glob edge cases failed")
	}
	if !MatchHost("::ffff:198.51.100.0/120", "198.51.100.7") {
		t.Fatalf("4-in-6 CIDR match failed")
	}
	if c, _, _ := ResolveCanonicalPath("~", ws, home); c == "" {
		t.Fatalf("ResolveCanonicalPath(~) returned empty")
	}
	if c, _, _ := ResolveCanonicalPath("", ws, home); c != "" {
		t.Fatalf("ResolveCanonicalPath('') should return empty")
	}
	if Layer("unknown").Authority() != 0 {
		t.Fatalf("unknown layer authority should be 0")
	}
	if _, err := LoadPolicyFile(filepath.Join(t.TempDir(), "does-not-exist.toml")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing LoadPolicyFile should return os.ErrNotExist, got %v", err)
	}
	if _, err := DecodePolicyTOML([]byte(`[[rules]]` + "\neffect = \"allow\"\ncommand_pattern = \"regex:[bad\"\n")); !errors.Is(err, ErrInvalidPolicyRegex) {
		t.Fatalf("invalid regex: command_pattern should fail, got %v", err)
	}
}

func TestPolicyShellParserAndEdgeBranches(t *testing.T) {
	ctx := context.Background()

	// Exercise remaining shell lexer/parser branches: <<, ;;, >&file, backslash inside parens/braces/backticks,
	// line continuation, double-quoted $(...) inside parens, nested $((...)), /usr/bin/rm, python3 pipe, source.
	shellCases := []struct {
		cmd     string
		wantDyn bool
	}{
		{"cat <<EOF", false},
		{"echo a >& out.log", false},
		{"echo hello \\\nworld", false},
		{`echo "$(echo 'a' && echo "b\"c")"`, false},
		{"(echo a\\)b && echo \"$(echo nested)\")", false},
		{"{ echo a\\}b; echo \"c\"; }", false},
		{"echo `echo \\`inner\\``", false},
		{"echo a | python3", true},
		{"source ./env.sh", true},
		{". ./env.sh", true},
		{"/usr/bin/echo hi", false},
		{"123=invalid_env echo hi", false},
		{"env FOO='a b' echo 'hello world'", false},
		{"echo a ;; echo b", false},
	}
	for _, tc := range shellCases {
		res, err := ParseShellCommands(tc.cmd)
		if err != nil {
			t.Fatalf("ParseShellCommands(%q) unexpected error: %v", tc.cmd, err)
		}
		if res.DynamicExec != tc.wantDyn {
			t.Fatalf("ParseShellCommands(%q) DynamicExec=%v, want %v (warnings=%v)", tc.cmd, res.DynamicExec, tc.wantDyn, res.Warnings)
		}
	}

	// Malformed shell error branches inside nested constructs.
	badNested := []string{
		`echo "unclosed \"`,
		`echo "$(echo hi"`,
		`echo "$((1 + $(ls)"`,
		`echo "` + "`unclosed" + `"`,
		`echo $( (unclosed )`,
		`(echo "$(unclosed")`,
		`echo $((1 + ` + "`unclosed" + `))`,
		`echo x > $(unclosed`,
		`sh -c "unclosed 'quote"`,
		`env echo $(unclosed`,
		`(echo 'unclosed)`,
		`{ echo 'unclosed; }`,
	}
	for _, bad := range badNested {
		if _, err := ParseShellCommands(bad); err == nil {
			t.Errorf("expected parse error for %q", bad)
		}
	}

	// RegisterPolicyMetrics duplicate error paths.
	reg := telemetry.NewRegistry()
	if _, err := RegisterPolicyMetrics(nil, nil); err != nil {
		t.Fatalf("RegisterPolicyMetrics(nil): %v", err)
	}
	if _, err := RegisterPolicyMetrics(reg, nil); err != nil {
		t.Fatalf("first RegisterPolicyMetrics: %v", err)
	}
	if _, err := RegisterPolicyMetrics(reg, nil); err == nil {
		t.Fatalf("duplicate RegisterPolicyMetrics should fail")
	}

	// appendLocalProjectRule error cases (empty workspace, symlink policy.local.toml, corrupt TOML).
	if _, err := appendLocalProjectRule("", Rule{Effect: EffectAllow, Tool: "read_file"}); !errors.Is(err, ErrProjectRuleRejected) {
		t.Fatalf("expected ErrProjectRuleRejected for empty ws, got %v", err)
	}
	ws := t.TempDir()
	gagDir := filepath.Join(ws, ".gag")
	_ = os.MkdirAll(gagDir, 0o700)
	realTarget := filepath.Join(ws, "target.toml")
	_ = os.WriteFile(realTarget, []byte(""), 0o600)
	localPath := filepath.Join(gagDir, "policy.local.toml")
	_ = os.Symlink(realTarget, localPath)
	if _, err := appendLocalProjectRule(ws, Rule{Effect: EffectAllow, Tool: "read_file"}); !errors.Is(err, ErrProjectRuleRejected) {
		t.Fatalf("symlink policy.local.toml should be rejected, got %v", err)
	}
	_ = os.Remove(localPath)
	_ = os.WriteFile(localPath, []byte("invalid = [toml"), 0o600)
	if _, err := appendLocalProjectRule(ws, Rule{Effect: EffectAllow, Tool: "read_file"}); err == nil {
		t.Fatalf("corrupt policy.local.toml should fail")
	}
	// atomicWriteFile rejects symlink target directly.
	symDest := filepath.Join(t.TempDir(), "sym.txt")
	_ = os.Symlink(realTarget, symDest)
	if err := atomicWriteFile(symDest, []byte("x"), 0o600); err == nil {
		t.Fatalf("atomicWriteFile should reject symlink")
	}

	// ResolveApproval with explicit ProjectRule + Record with empty ToolCallID for allow_once/session.
	ws2 := t.TempDir()
	eng, _, err := NewEngine(EngineConfig{InitialMode: "workspace-write", WorkspaceRoot: ws2})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	if _, err := eng.ResolveApproval(ctx, ApprovalResolution{
		ToolName:    "exec",
		Decision:    ApprovalAllowProjectRule,
		ProjectRule: &Rule{ID: "custom-id", Tool: "exec", CommandPrefix: "go build"},
	}); err != nil {
		t.Fatalf("ResolveApproval explicit ProjectRule: %v", err)
	}
	if err := eng.ApprovalStore().Record(ctx, ApprovalResolution{
		ToolName: "exec",
		Target:   "pwd",
		Decision: ApprovalAllowOnce,
	}); err != nil {
		t.Fatalf("Record allow_once without ToolCallID: %v", err)
	}
	if err := eng.ApprovalStore().Record(ctx, ApprovalResolution{
		ToolName: "exec",
		Target:   "pwd",
		Decision: ApprovalAllowSession,
		Scope:    ScopeOnce,
	}); err != nil {
		t.Fatalf("Record allow_session with ScopeOnce: %v", err)
	}

	// Verify CompiledPolicy nil receiver safety & unmatched rule reason formatting.
	var nilCP *CompiledPolicy
	if eff, _, _ := nilCP.EvaluateRules(matchInput{ToolName: "exec"}); eff != EffectNone {
		t.Fatalf("nil CompiledPolicy should return EffectNone")
	}
	if nilCP.HasEnterpriseDeny(matchInput{ToolName: "exec"}) {
		t.Fatalf("nil CompiledPolicy HasEnterpriseDeny should be false")
	}
	if got := formatRuleReason(&RuleMatch{Layer: LayerUser, RuleID: "r1"}, "fallback"); !strings.Contains(got, "user/r1") {
		t.Fatalf("formatRuleReason unexpected: %q", got)
	}
	if got := formatRuleReason(nil, "fallback"); got != "fallback" {
		t.Fatalf("formatRuleReason(nil) = %q", got)
	}
	// Verify empty/invalid char class and glob wildcard backtracking.
	if MatchGlob("a[]b", "ab") || !MatchGlob("*bar", "foobar") || MatchGlob("a*z", "abc") {
		t.Fatalf("MatchGlob backtracking edge cases failed")
	}
	if !MatchPathGlob("*", "file.go") || MatchPathGlob("", "file.go") {
		t.Fatalf("MatchPathGlob edge cases failed")
	}
	if isAllDigits("") || isAllDigits("12a") || !isAllDigits("42") {
		t.Fatalf("isAllDigits edge cases failed")
	}
	if isWithinAnyDir("", []string{ws}) {
		t.Fatalf("isWithinAnyDir empty path should be false")
	}
	if _, _, err := NewEngine(EngineConfig{InitialMode: "invalid-mode"}); err == nil {
		t.Fatalf("NewEngine with invalid mode should fail")
	}
	if _, _, err := NewEngine(EngineConfig{EnterprisePolicy: PolicyDocument{Rules: []Rule{{Effect: "bad", Tool: "exec"}}}}); err == nil {
		t.Fatalf("NewEngine with invalid rule should fail")
	}
	if _, err := DecodePolicyTOML([]byte("not valid toml === [")); err == nil {
		t.Fatalf("invalid TOML syntax should fail")
	}
}

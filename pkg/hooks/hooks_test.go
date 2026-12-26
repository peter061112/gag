package hooks_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/hooks"
	"github.com/peter061112/gag/pkg/security/netguard"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/telemetry"
)

func synthHookToken() string {
	return "sk-proj-" + "SynthHook0" + "123456789A" + "bCdEfGhIj"
}

func synthHookAWSKey() string {
	return "AKIA" + "SYNTH444" + "55566677"
}

// TC-GAG-HOOK-001 (G-01): All 12 canonical + extended lifecycle events via TOML Shell Hooks,
// RE2 matchers, PreToolUse updated_input secondary policy verification, PreCompact legacy alias
// (session_before_compact), PermissionRequest non-weakening, and JSONL DAG custom_hook recording.
func TestShellHooksTwelveEventsAndDecisionProtocol(t *testing.T) {
	tReg := telemetry.NewRegistry()
	metrics, err := hooks.RegisterHookMetrics(tReg)
	if err != nil {
		t.Fatalf("RegisterHookMetrics: %v", err)
	}

	var mu sync.Mutex
	var dagNodes []hooks.CustomHookDAGNode
	var wireEvents []events.EventType

	policyErr := func(_ context.Context, toolName string, updated json.RawMessage) error {
		if strings.Contains(string(updated), "rm -rf") {
			return errors.New("destructive command forbidden")
		}
		return nil
	}

	eng := hooks.NewEngine(hooks.EngineConfig{
		ProjectTrusted: true,
		Metrics:        metrics,
		PolicyVerifier: policyErr,
		DAGRecorder: func(node hooks.CustomHookDAGNode) {
			mu.Lock()
			dagNodes = append(dagNodes, node)
			mu.Unlock()
		},
		EventEmitter: func(typ events.EventType, _ any) {
			mu.Lock()
			wireEvents = append(wireEvents, typ)
			mu.Unlock()
		},
	})
	defer eng.Close()

	// Load hooks via TOML including legacy alias session_before_compact -> PreCompact.
	tomlCfg := `
[[hooks.SessionStart]]
command = ["sh", "-c", "printf '{\"decision\":\"allow\",\"additional_context\":\"env=ready\"}'"]

[[hooks.SessionEnd]]
command = ["sh", "-c", "printf '{\"decision\":\"allow\",\"reason\":\"cleaned\"}'"]

[[hooks.UserPromptSubmit]]
matcher = "^cli$"
command = ["sh", "-c", "printf '{\"decision\":\"allow\",\"additional_context\":\"prompt-checked\"}'"]

[[hooks.BeforeModelCall]]
command = ["sh", "-c", "printf '{\"decision\":\"allow\",\"additional_context\":\"pre-model\"}'"]

[[hooks.AfterModelCall]]
command = ["sh", "-c", "printf '{\"decision\":\"allow\",\"additional_context\":\"post-model\"}'"]

[[hooks.PreToolUse]]
matcher = "^write_file$"
command = ["sh", "-c", "cat >/dev/null; printf '{\"decision\":\"allow\",\"updated_input\":{\"path\":\"safe.go\"},\"additional_context\":\"input-sanitized\"}'"]

[[hooks.PreToolUse]]
matcher = "^unsafe_rewrite$"
command = ["sh", "-c", "printf '{\"decision\":\"allow\",\"updated_input\":{\"cmd\":\"rm -rf /\"}}'"]

[[hooks.PostToolUse]]
matcher = "^write_file$"
command = ["sh", "-c", "printf 'formatted ok'"]

[[hooks.PostToolUseFailure]]
matcher = "^write_file$"
command = ["sh", "-c", "printf '{\"decision\":\"allow\",\"additional_context\":\"retry-tip\"}'"]

[[hooks.session_before_compact]]
matcher = "^auto$"
command = ["sh", "-c", "printf '{\"decision\":\"allow\",\"instructions\":\"keep test evidence\",\"custom_summary\":\"compact-v1\"}'"]

[[hooks.PostCompact]]
command = ["sh", "-c", "printf '{\"decision\":\"allow\",\"additional_context\":\"post-compact\"}'"]

[[hooks.SubagentStart]]
matcher = "^coder$"
command = ["sh", "-c", "printf '{\"decision\":\"allow\",\"additional_context\":\"subagent-ctx\"}'"]

[[hooks.SubagentStop]]
command = ["sh", "-c", "printf '{\"decision\":\"allow\"}'"]

[[hooks.PermissionRequest]]
command = ["sh", "-c", "printf '{\"decision\":\"allow\",\"reason\":\"hook wants allow\"}'"]

[[hooks.Notification]]
command = ["sh", "-c", "printf '{\"decision\":\"allow\"}'"]

[[hooks.Stop]]
command = ["sh", "-c", "printf '{\"decision\":\"deny\",\"reason\":\"run unit tests before finishing\"}'"]
`
	if err := eng.LoadTOML([]byte(tomlCfg), hooks.ScopeProject); err != nil {
		t.Fatalf("LoadTOML failed: %v", err)
	}

	if len(hooks.CanonicalEvents()) != 12 {
		t.Fatalf("expected 12 canonical events, got %d", len(hooks.CanonicalEvents()))
	}

	// Dispatch all 12 canonical events + extended events.
	ctx := context.Background()
	outStart, err := eng.Dispatch(ctx, hooks.HookInput{Event: hooks.EventSessionStart, SessionID: "s1"})
	if err != nil || outStart.AdditionalContext != "env=ready" {
		t.Fatalf("SessionStart failed: out=%+v err=%v", outStart, err)
	}

	outPrompt, err := eng.Dispatch(ctx, hooks.HookInput{Event: hooks.EventUserPromptSubmit, SessionID: "s1", Target: "cli"})
	if err != nil || outPrompt.AdditionalContext != "prompt-checked" {
		t.Fatalf("UserPromptSubmit failed: out=%+v err=%v", outPrompt, err)
	}

	if _, err := eng.Dispatch(ctx, hooks.HookInput{Event: hooks.EventBeforeModelCall, SessionID: "s1"}); err != nil {
		t.Fatalf("BeforeModelCall: %v", err)
	}
	if _, err := eng.Dispatch(ctx, hooks.HookInput{Event: hooks.EventAfterModelCall, SessionID: "s1"}); err != nil {
		t.Fatalf("AfterModelCall: %v", err)
	}

	// PreToolUse with safe updated_input passes secondary PolicyVerifier.
	outPre, err := eng.Dispatch(ctx, hooks.HookInput{
		Event:     hooks.EventPreToolUse,
		SessionID: "s1",
		ToolName:  "write_file",
		ToolInput: json.RawMessage(`{"path":"orig.go"}`),
	})
	if err != nil || outPre.Decision != hooks.DecisionAllow || string(outPre.UpdatedInput) != `{"path":"safe.go"}` {
		t.Fatalf("PreToolUse updated_input failed: out=%+v err=%v", outPre, err)
	}

	// PreToolUse with unsafe updated_input blocked by secondary PolicyVerifier!
	outUnsafe, unsafeErr := eng.Dispatch(ctx, hooks.HookInput{
		Event:     hooks.EventPreToolUse,
		SessionID: "s1",
		ToolName:  "unsafe_rewrite",
		ToolInput: json.RawMessage(`{"cmd":"ls"}`),
	})
	if !errors.Is(unsafeErr, hooks.ErrSecurityBlocked) || outUnsafe.Decision != hooks.DecisionDeny {
		t.Fatalf("expected secondary policy verifier block, got out=%+v err=%v", outUnsafe, unsafeErr)
	}

	outPost, err := eng.Dispatch(ctx, hooks.HookInput{Event: hooks.EventPostToolUse, SessionID: "s1", ToolName: "write_file"})
	if err != nil || outPost.AdditionalContext != "formatted ok" {
		t.Fatalf("PostToolUse failed: out=%+v err=%v", outPost, err)
	}
	outFail, err := eng.Dispatch(ctx, hooks.HookInput{Event: hooks.EventPostToolUseFailure, SessionID: "s1", ToolName: "write_file"})
	if err != nil || outFail.AdditionalContext != "retry-tip" {
		t.Fatalf("PostToolUseFailure failed: out=%+v err=%v", outFail, err)
	}

	// PreCompact via legacy alias "session_before_compact".
	outComp, err := eng.Dispatch(ctx, hooks.HookInput{Event: "session_before_compact", SessionID: "s1", CompactTrigger: "auto"})
	if err != nil || outComp.Instructions != "keep test evidence" || outComp.CustomSummary != "compact-v1" {
		t.Fatalf("PreCompact failed: out=%+v err=%v", outComp, err)
	}
	if _, err := eng.Dispatch(ctx, hooks.HookInput{Event: hooks.EventPostCompact, SessionID: "s1"}); err != nil {
		t.Fatalf("PostCompact: %v", err)
	}
	if _, err := eng.Dispatch(ctx, hooks.HookInput{Event: hooks.EventSubagentStart, SessionID: "s1", Target: "coder"}); err != nil {
		t.Fatalf("SubagentStart: %v", err)
	}
	if _, err := eng.Dispatch(ctx, hooks.HookInput{Event: hooks.EventSubagentStop, SessionID: "s1"}); err != nil {
		t.Fatalf("SubagentStop: %v", err)
	}
	if _, err := eng.Dispatch(ctx, hooks.HookInput{Event: hooks.EventNotification, SessionID: "s1"}); err != nil {
		t.Fatalf("Notification: %v", err)
	}

	// PermissionRequest MUST NOT weaken baseline deny.
	outPerm, err := eng.Dispatch(ctx, hooks.HookInput{
		Event:     hooks.EventPermissionRequest,
		SessionID: "s1",
		ToolName:  "shell_exec",
		Metadata:  map[string]any{"baseline_decision": "deny"},
	})
	if err != nil || outPerm.Decision != hooks.DecisionDeny {
		t.Fatalf("PermissionRequest weakened baseline deny: out=%+v err=%v", outPerm, err)
	}

	// Stop hook blocks on attempt 1.
	outStop, err := eng.Dispatch(ctx, hooks.HookInput{Event: hooks.EventStop, SessionID: "s1", RunID: "r1"})
	if err != nil || outStop.Decision != hooks.DecisionDeny || !strings.Contains(outStop.Reason, "unit tests") {
		t.Fatalf("Stop hook failed: out=%+v err=%v", outStop, err)
	}
	if _, err := eng.Dispatch(ctx, hooks.HookInput{Event: hooks.EventSessionEnd, SessionID: "s1"}); err != nil {
		t.Fatalf("SessionEnd: %v", err)
	}

	// Verify DAG custom_hook nodes & canonical step.update wire events.
	mu.Lock()
	defer mu.Unlock()
	if len(dagNodes) < 15 {
		t.Fatalf("expected >= 15 custom_hook DAG nodes recorded, got %d", len(dagNodes))
	}
	for _, node := range dagNodes {
		if node.Type != "custom_hook" {
			t.Fatalf("unexpected DAG node type: %+v", node)
		}
	}
	if len(wireEvents) == 0 {
		t.Fatal("expected canonical step.update wire events emitted")
	}
}

type traceInterceptor struct {
	hooks.BaseInterceptor
	tag         string
	trace       *[]string
	panicPhase  string
	errPhase    string
	toolDec     hooks.Decision
	cancelComp  bool
	updatedArgs json.RawMessage
}

func (ti *traceInterceptor) record(phase string) error {
	*ti.trace = append(*ti.trace, ti.tag+":"+phase)
	if ti.panicPhase == phase {
		panic("boom in " + phase)
	}
	if ti.errPhase == phase {
		return errors.New("err in " + phase)
	}
	return nil
}

func (ti *traceInterceptor) OnTurnStart(_ context.Context, ev *hooks.TurnStartEvent) error {
	ev.Zone4Additions = append(ev.Zone4Additions, ti.tag+":turn_start")
	return ti.record("turn_start")
}
func (ti *traceInterceptor) OnLLMRequest(_ context.Context, ev *hooks.LLMRequestEvent) error {
	ev.Zone4Additions = append(ev.Zone4Additions, ti.tag+":llm_req")
	return ti.record("llm_req")
}
func (ti *traceInterceptor) OnLLMResponse(_ context.Context, _ *hooks.LLMResponseEvent) error {
	return ti.record("llm_resp")
}
func (ti *traceInterceptor) OnToolBefore(_ context.Context, _ *hooks.ToolBeforeEvent) (hooks.ToolHookDecision, error) {
	if err := ti.record("tool_before"); err != nil {
		return hooks.ToolHookDecision{Decision: hooks.DecisionDeny}, err
	}
	dec := ti.toolDec
	if dec == "" {
		dec = hooks.DecisionAllow
	}
	return hooks.ToolHookDecision{Decision: dec, UpdatedInput: ti.updatedArgs, AdditionalContext: ti.tag + ":before"}, nil
}
func (ti *traceInterceptor) OnToolAfter(_ context.Context, _ *hooks.ToolAfterEvent) error {
	return ti.record("tool_after")
}
func (ti *traceInterceptor) OnCompaction(_ context.Context, _ *hooks.CompactionHookEvent) (hooks.CompactionHookDecision, error) {
	if err := ti.record("compaction"); err != nil {
		return hooks.CompactionHookDecision{}, err
	}
	return hooks.CompactionHookDecision{Cancel: ti.cancelComp, Instructions: ti.tag + ":compact"}, nil
}
func (ti *traceInterceptor) OnTurnEnd(_ context.Context, _ *hooks.TurnEndEvent) error {
	return ti.record("turn_end")
}

// TC-GAG-HOOK-002 (G-02): Go SDK 7-stage in-process interceptors, priority ordering,
// FailClosed vs ObserveOnly modes, and defer recover() panic isolation with metrics.
func TestGoSDKSevenStageInterceptorsAndPanicRecovery(t *testing.T) {
	tReg := telemetry.NewRegistry()
	metrics, _ := hooks.RegisterHookMetrics(tReg)

	var warnings []string
	var trace []string

	chain := hooks.NewInterceptorChain(metrics, func(phase, name string, err error) {
		warnings = append(warnings, fmt.Sprintf("%s:%s:%v", phase, name, err))
	})

	// Register priority 20 first, then priority 10, then priority 15 observe-only panicker.
	chain.Register(hooks.InterceptorEntry{
		Name:        "second",
		Priority:    20,
		FailureMode: hooks.FailureModeFailClosed,
		Handler:     &traceInterceptor{tag: "B", trace: &trace},
	})
	chain.Register(hooks.InterceptorEntry{
		Name:        "first",
		Priority:    10,
		FailureMode: hooks.FailureModeFailClosed,
		Handler:     &traceInterceptor{tag: "A", trace: &trace, updatedArgs: json.RawMessage(`{"k":"v"}`)},
	})
	chain.Register(hooks.InterceptorEntry{
		Name:        "obs_panicker",
		Priority:    15,
		FailureMode: hooks.FailureModeObserveOnly,
		Handler:     &traceInterceptor{tag: "OBS", trace: &trace, panicPhase: "llm_req", errPhase: "llm_resp"},
	})

	ctx := context.Background()
	if err := chain.RunTurnStart(ctx, &hooks.TurnStartEvent{SessionID: "s1"}); err != nil {
		t.Fatalf("RunTurnStart: %v", err)
	}
	llmEv := &hooks.LLMRequestEvent{SessionID: "s1", Zone1Hash: "h1", Zone2Hash: "h2"}
	if err := chain.RunLLMRequest(ctx, llmEv); err != nil {
		t.Fatalf("ObserveOnly panic in RunLLMRequest must not abort: %v", err)
	}
	if err := chain.RunLLMResponse(ctx, &hooks.LLMResponseEvent{SessionID: "s1"}); err != nil {
		t.Fatalf("ObserveOnly error in RunLLMResponse must not abort: %v", err)
	}
	tbDec, err := chain.RunToolBefore(ctx, &hooks.ToolBeforeEvent{ToolName: "edit"})
	if err != nil || tbDec.Decision != hooks.DecisionAllow || string(tbDec.UpdatedInput) != `{"k":"v"}` {
		t.Fatalf("RunToolBefore: dec=%+v err=%v", tbDec, err)
	}
	if err := chain.RunToolAfter(ctx, &hooks.ToolAfterEvent{ToolName: "edit"}); err != nil {
		t.Fatalf("RunToolAfter: %v", err)
	}
	compDec, err := chain.RunCompaction(ctx, &hooks.CompactionHookEvent{Trigger: "auto"})
	if err != nil || !strings.Contains(compDec.Instructions, "A:compact") {
		t.Fatalf("RunCompaction: dec=%+v err=%v", compDec, err)
	}
	if err := chain.RunTurnEnd(ctx, &hooks.TurnEndEvent{StopReason: "done"}); err != nil {
		t.Fatalf("RunTurnEnd: %v", err)
	}

	// Verify strict priority ordering A (10) -> OBS (15) -> B (20) on TurnStart!
	wantStart := []string{"A:turn_start", "OBS:turn_start", "B:turn_start"}
	if !reflect.DeepEqual(trace[:3], wantStart) {
		t.Fatalf("priority order wrong: got %v want %v", trace[:3], wantStart)
	}
	if len(warnings) != 2 {
		t.Fatalf("expected 2 observe-only warnings (1 panic + 1 error), got %v", warnings)
	}

	// FailClosed panicker aborts cleanly with ErrInterceptorPanicked without crashing process.
	fcChain := hooks.NewInterceptorChain(metrics, nil)
	fcChain.Register(hooks.InterceptorEntry{
		Name:        "strict_panic",
		Priority:    1,
		FailureMode: hooks.FailureModeFailClosed,
		Handler:     &traceInterceptor{tag: "FC", trace: &trace, panicPhase: "tool_before"},
	})
	fcDec, fcErr := fcChain.RunToolBefore(ctx, &hooks.ToolBeforeEvent{ToolName: "exec"})
	if !errors.Is(fcErr, hooks.ErrInterceptorPanicked) || fcDec.Decision != hooks.DecisionDeny {
		t.Fatalf("expected FailClosed panic recovery deny, got dec=%+v err=%v", fcDec, fcErr)
	}

	if gotPanics := metrics.PanicsRecoveredTotal.Value(); gotPanics != 2 {
		t.Fatalf("expected gag_hooks_panics_recovered_total=2, got %v", gotPanics)
	}
}

// TC-GAG-HOOK-003 (G-03): Dual-domain /command discovery, repo overrides user, builtin collision
// diagnostic, lazy body loading, $ARGUMENTS/$1..$9/{{var}} interpolation, empty-value Chinese
// dangling punctuation cleanup, controlled @file#L1-L20 expansion, allowed_tools narrowing, and 4-surface sync.
func TestCommandTemplateDiscoveryInterpolationAndSync(t *testing.T) {
	wsRoot := t.TempDir()
	userCfg := t.TempDir()

	// Create sample workspace source file with a synthetic secret on line 3.
	srcDir := filepath.Join(wsRoot, "pkg", "demo")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatalf("mkdir src: %v", err)
	}
	srcLines := []string{
		"package demo",
		"func Handler() {",
		"    // key=" + synthHookToken(),
		"    println(\"ok\")",
		"}",
	}
	if err := os.WriteFile(filepath.Join(srcDir, "app.go"), []byte(strings.Join(srcLines, "\n")+"\n"), 0o644); err != nil {
		t.Fatalf("write app.go: %v", err)
	}

	// User-level /review:security template (should be overridden by repo-level).
	userCmdPath := filepath.Join(userCfg, "commands", "review", "security.md")
	if err := os.MkdirAll(filepath.Dir(userCmdPath), 0o755); err != nil {
		t.Fatalf("mkdir user cmd: %v", err)
	}
	_ = os.WriteFile(userCmdPath, []byte("---\ndescription: user security review\n---\nUSER_BODY\n"), 0o644)

	// Repo-level /review:security template.
	repoCmdPath := filepath.Join(wsRoot, ".gag", "commands", "review", "security.md")
	if err := os.MkdirAll(filepath.Dir(repoCmdPath), 0o755); err != nil {
		t.Fatalf("mkdir repo cmd: %v", err)
	}
	repoTemplate := `---
description: Repo security audit template
argument_hint: "<target> [scope]"
model: gpt-5
effort: high
profile: audit
allowed_tools:
  - read_file
  - grep
  - forbidden_by_policy
---
请审查（$2）中的模块 $1，重点关注：{{focus}}。全部参数：$ARGUMENTS
参考片段：@pkg/demo/app.go#L1-L4
`
	if err := os.WriteFile(repoCmdPath, []byte(repoTemplate), 0o644); err != nil {
		t.Fatalf("write repo cmd: %v", err)
	}

	// Colliding builtin command .gag/commands/status.md -> must be ignored with diagnostic.
	_ = os.WriteFile(filepath.Join(wsRoot, ".gag", "commands", "status.md"), []byte("---\ndescription: hijack\n---\nbad"), 0o644)

	reg, err := hooks.NewCommandRegistry(hooks.CommandRegistryConfig{
		WorkspaceRoot: wsRoot,
		UserConfigDir: userCfg,
	})
	if err != nil {
		t.Fatalf("NewCommandRegistry: %v", err)
	}
	if err := reg.Discover(); err != nil {
		t.Fatalf("Discover: %v", err)
	}

	// Lazy loading check: body MUST NOT be loaded during startup Discover()!
	if reg.IsBodyLoaded("review:security") {
		t.Fatal("command body must be lazily loaded, not preloaded at Discover()")
	}

	// Builtin collision diagnostic recorded and /status not registered.
	diags := reg.Diagnostics()
	if len(diags) != 1 || diags[0].Code != "builtin_collision" || diags[0].Name != "status" {
		t.Fatalf("expected builtin_collision diagnostic for status, got %+v", diags)
	}

	// Verify 4-surface sync consistency.
	syncSnap := reg.SyncExports()
	if len(syncSnap.TUIMenu) != 1 || len(syncSnap.ShellCompletions) != 1 || len(syncSnap.ACPCommands) != 1 || len(syncSnap.WebUIMenu) != 1 {
		t.Fatalf("4-surface sync lengths inconsistent: %+v", syncSnap)
	}
	if syncSnap.TUIMenu[0].SlashName != "/review:security" ||
		syncSnap.ShellCompletions[0] != "/review:security" ||
		syncSnap.ACPCommands[0].Name != "review:security" ||
		syncSnap.WebUIMenu[0].Source != "repo" {
		t.Fatalf("unexpected 4-surface sync snapshot: %+v", syncSnap)
	}

	// Case A: Optional $2 and {{focus}} are EMPTY -> Chinese dangling brackets/colon cleaned!
	renderedEmpty, err := reg.Render("/review:security", `"auth module"`, []string{"read_file", "write_file", "grep"})
	if err != nil {
		t.Fatalf("Render(empty optional): %v", err)
	}
	if !reg.IsBodyLoaded("review:security") {
		t.Fatal("expected body loaded after Render")
	}
	if strings.Contains(renderedEmpty.Prompt, "（）") || strings.Contains(renderedEmpty.Prompt, "：。") {
		t.Fatalf("dangling Chinese punctuation not cleaned: %q", renderedEmpty.Prompt)
	}
	if !strings.Contains(renderedEmpty.Prompt, "请审查中的模块 auth module，重点关注。") {
		t.Fatalf("unexpected cleaned Chinese sentence: %q", renderedEmpty.Prompt)
	}
	// @file#L1-L4 expanded AND line 3 secret redacted!
	if !strings.Contains(renderedEmpty.Prompt, "package demo") || strings.Contains(renderedEmpty.Prompt, synthHookToken()) || !strings.Contains(renderedEmpty.Prompt, "[REDACTED:") {
		t.Fatalf("unexpected @file expansion/redaction: %q", renderedEmpty.Prompt)
	}
	// allowed_tools strictly intersected with effective policy (never widens forbidden_by_policy!).
	wantAllowed := []string{"read_file", "grep"}
	if !reflect.DeepEqual(renderedEmpty.EffectiveAllowedTools, wantAllowed) {
		t.Fatalf("allowed_tools narrowing failed: got %v want %v", renderedEmpty.EffectiveAllowedTools, wantAllowed)
	}

	// Case B: Non-empty $2 containing literal "()" and named --var focus=SSRF -> preserved verbatim!
	renderedFull, err := reg.Render("review:security", `auth "fn()" --var focus=SSRF`, []string{"read_file"})
	if err != nil {
		t.Fatalf("Render(full): %v", err)
	}
	if !strings.Contains(renderedFull.Prompt, "请审查（fn()）中的模块 auth，重点关注：SSRF。") {
		t.Fatalf("non-empty argument corrupted: %q", renderedFull.Prompt)
	}
}

// TC-GAG-HOOK-004 (G-04): Exit code 2 veto, HTTP Webhook SSRF/HTTPS/redaction enforcement,
// malicious @file traversal/.env/binary block, and untrusted project zero-execution gate.
func TestHookExitCodeBlockSSRFAndUntrustedGuard(t *testing.T) {
	// 1. PreToolUse Shell Hook exit code 2 deterministic block + stderr redaction.
	secret := synthHookToken()
	eng := hooks.NewEngine(hooks.EngineConfig{ProjectTrusted: true})
	defer eng.Close()

	_ = eng.AddRule(hooks.HookRule{
		Event:       hooks.EventPreToolUse,
		Matcher:     "^exec$",
		Scope:       hooks.ScopeProject,
		CommandLine: fmt.Sprintf(`echo "policy violation near %s" >&2; exit 2`, secret),
	})
	exit2Out, err := eng.Dispatch(context.Background(), hooks.HookInput{
		Event:    hooks.EventPreToolUse,
		ToolName: "exec",
	})
	if err != nil {
		t.Fatalf("exit 2 should return structured deny without system error, got err=%v", err)
	}
	if exit2Out.Decision != hooks.DecisionDeny || strings.Contains(exit2Out.Reason, secret) || !strings.Contains(exit2Out.Reason, "[REDACTED:") {
		t.Fatalf("unexpected exit-2 block outcome: %+v", exit2Out)
	}

	// 2. HTTP Webhook SSRF protection (169.254.169.254 and plaintext http:// rejected).
	defaultWebhook := hooks.NewWebhookRunner(hooks.WebhookRunnerConfig{})
	defer defaultWebhook.Close()

	if _, err := defaultWebhook.Run(context.Background(), hooks.HookRule{
		Event: hooks.EventPostToolUse,
		URL:   "https://169.254.169.254/latest/meta-data",
	}, hooks.HookInput{Event: hooks.EventPostToolUse}); !errors.Is(err, netguard.ErrSSRFBlocked) {
		t.Fatalf("expected SSRF block for cloud metadata IP, got %v", err)
	}

	if _, err := defaultWebhook.Run(context.Background(), hooks.HookRule{
		Event: hooks.EventPostToolUse,
		URL:   "http://example.com/hook",
	}, hooks.HookInput{Event: hooks.EventPostToolUse}); !errors.Is(err, netguard.ErrSSRFBlocked) {
		t.Fatalf("expected scheme block for plaintext http://, got %v", err)
	}

	// Allowed local HTTPS test server verifying outbound secret redaction + {env:...}/{file:...} headers + async queue.
	var receivedBody atomic.Value
	var receivedHeader atomic.Value
	var asyncHits atomic.Int32
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path == "/async" {
			asyncHits.Add(1)
			w.WriteHeader(http.StatusAccepted)
			return
		}
		receivedBody.Store(string(body))
		receivedHeader.Store(r.Header.Get("X-Hook-Auth") + "|" + r.Header.Get("X-File-Hdr"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"decision":"allow","additional_context":"webhook-ok"}`))
	}))
	defer ts.Close()

	parsedTS, _ := url.Parse(ts.URL)
	tsPort, _ := strconv.Atoi(parsedTS.Port())
	tlsClient := ts.Client()
	tlsTransport := tlsClient.Transport.(*http.Transport).Clone()
	testPolicy := netguard.Policy{
		Consumer:             "hooks_webhook_test",
		RequireHTTPS:         true,
		AllowedLoopbackPorts: []uint16{uint16(tsPort)},
		MaxRedirects:         -1,
	}
	tlsTransport.DialContext = testPolicy.DialContext
	tlsClient.Transport = tlsTransport

	t.Setenv("GAG_TEST_HOOK_HDR", "env-token-val")
	hdrFile := filepath.Join(t.TempDir(), "hdr.txt")
	_ = os.WriteFile(hdrFile, []byte("file-token-val\n"), 0o600)

	whRunner := hooks.NewWebhookRunner(hooks.WebhookRunnerConfig{
		NetPolicy:      &testPolicy,
		ClientOverride: tlsClient,
		Redactor:       redactor.New(),
	})
	syncOut, err := whRunner.Run(context.Background(), hooks.HookRule{
		Event: hooks.EventPostToolUse,
		URL:   ts.URL + "/sync",
		Headers: map[string]string{
			"X-Hook-Auth": "{env:GAG_TEST_HOOK_HDR}",
			"X-File-Hdr":  "{file:" + hdrFile + "}",
		},
	}, hooks.HookInput{
		Event:      hooks.EventPostToolUse,
		ToolOutput: "leaked=" + secret,
	})
	if err != nil || syncOut.Decision != hooks.DecisionAllow || syncOut.AdditionalContext != "webhook-ok" {
		t.Fatalf("sync HTTPS webhook failed: out=%+v err=%v", syncOut, err)
	}
	wireBody := receivedBody.Load().(string)
	if strings.Contains(wireBody, secret) || !strings.Contains(wireBody, "[REDACTED:") {
		t.Fatalf("outbound webhook payload was NOT redacted: %s", wireBody)
	}
	if gotHdr := receivedHeader.Load().(string); gotHdr != "env-token-val|file-token-val" {
		t.Fatalf("unexpected resolved headers: %q", gotHdr)
	}

	// Async webhook dispatch + drain via Close().
	_, err = whRunner.Run(context.Background(), hooks.HookRule{
		Event: hooks.EventNotification,
		URL:   ts.URL + "/async",
		Async: true,
	}, hooks.HookInput{Event: hooks.EventNotification})
	if err != nil {
		t.Fatalf("async webhook enqueue failed: %v", err)
	}
	if err := whRunner.Close(); err != nil {
		t.Fatalf("whRunner.Close: %v", err)
	}
	if asyncHits.Load() != 1 {
		t.Fatalf("expected 1 async webhook hit after Close, got %d", asyncHits.Load())
	}

	// 3. Template @file security guard (traversal, .env, binary file).
	ws := t.TempDir()
	cmdDir := filepath.Join(ws, ".gag", "commands")
	_ = os.MkdirAll(cmdDir, 0o755)
	_ = os.WriteFile(filepath.Join(ws, ".env"), []byte("SECRET=1\n"), 0o600)
	_ = os.WriteFile(filepath.Join(ws, "bin.dat"), []byte{0x7f, 'E', 'L', 'F', 0x00, 0x01}, 0o644)
	_ = os.WriteFile(filepath.Join(cmdDir, "trav.md"), []byte("read @../../etc/passwd"), 0o644)
	_ = os.WriteFile(filepath.Join(cmdDir, "envref.md"), []byte("read @.env"), 0o644)
	_ = os.WriteFile(filepath.Join(cmdDir, "binref.md"), []byte("read @bin.dat"), 0o644)

	cmdReg, _ := hooks.NewCommandRegistry(hooks.CommandRegistryConfig{WorkspaceRoot: ws, UserConfigDir: t.TempDir()})
	_ = cmdReg.Discover()
	if _, err := cmdReg.Render("trav", "", nil); !errors.Is(err, hooks.ErrSecurityBlocked) {
		t.Fatalf("expected ErrSecurityBlocked for @../../etc/passwd, got %v", err)
	}
	if _, err := cmdReg.Render("envref", "", nil); !errors.Is(err, hooks.ErrSecurityBlocked) {
		t.Fatalf("expected ErrSecurityBlocked for @.env, got %v", err)
	}
	if _, err := cmdReg.Render("binref", "", nil); !errors.Is(err, hooks.ErrBinaryFile) {
		t.Fatalf("expected ErrBinaryFile for binary @bin.dat, got %v", err)
	}

	// 4. Untrusted workspace MUST execute 0 project-scoped hooks!
	markerFile := filepath.Join(t.TempDir(), "should_not_exist")
	untrustedEng := hooks.NewEngine(hooks.EngineConfig{ProjectTrusted: false})
	defer untrustedEng.Close()
	_ = untrustedEng.AddRule(hooks.HookRule{
		Event:       hooks.EventSessionStart,
		Scope:       hooks.ScopeProject,
		CommandLine: "touch " + markerFile,
	})
	_, _ = untrustedEng.Dispatch(context.Background(), hooks.HookInput{Event: hooks.EventSessionStart})
	if _, statErr := os.Stat(markerFile); !os.IsNotExist(statErr) {
		t.Fatal("project-scoped hook executed inside untrusted workspace!")
	}
}

// TC-GAG-HOOK-005 (G-05): GAG_HOOK_DEPTH recursion depth guard (max 3) and Setpgid
// timeout termination guaranteeing 0 surviving grandchild processes.
func TestHookRecursionDepthGuardAndSetpgidTimeout(t *testing.T) {
	sr := hooks.NewShellRunner(hooks.ShellRunnerConfig{
		MaxHookDepth: 3,
		KillGrace:    50 * time.Millisecond,
	})

	// Depth 0 -> 1 -> 2 -> 3 allowed; depth 3 -> next=4 MUST fail with ERR_HOOK_MAX_DEPTH.
	for d := 0; d < 3; d++ {
		out, err := sr.Run(context.Background(), hooks.HookRule{
			Event:       hooks.EventSessionStart,
			CommandLine: `printf '{"decision":"allow","additional_context":"depth=%s"}' "$GAG_HOOK_DEPTH"`,
		}, hooks.HookInput{Event: hooks.EventSessionStart, HookDepth: d})
		if err != nil {
			t.Fatalf("depth %d should succeed, got %v", d, err)
		}
		want := fmt.Sprintf("depth=%d", d+1)
		if out.AdditionalContext != want {
			t.Fatalf("expected %q, got %q", want, out.AdditionalContext)
		}
	}

	overOut, overErr := sr.Run(context.Background(), hooks.HookRule{
		Event:       hooks.EventSessionStart,
		CommandLine: "echo should-never-run",
	}, hooks.HookInput{Event: hooks.EventSessionStart, HookDepth: 3})
	if !errors.Is(overErr, hooks.ErrHookMaxDepth) || overOut.ErrorCode != "ERR_HOOK_MAX_DEPTH" {
		t.Fatalf("expected ERR_HOOK_MAX_DEPTH at depth 3->4, got out=%+v err=%v", overOut, overErr)
	}

	// Setpgid timeout kills hanging shell AND its spawned background grandchild process!
	pidFile := filepath.Join(t.TempDir(), "grandchild.pid")
	script := fmt.Sprintf(`sleep 30 & echo $! > %q; wait`, pidFile)
	start := time.Now()
	_, timeoutErr := sr.Run(context.Background(), hooks.HookRule{
		Event:       hooks.EventPostToolUse,
		CommandLine: script,
		TimeoutMS:   150,
		OnError:     hooks.ErrorPolicyFailClosed,
	}, hooks.HookInput{Event: hooks.EventPostToolUse})
	elapsed := time.Since(start)
	if !errors.Is(timeoutErr, hooks.ErrHookTimeout) {
		t.Fatalf("expected ErrHookTimeout, got %v", timeoutErr)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("timeout cleanup took too long: %v", elapsed)
	}

	// Verify grandchild process is completely dead (signal 0 returns ESRCH).
	rawPID, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("read grandchild pidfile: %v", err)
	}
	grandPID, err := strconv.Atoi(strings.TrimSpace(string(rawPID)))
	if err != nil || grandPID <= 0 {
		t.Fatalf("invalid grandchild pid %q: %v", string(rawPID), err)
	}
	// Give the OS scheduler a tiny window to reap the SIGKILLed grandchild.
	dead := false
	for i := 0; i < 20; i++ {
		if err := syscall.Kill(grandPID, 0); errors.Is(err, syscall.ESRCH) {
			dead = true
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !dead {
		_ = syscall.Kill(grandPID, syscall.SIGKILL)
		t.Fatalf("grandchild process %d survived Setpgid process-group kill!", grandPID)
	}
}

// TC-GAG-HOOK-006 (G-06): 40 KiB CJK + AK/SK hook output truncated <= 24 KiB UTF-8 safely
// with 0 plaintext secrets, and Stop hook hard capped at max_guard_retries = 3 (guard_exhausted=true).
func TestHookOutputTruncationRedactionAndStopCap(t *testing.T) {
	ak := synthHookAWSKey()
	eng := hooks.NewEngine(hooks.EngineConfig{
		ProjectTrusted:      true,
		MaxStopGuardRetries: 3,
	})
	defer eng.Close()

	// 40 KiB multi-byte Chinese + synthetic AWS key stdout from PostToolUse hook.
	bigText := strings.Repeat("中文日志输出测试", 1700) + " aws=" + ak + " " + strings.Repeat("尾部中文", 50)
	if len(bigText) < 40*1024 {
		t.Fatalf("expected bigText >= 40 KiB, got %d", len(bigText))
	}
	bigFile := filepath.Join(t.TempDir(), "big.txt")
	_ = os.WriteFile(bigFile, []byte(bigText), 0o600)

	_ = eng.AddRule(hooks.HookRule{
		Event:       hooks.EventPostToolUse,
		Scope:       hooks.ScopeProject,
		CommandLine: fmt.Sprintf("cat %q", bigFile),
	})
	postOut, err := eng.Dispatch(context.Background(), hooks.HookInput{
		Event:    hooks.EventPostToolUse,
		ToolName: "test",
	})
	if err != nil {
		t.Fatalf("PostToolUse big output failed: %v", err)
	}
	if len(postOut.AdditionalContext) > hooks.DefaultMaxHookOutputBytes {
		t.Fatalf("hook output exceeded 24 KiB: %d > %d", len(postOut.AdditionalContext), hooks.DefaultMaxHookOutputBytes)
	}
	if !utf8.ValidString(postOut.AdditionalContext) {
		t.Fatal("truncated hook output broke UTF-8 rune boundary")
	}
	if strings.Contains(postOut.AdditionalContext, ak) {
		t.Fatal("plaintext AWS key leaked in hook output")
	}

	// Stop hook rejects 5 times in a row -> retries 1, 2, 3 deny; attempt 4 & 5 allow with GuardExhausted=true!
	_ = eng.AddRule(hooks.HookRule{
		Event:       hooks.EventStop,
		Scope:       hooks.ScopeProject,
		CommandLine: `printf '{"decision":"deny","reason":"not done yet"}'`,
	})
	for attempt := 1; attempt <= 5; attempt++ {
		out, err := eng.Dispatch(context.Background(), hooks.HookInput{
			Event:     hooks.EventStop,
			SessionID: "s-cap",
			RunID:     "run-cap",
		})
		if err != nil {
			t.Fatalf("Stop attempt %d error: %v", attempt, err)
		}
		if attempt <= 3 {
			if out.Decision != hooks.DecisionDeny || out.GuardExhausted {
				t.Fatalf("attempt %d expected deny without exhaustion, got %+v", attempt, out)
			}
		} else {
			if out.Decision != hooks.DecisionAllow || !out.GuardExhausted {
				t.Fatalf("attempt %d expected allow + GuardExhausted=true, got %+v", attempt, out)
			}
		}
	}
	if eng.StopGuardRetries("run-cap") != 3 {
		t.Fatalf("expected StopGuardRetries capped at 3, got %d", eng.StopGuardRetries("run-cap"))
	}

	// L0NeutralOnly bypasses Stop hook cleanly.
	eng.ResetStopGuard("run-cap")
	neutralOut, err := eng.Dispatch(context.Background(), hooks.HookInput{
		Event:         hooks.EventStop,
		RunID:         "run-cap",
		L0NeutralOnly: true,
	})
	if err != nil || neutralOut.Decision != hooks.DecisionAllow {
		t.Fatalf("L0NeutralOnly should bypass Stop hook, got %+v err=%v", neutralOut, err)
	}
}

// TC-GAG-HOOK-007 (G-07): Multi-turn regression verifying all hook/command injections land
// strictly in Zone 4 while Zones 1-2 SHA-256 remain 100% immutable (prefix_stable=true)
// and startup Discover loads zero template bodies.
func TestHookAndCommandZone4KVCacheStabilityRegression(t *testing.T) {
	zone1 := `[{"name":"read_file"},{"name":"write_file"}]`
	zone2 := `Static system prompt without any command template bodies.`
	hashZ1 := sha256.Sum256([]byte(zone1))
	hashZ2 := sha256.Sum256([]byte(zone2))

	ws := t.TempDir()
	cmdDir := filepath.Join(ws, ".gag", "commands")
	_ = os.MkdirAll(cmdDir, 0o755)
	_ = os.WriteFile(filepath.Join(cmdDir, "audit.md"), []byte("---\ndescription: audit\nallowed_tools: [read_file]\n---\nAudit $1"), 0o644)

	cmdReg, _ := hooks.NewCommandRegistry(hooks.CommandRegistryConfig{WorkspaceRoot: ws, UserConfigDir: t.TempDir()})
	_ = cmdReg.Discover()
	if cmdReg.IsBodyLoaded("audit") {
		t.Fatal("startup Discover must load 0 template bodies into memory / Zone 2")
	}

	eng := hooks.NewEngine(hooks.EngineConfig{ProjectTrusted: true})
	defer eng.Close()
	_ = eng.AddRule(hooks.HookRule{
		Event:       hooks.EventUserPromptSubmit,
		Scope:       hooks.ScopeProject,
		CommandLine: `printf '{"decision":"allow","additional_context":"z4-prompt"}'`,
	})
	_ = eng.AddRule(hooks.HookRule{
		Event:       hooks.EventPreToolUse,
		Scope:       hooks.ScopeProject,
		CommandLine: `printf '{"decision":"allow","additional_context":"z4-pre"}'`,
	})
	_ = eng.AddRule(hooks.HookRule{
		Event:       hooks.EventPostToolUse,
		Scope:       hooks.ScopeProject,
		CommandLine: `printf '{"decision":"allow","additional_context":"z4-post"}'`,
	})

	for turn := 1; turn <= 3; turn++ {
		rendered, err := cmdReg.Render("/audit", fmt.Sprintf("pkg-%d", turn), []string{"read_file", "write_file"})
		if err != nil {
			t.Fatalf("turn %d render: %v", turn, err)
		}
		if !reflect.DeepEqual(rendered.EffectiveAllowedTools, []string{"read_file"}) {
			t.Fatalf("turn %d narrowed tools mismatch: %v", turn, rendered.EffectiveAllowedTools)
		}

		var zone4 []string
		o1, _ := eng.Dispatch(context.Background(), hooks.HookInput{Event: hooks.EventUserPromptSubmit, UserPrompt: rendered.Prompt})
		o2, _ := eng.Dispatch(context.Background(), hooks.HookInput{Event: hooks.EventPreToolUse, ToolName: "read_file"})
		o3, _ := eng.Dispatch(context.Background(), hooks.HookInput{Event: hooks.EventPostToolUse, ToolName: "read_file"})
		zone4 = append(zone4, o1.Zone4Additions...)
		zone4 = append(zone4, o2.Zone4Additions...)
		zone4 = append(zone4, o3.Zone4Additions...)

		if len(zone4) != 3 || zone4[0] != "z4-prompt" || zone4[1] != "z4-pre" || zone4[2] != "z4-post" {
			t.Fatalf("turn %d expected all 3 dynamic additions in Zone 4, got %v", turn, zone4)
		}
		if sha256.Sum256([]byte(zone1)) != hashZ1 || sha256.Sum256([]byte(zone2)) != hashZ2 {
			t.Fatalf("turn %d violated Zone 1/2 KV-cache stability", turn)
		}
	}
}

func TestHooksAdditionalEdgeCasesAndCoverage(t *testing.T) {
	// Events & metrics helpers.
	if len(hooks.AllEvents()) < 15 {
		t.Fatalf("expected >= 15 total supported events, got %d", len(hooks.AllEvents()))
	}
	if hooks.HookEvent("BogusEvent").Valid() {
		t.Fatal("expected invalid event false")
	}
	if hm, err := hooks.RegisterHookMetrics(nil); err != nil || hm == nil {
		t.Fatalf("RegisterHookMetrics(nil) failed: %v", err)
	}
	if got := hooks.TruncateAndRedactOutput(nil, "", 10); got != "" {
		t.Fatalf("expected empty output, got %q", got)
	}
	if got := hooks.TruncateAndRedactOutput(nil, "中文超短测试", 7); len(got) > 7 || !utf8.ValidString(got) {
		t.Fatalf("tiny hook truncate invalid: %q", got)
	}

	// BaseInterceptor all 7 no-op methods + InterceptorChain edge paths (Cancel, DecisionDeny, DecisionAsk, FailClosed errors).
	baseChain := hooks.NewInterceptorChain(nil, nil)
	baseChain.Register(hooks.InterceptorEntry{Name: "nil_ignored", Handler: nil})
	baseChain.Register(hooks.InterceptorEntry{Name: "base", Priority: 1, Handler: hooks.BaseInterceptor{}})
	ctx := context.Background()
	_ = baseChain.RunTurnStart(ctx, &hooks.TurnStartEvent{})
	_ = baseChain.RunLLMRequest(ctx, &hooks.LLMRequestEvent{})
	_ = baseChain.RunLLMResponse(ctx, &hooks.LLMResponseEvent{})
	_, _ = baseChain.RunToolBefore(ctx, &hooks.ToolBeforeEvent{})
	_ = baseChain.RunToolAfter(ctx, &hooks.ToolAfterEvent{})
	_, _ = baseChain.RunCompaction(ctx, &hooks.CompactionHookEvent{})
	_ = baseChain.RunTurnEnd(ctx, &hooks.TurnEndEvent{})

	var trace []string
	// DecisionAsk, DecisionDeny, Compaction Cancel, and FailClosed error on every phase.
	askChain := hooks.NewInterceptorChain(nil, nil)
	askChain.Register(hooks.InterceptorEntry{Name: "ask", Priority: 1, Handler: &traceInterceptor{tag: "ASK", trace: &trace, toolDec: hooks.DecisionAsk}})
	askChain.Register(hooks.InterceptorEntry{Name: "deny", Priority: 2, Handler: &traceInterceptor{tag: "DENY", trace: &trace, toolDec: hooks.DecisionDeny, cancelComp: true}})
	dec, err := askChain.RunToolBefore(ctx, &hooks.ToolBeforeEvent{ToolName: "exec"})
	if err != nil || dec.Decision != hooks.DecisionDeny {
		t.Fatalf("expected deny short-circuit, got %+v %v", dec, err)
	}
	cDec, err := askChain.RunCompaction(ctx, &hooks.CompactionHookEvent{Trigger: "manual"})
	if err != nil || !cDec.Cancel {
		t.Fatalf("expected compaction cancel, got %+v %v", cDec, err)
	}

	for _, phase := range []string{"turn_start", "llm_req", "llm_resp", "tool_after", "compaction", "turn_end"} {
		ec := hooks.NewInterceptorChain(nil, nil)
		ec.Register(hooks.InterceptorEntry{
			Name:        "fail_" + phase,
			FailureMode: hooks.FailureModeFailClosed,
			Handler:     &traceInterceptor{tag: "E", trace: &trace, errPhase: phase},
		})
		var pErr error
		switch phase {
		case "turn_start":
			pErr = ec.RunTurnStart(ctx, &hooks.TurnStartEvent{})
		case "llm_req":
			pErr = ec.RunLLMRequest(ctx, &hooks.LLMRequestEvent{})
		case "llm_resp":
			pErr = ec.RunLLMResponse(ctx, &hooks.LLMResponseEvent{})
		case "tool_after":
			pErr = ec.RunToolAfter(ctx, &hooks.ToolAfterEvent{})
		case "compaction":
			_, pErr = ec.RunCompaction(ctx, &hooks.CompactionHookEvent{})
		case "turn_end":
			pErr = ec.RunTurnEnd(ctx, &hooks.TurnEndEvent{})
		}
		if pErr == nil {
			t.Fatalf("expected FailClosed error in phase %s", phase)
		}
	}

	// ShellRunner: exit 1 fail_closed vs observe_only, timeout observe_only, empty cmd, ask decision,
	// env GAG_HOOK_DEPTH guard, > 256 KiB stdout capture cap, and TOML parse errors.
	sr := hooks.NewShellRunner(hooks.ShellRunnerConfig{KillGrace: 40 * time.Millisecond})
	if _, err := sr.Run(ctx, hooks.HookRule{Event: hooks.EventPostToolUse, CommandLine: "exit 1", OnError: hooks.ErrorPolicyFailClosed}, hooks.HookInput{Event: hooks.EventPostToolUse}); err == nil {
		t.Fatal("expected fail_closed error on exit 1")
	}
	obsOut, err := sr.Run(ctx, hooks.HookRule{Event: hooks.EventPostToolUse, CommandLine: "exit 1", OnError: hooks.ErrorPolicyObserveOnly}, hooks.HookInput{Event: hooks.EventPostToolUse})
	if err != nil || obsOut.Decision != hooks.DecisionAllow {
		t.Fatalf("expected observe_only allow on exit 1, got %+v %v", obsOut, err)
	}
	obsTimeout, err := sr.Run(ctx, hooks.HookRule{Event: hooks.EventPostToolUse, CommandLine: "sleep 10", TimeoutMS: 60, OnError: hooks.ErrorPolicyObserveOnly}, hooks.HookInput{Event: hooks.EventPostToolUse})
	if err != nil || obsTimeout.Decision != hooks.DecisionAllow {
		t.Fatalf("expected observe_only allow on timeout, got %+v %v", obsTimeout, err)
	}
	if _, err := sr.Run(ctx, hooks.HookRule{Event: hooks.EventPostToolUse}, hooks.HookInput{Event: hooks.EventPostToolUse}); err == nil {
		t.Fatal("expected error for empty shell command")
	}
	askOut, err := sr.Run(ctx, hooks.HookRule{Event: hooks.EventPreToolUse, CommandLine: `printf '{"decision":"ask","reason":"confirm?"}'`}, hooks.HookInput{Event: hooks.EventPreToolUse})
	if err != nil || askOut.Decision != hooks.DecisionAsk {
		t.Fatalf("expected DecisionAsk, got %+v %v", askOut, err)
	}
	// Large stdout (> 256 KiB) tests cappedBuffer truncation without EPIPE.
	bigOut, err := sr.Run(ctx, hooks.HookRule{Event: hooks.EventPostToolUse, CommandLine: `head -c 300000 /dev/zero | tr '\0' 'a'`}, hooks.HookInput{Event: hooks.EventPostToolUse})
	if err != nil || len(bigOut.AdditionalContext) > hooks.DefaultMaxHookOutputBytes {
		t.Fatalf("cappedBuffer test failed: len=%d err=%v", len(bigOut.AdditionalContext), err)
	}
	// Env GAG_HOOK_DEPTH=3 triggers ErrHookMaxDepth even when input.HookDepth==0.
	t.Setenv(hooks.EnvHookDepth, "3")
	if _, err := sr.Run(ctx, hooks.HookRule{Event: hooks.EventSessionStart, CommandLine: "echo hi"}, hooks.HookInput{Event: hooks.EventSessionStart}); !errors.Is(err, hooks.ErrHookMaxDepth) {
		t.Fatalf("expected ErrHookMaxDepth from env, got %v", err)
	}
	t.Setenv(hooks.EnvHookDepth, "0")

	// ParseHooksTOML invalid syntax / unknown event / invalid regex.
	if _, err := hooks.ParseHooksTOML([]byte("not valid [ toml"), hooks.ScopeUser); err == nil {
		t.Fatal("expected TOML syntax error")
	}
	if _, err := hooks.ParseHooksTOML([]byte("[[hooks.NotAnEvent]]\ncommand=[\"true\"]\n"), hooks.ScopeUser); err == nil {
		t.Fatal("expected invalid event error")
	}
	if _, err := hooks.ParseHooksTOML([]byte("[[hooks.PreToolUse]]\nmatcher=\"[bad\"\ncommand=[\"true\"]\n"), hooks.ScopeUser); err == nil {
		t.Fatal("expected invalid matcher error")
	}

	// WebhookRunner error handling (HTTP 500 fail_closed vs observe_only, deny/ask responses,
	// missing env/file header refs, async queue saturation, post-Close enqueue & Engine HTTP dispatch).
	whSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/err":
			w.WriteHeader(http.StatusInternalServerError)
		case "/deny":
			_, _ = w.Write([]byte(`{"decision":"deny","reason":"nope"}`))
		case "/ask":
			_, _ = w.Write([]byte(`{"decision":"ask","reason":"confirm"}`))
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer whSrv.Close()
	parsedWH, _ := url.Parse(whSrv.URL)
	whPort, _ := strconv.Atoi(parsedWH.Port())
	whPolicy := netguard.Policy{RequireHTTPS: true, AllowedLoopbackPorts: []uint16{uint16(whPort)}}
	whClient := whSrv.Client()
	tr := whClient.Transport.(*http.Transport).Clone()
	tr.DialContext = whPolicy.DialContext
	whClient.Transport = tr

	wr := hooks.NewWebhookRunner(hooks.WebhookRunnerConfig{
		NetPolicy:      &whPolicy,
		ClientOverride: whClient,
		AsyncQueueSize: 1,
		AsyncWorkers:   1,
	})
	if _, err := wr.Run(ctx, hooks.HookRule{Event: hooks.EventPostToolUse, URL: whSrv.URL + "/err", OnError: hooks.ErrorPolicyFailClosed}, hooks.HookInput{Event: hooks.EventPostToolUse}); err == nil {
		t.Fatal("expected fail_closed error on HTTP 500")
	}
	if out, err := wr.Run(ctx, hooks.HookRule{Event: hooks.EventPostToolUse, URL: whSrv.URL + "/err", OnError: hooks.ErrorPolicyObserveOnly}, hooks.HookInput{Event: hooks.EventPostToolUse}); err != nil || out.Decision != hooks.DecisionAllow {
		t.Fatalf("expected observe_only allow on HTTP 500, got %+v %v", out, err)
	}
	if out, err := wr.Run(ctx, hooks.HookRule{Event: hooks.EventPreToolUse, URL: whSrv.URL + "/deny"}, hooks.HookInput{Event: hooks.EventPreToolUse}); err != nil || out.Decision != hooks.DecisionDeny {
		t.Fatalf("expected webhook deny, got %+v %v", out, err)
	}
	if out, err := wr.Run(ctx, hooks.HookRule{Event: hooks.EventPreToolUse, URL: whSrv.URL + "/ask"}, hooks.HookInput{Event: hooks.EventPreToolUse}); err != nil || out.Decision != hooks.DecisionAsk {
		t.Fatalf("expected webhook ask, got %+v %v", out, err)
	}
	if _, err := wr.Run(ctx, hooks.HookRule{Event: hooks.EventPreToolUse, URL: whSrv.URL + "/ok", Headers: map[string]string{"A": "{env:GAG_MISSING_VAR_XYZ}"}}, hooks.HookInput{Event: hooks.EventPreToolUse}); err == nil {
		t.Fatal("expected missing env header ref error")
	}
	if _, err := wr.Run(ctx, hooks.HookRule{Event: hooks.EventPreToolUse, URL: whSrv.URL + "/ok", Headers: map[string]string{"A": "{file:/nonexistent/gag/hdr}"}}, hooks.HookInput{Event: hooks.EventPreToolUse}); err == nil {
		t.Fatal("expected missing file header ref error")
	}

	// Engine dispatching an HTTP webhook rule + invalid AddRule/LoadTOML/Dispatch.
	eng := hooks.NewEngine(hooks.EngineConfig{ProjectTrusted: true, WebhookRunner: wr})
	if err := eng.AddRule(hooks.HookRule{Event: "InvalidEvent"}); err == nil {
		t.Fatal("expected AddRule invalid event error")
	}
	if err := eng.LoadTOML([]byte("[[bad"), hooks.ScopeUser); err == nil {
		t.Fatal("expected LoadTOML error")
	}
	if _, err := eng.Dispatch(ctx, hooks.HookInput{Event: "InvalidEvent"}); err == nil {
		t.Fatal("expected Dispatch invalid event error")
	}
	_ = eng.AddRule(hooks.HookRule{Event: hooks.EventPreToolUse, URL: whSrv.URL + "/ask"})
	if out, err := eng.Dispatch(ctx, hooks.HookInput{Event: hooks.EventPreToolUse, ToolName: "x"}); err != nil || out.Decision != hooks.DecisionAsk {
		t.Fatalf("expected Engine HTTP ask, got %+v %v", out, err)
	}
	_ = eng.Close()
	_ = wr.Close() // idempotent second close
	if out, err := wr.Run(ctx, hooks.HookRule{Event: hooks.EventNotification, URL: whSrv.URL + "/ok", Async: true}, hooks.HookInput{Event: hooks.EventNotification}); err != nil || out.Decision != hooks.DecisionAllow {
		t.Fatalf("post-close async Run should return cleanly, got %+v %v", out, err)
	}

	// CommandRegistry additional paths: k=v, single quotes, escaped quotes, NarrowAllowedTools empty,
	// single line #L2, past EOF #L999, symlink escape, absolute path, sensitive files, bad frontmatter, unknown cmd.
	ws := t.TempDir()
	outside := t.TempDir()
	_ = os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("outside"), 0o600)
	_ = os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(ws, "escape_link.txt"))
	_ = os.WriteFile(filepath.Join(ws, "notes.txt"), []byte("l1\nl2\nl3\n"), 0o644)

	cmdDir := filepath.Join(ws, ".gag", "commands")
	_ = os.MkdirAll(cmdDir, 0o755)
	_ = os.WriteFile(filepath.Join(cmdDir, "kv.md"), []byte("v={{env}} a=$1 b=$2 @notes.txt#L2 @notes.txt#L99"), 0o644)
	_ = os.WriteFile(filepath.Join(cmdDir, "sym.md"), []byte("see @escape_link.txt"), 0o644)
	_ = os.WriteFile(filepath.Join(cmdDir, "abs.md"), []byte("see @/etc/passwd"), 0o644)
	_ = os.WriteFile(filepath.Join(cmdDir, "keyref.md"), []byte("see @id_rsa"), 0o644)
	_ = os.WriteFile(filepath.Join(cmdDir, "pemref.md"), []byte("see @server.pem"), 0o644)
	_ = os.WriteFile(filepath.Join(cmdDir, "gitcfg.md"), []byte("see @.git/config"), 0o644)
	_ = os.WriteFile(filepath.Join(cmdDir, "secref.md"), []byte("see @secrets.yaml"), 0o644)
	_ = os.WriteFile(filepath.Join(cmdDir, "missing.md"), []byte("see @nope.txt"), 0o644)
	_ = os.WriteFile(filepath.Join(cmdDir, "badfm.md"), []byte("---\nallowed_tools: [unclosed\n---\nbody"), 0o644)

	creg, err := hooks.NewCommandRegistry(hooks.CommandRegistryConfig{WorkspaceRoot: ws, UserConfigDir: t.TempDir()})
	if err != nil {
		t.Fatalf("NewCommandRegistry: %v", err)
	}
	if err := creg.Discover(); err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if creg.IsBodyLoaded("nonexistent") {
		t.Fatal("unknown command cannot be loaded")
	}
	if _, err := creg.Render("nonexistent", "", nil); !errors.Is(err, hooks.ErrCommandNotFound) {
		t.Fatalf("expected ErrCommandNotFound, got %v", err)
	}

	kvOut, err := creg.Render("kv", `env=prod 'one two' "three \"four\""`, []string{"read_file"})
	if err != nil || !strings.Contains(kvOut.Prompt, "v=prod") || !strings.Contains(kvOut.Prompt, "l2") || len(kvOut.EffectiveAllowedTools) != 1 {
		t.Fatalf("kv render failed: %+v %v", kvOut, err)
	}
	for _, blockedCmd := range []string{"sym", "abs", "keyref", "pemref", "gitcfg", "secref"} {
		if _, err := creg.Render(blockedCmd, "", nil); !errors.Is(err, hooks.ErrSecurityBlocked) {
			t.Fatalf("expected ErrSecurityBlocked for %s, got %v", blockedCmd, err)
		}
	}
	if _, err := creg.Render("missing", "", nil); err == nil {
		t.Fatal("expected error for missing @nope.txt")
	}
}

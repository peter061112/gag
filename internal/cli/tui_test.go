package cli

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/peter061112/gag/pkg/config"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/gag"
	"github.com/peter061112/gag/pkg/hooks"
	"github.com/peter061112/gag/pkg/llm"
	"github.com/peter061112/gag/pkg/policy"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/sdk/gagtest"
)

func buildTestTUIModel(t *testing.T) (*TUIModel, *gag.Runtime, *gag.Session, cliTestEnv) {
	t.Helper()
	env := newCLITestEnv(t)

	// Create custom /command and local skill.
	cmdDir := filepath.Join(env.workDir, ".gag", "commands")
	_ = os.MkdirAll(cmdDir, 0o755)
	_ = os.WriteFile(filepath.Join(cmdDir, "explain-fn.md"),
		[]byte("---\nname: explain-fn\ndescription: Explain function\n---\nPlease explain $1 in detail.\n"), 0o644)

	skDir := filepath.Join(env.workDir, ".agents", "skills", "code-check")
	_ = os.MkdirAll(skDir, 0o755)
	_ = os.WriteFile(filepath.Join(skDir, "SKILL.md"),
		[]byte("---\nname: code-check\ndescription: Static analysis helper\n---\nRun checks.\n"), 0o644)

	fake := gagtest.NewFakeLLM(
		gagtest.ScriptedTurn{ContentDeltas: []string{"turn 1 reply"}},
		gagtest.ScriptedTurn{ContentDeltas: []string{"turn 2 reply"}},
	)
	rt, err := gag.Start(context.Background(), gag.Config{
		Model:        "gpt-5",
		WorkspaceDir: env.workDir,
		DataDir:      filepath.Join(env.stateDir, "sessions"),
	}, gag.WithProvider(fake))
	if err != nil {
		t.Fatalf("start runtime: %v", err)
	}
	t.Cleanup(func() { _ = rt.Shutdown(context.Background()) })

	sess, err := rt.CreateSession(context.Background(), gag.SessionSpec{
		ID:           "sess-tui-1",
		Title:        "TUI Session",
		WorkspaceDir: env.workDir,
		Model:        "gpt-5",
	})
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	// Seed 2 DAG nodes via a quick turn so /tree, /fork, /undo, /redo, /rewind operate on a live DAG.
	rh, err := sess.StartRun(context.Background(), gag.PromptInput{Text: "initial prompt"})
	if err != nil {
		t.Fatalf("seed turn: %v", err)
	}
	if _, err := rh.Wait(context.Background()); err != nil {
		t.Fatalf("wait seed turn: %v", err)
	}

	cmdReg, _ := hooks.NewCommandRegistry(hooks.CommandRegistryConfig{
		WorkspaceRoot: env.workDir,
		UserConfigDir: env.configDir,
	})
	_ = cmdReg.Discover()
	skillCat, _ := config.DiscoverSkills(config.SkillDiscoveryOptions{
		RepoRoot: env.workDir,
		HomeDir:  env.homeDir,
	})

	rc := &ResolvedCLIContext{
		Config:        config.BuiltinDefaults(),
		Catalog:       config.NewModelCatalog(),
		HomeDir:       env.homeDir,
		XDGConfigHome: filepath.Join(env.homeDir, ".config"),
		ConfigDir:     env.configDir,
		StateDir:      env.stateDir,
		WorkDir:       env.workDir,
		RepoRoot:      env.workDir,
	}
	rc.Config.Model = "gpt-5"
	rc.Config.MCP.Servers["docs"] = config.MCPServerConfig{Transport: "http", URL: "https://mcp.example.com"}

	var copiedText string
	model := NewTUIModel(TUIOptions{
		Context:         context.Background(),
		Runtime:         rt,
		Session:         sess,
		ResolvedCtx:     rc,
		CommandRegistry: cmdReg,
		SkillCatalog:    skillCat,
		ClipboardFunc: func(text string) error {
			copiedText = text
			return nil
		},
		DiffProvider: func() string {
			return "--- a/main.go\n+++ b/main.go\n@@ -1 +1 @@\n-old\n+new\n"
		},
		EditorFunc: func(_ context.Context, initial string) (string, error) {
			return initial + " [edited]", nil
		},
		ShellExecFunc: func(_ context.Context, _ string, cmd string) (string, int, error) {
			return "shell-out: " + cmd, 0, nil
		},
		Width:   100,
		Height:  30,
		NoColor: true,
	})
	_ = copiedText
	return model, rt, sess, env
}

// TC-GAG-CLI-001: Interactive TUI status dashboard, collapsible thinking/diff, and ALL 22+ slash commands + custom /command!
func TestTUIInteractiveRenderAndSlashCommands(t *testing.T) {
	m, _, _, _ := buildTestTUIModel(t)

	// Simulate streaming thinking, content, and usage update (first CacheKnown=false -> "n/a", then true -> "%").
	m.Update(TUIEventMsg{Type: events.EventThinkDelta, Payload: events.ThinkDeltaPayload{Delta: "deep reasoning chain"}})
	m.Update(TUIEventMsg{Type: events.EventContentDelta, Payload: events.ContentDeltaPayload{Delta: "# Answer\n\nAll good."}})
	m.Update(TUIEventMsg{Type: events.EventUsageUpdate, Payload: events.UsageUpdatePayload{
		Used:             12000,
		PhysicalLimit:    400000,
		CompactThreshold: 312000,
		InputTokens:      10000,
		OutputTokens:     2000,
		CacheKnown:       false,
		CostUSD:          0.0325,
	}})

	view1 := m.View()
	if !strings.Contains(view1, "12000/312000/400000") || !strings.Contains(view1, "cache_hit=n/a") {
		t.Fatalf("status bar missing used/T_compact/C or cache_hit=n/a:\n%s", view1)
	}
	if !strings.Contains(view1, "[+] Thinking") || strings.Contains(view1, "deep reasoning chain") {
		t.Fatalf("thinking block should default to collapsed:\n%s", view1)
	}

	// Expand thinking via Ctrl+T without losing scroll offset.
	m.ScrollOffset = 5
	m.Update(tea.KeyMsg{Type: tea.KeyCtrlT})
	view2 := m.View()
	if !strings.Contains(view2, "deep reasoning chain") || m.ScrollOffset != 5 {
		t.Fatalf("Ctrl+T should expand thinking preserving scroll offset:\n%s", view2)
	}

	// Update CacheKnown=true -> displays percentage.
	m.Update(TUIEventMsg{Type: events.EventUsageUpdate, Payload: events.UsageUpdatePayload{
		CacheKnown:    true,
		CacheHitRatio: 0.875,
	}})
	if !strings.Contains(m.View(), "cache_hit=87.5%") {
		t.Fatalf("expected cache_hit=87.5%% in status bar:\n%s", m.View())
	}

	// Finish run so LastAssistantReply is populated for /copy.
	m.Update(TUIEventMsg{Type: events.EventRunDone})

	// Exercise ALL built-in slash commands!
	slashTests := []struct {
		cmd  string
		want string
	}{
		{"/help", "Slash Commands:"},
		{"/status", "session=sess-tui-1"},
		{"/model", "current model: gpt-5"},
		{"/model claude-sonnet-4-5", "switched model to claude-sonnet-4-5"},
		{"/effort", "supported:"},
		{"/effort high+ultra", "effort set to high+ultra"},
		{"/mode", "workspace-write"},
		{"/plan", "plan mode enabled"},
		{"/plan off", "plan mode off"},
		{"/mode auto", "permission mode set to auto"},
		{"/mode workspace-write", "permission mode set to workspace-write"},
		{"/tools", "Tools:"},
		{"/mcp", "docs"},
		{"/skill", "code-check"},
		{"/skill code-check", "Static analysis helper"},
		{"/memory", "Local Memory"},
		{"/cost", "est_cost=$0.0325"},
		{"/copy", "copied"},
		{"/diff", "+new"},
		{"/tree", "HEAD"},
		{"/fork exp-branch", "forked session"},
		{"/undo", "undid"},
		{"/redo", "redid"},
		{"/rewind", "rewound HEAD"},
		{"/compact focus on tests", "compacted"},
		{"/sessions", "sess-tui-1"},
	}

	for _, st := range slashTests {
		out, _, quit := m.ExecuteSlashCommand(st.cmd)
		if quit {
			t.Fatalf("%s unexpectedly requested quit", st.cmd)
		}
		if !strings.Contains(out, st.want) {
			t.Errorf("slash %q => %q, want substring %q", st.cmd, out, st.want)
		}
	}

	// Custom /command template expansion via pkg/hooks.CommandRegistry!
	out, expanded, quit := m.ExecuteSlashCommand("/explain-fn ParseEffort")
	if quit || !strings.Contains(out, "expanded /explain-fn") || !strings.Contains(expanded, "Please explain ParseEffort in detail.") {
		t.Fatalf("custom /command expansion failed: out=%q expanded=%q", out, expanded)
	}

	// Toggle diff collapse with Ctrl+D.
	m.Update(tea.KeyMsg{Type: tea.KeyCtrlD})
	if !m.DiffCollapsed {
		t.Fatalf("Ctrl+D should collapse diff card")
	}

	// /clear resets view without crashing, /exit sets quit=true.
	clearOut, _, _ := m.ExecuteSlashCommand("/clear")
	if !strings.Contains(clearOut, "cleared") {
		t.Fatalf("unexpected /clear output: %q", clearOut)
	}
	_, _, shouldQuit := m.ExecuteSlashCommand("/exit")
	if !shouldQuit {
		t.Fatalf("/exit must request quit")
	}
}

// TC-GAG-CLI-002: Pi dual-queue Steer (Enter while running), Follow-Up (Alt+Enter), and Esc interrupt (< 500ms).
func TestTUIDualQueueSteerFollowUpInterrupt(t *testing.T) {
	m, _, sess, _ := buildTestTUIModel(t)

	// Start a cancellable run backed by a slow FakeLLM turn.
	unblock := make(chan struct{})
	slowFake := gagtest.NewFakeLLM(gagtest.ScriptedTurn{
		Handler: func(ctx context.Context, _ llm.Request) gagtest.ScriptedTurn {
			select {
			case <-ctx.Done():
				return gagtest.ScriptedTurn{Err: ctx.Err()}
			case <-unblock:
				return gagtest.ScriptedTurn{ContentDeltas: []string{"done"}}
			}
		},
	})
	rtSlow, err := gag.Start(context.Background(), gag.Config{Model: "gpt-5"}, gag.WithProvider(slowFake))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		close(unblock)
		_ = rtSlow.Shutdown(context.Background())
	}()
	slowSess, err := rtSlow.CreateSession(context.Background(), gag.SessionSpec{ID: "sess-dual"})
	if err != nil {
		t.Fatal(err)
	}
	rh, err := slowSess.StartRun(context.Background(), gag.PromptInput{Text: "long task"})
	if err != nil {
		t.Fatal(err)
	}
	_ = sess
	m.sess = slowSess
	m.ActiveRun = rh
	m.Running = true

	// 1. Enter while running -> Steer!
	m.Input = "pivot to Go tests"
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if len(m.SteerQueue) != 1 || m.SteerQueue[0] != "pivot to Go tests" {
		t.Fatalf("expected steer message queued, got %v", m.SteerQueue)
	}

	// 2. Alt+Enter while running -> Follow-Up!
	m.Input = "then run lint"
	m.Update(tea.KeyMsg{Type: tea.KeyEnter, Alt: true})
	if len(m.FollowUpQueue) != 1 || m.FollowUpQueue[0] != "then run lint" {
		t.Fatalf("expected follow-up message queued, got %v", m.FollowUpQueue)
	}

	// 3. Esc -> interrupt active run within 500ms while keeping session interactive!
	start := time.Now()
	m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	_, _ = rh.Wait(context.Background())
	elapsed := time.Since(start)
	if elapsed > 500*time.Millisecond {
		t.Fatalf("Esc interrupt exceeded 500ms: %v", elapsed)
	}
	if m.Running {
		t.Fatalf("expected Running=false after Esc interrupt")
	}
	if m.Quitting {
		t.Fatalf("Esc interrupt must keep session interactive (Quitting=false)")
	}
}

// TC-GAG-CLI-008: High-rate streaming (500+ deltas/sec) throttled <= 60fps, P99 parse < 16ms, lossless text.
func TestTUIHighRateStreamingThrottleRegression(t *testing.T) {
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	clk := func() time.Time { return now }

	m := NewTUIModel(TUIOptions{
		Width:         100,
		Height:        30,
		NoColor:       true,
		FrameInterval: 16 * time.Millisecond, // max ~60fps
		Clock:         clk,
	})

	var expected strings.Builder
	// Inject 600 deltas spanning 1 simulated second (600 deltas/sec > 500 deltas/sec!).
	for i := 0; i < 600; i++ {
		var chunk string
		switch {
		case i%50 == 0:
			chunk = fmt.Sprintf("\n\n## Section %d\n\n```go\nfunc f%d() {}\n```\n\n", i, i)
		default:
			chunk = fmt.Sprintf("tok%d ", i)
		}
		expected.WriteString(chunk)
		m.Update(TUIEventMsg{
			Type:    events.EventContentDelta,
			Payload: events.ContentDeltaPayload{Delta: chunk},
		})
		// Advance simulated clock by 1.6ms per delta (~1 second total for 600 deltas).
		now = now.Add(1666 * time.Microsecond)
	}

	// Final tick flushes any remaining dirty state.
	now = now.Add(20 * time.Millisecond)
	m.Update(TUIFrameTickMsg(now))

	if m.RenderedFrames > 65 {
		t.Fatalf("expected throttled frame rate <= ~60fps over 1s, got %d frames", m.RenderedFrames)
	}
	if m.CoalescedDeltas == 0 {
		t.Fatalf("expected delta coalescing under 600 deltas/sec load")
	}
	if m.StreamMD.MaxParseDuration() > 16*time.Millisecond {
		t.Fatalf("incremental markdown parse exceeded 16ms: %v", m.StreamMD.MaxParseDuration())
	}
	if m.StreamMD.FrozenBlockCount() < 5 {
		t.Fatalf("expected completed markdown blocks to freeze incrementally, got %d", m.StreamMD.FrozenBlockCount())
	}
	if m.StreamMD.RawText() != expected.String() {
		t.Fatalf("streamed text mismatch: got len=%d want len=%d", len(m.StreamMD.RawText()), expected.Len())
	}
}

// TC-GAG-CLI-009 + degradation: Approval card, 6-question paginated ask_user card, multiline,
// $EDITOR (Ctrl+G), redacted history + Ctrl+R search, ! shell escape, NO_COLOR, TERM=dumb, 40-col narrow!
func TestTUIApprovalAskUserShellBangAndEditorHistory(t *testing.T) {
	m, _, _, _ := buildTestTUIModel(t)

	// 1. Approval card: [y], [s], [n].
	m.Update(TUIEventMsg{
		Type: events.EventApprovalRequest,
		Payload: events.ApprovalRequestPayload{
			RequestID: "apr-1",
			ToolName:  "bash",
			RiskLevel: "high",
			Reason:    "execute build command",
			Items:     []events.ApprovalItem{{ID: "i1", Resource: "make test", Action: "exec", Summary: "run unit tests"}},
		},
	})
	if !strings.Contains(m.View(), "APPROVAL REQUIRED") || !strings.Contains(m.View(), "[y] Allow Once") {
		t.Fatalf("approval card not rendered:\n%s", m.View())
	}
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'s'}})
	if m.PendingApproval != nil || m.LastApprovalDecision == nil || m.LastApprovalDecision.Decision != policy.ApprovalAllowSession {
		t.Fatalf("expected AllowSession decision, got %+v", m.LastApprovalDecision)
	}

	// 2. Paginated 6-question ask_user card (j/k, space multi-select, free text 't', tab/enter, summary submit).
	questions := make([]events.AskUserQuestion, 6)
	for i := 0; i < 6; i++ {
		questions[i] = events.AskUserQuestion{
			ID:          fmt.Sprintf("q%d", i+1),
			Prompt:      fmt.Sprintf("Choose option for question %d", i+1),
			MultiSelect: i == 0,
			Options: []events.AskUserOption{
				{ID: "opt_a", Label: "Option A"},
				{ID: "opt_b", Label: "Option B"},
			},
		}
	}
	m.Update(TUIEventMsg{
		Type:    events.EventAskUserRequest,
		Payload: events.AskUserRequestPayload{RequestID: "ask-1", Questions: questions},
	})
	if !strings.Contains(m.View(), "QUESTION 1/6") {
		t.Fatalf("expected QUESTION 1/6 card:\n%s", m.View())
	}
	// Q1 multi-select: select opt_a, move down with 'j', select opt_b, add free text with 't', advance with Enter.
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{' '}})
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'j'}})
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{' '}})
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'t'}})
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("custom note")})
	m.Update(tea.KeyMsg{Type: tea.KeyEnter}) // exit free text
	// Advance across all 6 questions to summary page.
	for i := 0; i < 6; i++ {
		m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	}
	if !strings.Contains(m.View(), "CLARIFICATION SUMMARY") {
		t.Fatalf("expected summary card before final Enter:\n%s", m.View())
	}
	// Final Enter submits!
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.PendingAskUser != nil || m.LastAskUserAnswers == nil || len(m.LastAskUserAnswers.Answers) != 6 {
		t.Fatalf("expected 6 submitted ask_user answers, got %+v", m.LastAskUserAnswers)
	}
	if len(m.LastAskUserAnswers.Answers["q1"]) < 2 {
		t.Fatalf("expected multi-select + note on q1, got %v", m.LastAskUserAnswers.Answers["q1"])
	}

	// 3. Multiline input (Ctrl+J) + external $EDITOR hook (Ctrl+G).
	m.Input = "line1"
	m.Update(tea.KeyMsg{Type: tea.KeyCtrlJ})
	m.Input += "line2"
	if m.Input != "line1\nline2" {
		t.Fatalf("multiline Ctrl+J failed: %q", m.Input)
	}
	_, edCmd := m.Update(tea.KeyMsg{Type: tea.KeyCtrlG})
	if edCmd == nil {
		t.Fatalf("Ctrl+G must return editor command")
	}
	m.Update(edCmd())
	if m.Input != "line1\nline2 [edited]" {
		t.Fatalf("Ctrl+G editor backfill failed: %q", m.Input)
	}

	// 4. Cross-session prompt history (redacted!) & Ctrl+R reverse search.
	m.Input = ""
	m.recordPromptHistory("deploy service with token " + syntheticAPIKey())
	m.recordPromptHistory("refactor parser module")
	for _, h := range m.History {
		if strings.Contains(h, syntheticAPIKey()) {
			t.Fatalf("plaintext secret leaked into prompt history: %s", h)
		}
	}
	m.Update(tea.KeyMsg{Type: tea.KeyCtrlR})
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("parser")})
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.Input != "refactor parser module" {
		t.Fatalf("Ctrl+R reverse search failed: got %q", m.Input)
	}

	// 5. Local shell escape `! echo ok` (allowed in workspace-write, blocked in read-only).
	m.Input = "! echo ok"
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.LastShellCode != 0 || !strings.Contains(m.LastShellOutput, "shell-out: echo ok") {
		t.Fatalf("local shell escape failed: code=%d out=%q", m.LastShellCode, m.LastShellOutput)
	}
	m.PermissionMode = spi.PermissionReadOnly
	m.Input = "! rm -rf /tmp/x"
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.LastShellCode == 0 || !strings.Contains(m.LastShellOutput, "blocked") {
		t.Fatalf("expected shell escape blocked in read-only mode: code=%d out=%q", m.LastShellCode, m.LastShellOutput)
	}

	// 6. Automatic degradation: NO_COLOR=1, TERM=dumb, and 40-col narrow width!
	m.NoColor = true
	m.DumbMode = true
	m.Update(tea.WindowSizeMsg{Width: 40, Height: 20})
	narrowView := m.View()
	if strings.Contains(narrowView, "\x1b[") {
		t.Fatalf("NO_COLOR/TERM=dumb view must contain zero ANSI escapes: %q", narrowView)
	}
	for _, line := range strings.Split(narrowView, "\n") {
		if len([]rune(line)) > 40 {
			t.Fatalf("narrow 40-col line exceeded 40 runes (%d): %q", len([]rune(line)), line)
		}
	}

	// Exercise linear TERM=dumb loop end-to-end.
	var dumbOut bytes.Buffer
	m.out = &dumbOut
	m.Quitting = false
	if err := runDumbInteractiveLoop(m, strings.NewReader("/status\n/exit\n"), &dumbOut); err != nil {
		t.Fatalf("runDumbInteractiveLoop failed: %v", err)
	}
	if !strings.Contains(dumbOut.String(), "session=") || strings.Contains(dumbOut.String(), "\x1b[") {
		t.Fatalf("unexpected dumb loop output: %s", dumbOut.String())
	}
}

// Additional TUI coverage: Init, reverse-search navigation, history arrows, backspace,
// approval deny/feedback, ask_user navigation (up/left/shift+tab/backspace/summary back),
// interactive TTY TERM=dumb dispatch via Execute, editViaExternalEditor, defaultClipboardCopy.
func TestTUIExtraInteractionsAndDumbTTYDispatch(t *testing.T) {
	m, _, _, env := buildTestTUIModel(t)

	// 1. Init() non-dumb returns tick cmd; dumb returns nil.
	if cmd := m.Init(); cmd == nil {
		t.Fatalf("expected non-nil tick cmd from Init()")
	}
	m.DumbMode = true
	if cmd := m.Init(); cmd != nil {
		t.Fatalf("expected nil Init() cmd in DumbMode")
	}
	m.DumbMode = false

	// 2. Typing, backspace, shift+enter, Up/Down history navigation, Esc clear input.
	m.History = []string{"first prompt", "second prompt"}
	m.Update(tea.KeyMsg{Type: tea.KeyUp})
	if m.Input != "second prompt" {
		t.Fatalf("KeyUp expected second prompt, got %q", m.Input)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyUp})
	if m.Input != "first prompt" {
		t.Fatalf("second KeyUp expected first prompt, got %q", m.Input)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyDown})
	if m.Input != "second prompt" {
		t.Fatalf("KeyDown expected second prompt, got %q", m.Input)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyDown})
	if m.Input != "" {
		t.Fatalf("second KeyDown should clear input, got %q", m.Input)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("abc")})
	m.Update(tea.KeyMsg{Type: tea.KeyBackspace})
	if m.Input != "ab" {
		t.Fatalf("Backspace failed: %q", m.Input)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if m.Input != "" {
		t.Fatalf("Esc when idle should clear input, got %q", m.Input)
	}

	// 3. Reverse search navigation: Ctrl+R, typing, backspace, Up/Down, Esc.
	m.Update(tea.KeyMsg{Type: tea.KeyCtrlR})
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("pr")})
	m.Update(tea.KeyMsg{Type: tea.KeyDown})
	m.Update(tea.KeyMsg{Type: tea.KeyUp})
	m.Update(tea.KeyMsg{Type: tea.KeyCtrlR})
	m.Update(tea.KeyMsg{Type: tea.KeyBackspace})
	m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if m.ReverseSearch {
		t.Fatalf("Esc should exit reverse search")
	}

	// 4. Approval card: typing feedback then [n] Deny, and [y] Allow Once (non-NoColor border rendering too!).
	m.NoColor = false
	m.Update(TUIEventMsg{
		Type:    events.EventApprovalRequest,
		Payload: events.ApprovalRequestPayload{RequestID: "apr-deny", ToolName: "write_file", RiskLevel: "medium"},
	})
	_ = m.View()
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("bad path")})
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'n'}})
	if m.LastApprovalDecision == nil || m.LastApprovalDecision.Decision != policy.ApprovalDeny || m.LastApprovalDecision.Feedback != "bad path" {
		t.Fatalf("expected deny with feedback, got %+v", m.LastApprovalDecision)
	}
	m.Update(TUIEventMsg{
		Type:    events.EventApprovalRequest,
		Payload: events.ApprovalRequestPayload{RequestID: "apr-once", ToolName: "bash"},
	})
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
	if m.LastApprovalDecision.Decision != policy.ApprovalAllowOnce {
		t.Fatalf("expected AllowOnce, got %+v", m.LastApprovalDecision)
	}
	m.NoColor = true

	// 5. AskUser card navigation: up/k, tab, shift+tab, free-text backspace, back from summary.
	m.Update(TUIEventMsg{
		Type: events.EventAskUserRequest,
		Payload: events.AskUserRequestPayload{
			RequestID: "ask-nav",
			Questions: []events.AskUserQuestion{
				{ID: "q1", Prompt: "P1", Options: []events.AskUserOption{{ID: "a", Label: "A"}, {ID: "b", Label: "B"}}},
				{ID: "q2", Prompt: "P2", Options: []events.AskUserOption{{ID: "c", Label: "C"}}},
			},
		},
	})
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'j'}})
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'k'}})
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{' '}})
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'t'}})
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("xy")})
	m.Update(tea.KeyMsg{Type: tea.KeyBackspace})
	m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m.Update(tea.KeyMsg{Type: tea.KeyTab})
	m.Update(tea.KeyMsg{Type: tea.KeyShiftTab})
	m.Update(tea.KeyMsg{Type: tea.KeyTab})
	m.Update(tea.KeyMsg{Type: tea.KeyTab}) // enters summary
	m.Update(tea.KeyMsg{Type: tea.KeyLeft}) // back from summary
	m.Update(tea.KeyMsg{Type: tea.KeyEnter}) // back to summary
	m.Update(tea.KeyMsg{Type: tea.KeyEnter}) // submit
	if m.PendingAskUser != nil || m.LastAskUserAnswers == nil {
		t.Fatalf("ask_user navigation submit failed")
	}

	// 6. Steer event, RawJSON decoding, editor error, RunFinishedMsg, Ctrl+C quit.
	m.Update(TUIEventMsg{Type: events.EventRunStart})
	m.Update(TUIEventMsg{Type: events.EventContentDelta, RawJSON: []byte(`{"delta":"raw-json-chunk"}`)})
	m.Update(TUIEventMsg{Type: events.EventThinkDelta, RawJSON: []byte(`{"delta":"raw-think"}`)})
	m.Update(TUIEventMsg{Type: events.EventSteerEvent, Payload: events.SteerEventPayload{Phase: events.SteerPhaseAck, Summary: "ok"}})
	m.Update(TUIRunFinishedMsg{Snapshot: gag.RunSnapshot{PrefixHash: "abc123"}, Err: nil})
	if m.BasePrefixHash != "abc123" {
		t.Fatalf("expected PrefixHash update")
	}
	m.Update(TUIEditorResultMsg{Err: os.ErrNotExist})
	if !strings.Contains(m.StatusNotice, "Editor failed") {
		t.Fatalf("expected editor error notice: %q", m.StatusNotice)
	}

	// 7. Submit prompt through session via TUI submitInput + waitRunCmd!
	m.Input = "say hi"
	_, runCmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if runCmd != nil {
		finMsg := runCmd()
		m.Update(finMsg)
	}

	// 8. Load persisted prompt history back from disk!
	histPath := filepath.Join(env.stateDir, "prompt_history.jsonl")
	m.recordPromptHistory("persisted query 1")
	loaded := loadPromptHistory(histPath)
	if len(loaded) == 0 {
		t.Fatalf("expected non-empty persisted history")
	}

	// 9. defaultClipboardCopy OSC 52 output + editViaExternalEditor (with true / unset).
	var clipBuf bytes.Buffer
	if err := defaultClipboardCopy(&clipBuf, "hello clip"); err != nil || !strings.Contains(clipBuf.String(), "\x1b]52;c;") {
		t.Fatalf("defaultClipboardCopy OSC 52 failed: %q err=%v", clipBuf.String(), err)
	}
	t.Setenv("VISUAL", "")
	t.Setenv("EDITOR", "")
	if _, err := editViaExternalEditor(context.Background(), "draft"); err == nil {
		t.Fatalf("expected error when VISUAL/EDITOR unset")
	}
	t.Setenv("EDITOR", "true")
	if edited, err := editViaExternalEditor(context.Background(), "draft-text"); err != nil || edited != "draft-text" {
		t.Fatalf("editViaExternalEditor(true) failed: %q err=%v", edited, err)
	}

	// 10. Full Execute() dispatch into runInteractiveTUI under TTY + TERM=dumb!
	var out, errOut bytes.Buffer
	ttyTrue := true
	deps := env.baseDeps()
	deps.Env["TERM"] = "dumb"
	deps.Env["NO_COLOR"] = "1"
	deps.RuntimeFactory = func(ctx context.Context, rc *ResolvedCLIContext) (*gag.Runtime, error) {
		f := gagtest.NewFakeLLM(gagtest.ScriptedTurn{ContentDeltas: []string{"dumb-reply"}})
		return gag.Start(ctx, gag.Config{Model: "gpt-5", WorkspaceDir: rc.WorkDir}, gag.WithProvider(f))
	}
	code := Execute(context.Background(), nil, IOStreams{
		In:          strings.NewReader("/status\n/exit\n"),
		Out:         &out,
		ErrOut:      &errOut,
		IsStdinTTY:  &ttyTrue,
		IsStdoutTTY: &ttyTrue,
	}, deps)
	if code != ExitCodeOK || !strings.Contains(out.String(), "session=") {
		t.Fatalf("TTY TERM=dumb dispatch failed: code=%d out=%q err=%q", code, out.String(), errOut.String())
	}

	// Ctrl+C quits model cleanly.
	m.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
	if !m.Quitting {
		t.Fatalf("Ctrl+C should set Quitting=true")
	}
}

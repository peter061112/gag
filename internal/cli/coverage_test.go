package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sdk "github.com/coder/acp-go-sdk"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/peter061112/gag/internal/acp"
	"github.com/peter061112/gag/internal/upgrade"
	"github.com/peter061112/gag/pkg/auth"
	"github.com/peter061112/gag/pkg/channel"
	"github.com/peter061112/gag/pkg/config"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/gag"
	"github.com/peter061112/gag/pkg/governance/loopguard"
	"github.com/peter061112/gag/pkg/hooks"
	"github.com/peter061112/gag/pkg/llm"
	"github.com/peter061112/gag/pkg/mcp"
	"github.com/peter061112/gag/pkg/react"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/subagent/isolated"
	"github.com/peter061112/gag/sdk/gagtest"
)

func TestCoverageExitCodesConfigInitSkillAndCompletion(t *testing.T) {
	env := newCLITestEnv(t)
	deps := env.baseDeps()

	// ExitCodes all branches.
	for _, tc := range []struct {
		err  error
		want int
	}{
		{&ExitError{Err: errors.New("plain")}, ExitCodeError},
		{&upgrade.ManagedPathError{ExitCode: 2, Manager: upgrade.PackageManagerHomebrew, UpgradeCommand: "brew upgrade gag"}, ExitCodeUsage},
		{upgrade.ErrInvalidOptions, ExitCodeUsage},
		{auth.ErrMissingBaseURL, ExitCodeUsage},
		{channel.ErrInvalidMatrix, ExitCodeUsage},
		{&auth.AuthError{ExitCode: ExitCodeAuth, Message: "denied"}, ExitCodeAuth},
		{&llm.UpstreamError{StatusCode: 500, Message: "srv err"}, ExitCodeCancelled},
		{spi.ErrQuotaExceeded, ExitCodeLimit},
		{loopguard.ErrLoopCircuitOpen, ExitCodeLimit},
		{channel.ErrNonInteractiveAbort, ExitCodeCancelled},
	} {
		if got := ClassifyExitCode(tc.err); got != tc.want {
			t.Errorf("ClassifyExitCode(%v)=%d, want %d", tc.err, got, tc.want)
		}
	}

	// IOStreams default nil & non-TTY file detection.
	var s IOStreams
	s = s.normalized()
	if s.stdinIsTTY() || s.stdoutIsTTY() {
		t.Fatalf("expected non-TTY for default strings.Reader/io.Discard")
	}
	rPipe, wPipe, _ := os.Pipe()
	defer rPipe.Close()
	defer wPipe.Close()
	s2 := IOStreams{In: rPipe, Out: wPipe, ErrOut: wPipe}
	if s2.stdinIsTTY() || s2.stdoutIsTTY() {
		t.Fatalf("expected non-TTY for os.Pipe")
	}
	if !isOnlyTermOrNoColor([]string{"NO_COLOR", "TERM=dumb"}) || isOnlyTermOrNoColor([]string{"CI=true"}) || isOnlyTermOrNoColor(nil) {
		t.Fatalf("isOnlyTermOrNoColor mismatch")
	}

	// g init with --force, --provider, --profile, --base-url and existing .gitignore without trailing newline.
	_ = os.WriteFile(filepath.Join(env.workDir, ".gitignore"), []byte("*.log"), 0o644)
	code, _, stderr := runCLI(context.Background(), []string{
		"init", "--force", "--provider", "openai", "--profile", "dev", "--base-url", "https://api.example.com",
	}, "", deps)
	if code != ExitCodeOK {
		t.Fatalf("g init --force failed: code=%d stderr=%s", code, stderr)
	}

	// g config check --explain (human), --json with broken TOML, show --json, get --json, set invalid scope.
	code, stdout, stderr := runCLI(context.Background(), []string{"config", "check", "--explain"}, "", deps)
	if code != ExitCodeOK || !strings.Contains(stdout, "layer=") {
		t.Fatalf("config check --explain failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	code, stdout, _ = runCLI(context.Background(), []string{"config", "show", "--json"}, "", deps)
	if code != ExitCodeOK || !strings.Contains(stdout, `"effective"`) {
		t.Fatalf("config show --json failed: code=%d stdout=%q", code, stdout)
	}
	code, stdout, _ = runCLI(context.Background(), []string{"config", "get", "effort", "--json"}, "", deps)
	if code != ExitCodeOK || !strings.Contains(stdout, `"effort"`) {
		t.Fatalf("config get --json failed: code=%d stdout=%q", code, stdout)
	}
	if code, _, _ = runCLI(context.Background(), []string{"config", "set", "model", "gpt-5", "--scope", "bad"}, "", deps); code != ExitCodeUsage {
		t.Fatalf("config set bad scope expected exit 2, got %d", code)
	}
	// Broken user TOML -> config check --json reports error + exit 1/2.
	_ = os.WriteFile(filepath.Join(env.configDir, "config.toml"), []byte("bad = [\n"), 0o600)
	if code, _, _ = runCLI(context.Background(), []string{"config", "check", "--json"}, "", deps); code == ExitCodeOK {
		t.Fatalf("expected non-zero on broken TOML in config check --json")
	}
	_ = os.Remove(filepath.Join(env.configDir, "config.toml"))

	// Standalone profile file & wrapped cluster workers JSON & auto-detected setup-completion.
	profDir := filepath.Join(env.configDir, "profiles")
	_ = os.MkdirAll(profDir, 0o700)
	_ = os.WriteFile(filepath.Join(profDir, "solo.toml"), []byte("model = \"gpt-5\"\n"), 0o600)
	_, stdout, _ = runCLI(context.Background(), []string{"__complete", "--profile", "so"}, "", deps)
	if !strings.Contains(stdout, "solo") {
		t.Fatalf("expected solo profile completion: %q", stdout)
	}
	_ = os.WriteFile(filepath.Join(env.stateDir, "cluster_workers.json"),
		[]byte(`{"workers":[{"id":"w-wrap","status":"online"}]}`), 0o600)
	if ws := loadLocalClusterWorkers(env.stateDir); len(ws) != 1 || ws[0].ID != "w-wrap" {
		t.Fatalf("wrapped cluster workers load failed: %+v", ws)
	}
	depsAutoSH := env.baseDeps()
	depsAutoSH.Env["SHELL"] = "/bin/zsh"
	if code, _, stderr := runCLI(context.Background(), []string{"setup-completion"}, "", depsAutoSH); code != ExitCodeOK {
		t.Fatalf("auto setup-completion failed: code=%d stderr=%s", code, stderr)
	}

	// Skill empty list, JSON list/info, duplicate install without --force, --force overwrite, invalid name remove, missing skill info/remove, text validate failure, oversized skill.
	if code, stdout, _ := runCLI(context.Background(), []string{"skill", "list"}, "", deps); code != ExitCodeOK || !strings.Contains(stdout, "no skills") {
		t.Fatalf("empty skill list unexpected: code=%d stdout=%q", code, stdout)
	}
	if code, _, _ := runCLI(context.Background(), []string{"skill", "info", "missing"}, "", deps); code == ExitCodeOK {
		t.Fatalf("expected missing skill info failure")
	}
	if code, _, _ := runCLI(context.Background(), []string{"skill", "remove", "bad name!"}, "", deps); code != ExitCodeUsage {
		t.Fatalf("expected invalid skill name exit 2, got %d", code)
	}
	if code, _, _ := runCLI(context.Background(), []string{"skill", "remove", "missing"}, "", deps); code == ExitCodeOK {
		t.Fatalf("expected missing skill remove failure")
	}
	skSrc := filepath.Join(t.TempDir(), "s1")
	_ = os.MkdirAll(skSrc, 0o755)
	_ = os.WriteFile(filepath.Join(skSrc, "SKILL.md"), []byte("---\nname: s1\ndescription: Skill one\naliases:\n  - s-one\n---\nBody\n"), 0o644)
	_, _, _ = runCLI(context.Background(), []string{"skill", "install", skSrc}, "", deps)
	if code, _, _ := runCLI(context.Background(), []string{"skill", "install", skSrc}, "", deps); code == ExitCodeOK {
		t.Fatalf("duplicate skill install without --force must fail")
	}
	if code, _, stderr := runCLI(context.Background(), []string{"skill", "install", skSrc, "--force"}, "", deps); code != ExitCodeOK {
		t.Fatalf("skill install --force failed: code=%d stderr=%s", code, stderr)
	}
	_, stdout, _ = runCLI(context.Background(), []string{"skill", "list", "--json"}, "", deps)
	if !strings.Contains(stdout, `"s1"`) {
		t.Fatalf("skill list --json unexpected: %s", stdout)
	}
	_, stdout, _ = runCLI(context.Background(), []string{"skill", "info", "s1", "--json"}, "", deps)
	if !strings.Contains(stdout, `"Body"`) {
		t.Fatalf("skill info --json unexpected: %s", stdout)
	}
	// Oversized SKILL.md and text validate error output.
	bigSkill := filepath.Join(t.TempDir(), "big.md")
	_ = os.WriteFile(bigSkill, append([]byte("---\nname: big\ndescription: big\n---\n"), bytes.Repeat([]byte("x"), config.MaxSkillFileBytes+10)...), 0o644)
	if code, _, stderr := runCLI(context.Background(), []string{"skill", "validate", bigSkill}, "", deps); code != ExitCodeUsage || !strings.Contains(stderr, "exceeds") {
		t.Fatalf("expected oversized skill validation error: code=%d stderr=%s", code, stderr)
	}
}

func TestCoverageSessionsMCPDoctorAndMiscOps(t *testing.T) {
	env := newCLITestEnv(t)
	deps := env.baseDeps()

	// --- Sessions edge branches ---
	if code, stdout, _ := runCLI(context.Background(), []string{"sessions", "list"}, "", deps); code != ExitCodeOK || !strings.Contains(stdout, "no sessions") {
		t.Fatalf("empty sessions list: code=%d stdout=%q", code, stdout)
	}
	if code, stdout, _ := runCLI(context.Background(), []string{"sessions", "search", "nothing"}, "", deps); code != ExitCodeOK || !strings.Contains(stdout, "no matches") {
		t.Fatalf("empty sessions search: code=%d stdout=%q", code, stdout)
	}
	if code, _, _ := runCLI(context.Background(), []string{"sessions", "search", "   "}, "", deps); code != ExitCodeUsage {
		t.Fatalf("blank query expected exit 2, got %d", code)
	}

	st, _ := gag.NewJSONLRuntimeStore(filepath.Join(env.stateDir, "sessions"))
	now := time.Now().UTC()
	_ = st.SaveSessionMeta(context.Background(), gag.SessionMeta{
		ID: "s-rich", Title: "Rich session", Tags: []string{"t1"}, HeadEntryID: "n3",
		CreatedAt: now, UpdatedAt: now, LastActiveAt: now,
	})
	_ = st.AppendDAGNode(context.Background(), "s-rich", gag.DAGNode{ID: "n1", Role: "user", Content: strings.Repeat("word ", 20), CreatedAt: now})
	_ = st.AppendDAGNode(context.Background(), "s-rich", gag.DAGNode{ID: "n2", ParentID: "n1", Role: "system", Type: string(react.NodeCompaction), SurfaceOp: string(react.SurfaceReplace), Summary: "compacted", CreatedAt: now})
	_ = st.AppendDAGNode(context.Background(), "s-rich", gag.DAGNode{ID: "n3", ParentID: "n2", Role: "assistant", BranchLabel: "alt", Content: "done", CreatedAt: now})
	_ = st.SaveRunSnapshot(context.Background(), gag.RunSnapshot{
		RunID: "r1", SessionID: "s-rich", Status: gag.RunStatusRunning,
		ContextUsage: gag.ContextUsage{TotalTokens: 100, CacheKnown: true, CacheHitRatio: 0.5, CostUSD: 0.01},
		CreatedAt:    now, UpdatedAt: now,
	})

	for _, args := range [][]string{
		{"sessions", "search", "t1", "--json"},
		{"sessions", "show", "s-rich", "--json"},
		{"sessions", "tree", "s-rich"},
		{"sessions", "tree", "s-rich", "--json"},
		{"sessions", "gc", "--json"},
	} {
		if code, _, stderr := runCLI(context.Background(), args, "", deps); code != ExitCodeOK {
			t.Errorf("%v failed: code=%d stderr=%s", args, code, stderr)
		}
	}
	// Preserve active session in gc while removing orphan subdir.
	_ = os.MkdirAll(filepath.Join(env.stateDir, "tmp", "s-rich"), 0o700)
	_ = os.MkdirAll(filepath.Join(env.stateDir, "tmp", "orphan-dir"), 0o700)
	_ = os.WriteFile(filepath.Join(env.stateDir, "tmp", "orphan-dir", "f.txt"), []byte("abc"), 0o600)
	if code, stdout, _ := runCLI(context.Background(), []string{"sessions", "gc", "--json"}, "", deps); code != ExitCodeOK || !strings.Contains(stdout, `"reclaimed_files": 1`) {
		t.Fatalf("gc active preservation failed: code=%d stdout=%s", code, stdout)
	}
	if _, err := os.Stat(filepath.Join(env.stateDir, "tmp", "s-rich")); err != nil {
		t.Fatalf("gc removed active session tmp dir!")
	}

	// Sessions export/import/prune error & text branches.
	if code, _, _ := runCLI(context.Background(), []string{"sessions", "export", "s-rich", "--format", "xml"}, "", deps); code != ExitCodeUsage {
		t.Fatalf("export xml expected exit 2, got %d", code)
	}
	emptyImp := filepath.Join(env.workDir, "empty.jsonl")
	_ = os.WriteFile(emptyImp, []byte("  \n"), 0o600)
	if code, _, _ := runCLI(context.Background(), []string{"sessions", "import", emptyImp}, "", deps); code != ExitCodeUsage {
		t.Fatalf("empty import expected exit 2, got %d", code)
	}
	badJSONImp := filepath.Join(env.workDir, "badjson.jsonl")
	_ = os.WriteFile(badJSONImp, []byte("{not-json\n"), 0o600)
	if code, _, _ := runCLI(context.Background(), []string{"sessions", "import", badJSONImp}, "", deps); code == ExitCodeOK {
		t.Fatalf("bad json import must fail")
	}
	if code, _, _ := runCLI(context.Background(), []string{"sessions", "import", badJSONImp, "--on-conflict", "bogus"}, "", deps); code != ExitCodeUsage {
		t.Fatalf("bad --on-conflict expected exit 2, got %d", code)
	}
	if code, _, _ := runCLI(context.Background(), []string{"sessions", "prune", "--older-than", "bad"}, "", deps); code != ExitCodeUsage {
		t.Fatalf("bad --older-than expected exit 2, got %d", code)
	}
	if code, _, _ := runCLI(context.Background(), []string{"sessions", "prune", "--older-than", "1d", "--keep", "-1"}, "", deps); code != ExitCodeUsage {
		t.Fatalf("negative --keep expected exit 2, got %d", code)
	}
	// Text output of prune dry-run and real prune.
	oldTS := now.Add(-10 * 24 * time.Hour)
	_ = st.SaveSessionMeta(context.Background(), gag.SessionMeta{ID: "s-ancient", Title: "old", CreatedAt: oldTS, UpdatedAt: oldTS, LastActiveAt: oldTS})
	_, stdout, _ := runCLI(context.Background(), []string{"sessions", "prune", "--older-than", "2d", "--keep", "1", "--dry-run"}, "", deps)
	if !strings.Contains(stdout, "would delete: s-ancient") {
		t.Fatalf("prune text dry-run unexpected: %q", stdout)
	}
	_, stdout, _ = runCLI(context.Background(), []string{"sessions", "prune", "--older-than", "2d", "--keep", "1"}, "", deps)
	if !strings.Contains(stdout, "pruned 1 session") {
		t.Fatalf("prune text output unexpected: %q", stdout)
	}

	// --- MCP edge branches ---
	if code, stdout, _ := runCLI(context.Background(), []string{"mcp", "list"}, "", deps); code != ExitCodeOK || !strings.Contains(stdout, "no MCP") {
		t.Fatalf("empty mcp list: code=%d stdout=%q", code, stdout)
	}
	for _, args := range [][]string{
		{"mcp", "add", "h1", "--transport", "http"},
		{"mcp", "add", "h1", "--transport", "stdio", "--command", "echo", "--env", "BADPAIR"},
		{"mcp", "add", "h1", "--transport", "stdio", "--command", "echo", "--header", "BADPAIR"},
		{"mcp", "add", "h1", "--transport", "stdio", "--command", "echo", "--env", "API_KEY=" + syntheticAPIKey()},
		{"mcp", "serve", "--stdio", "--http", "127.0.0.1:0"},
	} {
		if code, _, _ := runCLI(context.Background(), args, "", deps); code != ExitCodeUsage {
			t.Errorf("%v expected exit 2, got %d", args, code)
		}
	}
	for _, args := range [][]string{
		{"mcp", "get", "nope"},
		{"mcp", "remove", "nope"},
		{"mcp", "test", "nope"},
		{"mcp", "login", "nope"},
		{"mcp", "enable", "nope"},
		{"mcp", "disable", "nope"},
	} {
		if code, _, _ := runCLI(context.Background(), args, "", deps); code == ExitCodeOK {
			t.Errorf("%v expected failure for missing server", args)
		}
	}
	_, _, _ = runCLI(context.Background(), []string{"mcp", "add", "s-stdio", "--transport", "stdio", "--command", "echo"}, "", deps)
	if code, stdout, _ := runCLI(context.Background(), []string{"mcp", "list", "--json"}, "", deps); code != ExitCodeOK || !strings.Contains(stdout, "s-stdio") {
		t.Fatalf("mcp list --json failed: %d %s", code, stdout)
	}
	if code, stdout, _ := runCLI(context.Background(), []string{"mcp", "get", "s-stdio", "--json"}, "", deps); code != ExitCodeOK || !strings.Contains(stdout, "echo") {
		t.Fatalf("mcp get --json failed: %d %s", code, stdout)
	}
	if code, _, _ := runCLI(context.Background(), []string{"mcp", "login", "s-stdio"}, "", deps); code != ExitCodeUsage {
		t.Fatalf("mcp login stdio without URL expected exit 2, got %d", code)
	}
	depsMCP := env.baseDeps()
	depsMCP.MCPTestFunc = func(_ context.Context, name string, _ config.MCPServerConfig) (MCPTestResult, error) {
		return MCPTestResult{Name: name, Connected: false}, errors.New("boom")
	}
	if code, stdout, _ := runCLI(context.Background(), []string{"mcp", "test", "s-stdio", "--json"}, "", depsMCP); code == ExitCodeOK || !strings.Contains(stdout, `"boom"`) {
		t.Fatalf("mcp test --json failure unexpected: code=%d stdout=%s", code, stdout)
	}
	// mcp serve with --auth-token + custom MCPServerFactory.
	var gotAuth bool
	depsMCP.MCPServerFactory = func(opts mcp.ServerOptions) (*mcp.Server, error) {
		if opts.Authenticator != nil {
			req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1/", nil)
			if _, err := opts.Authenticator(req); err != nil {
				req.Header.Set("Authorization", "Bearer mytok")
				if _, err2 := opts.Authenticator(req); err2 == nil {
					gotAuth = true
				}
			}
		}
		return mcp.NewServer(opts)
	}
	cctx, cancelC := context.WithCancel(context.Background())
	cancelC()
	_, _, _ = runCLI(cctx, []string{"mcp", "serve", "--http", "127.0.0.1:0", "--auth-token", "mytok"}, "", depsMCP)
	if !gotAuth {
		t.Fatalf("expected MCPServerFactory authenticator verification")
	}

	// --- Doctor additional branches ---
	_ = os.WriteFile(filepath.Join(env.configDir, "config.toml"), []byte("unknown_doc_key = 1\nnetwork = { ca_bundle = \"/nonexistent/ca.pem\" }\nbase_url = \"https://api.example.com\"\n"), 0o600)
	_ = os.WriteFile(filepath.Join(env.homeDir, ".zshrc"), []byte(completionMarkerStart+"\neval\n"+completionMarkerEnd+"\n"), 0o644)
	depsDoc := env.baseDeps()
	depsDoc.DoctorProbes = &DoctorProbes{
		PlatformOS: "darwin",
		SeatbeltProbe: func(_ context.Context) (bool, string) {
			return true, "/usr/bin/sandbox-exec"
		},
		DTFSProbe: func(_ context.Context, _ string) (string, string, map[string]any) {
			return "ok", "DTFS ready", map[string]any{"snapshot": true}
		},
		GitProbe: func(_ context.Context, _ string) GitProbeResult {
			return GitProbeResult{Available: true, Version: "git 2.45", InRepo: true, WorktreeAvailable: false, Error: "locked"}
		},
		DiskProbe: func(path string) (DiskStat, error) {
			return DiskStat{Path: path}, errors.New("statfs err")
		},
	}
	_, stdout, _ = runCLI(context.Background(), []string{"doctor", "-v"}, "", depsDoc)
	if !strings.Contains(stdout, "macOS Seatbelt sandbox ready") || !strings.Contains(stdout, "invalid TLS/CA") {
		t.Fatalf("doctor extra branches output unexpected:\n%s", stdout)
	}
	_ = os.Remove(filepath.Join(env.configDir, "config.toml"))

	// --- Misc ops branches (login/logout/whoami missing base_url + --json, serve validation, attach 401/500/Runner, cluster ClientFunc, acp --listen + RunPrompt w/ RuntimeFactory, audit --json, record/replay/eval errors, sleep cancelled, alias conflicts) ---
	for _, args := range [][]string{
		{"login"},
		{"logout"},
		{"whoami"},
		{"serve", "--listen", ""},
		{"serve", "--drain-timeout", "0s"},
		{"worker", "connect"},
		{"record"},
		{"record", "--out", filepath.Join(env.workDir, "r1"), "--mode", "bad"},
		{"replay", filepath.Join(env.workDir, "missing-cas")},
		{"alias", "install", "z"},
		{"cluster", "drain"},
	} {
		if code, _, _ := runCLI(context.Background(), args, "", deps); code == ExitCodeOK {
			t.Errorf("%v expected non-zero exit", args)
		}
	}
	// serve without ServerRunner returns exit 1.
	if code, _, _ := runCLI(context.Background(), []string{"serve"}, "", deps); code != ExitCodeError {
		t.Fatalf("serve without runner expected exit 1, got %d", code)
	}
	// attach 401 -> exit 3, 500 -> exit 1, custom AttachRunner -> exit 0.
	ts401 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) }))
	defer ts401.Close()
	if code, _, _ := runCLI(context.Background(), []string{"attach", ts401.URL, "--token", "t"}, "", deps); code != ExitCodeAuth {
		t.Fatalf("attach 401 expected exit 3, got %d", code)
	}
	ts500 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) }))
	defer ts500.Close()
	if code, _, _ := runCLI(context.Background(), []string{"attach", ts500.URL}, "", deps); code != ExitCodeError {
		t.Fatalf("attach 500 expected exit 1, got %d", code)
	}
	depsCustom := env.baseDeps()
	depsCustom.AttachRunner = func(_ context.Context, _ string, _ AttachOptions, _ IOStreams) error { return nil }
	depsCustom.ClusterClientFunc = func(_ context.Context, opts ClusterOptions) (any, error) {
		return map[string]string{"action": opts.Action}, nil
	}
	if code, _, _ := runCLI(context.Background(), []string{"attach", "https://srv.example.com"}, "", depsCustom); code != ExitCodeOK {
		t.Fatalf("custom AttachRunner failed: %d", code)
	}
	if code, stdout, _ := runCLI(context.Background(), []string{"cluster", "workers", "--json"}, "", depsCustom); code != ExitCodeOK || !strings.Contains(stdout, `"workers"`) {
		t.Fatalf("custom ClusterClientFunc json failed: %d %s", code, stdout)
	}
	if code, _, _ := runCLI(context.Background(), []string{"cluster", "status"}, "", depsCustom); code != ExitCodeOK {
		t.Fatalf("custom ClusterClientFunc text failed: %d", code)
	}

	// ACP HTTP listen with immediately cancelled context + RunPrompt with RuntimeFactory!
	acpCtx, cancelACP := context.WithCancel(context.Background())
	cancelACP()
	_, _, _ = runCLI(acpCtx, []string{"acp", "--listen", "127.0.0.1:0", "--auth-token", "tok"}, "", deps)
	depsACP := env.baseDeps()
	depsACP.RuntimeFactory = func(ctx context.Context, _ *ResolvedCLIContext) (*gag.Runtime, error) {
		f := gagtest.NewFakeLLM(gagtest.ScriptedTurn{ContentDeltas: []string{"acp-rt-reply"}})
		return gag.Start(ctx, gag.Config{Model: "gpt-5"}, gag.WithProvider(f))
	}
	acpApp := newCLIApp(context.Background(), IOStreams{}, depsACP)
	acpRC, _ := acpApp.resolveContext(false)
	acpBack := newCLIACPBackend(acpApp, acpRC)
	rec, _ := acpBack.CreateSession(context.Background(), acp.CreateSessionParams{Model: "gpt-5"})
	var gotACPText string
	_, err := acpBack.RunPrompt(context.Background(), rec, acp.PromptInput{SessionID: rec.SessionID, Text: "hi"}, acp.RunCallbacks{
		EmitUpdate: func(_ context.Context, u sdk.SessionUpdate) error {
			gotACPText = "emitted"
			_ = u
			return nil
		},
	})
	if err != nil || gotACPText != "emitted" {
		t.Fatalf("acpBack.RunPrompt with RuntimeFactory failed: err=%v got=%q", err, gotACPText)
	}

	// Audit verify --json fail, record --json llm-only, replay loose text, sleep 0s & cancelled.
	badAudit := filepath.Join(env.workDir, "bad.audit.jsonl")
	_ = os.WriteFile(badAudit, []byte("{corrupt}\n"), 0o600)
	if code, stdout, _ := runCLI(context.Background(), []string{"audit", "verify", badAudit, "--json"}, "", deps); code == ExitCodeOK || !strings.Contains(stdout, `"valid": false`) {
		t.Fatalf("audit verify --json corrupt unexpected: code=%d stdout=%s", code, stdout)
	}
	cas2 := filepath.Join(env.workDir, "cas2")
	if code, _, _ := runCLI(context.Background(), []string{"record", "--out", cas2, "--mode", "llm-only", "--json"}, "", deps); code != ExitCodeOK {
		t.Fatalf("record --mode llm-only --json failed: %d", code)
	}
	if code, _, _ := runCLI(context.Background(), []string{"replay", cas2, "--mode", "semantic_loose"}, "", deps); code != ExitCodeOK {
		t.Fatalf("replay semantic_loose text failed: %d", code)
	}
	if code, _, _ := runCLI(context.Background(), []string{"replay", cas2, "--mode", "bad"}, "", deps); code != ExitCodeUsage {
		t.Fatalf("replay bad mode expected exit 2, got %d", code)
	}
	if code, _, _ := runCLI(context.Background(), []string{"sleep", "0s"}, "", deps); code != ExitCodeOK {
		t.Fatalf("sleep 0s failed: %d", code)
	}
	cSleep, cancelSleep := context.WithCancel(context.Background())
	cancelSleep()
	if code, _, _ := runCLI(cSleep, []string{"sleep", "5s"}, "", deps); code != ExitCodeCancelled {
		t.Fatalf("cancelled sleep expected exit 4, got %d", code)
	}

	// Alias symlink conflict + PATH conflict.
	bDir := filepath.Join(t.TempDir(), "b")
	pDir := filepath.Join(t.TempDir(), "p")
	_ = os.MkdirAll(bDir, 0o755)
	_ = os.MkdirAll(pDir, 0o755)
	_ = os.Symlink("/bin/git", filepath.Join(bDir, "g"))
	if code, _, _ := runCLI(context.Background(), []string{"alias", "install", "g", "--bin-dir", bDir, "--target", "/usr/bin/gag"}, "", deps); code == ExitCodeOK {
		t.Fatalf("expected symlink conflict failure")
	}
	_ = os.Remove(filepath.Join(bDir, "g"))
	_ = os.WriteFile(filepath.Join(pDir, "g"), []byte("#!/bin/sh\n"), 0o755)
	depsPath := env.baseDeps()
	depsPath.Env["PATH"] = pDir
	if code, _, _ := runCLI(context.Background(), []string{"alias", "install", "g", "--bin-dir", bDir, "--target", "/usr/bin/gag"}, "", depsPath); code == ExitCodeOK {
		t.Fatalf("expected PATH conflict failure")
	}
}

func TestCoverageTUIEdgeBranches(t *testing.T) {
	// Bare TUIModel with nil runtime/session/rc to exercise every defensive nil/error slash path.
	m := NewTUIModel(TUIOptions{Width: 100, Height: 30, NoColor: false})
	m.ThinkingBuf.WriteString("thought")
	m.ThinkingCollapsed = false
	m.DiffPreview = "+diffline"
	m.DiffCollapsed = false
	m.BasePrefixHash = "ph123"
	m.Running = true
	_ = m.View()
	m.Running = false
	m.PendingShellCtx = "$ ls\nok"
	m.Input = "check shell ctx"
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})

	// Empty / invalid / nil-session slash commands.
	for _, cmd := range []string{
		"/compact", "/model unknown-x", "/effort bogus", "/mode bogus",
		"/rewind", "/undo", "/redo", "/diff", "/fork", "/tree",
		"/sessions", "/mcp", "/skill", "/memory", "/tools", "/copy", "/unknown-cmd",
	} {
		out, _, _ := m.ExecuteSlashCommand(cmd)
		if out == "" {
			t.Errorf("slash %q returned empty output", cmd)
		}
	}

	// Real shell escape (empty, ok, non-zero exit).
	m.PermissionMode = spi.PermissionWorkspaceWrite
	m.Input = "!"
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m.Input = "! echo real-shell-ok"
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.LastShellCode != 0 || !strings.Contains(m.LastShellOutput, "real-shell-ok") {
		t.Fatalf("real shell escape failed: code=%d out=%q", m.LastShellCode, m.LastShellOutput)
	}
	m.Input = "! exit 7"
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.LastShellCode != 7 {
		t.Fatalf("expected shell exit code 7, got %d", m.LastShellCode)
	}

	// Empty ask_user questions + fuzzy subsequence match + wrapWidthSafe tiny width.
	m.Update(TUIEventMsg{Type: events.EventAskUserRequest, Payload: events.AskUserRequestPayload{RequestID: "empty"}})
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if !fuzzyContains("refactor parser module", "rpm") {
		t.Fatalf("expected subsequence fuzzy match")
	}
	if w := wrapWidthSafe("abcdefghijklmnop", 4); !strings.Contains(w, "\n") {
		t.Fatalf("expected wrapWidthSafe to wrap: %q", w)
	}
}

func TestCoverageExecAndRuntimeDefaults(t *testing.T) {
	env := newCLITestEnv(t)

	// 1. g exec --token-stdin (valid + empty error), --effort high+ultra, invalid --effort, missing prompt.
	deps := env.baseDeps()
	deps.RuntimeFactory = func(ctx context.Context, rc *ResolvedCLIContext) (*gag.Runtime, error) {
		f := gagtest.NewFakeLLM(gagtest.ScriptedTurn{ContentDeltas: []string{"exec-ok:" + rc.TokenStdinValue}})
		return gag.Start(ctx, gag.Config{Model: "gpt-5", WorkspaceDir: rc.WorkDir}, gag.WithProvider(f))
	}
	code, stdout, stderr := runCLI(context.Background(), []string{"exec", "--token-stdin", "--effort", "high+ultra", "say hi"}, "tok-from-stdin\n", deps)
	if code != ExitCodeOK || !strings.Contains(stdout, "exec-ok:") {
		t.Fatalf("exec --token-stdin failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if code, _, _ = runCLI(context.Background(), []string{"exec", "--token-stdin", "say hi"}, "   \n", deps); code == ExitCodeOK {
		t.Fatalf("expected empty --token-stdin failure")
	}
	if code, _, _ = runCLI(context.Background(), []string{"exec", "--effort", "bogus-tier", "say hi"}, "", deps); code != ExitCodeUsage {
		t.Fatalf("expected invalid --effort exit 2, got %d", code)
	}
	if code, _, _ = runCLI(context.Background(), []string{"exec"}, "", deps); code != ExitCodeUsage {
		t.Fatalf("expected empty prompt exit 2, got %d", code)
	}

	// 2. g exec --worktree inside a real git repo + failure outside a git repo.
	if _, _, err := createIsolatedWorktree("", time.Now()); err == nil {
		t.Fatalf("expected error for empty repoRoot")
	}
	if _, _, err := createIsolatedWorktree(t.TempDir(), time.Now()); err == nil {
		t.Fatalf("expected error for non-git dir")
	}
	gitRepo := filepath.Join(t.TempDir(), "repo")
	_ = os.MkdirAll(gitRepo, 0o755)
	for _, args := range [][]string{
		{"init", "-b", "main"},
		{"config", "user.email", "dev@example.com"},
		{"config", "user.name", "Dev"},
	} {
		cmd := exec.Command("git", args...)
		cmd.Dir = gitRepo
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %s (%v)", args, string(out), err)
		}
	}
	_ = os.WriteFile(filepath.Join(gitRepo, "README.md"), []byte("hi\n"), 0o644)
	for _, args := range [][]string{{"add", "."}, {"commit", "-m", "init"}} {
		cmd := exec.Command("git", args...)
		cmd.Dir = gitRepo
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %s (%v)", args, string(out), err)
		}
	}
	depsWT := env.baseDeps()
	depsWT.WorkDir = gitRepo
	var sawWTDir string
	depsWT.RuntimeFactory = func(ctx context.Context, rc *ResolvedCLIContext) (*gag.Runtime, error) {
		sawWTDir = rc.WorkDir
		f := gagtest.NewFakeLLM(gagtest.ScriptedTurn{ContentDeltas: []string{"wt-done"}})
		return gag.Start(ctx, gag.Config{Model: "gpt-5", WorkspaceDir: rc.WorkDir}, gag.WithProvider(f))
	}
	code, stdout, stderr = runCLI(context.Background(), []string{"exec", "--worktree", "check repo"}, "", depsWT)
	if code != ExitCodeOK || sawWTDir == "" || sawWTDir == gitRepo {
		t.Fatalf("exec --worktree failed: code=%d sawWTDir=%q gitRepo=%q stderr=%q", code, sawWTDir, gitRepo, stderr)
	}

	// 3. g exec --batch with junit/sarif/md + --report-dir + real runtimeBatchExecutor + invalid policy flags.
	matrixPath := filepath.Join(env.workDir, "matrix.jsonl")
	_ = os.WriteFile(matrixPath, []byte(`{"id":"m1","prompt":"hello batch"}`+"\n"), 0o600)
	repDir := filepath.Join(env.workDir, "batch-reports")
	depsBatchRT := env.baseDeps()
	depsBatchRT.RuntimeFactory = func(ctx context.Context, rc *ResolvedCLIContext) (*gag.Runtime, error) {
		f := gagtest.NewFakeLLM(gagtest.ScriptedTurn{ContentDeltas: []string{"batch-rt-ok"}})
		return gag.Start(ctx, gag.Config{Model: "gpt-5", WorkspaceDir: rc.WorkDir}, gag.WithProvider(f))
	}
	for _, fmtArg := range []string{"junit", "sarif", "md"} {
		code, stdout, stderr = runCLI(context.Background(), []string{
			"exec", "--batch", matrixPath, "--format", fmtArg, "--report-dir", repDir, "--concurrency", "1",
		}, "", depsBatchRT)
		if code != ExitCodeOK || strings.TrimSpace(stdout) == "" {
			t.Fatalf("batch format=%s failed: code=%d stdout=%q stderr=%q", fmtArg, code, stdout, stderr)
		}
	}
	for _, badArgs := range [][]string{
		{"exec", "--batch", filepath.Join(env.workDir, "nope.jsonl")},
		{"exec", "--batch", matrixPath, "--on-ask-user", "invalid"},
		{"exec", "--batch", matrixPath, "--on-approval", "invalid"},
		{"exec", "--batch", matrixPath, "--format", "invalid"},
	} {
		if code, _, _ = runCLI(context.Background(), badArgs, "", depsBatchRT); code == ExitCodeOK {
			t.Errorf("expected failure for %v", badArgs)
		}
	}
	if got := normalizeBatchReportFormats("md, JSON, "); got != "markdown,json" {
		t.Fatalf("normalizeBatchReportFormats unexpected: %q", got)
	}

	// 4. buildDefaultRuntime, buildMergedModelCatalog, resolveAppendSystemPrompt, buildCLIInterceptors, atomicWriteFile.
	app := newCLIApp(context.Background(), IOStreams{}, env.baseDeps())
	rc, err := app.resolveContext(false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := app.buildDefaultRuntime(context.Background(), rc, true); !errors.Is(err, auth.ErrMissingBaseURL) {
		t.Fatalf("expected ErrMissingBaseURL, got %v", err)
	}
	// AuthMode=none + Anthropic model + OpenAI Responses model + config APIKey fallback.
	for _, tc := range []struct {
		model    string
		authMode string
		apiKey   string
		wantErr  bool
	}{
		{"claude-sonnet-4-6", "api-key", syntheticAPIKey(), false},
		{"gpt-5", "none", "", false},
		{"gpt-5", "api-key", "", true},
	} {
		rcCopy := *rc
		cfgCopy := rc.Config
		cfgCopy.BaseURL = "https://api.example.com"
		cfgCopy.Model = tc.model
		cfgCopy.AuthMode = tc.authMode
		cfgCopy.APIKey = tc.apiKey
		rcCopy.Config = cfgCopy
		rt, bErr := app.buildDefaultRuntime(context.Background(), &rcCopy, true)
		if tc.wantErr {
			if bErr == nil {
				t.Errorf("expected buildDefaultRuntime error for %+v", tc)
			}
			continue
		}
		if bErr != nil {
			t.Errorf("buildDefaultRuntime(%+v) unexpected error: %v", tc, bErr)
			continue
		}
		_ = rt.Shutdown(context.Background())
	}

	if cat := buildMergedModelCatalog(nil); cat == nil {
		t.Fatalf("expected non-nil catalog for nil config")
	}
	overlayFile := filepath.Join(env.workDir, "overlay.json")
	_ = os.WriteFile(overlayFile, []byte(`{"custom-m":{"model_id":"custom-m","context_window":64000,"wire_api":"openai_chat"}}`), 0o600)
	mergedCfg := config.BuiltinDefaults()
	mergedCfg.ModelCatalogFiles = []string{overlayFile}
	ctxWin := 32000
	wireAPI := "openai_chat"
	mergedCfg.Models.Catalog = map[string]config.ModelOverlay{
		"inline-m": {ID: "inline-m", ContextWindow: &ctxWin, WireAPI: &wireAPI},
	}
	cat := buildMergedModelCatalog(&mergedCfg)
	if _, ok := cat.Get("inline-m"); !ok {
		t.Fatalf("expected inline-m in merged catalog")
	}

	promptFile := filepath.Join(env.workDir, "extra.md")
	_ = os.WriteFile(promptFile, []byte("zone4 prompt text\n"), 0o600)
	if got, err := resolveAppendSystemPrompt("@extra.md", env.workDir); err != nil || got != "zone4 prompt text" {
		t.Fatalf("resolveAppendSystemPrompt @file failed: got=%q err=%v", got, err)
	}
	if _, err := resolveAppendSystemPrompt("@", env.workDir); err == nil {
		t.Fatalf("expected error on bare @")
	}
	if _, err := resolveAppendSystemPrompt("@missing.md", env.workDir); err == nil {
		t.Fatalf("expected error on missing @file")
	}
	if buildCLIInterceptors("") != nil {
		t.Fatalf("expected nil interceptors for empty prompt")
	}
	ic := buildCLIInterceptors("extra zone4 rule")
	ev := &hooks.LLMRequestEvent{}
	if err := ic.RunLLMRequest(context.Background(), ev); err != nil || len(ev.Zone4Additions) != 1 {
		t.Fatalf("zone4 interceptor failed: additions=%v err=%v", ev.Zone4Additions, err)
	}
	if err := ensureSecureDir(""); err != nil {
		t.Fatalf("ensureSecureDir empty failed: %v", err)
	}
	// atomicWriteFile error path: parent path is an existing regular file.
	blockerFile := filepath.Join(env.workDir, "blocker")
	_ = os.WriteFile(blockerFile, []byte("x"), 0o600)
	if err := atomicWriteFile(filepath.Join(blockerFile, "child.txt"), []byte("y"), 0o600); err == nil {
		t.Fatalf("expected atomicWriteFile error when parent is a file")
	}
}

func TestCoverageDoctorAndMCPFullBranches(t *testing.T) {
	env := newCLITestEnv(t)
	app := newCLIApp(context.Background(), IOStreams{}, env.baseDeps())

	// 1. doctorCheckConfig broken error vs ok vs warn.
	cFail := app.doctorCheckConfig(nil, errors.New("syntax error"))
	if cFail.Status != "fail" {
		t.Fatalf("expected config fail, got %+v", cFail)
	}
	xdgCfg := filepath.Join(env.homeDir, ".config")
	// 2. doctorCheckAuth: config-ref fallback, valid active device token, expired + refresh cookie (warn), expired no refresh (fail), permissive auth.json (fail).
	cfgWithKey := config.BuiltinDefaults()
	cfgWithKey.BaseURL = "https://api.example.com"
	cfgWithKey.APIKey = syntheticAPIKey()
	cRef := app.doctorCheckAuth(context.Background(), &cfgWithKey, env.homeDir, xdgCfg, &DoctorProbes{})
	if cRef.Status != "ok" || cRef.Details["source"] != "config-ref" {
		t.Fatalf("expected config-ref ok, got %+v", cRef)
	}

	memStore := auth.NewFileCredentialStore(filepath.Join(t.TempDir(), "auth.json"))
	origin := "https://api.example.com"
	_ = memStore.Set(origin, &auth.OriginCredential{
		Origin:          origin,
		AccessToken:     "active-tok-123456",
		AccessExpiresAt: time.Now().Add(time.Hour),
	})
	cfgURL := config.BuiltinDefaults()
	cfgURL.BaseURL = origin
	cActive := app.doctorCheckAuth(context.Background(), &cfgURL, env.homeDir, xdgCfg, &DoctorProbes{AuthStore: memStore})
	if cActive.Status != "ok" {
		t.Fatalf("expected active device auth ok, got %+v", cActive)
	}

	_ = memStore.Set(origin, &auth.OriginCredential{
		Origin:          origin,
		AccessToken:     "expired-tok-1",
		RefreshCookie:   "ref=1",
		AccessExpiresAt: time.Now().Add(-time.Minute),
	})
	cExpWarn := app.doctorCheckAuth(context.Background(), &cfgURL, env.homeDir, xdgCfg, &DoctorProbes{AuthStore: memStore})
	if cExpWarn.Status != "warn" {
		t.Fatalf("expected expired+refresh warn, got %+v", cExpWarn)
	}

	_ = memStore.Set(origin, &auth.OriginCredential{
		Origin:          origin,
		AccessToken:     "expired-tok-2",
		AccessExpiresAt: time.Now().Add(-time.Minute),
	})
	cExpFail := app.doctorCheckAuth(context.Background(), &cfgURL, env.homeDir, xdgCfg, &DoctorProbes{AuthStore: memStore})
	if cExpFail.Status != "fail" {
		t.Fatalf("expected expired without refresh fail, got %+v", cExpFail)
	}

	// Permissive auth.json mode 0644 -> fail.
	authPath := auth.DefaultAuthFilePath(env.homeDir, xdgCfg)
	_ = os.MkdirAll(filepath.Dir(authPath), 0o700)
	_ = os.WriteFile(authPath, []byte(`{}`), 0o644)
	_ = os.Chmod(authPath, 0o644)
	cPerm := app.doctorCheckAuth(context.Background(), &cfgURL, env.homeDir, xdgCfg, &DoctorProbes{})
	if cPerm.Status != "fail" {
		t.Fatalf("expected permissive auth.json fail, got %+v", cPerm)
	}
	_ = os.Remove(authPath)

	// 3. doctorCheckNetwork: invalid URL, HTTP 500, HTTPS_PROXY env, HTTP 200.
	cfgBadURL := config.BuiltinDefaults()
	cfgBadURL.BaseURL = "http://[::1]:badport"
	cBadNet := app.doctorCheckNetwork(context.Background(), &cfgBadURL, &DoctorProbes{HTTPClient: http.DefaultClient})
	if cBadNet.Status != "fail" {
		t.Fatalf("expected invalid URL network fail, got %+v", cBadNet)
	}
	tsNet := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ok/v1/models" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"data":[]}`))
			return
		}
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"error":"bad gateway"}`))
	}))
	defer tsNet.Close()

	depsProxy := env.baseDeps()
	depsProxy.Env["HTTPS_PROXY"] = "http://proxy.example.com:3128"
	appProxy := newCLIApp(context.Background(), IOStreams{}, depsProxy)
	cfgOKNet := config.BuiltinDefaults()
	cfgOKNet.BaseURL = tsNet.URL + "/ok"
	cfgOKNet.Network.TimeoutSeconds = 1
	cNetOK := appProxy.doctorCheckNetwork(context.Background(), &cfgOKNet, &DoctorProbes{HTTPClient: tsNet.Client()})
	if cNetOK.Status != "ok" || cNetOK.Details["proxy_configured"] != true {
		t.Fatalf("expected ok network with proxy_configured, got %+v", cNetOK)
	}
	cfg502 := config.BuiltinDefaults()
	cfg502.BaseURL = tsNet.URL + "/err"
	cNet502 := appProxy.doctorCheckNetwork(context.Background(), &cfg502, &DoctorProbes{HTTPClient: tsNet.Client()})
	if cNet502.Status != "fail" || cNet502.FaultLayer == "" {
		t.Fatalf("expected 502 fault attribution, got %+v", cNet502)
	}

	// 4. doctorCheckSandboxAndDTFS: darwin LookPath ok & missing, windows skipped, linux degraded.
	cDarOK := app.doctorCheckSandboxAndDTFS(context.Background(), env.workDir, &DoctorProbes{
		PlatformOS: "darwin",
		LookPath:   func(string) (string, error) { return "/usr/bin/sandbox-exec", nil },
	})
	if cDarOK.Status != "ok" {
		t.Fatalf("expected darwin LookPath ok, got %+v", cDarOK)
	}
	cDarMiss := app.doctorCheckSandboxAndDTFS(context.Background(), env.workDir, &DoctorProbes{
		PlatformOS: "darwin",
		LookPath:   func(string) (string, error) { return "", errors.New("not found") },
	})
	if cDarMiss.Status != "warn" {
		t.Fatalf("expected darwin LookPath warn, got %+v", cDarMiss)
	}
	cWin := app.doctorCheckSandboxAndDTFS(context.Background(), env.workDir, &DoctorProbes{PlatformOS: "windows"})
	if cWin.Status != "skipped" {
		t.Fatalf("expected windows skipped, got %+v", cWin)
	}
	cLinDeg := app.doctorCheckSandboxAndDTFS(context.Background(), env.workDir, &DoctorProbes{
		PlatformOS: "linux",
		LinuxHooks: &isolated.LinuxProbeHooks{
			GOOS:              "linux",
			CheckUserNS:       func() error { return errors.New("no userns") },
			CheckPivotRoot:    func() error { return errors.New("no pivot") },
			CheckSeccompTSYNC: func() error { return errors.New("no seccomp") },
			CheckCgroupV2:     func(string) ([]string, bool, error) { return nil, false, errors.New("no cgroupv2") },
		},
	})
	if cLinDeg.Status != "warn" {
		t.Fatalf("expected linux degraded warn, got %+v", cLinDeg)
	}

	// 5. defaultGitProbe (real git repo + non-git dir), doctorCheckDirectories (missing & alias error & 0755), doctorCheckStorage (nonexistent stateDir).
	if res := defaultGitProbe(context.Background(), env.workDir); !res.Available || res.InRepo {
		t.Fatalf("unexpected defaultGitProbe non-repo: %+v", res)
	}
	if ok, _ := detectInstalledCompletion(""); ok {
		t.Fatalf("expected false for empty homeDir")
	}
	missingDir := filepath.Join(env.workDir, "does-not-exist", "nested")
	cDirMiss := app.doctorCheckDirectories(missingDir, missingDir, env.homeDir, &DoctorProbes{
		AliasTargetProbe: func() (string, string, bool, error) { return "/usr/local/bin/g", "", false, errors.New("not gag") },
	})
	if cDirMiss.Details["config_dir_mode"] != "not_created" || cDirMiss.Details["g_alias_error"] == nil {
		t.Fatalf("unexpected missing dir details: %+v", cDirMiss)
	}
	cStorMiss := app.doctorCheckStorage(missingDir, &DoctorProbes{})
	if cStorMiss.Name != "storage" {
		t.Fatalf("unexpected storage check: %+v", cStorMiss)
	}

	// 6. Real probeMCPServer: SSRF-blocked loopback HTTP + real stdio MCP server subprocess + bad binary error.
	if res, badErr := app.probeMCPServer(context.Background(), "loopback-http", config.MCPServerConfig{
		URL: "http://127.0.0.1:1/mcp",
	}); badErr == nil || res.Connected {
		t.Fatalf("expected SSRF/connect error on loopback HTTP, got res=%+v err=%v", res, badErr)
	}
	probeCtx, cancelProbe := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelProbe()
	probeRes, probeErr := app.probeMCPServer(probeCtx, "live-stdio", config.MCPServerConfig{
		Command: os.Args[0],
		Args:    []string{"-test.run=^TestHelperMCPStdioServer$"},
		Env:     map[string]string{"GAG_TEST_MCP_STDIO_HELPER": "1"},
	})
	if probeErr != nil || !probeRes.Connected || probeRes.ProtocolVersion == "" {
		t.Fatalf("probeMCPServer live stdio failed: res=%+v err=%v", probeRes, probeErr)
	}
	if _, badErr := app.probeMCPServer(context.Background(), "bad-stdio", config.MCPServerConfig{Command: "/nonexistent/mcp-bin"}); badErr == nil {
		t.Fatalf("expected probeMCPServer error for bad stdio binary")
	}

	// mcp login without MCPOAuthFunc on remote HTTP server with cancelled context (exercises BuildNetguardPolicy + NewOAuthClient + AcquireTokenPKCE).
	deps := env.baseDeps()
	_, _, _ = runCLI(context.Background(), []string{"mcp", "add", "rem-oauth", "--transport", "http", "--url", "https://mcp.example.com/rpc"}, "", deps)
	cctx, cancelC := context.WithCancel(context.Background())
	cancelC()
	if code, _, _ := runCLI(cctx, []string{"mcp", "login", "rem-oauth"}, "", deps); code == ExitCodeOK {
		t.Fatalf("expected cancelled mcp login failure")
	}
	// mcp login with MCPOAuthFunc returning --json & error.
	depsOAuth := env.baseDeps()
	depsOAuth.MCPOAuthFunc = func(_ context.Context, name string, _ config.MCPServerConfig, _ mcp.TokenStore) (mcp.OAuthToken, error) {
		return mcp.OAuthToken{AccessToken: "at-1", RefreshToken: "rt-1", Resource: "https://mcp.example.com", Scope: "read"}, nil
	}
	if code, stdout, stderr := runCLI(context.Background(), []string{"mcp", "login", "rem-oauth", "--json"}, "", depsOAuth); code != ExitCodeOK || !strings.Contains(stdout, `"stored": true`) {
		t.Fatalf("mcp login --json failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	depsOAuth.MCPOAuthFunc = func(_ context.Context, _ string, _ config.MCPServerConfig, _ mcp.TokenStore) (mcp.OAuthToken, error) {
		return mcp.OAuthToken{}, errors.New("oauth denied")
	}
	if code, _, _ := runCLI(context.Background(), []string{"mcp", "login", "rem-oauth"}, "", depsOAuth); code == ExitCodeOK {
		t.Fatalf("expected MCPOAuthFunc error")
	}
}

func TestCoverageMiscOpsAndCompletionFull(t *testing.T) {
	env := newCLITestEnv(t)

	// 1. login --json, whoami --token-stdin + --json, logout --json.
	var gwURL string
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/user/login/device/start":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"device_code": "dc1", "user_code": "U1", "verification_uri_complete": gwURL + "/device?user_code=U1", "expires_in": 60, "interval": 1,
			})
		case "/api/user/login/device/token":
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at1", "expires_in": 3600, "user": map[string]any{"username": "bob"}})
		case "/api/token/default":
			_ = json.NewEncoder(w).Encode(map[string]any{"key": "rk1"})
		case "/api/user/self":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"username": "bob"}})
		case "/api/user/self/available-models":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []string{"gpt-5"}})
		case "/api/user/auth/logout":
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer gw.Close()
	gwURL = gw.URL

	deps := env.baseDeps()
	deps.AuthClientFactory = func(_ *config.Config, store auth.CredentialStore) *auth.DeviceLoginClient {
		c := auth.NewDeviceLoginClient(store)
		c.BaseURLPolicy.AllowInsecureLocalhost = true
		c.HTTPClient = gw.Client()
		return c
	}
	if code, stdout, stderr := runCLI(context.Background(), []string{"login", "--base-url", gwURL, "--allow-insecure-localhost", "--json"}, "", deps); code != ExitCodeOK || !strings.Contains(stdout, `"bob"`) {
		t.Fatalf("login --json failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if code, stdout, stderr := runCLI(context.Background(), []string{"whoami", "--base-url", gwURL, "--allow-insecure-localhost", "--token-stdin", "--json"}, "tok-stdin-whoami\n", deps); code != ExitCodeOK || !strings.Contains(stdout, `"bob"`) {
		t.Fatalf("whoami --token-stdin --json failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if code, _, _ := runCLI(context.Background(), []string{"whoami", "--base-url", gwURL, "--allow-insecure-localhost", "--token-stdin"}, "\n", deps); code == ExitCodeOK {
		t.Fatalf("expected empty whoami --token-stdin error")
	}
	if code, stdout, stderr := runCLI(context.Background(), []string{"logout", "--base-url", gwURL, "--allow-insecure-localhost", "--json"}, "", deps); code != ExitCodeOK || !strings.Contains(stdout, `"local_cleared": true`) {
		t.Fatalf("logout --json failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// 2. attach text output & invalid URL; worker connect default workerID, bad label, real tunnel client failure; cluster empty text + status + drain text/json + client error.
	tsOK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer tsOK.Close()
	if code, stdout, _ := runCLI(context.Background(), []string{"attach", tsOK.URL}, "", deps); code != ExitCodeOK || !strings.Contains(stdout, "attached to") {
		t.Fatalf("attach text failed: code=%d stdout=%q", code, stdout)
	}
	if code, _, _ := runCLI(context.Background(), []string{"attach", "http://[::1]:bad"}, "", deps); code != ExitCodeUsage {
		t.Fatalf("attach bad URL expected exit 2, got %d", code)
	}
	depsW := env.baseDeps()
	var gotWID string
	depsW.WorkerConnectFunc = func(_ context.Context, opts WorkerConnectOptions) error {
		gotWID = opts.WorkerID
		return nil
	}
	if code, _, _ := runCLI(context.Background(), []string{"worker", "connect", "--coordinator", "wss://coord.example.com/ws"}, "", depsW); code != ExitCodeOK || gotWID == "" {
		t.Fatalf("worker connect default hostname failed: code=%d wid=%q", code, gotWID)
	}
	if code, _, _ := runCLI(context.Background(), []string{"worker", "connect", "--coordinator", "wss://coord.example.com/ws", "--label", "BADLABEL"}, "", depsW); code != ExitCodeUsage {
		t.Fatalf("worker connect bad label expected exit 2, got %d", code)
	}
	// Real tunnel client failure path (cancelled ctx so it returns fast without network hang).
	cctx, cancelC := context.WithCancel(context.Background())
	cancelC()
	_, _, _ = runCLI(cctx, []string{"worker", "connect", "--coordinator", "https://127.0.0.1:1", "--worker-id", "w-real", "--transport", "grpc"}, "", deps)

	if code, stdout, _ := runCLI(context.Background(), []string{"cluster", "workers"}, "", deps); code != ExitCodeOK || !strings.Contains(stdout, "no cluster workers") {
		t.Fatalf("empty cluster workers text failed: code=%d stdout=%q", code, stdout)
	}
	if code, stdout, _ := runCLI(context.Background(), []string{"cluster", "status"}, "", deps); code != ExitCodeOK || !strings.Contains(stdout, "cluster workers: 0") {
		t.Fatalf("cluster status text failed: code=%d stdout=%q", code, stdout)
	}
	if code, stdout, _ := runCLI(context.Background(), []string{"cluster", "status", "--json"}, "", deps); code != ExitCodeOK || !strings.Contains(stdout, `"worker_count"`) {
		t.Fatalf("cluster status json failed: code=%d stdout=%q", code, stdout)
	}
	if code, stdout, _ := runCLI(context.Background(), []string{"cluster", "drain", "w-1", "--json"}, "", deps); code != ExitCodeOK || !strings.Contains(stdout, `"draining"`) {
		t.Fatalf("cluster drain json failed: code=%d stdout=%q", code, stdout)
	}
	if code, stdout, _ := runCLI(context.Background(), []string{"cluster", "drain", "w-1"}, "", deps); code != ExitCodeOK || !strings.Contains(stdout, "requested drain") {
		t.Fatalf("cluster drain text failed: code=%d stdout=%q", code, stdout)
	}
	depsCErr := env.baseDeps()
	depsCErr.ClusterClientFunc = func(_ context.Context, _ ClusterOptions) (any, error) { return nil, errors.New("cluster down") }
	if code, _, _ := runCLI(context.Background(), []string{"cluster", "workers"}, "", depsCErr); code == ExitCodeOK {
		t.Fatalf("expected cluster error")
	}

	// 3. eval run markdown + json & eval diff markdown + json; upgrade invalid channel; alias --no-alias + .zshrc conflict + idempotent update; sleep -1s; clipboard.
	suiteDir := filepath.Join(env.workDir, "eval-suite")
	_ = os.MkdirAll(suiteDir, 0o755)
	_ = os.WriteFile(filepath.Join(suiteDir, "suite.json"), []byte(`{"name":"smoke","cases":[{"id":"c1","name":"case1","expected_substring":""}]}`), 0o600)
	outEval := filepath.Join(env.workDir, "eval-out")
	if code, stdout, stderr := runCLI(context.Background(), []string{"eval", "run", suiteDir, "--out", outEval, "--json"}, "", deps); code != ExitCodeOK || strings.TrimSpace(stdout) == "" {
		t.Fatalf("eval run json failed: code=%d stderr=%s", code, stderr)
	}
	repFile := filepath.Join(outEval, "eval-report.json")
	if code, stdout, stderr := runCLI(context.Background(), []string{"eval", "diff", repFile, repFile, "--json"}, "", deps); code != ExitCodeOK || strings.TrimSpace(stdout) == "" {
		t.Fatalf("eval diff json failed: code=%d stderr=%s", code, stderr)
	}

	// Upgrade invalid channel -> exit 2.
	if code, _, _ := runCLI(context.Background(), []string{"upgrade", "--channel", "bogus"}, "", deps); code != ExitCodeUsage {
		t.Fatalf("upgrade bad channel expected exit 2, got %d", code)
	}
	// Alias --no-alias, idempotent update, and .zshrc conflict.
	if code, stdout, _ := runCLI(context.Background(), []string{"alias", "install", "g", "--no-alias"}, "", deps); code != ExitCodeOK || !strings.Contains(stdout, "skipped") {
		t.Fatalf("alias --no-alias failed: code=%d stdout=%q", code, stdout)
	}
	aliasBin := filepath.Join(t.TempDir(), "abin")
	if code, _, stderr := runCLI(context.Background(), []string{"alias", "install", "g", "--bin-dir", aliasBin, "--target", "/usr/bin/gag"}, "", deps); code != ExitCodeOK {
		t.Fatalf("alias install first failed: code=%d stderr=%s", code, stderr)
	}
	if code, stdout, stderr := runCLI(context.Background(), []string{"alias", "install", "g", "--bin-dir", aliasBin, "--target", "/usr/bin/gag"}, "", deps); code != ExitCodeOK || !strings.Contains(stdout, "idempotently") {
		t.Fatalf("alias install idempotent failed: code=%d stdout=%q stderr=%s", code, stdout, stderr)
	}
	_ = os.WriteFile(filepath.Join(env.homeDir, ".zshrc"), []byte("# comment\nalias g='git'\n"), 0o644)
	if code, _, stderr := runCLI(context.Background(), []string{"alias", "install", "g", "--bin-dir", aliasBin, "--target", "/usr/bin/gag"}, "", deps); code == ExitCodeOK || !strings.Contains(stderr, "conflict") {
		t.Fatalf("expected .zshrc alias conflict: code=%d stderr=%s", code, stderr)
	}
	_ = os.Remove(filepath.Join(env.homeDir, ".zshrc"))

	if code, _, _ := runCLI(context.Background(), []string{"sleep", "-1s"}, "", deps); code != ExitCodeUsage {
		t.Fatalf("sleep -1s expected exit 2, got %d", code)
	}
	var clipBuf bytes.Buffer
	_ = defaultClipboardCopy(&clipBuf, "hello")
	if !strings.Contains(clipBuf.String(), "\x1b]52;c;") {
		t.Fatalf("expected OSC 52 sequence")
	}
	_ = defaultClipboardCopy(nil, "hello")

	// 4. Completion edge cases: broken TOML fallback, unsupported shell, long/untitled session, HTTP MCP server, empty worker role/status, non-thinking model effort, skill frontmatter errors.
	if _, err := GenerateCompletionScript(NewRootCmd(context.Background(), IOStreams{}, deps), "csh"); err == nil {
		t.Fatalf("expected unsupported shell error")
	}
	_ = os.WriteFile(filepath.Join(env.configDir, "config.toml"), []byte("broken = [\n"), 0o600)
	appBroken := newCLIApp(context.Background(), IOStreams{}, deps)
	if cfg := appBroken.loadConfigBestEffort(); cfg.PermissionMode == "" {
		t.Fatalf("expected fallback BuiltinDefaults on broken TOML")
	}
	_ = os.Remove(filepath.Join(env.configDir, "config.toml"))

	st, _ := gag.NewJSONLRuntimeStore(filepath.Join(env.stateDir, "sessions"))
	now := time.Now().UTC()
	_ = st.SaveSessionMeta(context.Background(), gag.SessionMeta{
		ID: "sess-long-title", Title: strings.Repeat("a", 55), CreatedAt: now, UpdatedAt: now, LastActiveAt: now,
	})
	_ = st.SaveSessionMeta(context.Background(), gag.SessionMeta{
		ID: "sess-untitled", Title: "", CreatedAt: now, UpdatedAt: now, LastActiveAt: now,
	})
	cands, _ := appBroken.completeSessions(nil, nil, "sess-")
	if len(cands) < 2 {
		t.Fatalf("expected >= 2 session completions, got %v", cands)
	}
	_ = os.WriteFile(filepath.Join(env.stateDir, "cluster_workers.json"), []byte(`[{"id":"w-empty-desc"}]`), 0o600)
	wcands, _ := appBroken.completeClusterWorkers(nil, nil, "w-")
	if len(wcands) != 1 || !strings.Contains(wcands[0], "worker") {
		t.Fatalf("expected fallback worker desc, got %v", wcands)
	}
	// Skill frontmatter edge errors (no closing ---, invalid yaml, missing desc, bad name, secret literal, empty dir, EOF ---).
	emptySkillDir := filepath.Join(t.TempDir(), "empty-skill")
	_ = os.MkdirAll(emptySkillDir, 0o755)
	if code, _, _ := runCLI(context.Background(), []string{"skill", "validate", emptySkillDir}, "", deps); code != ExitCodeUsage {
		t.Errorf("skill validate empty dir expected exit 2, got %d", code)
	}
	eofFMDir := filepath.Join(t.TempDir(), "eof-fm")
	_ = os.MkdirAll(eofFMDir, 0o755)
	_ = os.WriteFile(filepath.Join(eofFMDir, "SKILL.md"), []byte("---\nname: eof-fm\ndescription: ok\n---"), 0o644)
	if code, _, _ := runCLI(context.Background(), []string{"skill", "validate", eofFMDir}, "", deps); code != ExitCodeOK {
		t.Errorf("skill validate EOF --- expected exit 0, got %d", code)
	}
	for _, tc := range []struct {
		name    string
		content string
	}{
		{"noclose", "---\nname: x\n"},
		{"badyaml", "---\n: [bad\n---\nbody\n"},
		{"nodesc", "---\nname: x\n---\nbody\n"},
		{"badname", "---\nname: Bad Name!\ndescription: ok\n---\nbody\n"},
		{"secret", "---\nname: sec\ndescription: " + syntheticAPIKey() + "\n---\nbody\n"},
	} {
		dir := filepath.Join(t.TempDir(), tc.name)
		_ = os.MkdirAll(dir, 0o755)
		_ = os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(tc.content), 0o644)
		if code, _, _ := runCLI(context.Background(), []string{"skill", "validate", dir}, "", deps); code != ExitCodeUsage {
			t.Errorf("skill validate %s expected exit 2, got %d", tc.name, code)
		}
	}
}

func TestCoverageTUIAndDumbInteractiveFull(t *testing.T) {
	env := newCLITestEnv(t)

	// 1. computeCompactThreshold (zero fallback + normal limit) + Init() (normal & dumb).
	if computeCompactThreshold(0) <= 0 || computeCompactThreshold(100000) <= 0 {
		t.Fatalf("unexpected computeCompactThreshold")
	}

	m := NewTUIModel(TUIOptions{Width: 90, Height: 25, NoColor: true})
	if m.Init() == nil {
		t.Fatalf("expected non-nil tick Init cmd in normal mode")
	}
	mDumb := NewTUIModel(TUIOptions{Width: 90, Height: 25, DumbMode: true})
	if mDumb.Init() != nil {
		t.Fatalf("expected nil Init cmd in dumb mode")
	}

	// 2. ctrl+j multiline, ReverseSearch view (with matches & no match), ctrl+r navigation.
	m.History = []string{"build project", "run tests"}
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("line1")})
	m.Update(tea.KeyMsg{Type: tea.KeyCtrlJ})
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("line2")})
	if !strings.Contains(m.Input, "\n") {
		t.Fatalf("expected multiline input, got %q", m.Input)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyCtrlR})
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("test")})
	viewMatch := m.View()
	if !strings.Contains(viewMatch, "run tests") {
		t.Fatalf("expected reverse search match in view: %s", viewMatch)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("zzzz")})
	viewNoMatch := m.View()
	if !strings.Contains(viewNoMatch, "(no match)") {
		t.Fatalf("expected (no match) in reverse search view: %s", viewNoMatch)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyEsc})

	// 3. applyWireEvent across pointer & RawJSON branches for all handled wire events.
	for _, ev := range []TUIEventMsg{
		{Type: events.EventRunStart},
		{Type: events.EventContentDelta, Payload: &events.ContentDeltaPayload{Delta: "hello "}},
		{Type: events.EventContentDelta, RawJSON: []byte(`{"delta":"world"}`)},
		{Type: events.EventThinkDelta, Payload: &events.ThinkDeltaPayload{Delta: "plan "}},
		{Type: events.EventThinkDelta, RawJSON: []byte(`{"delta":"more"}`)},
		{Type: events.EventUsageUpdate, Payload: &events.UsageUpdatePayload{Used: 4200, Limit: 200000, CacheHitRatio: 0.75, CacheKnown: true, CostUSD: 0.02}},
		{Type: events.EventUsageUpdate, RawJSON: []byte(`{"used":4500,"physical_limit":200000,"compact_threshold":160000,"cache_hit_ratio":0.8,"cache_known":true}`)},
		{Type: events.EventApprovalRequest, RawJSON: []byte(`{"request_id":"ap-raw","tool_name":"bash","risk_level":"high"}`)},
		{Type: events.EventAskUserRequest, RawJSON: []byte(`{"request_id":"au-raw","questions":[]}`)},
		{Type: events.EventSteerEvent, RawJSON: []byte(`{"phase":"applied","summary":"redirected"}`)},
		{Type: events.EventRunDone},
	} {
		m.Update(ev)
	}
	if !m.CacheKnown || m.ContextUsed != 4500 || m.LastAssistantReply != "hello world" {
		t.Fatalf("expected wire events applied: used=%d cacheKnown=%v reply=%q", m.ContextUsed, m.CacheKnown, m.LastAssistantReply)
	}

	// 4. editViaExternalEditor (unset error + real script roundtrip) and launchExternalEditorCmd with nil editorFunc.
	t.Setenv("VISUAL", "")
	t.Setenv("EDITOR", "")
	if _, err := editViaExternalEditor(context.Background(), "draft"); err == nil {
		t.Fatalf("expected error when VISUAL and EDITOR are empty")
	}
	edScript := filepath.Join(t.TempDir(), "ed.sh")
	_ = os.WriteFile(edScript, []byte("#!/bin/sh\nprintf 'edited-by-script' > \"$1\"\n"), 0o700)
	t.Setenv("EDITOR", edScript)
	m.Input = "initial"
	edMsg := m.launchExternalEditorCmd()()
	res, ok := edMsg.(TUIEditorResultMsg)
	if !ok || res.Err != nil || res.Text != "edited-by-script" {
		t.Fatalf("launchExternalEditorCmd real editor failed: %+v", edMsg)
	}

	// 5. runInteractiveTUI in TERM=dumb + NO_COLOR=1 mode via Execute (exercises full setup + dumb loop + /exit).
	depsDumb := env.baseDeps()
	depsDumb.Env["TERM"] = "dumb"
	depsDumb.Env["NO_COLOR"] = "1"
	depsDumb.RuntimeFactory = func(ctx context.Context, rc *ResolvedCLIContext) (*gag.Runtime, error) {
		f := gagtest.NewFakeLLM(gagtest.ScriptedTurn{ContentDeltas: []string{"dumb-reply"}})
		return gag.Start(ctx, gag.Config{Model: "gpt-5", WorkspaceDir: rc.WorkDir}, gag.WithProvider(f))
	}
	isTTY := true
	var outBuf, errBuf bytes.Buffer
	code := Execute(context.Background(), []string{}, IOStreams{
		In:          strings.NewReader("/status\n/exit\n"),
		Out:         &outBuf,
		ErrOut:      &errBuf,
		IsStdinTTY:  &isTTY,
		IsStdoutTTY: &isTTY,
	}, depsDumb)
	if code != ExitCodeOK || !strings.Contains(outBuf.String(), "model=") {
		t.Fatalf("TERM=dumb interactive TUI failed: code=%d out=%q err=%q", code, outBuf.String(), errBuf.String())
	}
}

func TestHelperMCPStdioServer(t *testing.T) {
	if os.Getenv("GAG_TEST_MCP_STDIO_HELPER") != "1" {
		return
	}
	srv, err := mcp.NewServer(mcp.ServerOptions{
		InsecureNoAuth: true,
		Orchestrator:   mcp.NewMemOrchestrationBackend(false),
		Artifacts:      mcp.NewMemArtifactProvider(),
	})
	if err != nil {
		os.Exit(1)
	}
	_ = srv.ServeStdio(context.Background())
	os.Exit(0)
}

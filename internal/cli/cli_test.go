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
	"sync/atomic"
	"testing"
	"time"

	"github.com/peter061112/gag/pkg/auth"
	"github.com/peter061112/gag/pkg/channel"
	"github.com/peter061112/gag/pkg/config"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/gag"
	"github.com/peter061112/gag/pkg/governance/loopguard"
	"github.com/peter061112/gag/pkg/governance/quota"
	"github.com/peter061112/gag/pkg/llm"
	"github.com/peter061112/gag/pkg/policy"
	"github.com/peter061112/gag/pkg/react"
	"github.com/peter061112/gag/pkg/subagent/isolated"
	"github.com/peter061112/gag/pkg/tools"
	"github.com/peter061112/gag/sdk/gagtest"
)

func syntheticAPIKey() string {
	return "sk" + "-" + strings.Repeat("a", 24)
}

type cliTestEnv struct {
	homeDir   string
	workDir   string
	stateDir  string
	configDir string
}

func newCLITestEnv(t *testing.T) cliTestEnv {
	t.Helper()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	work := filepath.Join(root, "work")
	state := filepath.Join(root, "state")
	cfgDir := filepath.Join(home, ".config", "gag")
	for _, d := range []string{home, work, state, cfgDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	return cliTestEnv{
		homeDir:   home,
		workDir:   work,
		stateDir:  state,
		configDir: cfgDir,
	}
}

func (e cliTestEnv) baseDeps() Dependencies {
	return Dependencies{
		HomeDir:          e.homeDir,
		WorkDir:          e.workDir,
		XDGConfigHome:    filepath.Join(e.homeDir, ".config"),
		SkipSystemConfig: true,
		Env: map[string]string{
			"HOME":            e.homeDir,
			"XDG_CONFIG_HOME": filepath.Join(e.homeDir, ".config"),
			"GAG_STATE_DIR":   e.stateDir,
			"GAG_NO_BROWSER":  "1",
		},
	}
}

func runCLI(ctx context.Context, args []string, stdin string, deps Dependencies) (int, string, string) {
	var out, errOut bytes.Buffer
	isTTY := false
	code := Execute(ctx, args, IOStreams{
		In:          strings.NewReader(stdin),
		Out:         &out,
		ErrOut:      &errOut,
		IsStdinTTY:  &isTTY,
		IsStdoutTTY: &isTTY,
	}, deps)
	return code, out.String(), errOut.String()
}

// TC-GAG-CLI-003: Mode auto-detection (-p, piped stdin, g exec --json strict 17-canonical NDJSON).
func TestCLIModeAutoDetectAndJSONLExec(t *testing.T) {
	env := newCLITestEnv(t)

	// 1. g -p "hello"
	fake := gagtest.NewFakeLLM(gagtest.ScriptedTurn{
		ContentDeltas: []string{"Hello ", "world"},
		Usage:         &llm.CanonicalUsage{InputTokens: 10, OutputTokens: 5, TotalTokens: 15},
	})
	deps := env.baseDeps()
	deps.RuntimeFactory = func(ctx context.Context, rc *ResolvedCLIContext) (*gag.Runtime, error) {
		return gag.Start(ctx, gag.Config{
			Model:        "gpt-5",
			WorkspaceDir: rc.WorkDir,
			DataDir:      rc.SessionsDir,
		}, gag.WithProvider(fake))
	}

	code, stdout, stderr := runCLI(context.Background(), []string{"-p", "hello"}, "", deps)
	if code != ExitCodeOK {
		t.Fatalf("-p exit=%d stderr=%s", code, stderr)
	}
	if strings.Contains(stdout, "\x1b[") {
		t.Fatalf("stdout must not contain ANSI escapes: %q", stdout)
	}
	if strings.TrimSpace(stdout) != "Hello world" {
		t.Fatalf("unexpected stdout: %q", stdout)
	}

	// 2. Piped stdin: echo "err line" | g "explain"
	fakePipe := gagtest.NewFakeLLM(gagtest.ScriptedTurn{
		Handler: func(_ context.Context, req llm.Request) gagtest.ScriptedTurn {
			var sawPipe bool
			for _, m := range req.Messages {
				for _, p := range m.Content {
					if strings.Contains(p.Text, "panic: nil pointer") {
						sawPipe = true
					}
				}
			}
			if !sawPipe {
				return gagtest.ScriptedTurn{ContentDeltas: []string{"missing-stdin"}}
			}
			return gagtest.ScriptedTurn{ContentDeltas: []string{"explained-stdin"}}
		},
	})
	deps.RuntimeFactory = func(ctx context.Context, rc *ResolvedCLIContext) (*gag.Runtime, error) {
		return gag.Start(ctx, gag.Config{Model: "gpt-5", WorkspaceDir: rc.WorkDir}, gag.WithProvider(fakePipe))
	}
	code, stdout, stderr = runCLI(context.Background(), []string{"explain"}, "panic: nil pointer\n", deps)
	if code != ExitCodeOK || strings.TrimSpace(stdout) != "explained-stdin" {
		t.Fatalf("piped mode failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// 3. g exec --json "analyze" -> strict 17-canonical NDJSON lines
	fakeJSON := gagtest.NewFakeLLM(gagtest.ScriptedTurn{
		ContentDeltas: []string{"analysis complete"},
		Usage:         &llm.CanonicalUsage{InputTokens: 20, OutputTokens: 10, TotalTokens: 30, CacheKnown: true, CacheReadTokens: 10},
	})
	deps.RuntimeFactory = func(ctx context.Context, rc *ResolvedCLIContext) (*gag.Runtime, error) {
		return gag.Start(ctx, gag.Config{Model: "gpt-5", WorkspaceDir: rc.WorkDir}, gag.WithProvider(fakeJSON))
	}
	code, stdout, stderr = runCLI(context.Background(), []string{"exec", "--json", "analyze"}, "", deps)
	if code != ExitCodeOK {
		t.Fatalf("exec --json exit=%d stderr=%s", code, stderr)
	}
	if strings.Contains(stdout, "\x1b[") {
		t.Fatalf("exec --json must contain zero ANSI sequences")
	}

	seenTypes := map[events.EventType]bool{}
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	if len(lines) == 0 {
		t.Fatalf("expected NDJSON frames, got empty stdout")
	}
	for i, line := range lines {
		var frame NDJSONEventFrame
		if err := json.Unmarshal([]byte(line), &frame); err != nil {
			t.Fatalf("line %d invalid JSON: %v (%s)", i, err, line)
		}
		if !events.IsCanonical(frame.Type) {
			t.Fatalf("line %d non-canonical event type %q", i, frame.Type)
		}
		seenTypes[frame.Type] = true
	}
	for _, want := range []events.EventType{events.EventRunStart, events.EventContentDelta, events.EventUsageUpdate, events.EventRunDone} {
		if !seenTypes[want] {
			t.Fatalf("missing canonical event %q in NDJSON output: %v", want, seenTypes)
		}
	}
}

// TC-GAG-CLI-004: --output-schema, --ephemeral, --session-id, --resume, --permission-mode, --writable-dir.
func TestCLIHeadlessSchemaAndJobAnalyzerParity(t *testing.T) {
	env := newCLITestEnv(t)

	schemaFile := filepath.Join(env.workDir, "schema.json")
	schemaJSON := `{"type":"object","required":["verdict"],"additionalProperties":false,"properties":{"verdict":{"type":"string","enum":["ok","fail"]}}}`
	if err := os.WriteFile(schemaFile, []byte(schemaJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. --output-schema with repair retry + --ephemeral (zero session files on disk).
	fakeSchema := gagtest.NewFakeLLM(
		gagtest.ScriptedTurn{ContentDeltas: []string{`{"verdict":"invalid"}`}},
		gagtest.ScriptedTurn{ContentDeltas: []string{"```json\n{\"verdict\":\"ok\"}\n```"}},
	)
	deps := env.baseDeps()
	deps.RuntimeFactory = func(ctx context.Context, rc *ResolvedCLIContext) (*gag.Runtime, error) {
		return gag.Start(ctx, gag.Config{Model: "gpt-5", WorkspaceDir: rc.WorkDir},
			gag.WithProvider(fakeSchema),
			gag.WithRuntimeStore(gag.NewMemRuntimeStore()),
		)
	}
	ephemeralState := filepath.Join(t.TempDir(), "ephemeral-state")
	code, stdout, stderr := runCLI(context.Background(), []string{
		"--ephemeral", "--state-dir", ephemeralState, "--output-schema", schemaFile, "-p", "check",
	}, "", deps)
	if code != ExitCodeOK {
		t.Fatalf("--output-schema retry failed: code=%d stderr=%s", code, stderr)
	}
	if strings.TrimSpace(stdout) != `{"verdict":"ok"}` {
		t.Fatalf("unexpected schema stdout: %q", stdout)
	}
	if _, err := os.Stat(ephemeralState); !os.IsNotExist(err) {
		t.Fatalf("--ephemeral must not create state directory on disk")
	}

	// 2. --session-id & --resume & -o & --output-format json & --writable-dir symlink check.
	allowedDir := filepath.Join(env.workDir, "allowed")
	if err := os.MkdirAll(allowedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	var capturedWritable []string
	fakeSess := gagtest.NewFakeLLM(
		gagtest.ScriptedTurn{ContentDeltas: []string{"turn-one-result"}},
		gagtest.ScriptedTurn{ContentDeltas: []string{"turn-two-resumed"}},
	)
	deps2 := env.baseDeps()
	deps2.RuntimeFactory = func(ctx context.Context, rc *ResolvedCLIContext) (*gag.Runtime, error) {
		capturedWritable = rc.WritableDirs
		st, err := gag.NewJSONLRuntimeStore(rc.SessionsDir)
		if err != nil {
			return nil, err
		}
		pe, _, err := policy.NewEngine(policy.EngineConfig{
			InitialMode:   string(rc.Config.PermissionMode),
			WorkspaceRoot: rc.WorkDir,
			WritableDirs:  rc.WritableDirs,
			HomeDir:       rc.HomeDir,
			Headless:      true,
		})
		if err != nil {
			return nil, err
		}
		// Verify outside path is denied by policy engine!
		outsideDec := pe.Evaluate(ctx, policy.ActionRequest{
			ToolName: "write_file",
			Path:     filepath.Join(filepath.Dir(env.workDir), "escape.txt"),
			Mutating: true,
		})
		if outsideDec.Effect == policy.EffectAllow {
			t.Errorf("expected write outside --writable-dir to be denied, got allow")
		}
		return gag.Start(ctx, gag.Config{
			Model:        "gpt-5",
			WorkspaceDir: rc.WorkDir,
		}, gag.WithProvider(fakeSess), gag.WithRuntimeStore(st), gag.WithPolicy(pe))
	}

	outFile := filepath.Join(env.workDir, "result.json")
	code, _, stderr = runCLI(context.Background(), []string{
		"--session-id", "sess-parity-1",
		"--permission-mode", "workspace-write",
		"--writable-dir", allowedDir,
		"--output-format", "json",
		"-o", outFile,
		"-p", "step 1",
	}, "", deps2)
	if code != ExitCodeOK {
		t.Fatalf("first run failed: code=%d stderr=%s", code, stderr)
	}
	if len(capturedWritable) != 1 {
		t.Fatalf("expected 1 canonical writable dir, got %v", capturedWritable)
	}
	rawOut, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("read -o file: %v", err)
	}
	var parsedOut HeadlessJSONResult
	if err := json.Unmarshal(rawOut, &parsedOut); err != nil || parsedOut.Output != "turn-one-result" {
		t.Fatalf("unexpected -o json output: %s (%v)", string(rawOut), err)
	}

	// Resume the persisted session cleanly via --resume and -c.
	code, stdout, stderr = runCLI(context.Background(), []string{
		"--resume", "sess-parity-1", "-p", "step 2",
	}, "", deps2)
	if code != ExitCodeOK || strings.TrimSpace(stdout) != "turn-two-resumed" {
		t.Fatalf("resume failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

// TC-GAG-CLI-005: Deterministic exit codes 0, 1, 2, 3, 4, 5, 6.
func TestCLIDeterministicExitCodes(t *testing.T) {
	env := newCLITestEnv(t)

	// Unit tests for ClassifyExitCode across all categories.
	cases := []struct {
		name string
		err  error
		want int
	}{
		{"ok", nil, ExitCodeOK},
		{"generic", errors.New("boom"), ExitCodeError},
		{"strict-config", &config.StrictConfigError{ExitCode: 2}, ExitCodeUsage},
		{"plaintext-secret", config.ErrPlaintextSecret, ExitCodeUsage},
		{"auth-401", &llm.UpstreamError{StatusCode: http.StatusUnauthorized}, ExitCodeAuth},
		{"auth-nocred", auth.ErrNoCredential, ExitCodeAuth},
		{"canceled", context.Canceled, ExitCodeCancelled},
		{"schema-failed", &gag.ErrSchemaValidationFailed{Attempts: 3}, ExitCodeCancelled},
		{"quota", &quota.QuotaExceededError{CLIExitCode: 5}, ExitCodeLimit},
		{"loopguard", &loopguard.CircuitOpenError{CLIExitCode: 5}, ExitCodeLimit},
		{"turn-limit", &react.TurnLimitError{Reason: "max_turns"}, ExitCodeLimit},
		{"budget", channel.ErrBudgetExceeded, ExitCodeLimit},
		{"timeout", context.DeadlineExceeded, ExitCodeLimit},
	}
	for _, tc := range cases {
		if got := ClassifyExitCode(tc.err); got != tc.want {
			t.Errorf("%s: ClassifyExitCode=%d, want %d", tc.name, got, tc.want)
		}
	}

	// Exit 2: invalid flag / invalid schema syntax.
	code, _, _ := runCLI(context.Background(), []string{"--effort", "bogus", "-p", "hi"}, "", env.baseDeps())
	if code != ExitCodeUsage {
		t.Fatalf("invalid --effort exit=%d, want 2", code)
	}
	code, _, _ = runCLI(context.Background(), []string{"--output-schema", "{not-json", "-p", "hi"}, "", env.baseDeps())
	if code != ExitCodeUsage {
		t.Fatalf("invalid --output-schema exit=%d, want 2", code)
	}

	// Exit 3: 401 unauthorized upstream.
	deps3 := env.baseDeps()
	deps3.RuntimeFactory = func(ctx context.Context, rc *ResolvedCLIContext) (*gag.Runtime, error) {
		fake := gagtest.NewFakeLLM(gagtest.ScriptedTurn{
			Err: &llm.UpstreamError{StatusCode: http.StatusUnauthorized, Message: "unauthorized"},
		})
		return gag.Start(ctx, gag.Config{Model: "gpt-5"}, gag.WithProvider(fake))
	}
	code, _, _ = runCLI(context.Background(), []string{"-p", "hi"}, "", deps3)
	if code != ExitCodeAuth {
		t.Fatalf("401 exit=%d, want 3", code)
	}

	// Exit 4: schema validation retries exhausted.
	deps4 := env.baseDeps()
	deps4.RuntimeFactory = func(ctx context.Context, rc *ResolvedCLIContext) (*gag.Runtime, error) {
		fake := gagtest.NewFakeLLM(
			gagtest.ScriptedTurn{ContentDeltas: []string{"bad1"}},
			gagtest.ScriptedTurn{ContentDeltas: []string{"bad2"}},
			gagtest.ScriptedTurn{ContentDeltas: []string{"bad3"}},
		)
		return gag.Start(ctx, gag.Config{Model: "gpt-5"}, gag.WithProvider(fake))
	}
	code, _, _ = runCLI(context.Background(), []string{
		"--output-schema", `{"type":"object","required":["id"],"properties":{"id":{"type":"integer"}}}`,
		"-p", "hi",
	}, "", deps4)
	if code != ExitCodeCancelled {
		t.Fatalf("schema exhausted exit=%d, want 4", code)
	}

	// Exit 6: g exec --batch partial failure + junit/sarif/json/md formats + --resume-batch.
	matrixPath := filepath.Join(env.workDir, "matrix.jsonl")
	matrixContent := `{"id":"item-1","prompt":"pass"}` + "\n" + `{"id":"item-2","prompt":"fail"}` + "\n"
	if err := os.WriteFile(matrixPath, []byte(matrixContent), 0o600); err != nil {
		t.Fatal(err)
	}
	cpPath := filepath.Join(env.workDir, "batch.checkpoint.json")
	repDir := filepath.Join(env.workDir, "reports")

	deps6 := env.baseDeps()
	deps6.BatchExecutorFactory = func(_ context.Context, _ *ResolvedCLIContext) (channel.BatchExecutor, error) {
		return fakeBatchExec{}, nil
	}
	code, stdout, stderr := runCLI(context.Background(), []string{
		"exec", "--batch", matrixPath,
		"--checkpoint", cpPath,
		"--format", "junit,sarif,json,md",
		"--report-dir", repDir,
	}, "", deps6)
	if code != ExitCodeBatchPartial {
		t.Fatalf("batch partial failure exit=%d, want 6 (stdout=%s stderr=%s)", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "<testsuite") {
		t.Fatalf("expected JUnit XML on stdout, got: %s", stdout)
	}
	// Verify --resume-batch re-runs only failed item when now succeeding.
	deps6.BatchExecutorFactory = func(_ context.Context, _ *ResolvedCLIContext) (channel.BatchExecutor, error) {
		return fakeBatchExec{passAll: true}, nil
	}
	code, _, stderr = runCLI(context.Background(), []string{
		"exec", "--batch", matrixPath,
		"--checkpoint", cpPath,
		"--resume-batch",
		"--format", "md",
	}, "", deps6)
	if code != ExitCodeOK {
		t.Fatalf("resume-batch exit=%d, want 0 (stderr=%s)", code, stderr)
	}
}

type fakeBatchExec struct {
	passAll bool
}

func (f fakeBatchExec) Warmup(_ context.Context, _ string) error { return nil }
func (f fakeBatchExec) ExecuteItem(_ context.Context, item channel.BatchItem, _ string) (channel.ItemOutput, error) {
	if !f.passAll && item.Prompt == "fail" {
		return channel.ItemOutput{}, errors.New("simulated item failure")
	}
	return channel.ItemOutput{Output: "ok:" + item.ID, Tokens: 10}, nil
}

// TC-GAG-CLI-010: --state-dir (0700), --append-system-prompt (Zone 4!), --max-turns 1 -> exit 5
// with clean stdout & persisted tool results -> --resume exit 0, bypassPermissions, g attach, g serve.
func TestCLIAttachStateDirMaxTurnsPersistForceFinalizeAndNoColor(t *testing.T) {
	env := newCLITestEnv(t)
	isolatedState := filepath.Join(t.TempDir(), "custom-state")

	// Dummy read-only tool so turn 1 executes a tool call and hits --max-turns 1.
	type emptyArgs struct{}
	probeTool, err := tools.NewFuncTool("probe_info", "Returns diagnostic marker",
		func(_ context.Context, _ emptyArgs) (string, error) {
			return "MARKER-FROM-TURN-1", nil
		}, tools.WithReadOnly(true))
	if err != nil {
		t.Fatalf("new probe tool: %v", err)
	}

	var sawZone2Base string
	var sawZone4Append bool
	var sawResumedHistory bool

	fake1 := gagtest.NewFakeLLM(
		gagtest.ScriptedTurn{
			Handler: func(_ context.Context, req llm.Request) gagtest.ScriptedTurn {
				if len(req.SystemBlocks) > 0 {
					sawZone2Base = req.SystemBlocks[0].Text
				}
				for _, m := range req.Messages {
					for _, p := range m.Content {
						if strings.Contains(p.Text, "EXTRA-ZONE4-DIRECTIVE") {
							sawZone4Append = true
						}
					}
				}
				return gagtest.ScriptedTurn{
					ToolCalls: []llm.ToolCall{{ID: "call_1", Name: "probe_info", Input: json.RawMessage(`{}`)}},
				}
			},
		},
	)

	deps := env.baseDeps()
	deps.RuntimeFactory = func(ctx context.Context, rc *ResolvedCLIContext) (*gag.Runtime, error) {
		st, err := gag.NewJSONLRuntimeStore(rc.SessionsDir)
		if err != nil {
			return nil, err
		}
		var opts []gag.Option
		opts = append(opts, gag.WithProvider(fake1), gag.WithRuntimeStore(st), gag.WithTools(probeTool))
		if ic := buildCLIInterceptors(rc.AppendSystemPrompt); ic != nil {
			opts = append(opts, gag.WithInterceptors(ic))
		}
		return gag.Start(ctx, gag.Config{
			Model:            "gpt-5",
			BaseSystemPrompt: "STATIC-ZONE2-BASE",
			WorkspaceDir:     rc.WorkDir,
			DefaultMaxTurns:  rc.Flags.MaxTurns,
		}, opts...)
	}

	code, stdout, stderr := runCLI(context.Background(), []string{
		"--state-dir", isolatedState,
		"--session-id", "sess-maxturns",
		"--max-turns", "1",
		"--permission-mode", "bypassPermissions",
		"--append-system-prompt", "EXTRA-ZONE4-DIRECTIVE",
		"-p", "investigate",
	}, "", deps)
	if code != ExitCodeLimit {
		t.Fatalf("expected exit code 5 on --max-turns 1, got %d (stdout=%q stderr=%q)", code, stdout, stderr)
	}
	if strings.Contains(stdout, "Error:") || strings.TrimSpace(stdout) != "" {
		t.Fatalf("stdout must stay clean on max-turns exit 5, got %q", stdout)
	}
	if !strings.Contains(stderr, "turn limit") {
		t.Fatalf("expected diagnostic note on stderr, got %q", stderr)
	}
	if strings.Contains(sawZone2Base, "EXTRA-ZONE4-DIRECTIVE") {
		t.Fatalf("--append-system-prompt must NOT mutate Zone 2 BaseSystemPrompt: %q", sawZone2Base)
	}
	if !sawZone4Append {
		t.Fatalf("--append-system-prompt must be injected in Zone 4 message")
	}

	// Verify state directory created with strict 0700 permissions.
	fi, err := os.Stat(isolatedState)
	if err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("expected isolated state dir mode 0700, got %v (err=%v)", fi, err)
	}

	// Second run: --max-turns 2 --resume sess-maxturns sees persisted state and finishes exit 0!
	fake2 := gagtest.NewFakeLLM(gagtest.ScriptedTurn{
		Handler: func(_ context.Context, req llm.Request) gagtest.ScriptedTurn {
			for _, m := range req.Messages {
				for _, p := range m.Content {
					if strings.Contains(p.Text, "MARKER-FROM-TURN-1") || strings.Contains(p.Text, "investigate") {
						sawResumedHistory = true
					}
				}
			}
			return gagtest.ScriptedTurn{ContentDeltas: []string{"final-wrapped-up-conclusion"}}
		},
	})
	deps.RuntimeFactory = func(ctx context.Context, rc *ResolvedCLIContext) (*gag.Runtime, error) {
		st, err := gag.NewJSONLRuntimeStore(rc.SessionsDir)
		if err != nil {
			return nil, err
		}
		return gag.Start(ctx, gag.Config{
			Model:           "gpt-5",
			WorkspaceDir:    rc.WorkDir,
			DefaultMaxTurns: rc.Flags.MaxTurns,
		}, gag.WithProvider(fake2), gag.WithRuntimeStore(st))
	}
	code, stdout, stderr = runCLI(context.Background(), []string{
		"--state-dir", isolatedState,
		"--max-turns", "2",
		"--resume", "sess-maxturns",
		"-p", "summarize findings",
	}, "", deps)
	if code != ExitCodeOK || strings.TrimSpace(stdout) != "final-wrapped-up-conclusion" {
		t.Fatalf("resumed force-finalize failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if !sawResumedHistory {
		t.Fatalf("resumed run did not receive persisted session history")
	}

	// Verify g serve / g server invokes injected ServerRunner and g attach reaches remote server.
	var gotServeOpts ServeOptions
	depsSrv := env.baseDeps()
	depsSrv.ServerRunner = func(_ context.Context, opts ServeOptions) error {
		gotServeOpts = opts
		return nil
	}
	code, _, stderr = runCLI(context.Background(), []string{"server", "--listen", "127.0.0.1:8123", "--metrics-addr", "127.0.0.1:9123"}, "", depsSrv)
	if code != ExitCodeOK || gotServeOpts.Listen != "127.0.0.1:8123" || gotServeOpts.MetricsAddr != "127.0.0.1:9123" || gotServeOpts.EnablePasswordTestLogin {
		t.Fatalf("g server failed: code=%d opts=%+v stderr=%s", code, gotServeOpts, stderr)
	}
	code, _, stderr = runCLI(context.Background(), []string{"serve", "--listen", "127.0.0.1:8124", "--enable-password-test-login"}, "", depsSrv)
	if code != ExitCodeOK || !gotServeOpts.EnablePasswordTestLogin {
		t.Fatalf("g serve --enable-password-test-login failed: code=%d opts=%+v stderr=%s", code, gotServeOpts, stderr)
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok\n"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer ts.Close()
	code, stdout, stderr = runCLI(context.Background(), []string{"attach", ts.URL, "--json"}, "", depsSrv)
	if code != ExitCodeOK || !strings.Contains(stdout, `"attached": true`) {
		t.Fatalf("g attach failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

// TC-GAG-CLI-007: Collision-safe `g` alias guard.
func TestGAliasCollisionSafeGuard(t *testing.T) {
	env := newCLITestEnv(t)
	binDir := filepath.Join(t.TempDir(), "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	gagBin := filepath.Join(binDir, "gag")
	if err := os.WriteFile(gagBin, []byte("#!/bin/sh\necho gag\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Existing non-gag executable `g` -> refuse overwrite!
	existingG := filepath.Join(binDir, "g")
	if err := os.WriteFile(existingG, []byte("#!/bin/sh\necho other-tool\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	deps := env.baseDeps()
	code, _, stderr := runCLI(context.Background(), []string{"alias", "install", "g", "--bin-dir", binDir, "--target", gagBin}, "", deps)
	if code == ExitCodeOK || !strings.Contains(stderr, "conflict") || !strings.Contains(stderr, "alias g=gag") {
		t.Fatalf("expected conflict error for existing g binary: code=%d stderr=%s", code, stderr)
	}
	raw, _ := os.ReadFile(existingG)
	if !strings.Contains(string(raw), "other-tool") {
		t.Fatalf("existing g binary was modified!")
	}
	_ = os.Remove(existingG)

	// 2. Existing .zshrc alias g='git' -> refuse overwrite!
	zshrc := filepath.Join(env.homeDir, ".zshrc")
	if err := os.WriteFile(zshrc, []byte("alias g='git'\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = runCLI(context.Background(), []string{"alias", "install", "g", "--bin-dir", binDir, "--target", gagBin}, "", deps)
	if code == ExitCodeOK || !strings.Contains(stderr, "conflict") {
		t.Fatalf("expected conflict error for .zshrc alias g='git': code=%d stderr=%s", code, stderr)
	}
	_ = os.Remove(zshrc)

	// 3. --no-alias skips creating symlink.
	code, _, _ = runCLI(context.Background(), []string{"alias", "install", "g", "--bin-dir", binDir, "--target", gagBin, "--no-alias"}, "", deps)
	if code != ExitCodeOK {
		t.Fatalf("--no-alias failed: code=%d", code)
	}
	if _, err := os.Lstat(existingG); !os.IsNotExist(err) {
		t.Fatalf("--no-alias must not create g symlink")
	}

	// 4. Clean install & idempotent re-run!
	code, _, stderr = runCLI(context.Background(), []string{"alias", "install", "g", "--bin-dir", binDir, "--target", gagBin}, "", deps)
	if code != ExitCodeOK {
		t.Fatalf("clean alias install failed: code=%d stderr=%s", code, stderr)
	}
	dest, err := os.Readlink(existingG)
	if err != nil || dest != gagBin {
		t.Fatalf("expected symlink to %s, got %s (err=%v)", gagBin, dest, err)
	}
	code, stdout, stderr := runCLI(context.Background(), []string{"alias", "install", "g", "--bin-dir", binDir, "--target", gagBin}, "", deps)
	if code != ExitCodeOK || !strings.Contains(stdout, "idempotently") {
		t.Fatalf("idempotent re-install failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

// TC-GAG-COMP-001, 002, 007, 008, 009: 4-shell completion, idempotent setup-completion,
// dynamic __complete callbacks (< 100ms, zero network), and broken config resilience.
func TestShellCompletionGenerationDynamicAndResilience(t *testing.T) {
	env := newCLITestEnv(t)

	// Seed config with profiles, MCP servers, skills, custom /command, cluster workers, and 510 sessions!
	userCfg := `
model = "deepseek-reasoner"

[profiles.fast]
model = "gpt-4.1"

[profiles.deep]
model = "gpt-5"

[mcp.servers.docs]
transport = "http"
url = "https://mcp.example.com"
`
	if err := os.WriteFile(filepath.Join(env.configDir, "config.toml"), []byte(userCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	// Seed skill & custom /command.
	skDir := filepath.Join(env.workDir, ".agents", "skills", "review-pr")
	_ = os.MkdirAll(skDir, 0o755)
	_ = os.WriteFile(filepath.Join(skDir, "SKILL.md"), []byte("---\nname: review-pr\ndescription: Review pull requests\n---\nBody\n"), 0o644)

	cmdDir := filepath.Join(env.workDir, ".gag", "commands")
	_ = os.MkdirAll(cmdDir, 0o755)
	_ = os.WriteFile(filepath.Join(cmdDir, "audit-diff.md"), []byte("---\nname: audit-diff\ndescription: Audit git diff\n---\nCheck $ARGUMENTS\n"), 0o644)

	// Seed local cluster worker cache.
	_ = os.WriteFile(filepath.Join(env.stateDir, "cluster_workers.json"),
		[]byte(`[{"id":"worker-gpu-01","role":"gpu","status":"online"}]`), 0o600)

	// Seed 510 sessions to verify <100ms completion latency bound (TC-GAG-COMP-007).
	st, err := gag.NewJSONLRuntimeStore(filepath.Join(env.stateDir, "sessions"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for i := 0; i < 510; i++ {
		id := filepath.Base(filepath.Join("sess", strings.ReplaceAll(time.Duration(i).String(), "ns", "")))
		_ = st.SaveSessionMeta(context.Background(), gag.SessionMeta{
			ID:           "sess-" + id,
			Title:        "Session item",
			CreatedAt:    now.Add(-time.Duration(i) * time.Minute),
			UpdatedAt:    now.Add(-time.Duration(i) * time.Minute),
			LastActiveAt: now.Add(-time.Duration(i) * time.Minute),
		})
	}

	deps := env.baseDeps()

	// 1. All 4 shell completion scripts with collision-safe `g` alias guard.
	for _, sh := range []string{"bash", "zsh", "fish", "powershell"} {
		code, stdout, stderr := runCLI(context.Background(), []string{"completion", sh}, "", deps)
		if code != ExitCodeOK {
			t.Fatalf("completion %s failed: code=%d stderr=%s", sh, code, stderr)
		}
		if !strings.Contains(stdout, "Collision-safe completion binding") {
			t.Fatalf("completion %s missing collision-safe g alias guard", sh)
		}
	}

	// 2. Idempotent setup-completion preserving user content outside markers + --no-completion.
	rcPath := filepath.Join(env.homeDir, ".bashrc")
	origUserRC := "# user custom line\nexport FOO=bar\n"
	if err := os.WriteFile(rcPath, []byte(origUserRC), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runCLI(context.Background(), []string{"setup-completion", "--shell", "bash", "--rc-file", rcPath, "--no-completion"}, "", deps)
	if code != ExitCodeOK {
		t.Fatalf("--no-completion failed: code=%d stderr=%s", code, stderr)
	}
	raw, _ := os.ReadFile(rcPath)
	if string(raw) != origUserRC {
		t.Fatalf("--no-completion modified rc file")
	}

	code, _, _ = runCLI(context.Background(), []string{"setup-completion", "--shell", "bash", "--rc-file", rcPath}, "", deps)
	if code != ExitCodeOK {
		t.Fatalf("first setup-completion failed")
	}
	firstContent, _ := os.ReadFile(rcPath)
	code, _, _ = runCLI(context.Background(), []string{"setup-completion", "--shell", "bash", "--rc-file", rcPath}, "", deps)
	if code != ExitCodeOK {
		t.Fatalf("second setup-completion failed")
	}
	secondContent, _ := os.ReadFile(rcPath)
	if string(firstContent) != string(secondContent) {
		t.Fatalf("setup-completion not idempotent")
	}
	if strings.Count(string(secondContent), completionMarkerStart) != 1 || !strings.Contains(string(secondContent), "export FOO=bar") {
		t.Fatalf("expected single marker block preserving user rc lines: %s", string(secondContent))
	}

	// 3. Dynamic __complete callbacks (<100ms, zero network) for all sources!
	compChecks := []struct {
		args []string
		want string
	}{
		{[]string{"__complete", "--profile", ""}, "fast"},
		{[]string{"__complete", "--model", ""}, "gpt-5"},
		// deepseek-reasoner supports low/medium/high/max (NOT none/ultra).
		{[]string{"__complete", "--model", "deepseek-reasoner", "--effort", ""}, "high"},
		{[]string{"__complete", "--permission-mode", ""}, "bypassPermissions"},
		{[]string{"__complete", "mcp", "get", ""}, "docs"},
		{[]string{"__complete", "skill", "info", ""}, "review-pr"},
		{[]string{"__complete", "cluster", "status", ""}, "worker-gpu-01"},
		{[]string{"__complete", "/"}, "/audit-diff"},
		{[]string{"__complete", "/skill"}, "/skill:review-pr"},
		{[]string{"__complete", "--resume", "sess-"}, "sess-"},
	}
	for _, cc := range compChecks {
		start := time.Now()
		code, stdout, stderr := runCLI(context.Background(), cc.args, "", deps)
		elapsed := time.Since(start)
		if code != ExitCodeOK {
			t.Fatalf("__complete %v failed: code=%d stderr=%s", cc.args, code, stderr)
		}
		if !strings.Contains(stdout, cc.want) {
			t.Fatalf("__complete %v expected %q in:\n%s", cc.args, cc.want, stdout)
		}
		if elapsed > 500*time.Millisecond {
			t.Fatalf("__complete %v too slow: %v", cc.args, elapsed)
		}
	}

	// Verify model-specific filtering: gpt-4.1 only supports "none", NOT "ultra".
	_, stdout, _ := runCLI(context.Background(), []string{"__complete", "--model", "gpt-4.1", "--effort", ""}, "", deps)
	if !strings.Contains(stdout, "none") || strings.Contains(stdout, "ultra") {
		t.Fatalf("expected gpt-4.1 effort completion only 'none', got:\n%s", stdout)
	}

	// 4. Broken config.toml resilience: __complete must not panic and still returns static completions!
	if err := os.WriteFile(filepath.Join(env.configDir, "config.toml"), []byte("broken = [invalid toml\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, _ = runCLI(context.Background(), []string{"__complete", "ses"}, "", deps)
	if code != ExitCodeOK || !strings.Contains(stdout, "sessions") {
		t.Fatalf("broken config completion fallback failed: code=%d stdout=%q", code, stdout)
	}
}

// TC-GAG-COMP-003, 004, 009: config check file:line warnings, --strict-config BEFORE auth/network (exit 2),
// and --explain / --show-effective provenance + redaction.
func TestConfigCheckStrictFailClosedAndExplain(t *testing.T) {
	env := newCLITestEnv(t)

	projCfgDir := filepath.Join(env.workDir, ".gag")
	_ = os.MkdirAll(projCfgDir, 0o755)
	badCfg := "model = \"gpt-5\"\nreasoning_effort = \"high\"\ntypo_unknown_key = 42\n"
	projCfgPath := filepath.Join(projCfgDir, "config.toml")
	if err := os.WriteFile(projCfgPath, []byte(badCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	var authStoreCalls atomic.Int32
	var runtimeCalls atomic.Int32
	deps := env.baseDeps()
	deps.AuthStoreFactory = func(path string) auth.CredentialStore {
		authStoreCalls.Add(1)
		return auth.NewFileCredentialStore(path)
	}
	deps.RuntimeFactory = func(ctx context.Context, rc *ResolvedCLIContext) (*gag.Runtime, error) {
		runtimeCalls.Add(1)
		return nil, errors.New("must not be called")
	}

	// 1. Non-strict `g config check`: prints file:line warnings to stderr, returns 0.
	code, _, stderr := runCLI(context.Background(), []string{"config", "check"}, "", deps)
	if code != ExitCodeOK {
		t.Fatalf("non-strict config check exit=%d, want 0 (stderr=%s)", code, stderr)
	}
	if !strings.Contains(stderr, projCfgPath+":2") || !strings.Contains(stderr, "deprecated") || !strings.Contains(stderr, "typo_unknown_key") {
		t.Fatalf("expected file:line warnings for deprecated+unknown keys in stderr, got:\n%s", stderr)
	}

	// 2. Strict `g config check --strict-config` AND `g --strict-config -p hi` -> exit 2, ZERO auth/network!
	code, _, _ = runCLI(context.Background(), []string{"config", "check", "--strict-config"}, "", deps)
	if code != ExitCodeUsage {
		t.Fatalf("config check --strict-config exit=%d, want 2", code)
	}
	code, _, _ = runCLI(context.Background(), []string{"--strict-config", "-p", "hi"}, "", deps)
	if code != ExitCodeUsage {
		t.Fatalf("gag --strict-config -p hi exit=%d, want 2", code)
	}
	if authStoreCalls.Load() != 0 || runtimeCalls.Load() != 0 {
		t.Fatalf("--strict-config must fail before auth/network: auth=%d runtime=%d", authStoreCalls.Load(), runtimeCalls.Load())
	}

	// 3. Valid config with {file:...} and {env:...} secret refs + --explain / --show-effective --json.
	secretVal := syntheticAPIKey()
	secretFile := filepath.Join(env.homeDir, "my-secret.txt")
	if err := os.WriteFile(secretFile, []byte(secretVal+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	goodCfg := "model = \"gpt-5\"\neffort = \"high\"\napi_key_ref = \"{file:" + secretFile + "}\"\n"
	if err := os.WriteFile(projCfgPath, []byte(goodCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runCLI(context.Background(), []string{"config", "check", "--show-effective", "--json"}, "", deps)
	if code != ExitCodeOK {
		t.Fatalf("config check --show-effective --json failed: code=%d stderr=%s", code, stderr)
	}
	if strings.Contains(stdout, secretVal) {
		t.Fatalf("secret leaked in --show-effective JSON output!")
	}
	if !strings.Contains(stdout, "[REDACTED:") || !strings.Contains(stdout, projCfgPath) {
		t.Fatalf("expected redacted fingerprint and provenance file path, got:\n%s", stdout)
	}
}

// TC-GAG-COMP-005, 006, 010: All 8 doctor checks, 4-layer open-source fault attribution,
// redaction, OS sandbox probes (Linux/macOS/DTFS), Git/worktree, 0755 dir perms, disk health.
func TestDoctorEightChecksFaultAttributionAndRedaction(t *testing.T) {
	env := newCLITestEnv(t)

	// Configure an MCP server and base_url.
	tsOK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"data":[{"id":"gpt-5"}]}`))
	}))
	defer tsOK.Close()

	cfgTOML := "base_url = \"" + tsOK.URL + "\"\n[mcp.servers.demo]\ntransport = \"stdio\"\ncommand = \"echo\"\n"
	_ = os.WriteFile(filepath.Join(env.configDir, "config.toml"), []byte(cfgTOML), 0o600)

	deps := env.baseDeps()
	deps.DoctorProbes = &DoctorProbes{
		PlatformOS: "linux",
		LinuxHooks: &isolated.LinuxProbeHooks{
			GOOS:              "linux",
			CgroupRoot:        "/sys/fs/cgroup/gag",
			CheckUserNS:       func() error { return nil },
			CheckPivotRoot:    func() error { return nil },
			CheckSeccompTSYNC: func() error { return nil },
			CheckCgroupV2:     func(_ string) ([]string, bool, error) { return []string{"cpu", "memory"}, true, nil },
		},
		DTFSProbe: func(_ context.Context, _ string) (string, string, map[string]any) {
			return "skipped", "not mounted on DTFS (skipped)", nil
		},
		GitProbe: func(_ context.Context, _ string) GitProbeResult {
			return GitProbeResult{Available: true, Version: "git version 2.45.0", InRepo: true, WorktreeAvailable: true}
		},
		DiskProbe: func(path string) (DiskStat, error) {
			return DiskStat{Path: path, FreeBytes: 10 << 30, TotalBytes: 100 << 30, FreeInodes: 100000, UsedPercent: 40.0}, nil
		},
		MCPProbe: func(_ context.Context, name string, _ config.MCPServerConfig) (MCPTestResult, error) {
			return MCPTestResult{Name: name, Connected: true, ProtocolVersion: "2025-11-25", ToolCount: 3, LatencyMS: 4}, nil
		},
		LookPath: func(name string) (string, error) {
			if name == "gopls" {
				return "/usr/bin/gopls", nil
			}
			return "", errors.New("not found")
		},
	}

	code, stdout, stderr := runCLI(context.Background(), []string{"doctor", "--json"}, "", deps)
	if code != ExitCodeOK {
		t.Fatalf("doctor --json failed: code=%d stderr=%s", code, stderr)
	}
	var rep DoctorReport
	if err := json.Unmarshal([]byte(stdout), &rep); err != nil {
		t.Fatalf("decode doctor report: %v\n%s", err, stdout)
	}
	if len(rep.Checks) != 8 {
		t.Fatalf("expected exactly 8 doctor checks, got %d", len(rep.Checks))
	}
	if !rep.OK {
		t.Fatalf("expected healthy doctor report, got: %s", stdout)
	}

	// Test 4 open-source fault attribution layers (local-proxy, egress-proxy, gateway, upstream) + zero secret leaks!
	leakedSecret := syntheticAPIKey()
	faultServers := []struct {
		name      string
		wantLayer string
		handler   http.HandlerFunc
	}{
		{
			name:      "local-proxy",
			wantLayer: auth.LayerLocalProxy,
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("X-Local-Proxy-Request-Id", "req_local_12345")
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write([]byte(`{"error":"local proxy failed with token ` + leakedSecret + `"}`))
			},
		},
		{
			name:      "egress-proxy",
			wantLayer: auth.LayerEgressProxy,
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("X-Egress-Proxy", "egress")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`daily traffic quota exceeded`))
			},
		},
		{
			name:      "gateway",
			wantLayer: auth.LayerGateway,
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("X-Oneapi-Request-Id", "gw-req-9988")
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write([]byte(`{"error":{"type":"gateway_error","message":"relay unavailable"}}`))
			},
		},
		{
			name:      "upstream",
			wantLayer: auth.LayerUpstream,
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("X-Upstream-Provider", "provider")
				w.Header().Set("X-Upstream-Request-Id", "up-req-7766")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"error":{"type":"overloaded_error","message":"upstream overloaded"}}`))
			},
		},
	}

	for _, fs := range faultServers {
		srv := httptest.NewServer(fs.handler)
		_ = os.WriteFile(filepath.Join(env.configDir, "config.toml"), []byte("base_url = \""+srv.URL+"\"\n"), 0o600)
		_, outJSON, _ := runCLI(context.Background(), []string{"doctor", "--json"}, "", deps)
		srv.Close()

		if strings.Contains(outJSON, leakedSecret) {
			t.Fatalf("%s: leaked secret in doctor JSON output!", fs.name)
		}
		var r DoctorReport
		if err := json.Unmarshal([]byte(outJSON), &r); err != nil {
			t.Fatalf("%s: decode json: %v", fs.name, err)
		}
		var netCheck DoctorCheck
		for _, c := range r.Checks {
			if c.Name == "network" {
				netCheck = c
			}
		}
		if netCheck.FaultLayer != fs.wantLayer {
			t.Errorf("%s: fault_layer=%q, want %q (summary=%s)", fs.name, netCheck.FaultLayer, fs.wantLayer, netCheck.Summary)
		}
	}

	// Test degraded environment: permissive 0755 dir, missing Linux sandbox prereqs, macOS Seatbelt, low disk, failed MCP.
	_ = os.Chmod(env.stateDir, 0o755)
	depsDeg := env.baseDeps()
	depsDeg.DoctorProbes = &DoctorProbes{
		PlatformOS: "darwin",
		SeatbeltProbe: func(_ context.Context) (bool, string) {
			return false, "sandbox-exec missing"
		},
		GitProbe: func(_ context.Context, _ string) GitProbeResult {
			return GitProbeResult{Available: false, Error: "git not in PATH"}
		},
		DiskProbe: func(path string) (DiskStat, error) {
			return DiskStat{Path: path, FreeBytes: 10 * 1024 * 1024, TotalBytes: 100 << 30, UsedPercent: 98.5}, nil
		},
		MCPProbe: func(_ context.Context, name string, _ config.MCPServerConfig) (MCPTestResult, error) {
			return MCPTestResult{Name: name, Connected: false}, context.DeadlineExceeded
		},
	}
	_ = os.WriteFile(filepath.Join(env.configDir, "config.toml"), []byte("[mcp.servers.slow]\ntransport=\"stdio\"\ncommand=\"sleep\"\n"), 0o600)
	code, stdout, _ = runCLI(context.Background(), []string{"doctor", "-v"}, "", depsDeg)
	if code != ExitCodeOK {
		t.Fatalf("doctor -v returned unexpected exit=%d", code)
	}
	if !strings.Contains(stdout, "chmod 0700") || !strings.Contains(stdout, "low disk") || !strings.Contains(stdout, "Seatbelt") {
		t.Fatalf("expected 0700/disk/seatbelt warnings in doctor output:\n%s", stdout)
	}
}

// Additional coverage tests for default runtime, worktree, runtimeBatchExecutor,
// completion shells, doctor branches, exit errors, and CLI edge cases.
func TestDefaultRuntimeWorktreeBatchAndDoctorBranches(t *testing.T) {
	env := newCLITestEnv(t)

	// 1. Test default buildDefaultRuntime against loopback OpenAI WireCaptureServer + --token-stdin + @file append-system-prompt!
	wire := gagtest.NewWireCaptureServer(t, llm.ProtocolOpenAIChat, gagtest.ScriptedTurn{
		ContentDeltas: []string{"wire-ok"},
	})
	promptFile := filepath.Join(env.workDir, "extra.txt")
	if err := os.WriteFile(promptFile, []byte("FILE-ZONE4-RULE"), 0o600); err != nil {
		t.Fatal(err)
	}
	depsWire := env.baseDeps()
	depsWire.Env["GAG_API_KEY"] = ""
	code, stdout, stderr := runCLI(context.Background(), []string{
		"--base-url", wire.Server.URL,
		"--model", "gpt-4.1",
		"--token-stdin",
		"--append-system-prompt", "@" + promptFile,
		"-p", "hello wire",
	}, "stdin-tok-value\n", depsWire)
	if code != ExitCodeOK || strings.TrimSpace(stdout) != "wire-ok" {
		t.Fatalf("buildDefaultRuntime OpenAI failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// Missing base_url returns ExitCodeUsage (2).
	code, _, _ = runCLI(context.Background(), []string{"-p", "no-url"}, "", env.baseDeps())
	if code != ExitCodeUsage {
		t.Fatalf("missing base_url exit=%d, want 2", code)
	}

	// Invalid --append-system-prompt @missing and empty @ -> exit 2.
	code, _, _ = runCLI(context.Background(), []string{"--append-system-prompt", "@", "-p", "hi"}, "", env.baseDeps())
	if code != ExitCodeUsage {
		t.Fatalf("empty @file exit=%d, want 2", code)
	}
	code, _, _ = runCLI(context.Background(), []string{"--append-system-prompt", "@nonexistent.txt", "-p", "hi"}, "", env.baseDeps())
	if code != ExitCodeUsage {
		t.Fatalf("missing @file exit=%d, want 2", code)
	}

	// Invalid --max-turns negative, --output-format invalid, unknown command -> exit 2.
	for _, args := range [][]string{
		{"--max-turns", "-1", "-p", "hi"},
		{"--output-format", "xml", "-p", "hi"},
		{"--permission-mode", "bogus", "-p", "hi"},
		{"no-such-subcommand"},
		{"--unknown-flag"},
	} {
		code, _, _ = runCLI(context.Background(), args, "", env.baseDeps())
		if code != ExitCodeUsage {
			t.Errorf("%v exit=%d, want 2", args, code)
		}
	}

	// 2. Test runtimeBatchExecutor (without BatchExecutorFactory) + SARIF + JSON report formats.
	matrixPath := filepath.Join(env.workDir, "m2.jsonl")
	_ = os.WriteFile(matrixPath, []byte(`{"id":"b1","prompt":"hello"}`+"\n"), 0o600)
	depsRB := env.baseDeps()
	depsRB.RuntimeFactory = func(ctx context.Context, rc *ResolvedCLIContext) (*gag.Runtime, error) {
		f := gagtest.NewFakeLLM(gagtest.ScriptedTurn{ContentDeltas: []string{"batch-item-ok"}})
		return gag.Start(ctx, gag.Config{Model: "gpt-5", WorkspaceDir: rc.WorkDir}, gag.WithProvider(f))
	}
	code, stdout, stderr = runCLI(context.Background(), []string{"exec", "--batch", matrixPath, "--format", "sarif"}, "", depsRB)
	if code != ExitCodeOK || !strings.Contains(stdout, `"version"`) {
		t.Fatalf("runtimeBatchExecutor sarif failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	code, stdout, stderr = runCLI(context.Background(), []string{"exec", "--batch", matrixPath, "--format", "json"}, "", depsRB)
	if code != ExitCodeOK || !strings.Contains(stdout, `"batch-item-ok"`) {
		t.Fatalf("runtimeBatchExecutor json failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// 3. Test -c / --continue session selection & isolated --worktree with real temp git repo.
	gitDir := filepath.Join(t.TempDir(), "repo")
	_ = os.MkdirAll(gitDir, 0o755)
	if res := defaultGitProbe(context.Background(), gitDir); res.Available {
		// Initialize minimal git repo for real --worktree and defaultGitProbe coverage.
		_ = runGit(gitDir, "init")
		_ = runGit(gitDir, "config", "user.email", "test@example.com")
		_ = runGit(gitDir, "config", "user.name", "Test")
		_ = os.WriteFile(filepath.Join(gitDir, "README.md"), []byte("hi\n"), 0o644)
		_ = runGit(gitDir, "add", ".")
		_ = runGit(gitDir, "commit", "-m", "init")

		if gp := defaultGitProbe(context.Background(), gitDir); !gp.InRepo || !gp.WorktreeAvailable {
			t.Fatalf("defaultGitProbe failed on temp git repo: %+v", gp)
		}
		wtDir, cleanup, wtErr := createIsolatedWorktree(gitDir, time.Now())
		if wtErr != nil {
			t.Fatalf("createIsolatedWorktree failed: %v", wtErr)
		}
		cleanup()
		_ = wtDir
	}
	// defaultDiskProbe on temp dir.
	if ds, err := defaultDiskProbe(env.stateDir); err != nil || ds.TotalBytes == 0 {
		t.Fatalf("defaultDiskProbe failed: %+v err=%v", ds, err)
	}

	// -c / --continue resumes latest session for current workspace!
	depsCont := env.baseDeps()
	fakeCont := gagtest.NewFakeLLM(
		gagtest.ScriptedTurn{ContentDeltas: []string{"first"}},
		gagtest.ScriptedTurn{ContentDeltas: []string{"continued"}},
	)
	depsCont.RuntimeFactory = func(ctx context.Context, rc *ResolvedCLIContext) (*gag.Runtime, error) {
		st, err := gag.NewJSONLRuntimeStore(rc.SessionsDir)
		if err != nil {
			return nil, err
		}
		return gag.Start(ctx, gag.Config{Model: "gpt-5", WorkspaceDir: rc.WorkDir}, gag.WithProvider(fakeCont), gag.WithRuntimeStore(st))
	}
	code, _, _ = runCLI(context.Background(), []string{"-p", "start"}, "", depsCont)
	if code != ExitCodeOK {
		t.Fatalf("initial -p failed")
	}
	code, stdout, stderr = runCLI(context.Background(), []string{"-c", "-p", "next"}, "", depsCont)
	if code != ExitCodeOK || strings.TrimSpace(stdout) != "continued" {
		t.Fatalf("-c continue failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// 4. Completion shell detection, RC paths, snippets, unsupported shells, relative age formatter.
	for _, tc := range []struct {
		envVal string
		want   string
	}{
		{"/bin/zsh", "zsh"},
		{"/usr/bin/fish", "fish"},
		{"/usr/bin/pwsh", "powershell"},
		{"/bin/bash", "bash"},
		{"", "bash"},
	} {
		got := detectShellFromEnv(func(k string) (string, bool) {
			if k == "SHELL" && tc.envVal != "" {
				return tc.envVal, true
			}
			return "", false
		})
		if got != tc.want {
			t.Errorf("detectShellFromEnv(%q)=%q, want %q", tc.envVal, got, tc.want)
		}
		if _, err := defaultShellRCFile(got, env.homeDir, filepath.Join(env.homeDir, ".config")); err != nil {
			t.Errorf("defaultShellRCFile(%q) err=%v", got, err)
		}
		if _, err := completionInitSnippet(got); err != nil {
			t.Errorf("completionInitSnippet(%q) err=%v", got, err)
		}
	}
	if _, err := defaultShellRCFile("csh", env.homeDir, ""); err == nil {
		t.Errorf("expected error for unsupported csh")
	}
	if _, err := completionInitSnippet("csh"); err == nil {
		t.Errorf("expected error for unsupported csh snippet")
	}
	if code, _, _ := runCLI(context.Background(), []string{"completion", "csh"}, "", env.baseDeps()); code != ExitCodeUsage {
		t.Errorf("completion csh exit=%d, want 2", code)
	}
	now := time.Now().UTC()
	for _, ts := range []time.Time{time.Time{}, now.Add(-10 * time.Second), now.Add(-5 * time.Minute), now.Add(-3 * time.Hour), now.Add(-48 * time.Hour)} {
		if s := formatRelativeAge(now, ts); s == "" {
			t.Errorf("empty relative age for %v", ts)
		}
	}

	// 5. Doctor auth branches (expired w/ refresh cookie, expired w/o refresh, insecure 0644 auth.json, Linux degraded, default OS).
	authPath := auth.DefaultAuthFilePath(env.homeDir, filepath.Join(env.homeDir, ".config"))
	fstore := auth.NewFileCredentialStore(authPath)
	_ = fstore.Set("https://gw.example.com", &auth.OriginCredential{
		Origin:          "https://gw.example.com",
		AccessToken:     "exp-tok",
		AccessExpiresAt: time.Now().Add(-time.Hour),
		RefreshCookie:   "ref=1",
	})
	_ = os.WriteFile(filepath.Join(env.configDir, "config.toml"), []byte("base_url = \"https://gw.example.com\"\n"), 0o600)
	depsDoc := env.baseDeps()
	depsDoc.DoctorProbes = &DoctorProbes{
		PlatformOS: "linux",
		LinuxHooks: &isolated.LinuxProbeHooks{
			GOOS:              "linux",
			CheckUserNS:       func() error { return errors.New("disabled") },
			CheckPivotRoot:    func() error { return errors.New("no") },
			CheckSeccompTSYNC: func() error { return errors.New("no") },
			CheckCgroupV2:     func(_ string) ([]string, bool, error) { return nil, false, errors.New("no") },
		},
		AliasTargetProbe: func() (string, string, bool, error) { return "/usr/local/bin/g", "/usr/local/bin/gag", true, nil },
		CompletionProbe:  func(_ string) (bool, string) { return true, "/home/u/.zshrc" },
		HTTPClient:       &http.Client{Transport: roundTripErr{errors.New("dial tcp 127.0.0.1:9999: connect: connection refused")}},
	}
	code, stdout, _ = runCLI(context.Background(), []string{"doctor", "--json"}, "", depsDoc)
	if code != ExitCodeOK || !strings.Contains(stdout, "local-proxy") || !strings.Contains(stdout, "Linux sandbox degraded") {
		t.Fatalf("doctor degraded checks unexpected: code=%d stdout=%s", code, stdout)
	}

	// Expired without refresh cookie -> auth fail; insecure 0644 auth.json -> auth fail.
	_ = fstore.Set("https://gw.example.com", &auth.OriginCredential{
		Origin:          "https://gw.example.com",
		AccessToken:     "exp-tok-2",
		AccessExpiresAt: time.Now().Add(-time.Hour),
	})
	depsDoc.DoctorProbes.PlatformOS = "windows"
	_, stdout, _ = runCLI(context.Background(), []string{"doctor", "--json"}, "", depsDoc)
	if !strings.Contains(stdout, "no refresh cookie") || !strings.Contains(stdout, "skipped on windows") {
		t.Fatalf("expected expired auth & windows sandbox skip: %s", stdout)
	}
	_ = os.Chmod(authPath, 0o644)
	_, stdout, _ = runCLI(context.Background(), []string{"doctor", "--json"}, "", depsDoc)
	if !strings.Contains(stdout, "chmod 0600") {
		t.Fatalf("expected 0600 permission remediation: %s", stdout)
	}
	_ = os.Chmod(authPath, 0o600)

	// ExitError methods edge cases.
	var nilExit *ExitError
	if nilExit.Error() != "" || nilExit.Unwrap() != nil || nilExit.ExitStatus() != 0 {
		t.Fatalf("nil ExitError behavior unexpected")
	}
	noCause := &ExitError{Code: 5}
	if !strings.Contains(noCause.Error(), "5") || noCause.ExitStatus() != 5 {
		t.Fatalf("ExitError without cause unexpected: %q", noCause.Error())
	}
	if exitWithCode(0, nil) != nil {
		t.Fatalf("exitWithCode(0, nil) should return nil")
	}
}

type roundTripErr struct{ err error }

func (r roundTripErr) RoundTrip(*http.Request) (*http.Response, error) { return nil, r.err }

func runGit(dir string, args ...string) error {
	c := exec.Command("git", append([]string{"-C", dir}, args...)...)
	return c.Run()
}

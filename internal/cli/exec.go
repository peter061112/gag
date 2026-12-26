package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/peter061112/gag/pkg/auth"
	"github.com/peter061112/gag/pkg/channel"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/gag"
	"github.com/peter061112/gag/pkg/react"
	"github.com/peter061112/gag/pkg/spi"
)

type execBatchFlags struct {
	batchSpec      string
	promptTemplate string
	concurrency    int
	failFast       bool
	checkpointPath string
	resumeBatch    bool
	reportFormat   string
	reportDir      string
	suiteName      string
	onAskUser      string
	onApproval     string
	maxCostUSD     float64
	maxTokens      int64
	timeout        time.Duration
}

func (a *cliApp) newExecCmd() *cobra.Command {
	var bf execBatchFlags

	cmd := &cobra.Command{
		Use:   "exec [prompt]",
		Short: "Run headless single-shot or batch matrix execution",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			rc, err := a.resolveContext(true)
			if err != nil {
				return err
			}
			if a.flags.TokenStdin {
				tok, tErr := auth.ReadTokenFromStdin(a.io.In)
				if tErr != nil {
					return tErr
				}
				rc.TokenStdinValue = tok
				rc.Redactor.RegisterLiteral("token_stdin", tok)
			}

			stdinTTY := a.io.stdinIsTTY()
			stdoutTTY := a.io.stdoutIsTTY()
			ciRes := channel.DetectNonInteractiveCI(&channel.CIDetectionOptions{
				LookupEnv:     a.lookupEnv,
				IsTTYOverride: boolPtr(stdinTTY && stdoutTTY),
			})

			if strings.TrimSpace(bf.batchSpec) != "" {
				return a.runBatchExec(rc, bf, ciRes)
			}
			return a.runHeadless(rc, args, !stdinTTY && !a.flags.TokenStdin, ciRes)
		},
	}

	f := cmd.Flags()
	f.StringVar(&bf.batchSpec, "batch", "", "batch matrix file (csv|jsonl|yaml) or directory glob")
	f.StringVar(&bf.promptTemplate, "prompt-template", "", "default prompt template for directory glob batches")
	f.IntVar(&bf.concurrency, "concurrency", 4, "maximum concurrent batch items")
	f.BoolVar(&bf.failFast, "fail-fast", false, "abort remaining batch items after first failure")
	f.StringVar(&bf.checkpointPath, "checkpoint", "", "checkpoint file path for resumable batch execution")
	f.BoolVar(&bf.resumeBatch, "resume-batch", false, "resume batch from checkpoint skipping previously passed items")
	f.StringVar(&bf.reportFormat, "format", "json", "batch report formats comma-separated (junit|sarif|json|md)")
	f.StringVar(&bf.reportDir, "report-dir", "", "optional directory to write exported batch report files")
	f.StringVar(&bf.suiteName, "suite-name", "gag-batch", "batch suite name for reports")
	f.StringVar(&bf.onAskUser, "on-ask-user", "fail", "non-interactive ask_user policy (fail|default-recommended|skip)")
	f.StringVar(&bf.onApproval, "on-approval", "deny", "non-interactive approval policy (deny|allow-readonly|policy:<file>)")
	f.Float64Var(&bf.maxCostUSD, "max-cost-usd", 0, "optional hard USD cost budget ceiling")
	f.Int64Var(&bf.maxTokens, "max-tokens", 0, "optional hard token budget ceiling")
	f.DurationVar(&bf.timeout, "timeout", 0, "optional wall-clock timeout")

	return cmd
}

// NDJSONEventFrame is the strict per-line wire schema emitted by `g exec --json`.
type NDJSONEventFrame struct {
	Seq     uint64           `json:"seq"`
	Type    events.EventType `json:"type"`
	RunID   string           `json:"run_id,omitempty"`
	TraceID string           `json:"trace_id,omitempty"`
	Data    json.RawMessage  `json:"data"`
}

// HeadlessJSONResult is the single-object structured JSON emitted by `--output-format json`.
type HeadlessJSONResult struct {
	SessionID  string           `json:"session_id"`
	RunID      string           `json:"run_id"`
	Status     gag.RunStatus    `json:"status"`
	StopReason react.StopReason `json:"stop_reason,omitempty"`
	Model      string           `json:"model,omitempty"`
	Output     string           `json:"output"`
	TurnsUsed  int              `json:"turns_used"`
	ToolsUsed  int              `json:"tools_used"`
	DurationMS int64            `json:"duration_ms"`
	Usage      gag.ContextUsage `json:"usage"`
}

func (a *cliApp) runHeadless(rc *ResolvedCLIContext, args []string, readPipedStdin bool, ciRes channel.CIDetectionResult) error {
	// Parse and validate --output-schema BEFORE creating runtime or touching network!
	schemaBytes, err := loadOutputSchema(rc.Flags.OutputSchema, rc.WorkDir)
	if err != nil {
		return usageError("invalid --output-schema: %v", err)
	}

	// Build prompt from positional args and optional piped stdin.
	prompt := strings.TrimSpace(strings.Join(args, " "))
	if readPipedStdin {
		rawIn, rErr := io.ReadAll(io.LimitReader(a.io.In, 8*1024*1024))
		if rErr != nil {
			return fmt.Errorf("read stdin: %w", rErr)
		}
		piped := strings.TrimSpace(string(rawIn))
		if piped != "" {
			if prompt != "" {
				prompt = prompt + "\n\n<stdin>\n" + piped + "\n</stdin>"
			} else {
				prompt = piped
			}
		}
	}
	if prompt == "" {
		return usageError("prompt is required in headless mode")
	}

	// Optional isolated git worktree execution.
	if rc.Flags.Worktree {
		wtDir, cleanupWT, wtErr := createIsolatedWorktree(rc.RepoRoot, a.now())
		if wtErr != nil {
			return fmt.Errorf("create worktree: %w", wtErr)
		}
		defer cleanupWT()
		rc.WorkDir = wtDir
	}

	// Wrap output streams to guarantee zero ANSI escape sequences in headless/CI mode.
	outWriter := io.Writer(channel.NewNonInteractiveWriter(a.io.Out, true))
	errWriter := io.Writer(channel.NewNonInteractiveWriter(a.io.ErrOut, ciRes.DisableANSI || true))

	rt, err := a.createRuntime(a.ctx, rc, rc.Flags.Ephemeral)
	if err != nil {
		return err
	}
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = rt.Shutdown(shutdownCtx)
	}()

	// Open or create session according to --resume / --continue / --session-id.
	sess, err := a.openOrCreateSession(a.ctx, rt, rc)
	if err != nil {
		return err
	}

	effort := rc.Config.Effort
	ultra := rc.Config.UltraMode
	if strings.TrimSpace(rc.Flags.Effort) != "" {
		parsed, hasUltra, pErr := spi.ParseEffort(rc.Flags.Effort)
		if pErr != nil {
			return usageError("invalid --effort: %v", pErr)
		}
		effort = parsed
		if hasUltra {
			ultra = true
		}
	}

	input := gag.PromptInput{
		Text:            prompt,
		Model:           rc.Config.Model,
		Effort:          effort,
		UltraConcurrent: ultra,
		MaxTurns:        rc.Flags.MaxTurns,
	}
	if rc.AppendSystemPrompt != "" {
		input.Metadata = map[string]string{"append_system_prompt": rc.AppendSystemPrompt}
	}

	// Subscribe on the session broker BEFORE StartRun so zero frames (including early
	// run.start) can be missed in --json mode or during --max-turns tool capture.
	sub, subErr := sess.Broker().SubscribeWithSnapshot(0)

	// Execute run (with streaming NDJSON when --json is enabled).
	rh, err := sess.StartRun(a.ctx, input)
	if err != nil {
		if sub != nil {
			sub.Cancel()
		}
		return err
	}
	runID := rh.ID()

	var (
		streamWG    sync.WaitGroup
		toolOutputs []string
		toolMu      sync.Mutex
	)
	if subErr == nil && sub != nil {
		streamWG.Add(1)
		go func() {
			defer streamWG.Done()
			defer sub.Cancel()
			emitFrame := func(f *events.EncodedFrame) bool {
				if f == nil || f.RunID != runID {
					return false
				}
				if f.Type == events.EventToolOutputDelta {
					var tp events.ToolOutputDeltaPayload
					if json.Unmarshal(f.RawJSON, &tp) == nil && strings.TrimSpace(tp.Chunk) != "" {
						toolMu.Lock()
						toolOutputs = append(toolOutputs, fmt.Sprintf("[%s:%s] %s", tp.ToolCallID, tp.Stream, tp.Chunk))
						toolMu.Unlock()
					}
				} else if f.Type == events.EventStepUpdate {
					var sp events.StepUpdatePayload
					if json.Unmarshal(f.RawJSON, &sp) == nil && sp.ToolName != "" && sp.ResultSummary != "" {
						toolMu.Lock()
						toolOutputs = append(toolOutputs, fmt.Sprintf("[%s:%s] %s", sp.ToolName, sp.Status, sp.ResultSummary))
						toolMu.Unlock()
					}
				}
				if rc.Flags.JSON && events.IsCanonical(f.Type) {
					wire := NDJSONEventFrame{
						Seq:     f.Seq,
						Type:    f.Type,
						RunID:   f.RunID,
						TraceID: f.TraceID,
						Data:    f.RawJSON,
					}
					if b, mErr := json.Marshal(wire); mErr == nil {
						b = append(b, '\n')
						_, _ = outWriter.Write(b)
					}
				}
				return f.Type == events.EventRunDone || f.Type == events.EventRunError
			}

			for _, f := range sub.MissedFrames {
				if emitFrame(f) {
					return
				}
			}
			for {
				select {
				case f, ok := <-sub.LiveChan:
					if !ok {
						return
					}
					if emitFrame(f) {
						return
					}
				case <-sub.Done():
					return
				case <-a.ctx.Done():
					return
				}
			}
		}()
	}

	snap, waitErr := rh.Wait(a.ctx)
	if a.ctx.Err() != nil {
		rh.Cancel()
	}
	streamWG.Wait()

	// Handle turn limit (--max-turns): persist captured tool state so subsequent --resume can
	// wrap up cleanly with exit 0, keep stdout 100% clean (zero "Error:"), write note only to stderr.
	if snap.StopReason == react.StopTurnLimit || errors.Is(waitErr, react.ErrTurnLimitReached) {
		toolMu.Lock()
		captured := append([]string(nil), toolOutputs...)
		toolMu.Unlock()
		if !rc.Flags.Ephemeral {
			persistTurnLimitState(rc, sess, snap, captured, a.now())
		}
		_, _ = fmt.Fprintf(errWriter, "turn limit reached (session=%s, turns=%d/%d); resume with --resume %s\n",
			sess.ID(), snap.ExecutionSummary.TurnsUsed, snap.MaxTurns, sess.ID())
		return silentExit(ExitCodeLimit, waitErr)
	}

	if waitErr != nil {
		return waitErr
	}

	finalText := snap.FinalText
	if finalText == "" {
		finalText = snap.ExecutionSummary.FinalText
	}

	// Enforce --output-schema with bounded self-repair retries when configured.
	if len(schemaBytes) > 0 {
		validatedJSON, vErr := a.enforceOutputSchema(a.ctx, sess, rc, schemaBytes, finalText, effort, ultra)
		if vErr != nil {
			return vErr
		}
		finalText = validatedJSON
	}

	// When --json streaming mode is active, NDJSON frames were already streamed to stdout.
	if rc.Flags.JSON {
		if rc.Flags.OutputFile != "" {
			if wErr := atomicWriteFile(rc.Flags.OutputFile, []byte(finalText+"\n"), 0o600); wErr != nil {
				return fmt.Errorf("write output file: %w", wErr)
			}
		}
		return nil
	}

	var outputBytes []byte
	if strings.EqualFold(strings.TrimSpace(rc.Flags.OutputFormat), "json") {
		resDoc := HeadlessJSONResult{
			SessionID:  sess.ID(),
			RunID:      snap.RunID,
			Status:     snap.Status,
			StopReason: snap.StopReason,
			Model:      snap.Model,
			Output:     finalText,
			TurnsUsed:  snap.ExecutionSummary.TurnsUsed,
			ToolsUsed:  snap.ExecutionSummary.ToolsUsed,
			DurationMS: snap.ExecutionSummary.DurationMS,
			Usage:      snap.ContextUsage,
		}
		encoded, mErr := json.MarshalIndent(resDoc, "", "  ")
		if mErr != nil {
			return mErr
		}
		outputBytes = append(encoded, '\n')
	} else {
		if finalText != "" && !strings.HasSuffix(finalText, "\n") {
			outputBytes = []byte(finalText + "\n")
		} else {
			outputBytes = []byte(finalText)
		}
	}

	if strings.TrimSpace(rc.Flags.OutputFile) != "" {
		if wErr := atomicWriteFile(rc.Flags.OutputFile, outputBytes, 0o600); wErr != nil {
			return fmt.Errorf("write -o output file: %w", wErr)
		}
		return nil
	}

	_, err = outWriter.Write(outputBytes)
	return err
}

func (a *cliApp) openOrCreateSession(ctx context.Context, rt *gag.Runtime, rc *ResolvedCLIContext) (*gag.Session, error) {
	resumeID := strings.TrimSpace(rc.Flags.Resume)
	if rc.Flags.Continue && resumeID == "" {
		sessions, err := rt.ListSessions(ctx, gag.SessionFilter{Limit: 20})
		if err == nil && len(sessions) > 0 {
			// Prefer most recent session matching current workspace.
			for _, sm := range sessions {
				if sm.WorkspaceDir == rc.WorkDir {
					resumeID = sm.ID
					break
				}
			}
			if resumeID == "" {
				resumeID = sessions[0].ID
			}
		}
	}

	if resumeID != "" {
		return rt.OpenSession(ctx, resumeID)
	}

	sessionID := strings.TrimSpace(rc.Flags.SessionID)
	if sessionID != "" {
		return rt.OpenSession(ctx, sessionID, gag.WithCreateIfMissing(true), gag.WithSessionSpec(gag.SessionSpec{
			ID:           sessionID,
			WorkspaceDir: rc.WorkDir,
			Model:        rc.Config.Model,
		}))
	}

	return rt.CreateSession(ctx, gag.SessionSpec{
		WorkspaceDir: rc.WorkDir,
		Model:        rc.Config.Model,
	})
}

// enforceOutputSchema validates finalText against schemaBytes and runs up to
// gag.DefaultMaxTypedRetries bounded self-repair turns on the session if needed.
func (a *cliApp) enforceOutputSchema(
	ctx context.Context,
	sess *gag.Session,
	rc *ResolvedCLIContext,
	schemaBytes json.RawMessage,
	initialOutput string,
	effort spi.EffortLevel,
	ultra bool,
) (string, error) {
	candidate := extractJSONCandidate(initialOutput)
	violations := gag.ValidateJSONAgainstSchema(json.RawMessage(candidate), schemaBytes)
	if len(violations) == 0 {
		return candidate, nil
	}

	maxRetries := gag.DefaultMaxTypedRetries
	lastRaw := candidate
	lastViolations := violations

	for attempt := 1; attempt <= maxRetries; attempt++ {
		var fb strings.Builder
		fb.WriteString("Your previous output failed JSON Schema validation. Fix ALL violations and return ONLY valid JSON matching the schema:\n")
		for _, v := range lastViolations {
			fmt.Fprintf(&fb, "- %s: %s\n", v.Path, v.Message)
		}
		rh, err := sess.StartRun(ctx, gag.PromptInput{
			Text:            fb.String(),
			Model:           rc.Config.Model,
			Effort:          effort,
			UltraConcurrent: ultra,
			MaxTurns:        2,
		})
		if err != nil {
			return "", err
		}
		snap, waitErr := rh.Wait(ctx)
		if waitErr != nil {
			return "", waitErr
		}
		cand := extractJSONCandidate(snap.FinalText)
		lastRaw = cand
		lastViolations = gag.ValidateJSONAgainstSchema(json.RawMessage(cand), schemaBytes)
		if len(lastViolations) == 0 {
			return cand, nil
		}
	}

	redactedRaw := lastRaw
	if rc.Redactor != nil {
		redactedRaw, _ = rc.Redactor.RedactString(lastRaw)
	}
	return "", &gag.ErrSchemaValidationFailed{
		Attempts:   maxRetries + 1,
		RawOutput:  redactedRaw,
		Violations: lastViolations,
	}
}

func extractJSONCandidate(raw string) string {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "```") {
		if nl := strings.IndexByte(s, '\n'); nl >= 0 {
			inner := s[nl+1:]
			if end := strings.LastIndex(inner, "```"); end >= 0 {
				s = strings.TrimSpace(inner[:end])
			}
		}
	}
	return s
}

func loadOutputSchema(spec, workDir string) (json.RawMessage, error) {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return nil, nil
	}
	var raw []byte
	if strings.HasPrefix(trimmed, "{") {
		raw = []byte(trimmed)
	} else {
		path := trimmed
		if !filepath.IsAbs(path) && workDir != "" {
			path = filepath.Join(workDir, path)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read schema file %q: %w", path, err)
		}
		raw = data
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, fmt.Errorf("schema must be a valid JSON object: %w", err)
	}
	return json.RawMessage(bytes.TrimSpace(raw)), nil
}

func persistTurnLimitState(rc *ResolvedCLIContext, sess *gag.Session, snap gag.RunSnapshot, toolOutputs []string, now time.Time) {
	if rc == nil || sess == nil || len(toolOutputs) == 0 {
		return
	}
	st, err := gag.NewJSONLRuntimeStore(rc.SessionsDir)
	if err != nil {
		return
	}
	ctx := context.Background()
	meta, mErr := st.LoadSessionMeta(ctx, sess.ID())
	if mErr != nil {
		meta = sess.Meta()
	}
	summary := "Completed tool results before turn limit:\n" + strings.Join(toolOutputs, "\n")
	if rc.Redactor != nil {
		summary, _ = rc.Redactor.RedactString(summary)
	}
	nodeID := fmt.Sprintf("tool-partial-%d", now.UnixNano())
	node := gag.DAGNode{
		ID:        nodeID,
		ParentID:  meta.HeadEntryID,
		Role:      "assistant",
		Type:      "tool_result",
		SurfaceOp: string(react.SurfaceAppend),
		Content:   summary,
		RunID:     snap.RunID,
		CreatedAt: now,
		Children:  []string{},
	}
	_ = st.AppendDAGNode(ctx, sess.ID(), node)
	meta.HeadEntryID = nodeID
	meta.UpdatedAt = now
	meta.LastActiveAt = now
	_ = st.SaveSessionMeta(ctx, meta)
}

func (a *cliApp) runBatchExec(rc *ResolvedCLIContext, bf execBatchFlags, ciRes channel.CIDetectionResult) error {
	items, err := channel.LoadBatchMatrix(bf.batchSpec, bf.promptTemplate)
	if err != nil {
		return err
	}

	askPolicy, err := channel.ParseAskUserPolicy(bf.onAskUser)
	if err != nil {
		return err
	}
	approvalPolicy, err := channel.ParseApprovalPolicy(bf.onApproval)
	if err != nil {
		return err
	}

	// Normalize "md" shorthand to "markdown" for channel.ParseReportFormats.
	normFormats := normalizeBatchReportFormats(bf.reportFormat)
	formats, err := channel.ParseReportFormats(normFormats)
	if err != nil {
		return err
	}
	if len(formats) == 0 {
		formats = []channel.ReportFormat{channel.ReportFormatJSON}
	}

	guard := channel.NewNonInteractiveGuard(channel.NonInteractiveGuardConfig{
		OnAskUser:  askPolicy,
		OnApproval: approvalPolicy,
		MaxCostUSD: bf.maxCostUSD,
		MaxTokens:  bf.maxTokens,
		Timeout:    bf.timeout,
		Detection:  ciRes,
	})

	var execImpl channel.BatchExecutor
	if a.deps.BatchExecutorFactory != nil {
		execImpl, err = a.deps.BatchExecutorFactory(a.ctx, rc)
		if err != nil {
			return err
		}
	} else {
		execImpl = &runtimeBatchExecutor{app: a, rc: rc}
	}

	runner := channel.NewBatchRunner(channel.BatchRunnerConfig{
		SuiteName:      bf.suiteName,
		Concurrency:    bf.concurrency,
		FailFast:       bf.failFast,
		CheckpointPath: bf.checkpointPath,
		Resume:         bf.resumeBatch,
		Executor:       execImpl,
		Guard:          guard,
		Redactor:       rc.Redactor,
		Clock:          a.deps.Clock,
	})

	report, exitCode, runErr := runner.Run(a.ctx, items)

	if strings.TrimSpace(bf.reportDir) != "" {
		if _, expErr := channel.ExportReports(report, formats, bf.reportDir, rc.Redactor); expErr != nil {
			return fmt.Errorf("export batch reports: %w", expErr)
		}
	}

	// Render primary requested format to stdout (with zero ANSI).
	outWriter := channel.NewNonInteractiveWriter(a.io.Out, true)
	var rendered []byte
	switch formats[0] {
	case channel.ReportFormatJUnit:
		rendered, err = channel.RenderJUnitXML(report, rc.Redactor)
	case channel.ReportFormatSARIF:
		rendered, err = channel.RenderSARIF(report, rc.Redactor)
	case channel.ReportFormatMarkdown:
		rendered = channel.RenderMarkdown(report, rc.Redactor)
	default:
		rendered, err = channel.RenderJSON(report, rc.Redactor)
	}
	if err != nil {
		return err
	}
	if len(rendered) > 0 && rendered[len(rendered)-1] != '\n' {
		rendered = append(rendered, '\n')
	}
	_, _ = outWriter.Write(rendered)

	if exitCode != ExitCodeOK {
		if runErr == nil {
			runErr = fmt.Errorf("batch finished with %d/%d failed items (exit %d)", report.Failed, report.Total, exitCode)
		}
		return silentExit(exitCode, runErr)
	}
	return runErr
}

func normalizeBatchReportFormats(raw string) string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		t := strings.ToLower(strings.TrimSpace(p))
		if t == "md" {
			t = "markdown"
		}
		if t != "" {
			out = append(out, t)
		}
	}
	return strings.Join(out, ",")
}

type runtimeBatchExecutor struct {
	app *cliApp
	rc  *ResolvedCLIContext
}

func (e *runtimeBatchExecutor) Warmup(_ context.Context, _ string) error {
	return nil
}

func (e *runtimeBatchExecutor) ExecuteItem(ctx context.Context, item channel.BatchItem, workspaceDir string) (channel.ItemOutput, error) {
	itemRC := *e.rc
	itemRC.WorkDir = workspaceDir
	rt, err := e.app.createRuntime(ctx, &itemRC, true)
	if err != nil {
		return channel.ItemOutput{}, err
	}
	defer func() {
		shCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = rt.Shutdown(shCtx)
	}()

	sess, err := rt.CreateSession(ctx, gag.SessionSpec{
		WorkspaceDir: workspaceDir,
		Model:        itemRC.Config.Model,
	})
	if err != nil {
		return channel.ItemOutput{}, err
	}
	rh, err := sess.StartRun(ctx, gag.PromptInput{
		Text:     item.Prompt,
		Model:    itemRC.Config.Model,
		Effort:   itemRC.Config.Effort,
		MaxTurns: itemRC.Flags.MaxTurns,
	})
	if err != nil {
		return channel.ItemOutput{}, err
	}
	snap, err := rh.Wait(ctx)
	if err != nil {
		return channel.ItemOutput{}, err
	}
	return channel.ItemOutput{
		Output:  snap.FinalText,
		CostUSD: snap.ContextUsage.CostUSD,
		Tokens:  snap.ContextUsage.TotalTokens,
	}, nil
}

func createIsolatedWorktree(repoRoot string, now time.Time) (string, func(), error) {
	if strings.TrimSpace(repoRoot) == "" {
		return "", nil, errors.New("repository root not found for --worktree")
	}
	wtDir, err := os.MkdirTemp("", fmt.Sprintf("gag-wt-%d-*", now.UnixNano()))
	if err != nil {
		return "", nil, err
	}
	cmd := exec.Command("git", "-C", repoRoot, "worktree", "add", "--detach", wtDir)
	if out, gErr := cmd.CombinedOutput(); gErr != nil {
		_ = os.RemoveAll(wtDir)
		return "", nil, fmt.Errorf("git worktree add failed: %s (%w)", strings.TrimSpace(string(out)), gErr)
	}
	cleanup := func() {
		_ = exec.Command("git", "-C", repoRoot, "worktree", "remove", "--force", wtDir).Run()
		_ = os.RemoveAll(wtDir)
	}
	return wtDir, cleanup, nil
}

func atomicWriteFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".gag-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(mode); err != nil {
		cleanup()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, path)
}

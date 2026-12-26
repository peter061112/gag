package channel

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peter061112/gag/pkg/llm"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/telemetry"
)

// ItemStatus describes the terminal outcome of one matrix item.
type ItemStatus string

const (
	ItemStatusPassed    ItemStatus = "passed"
	ItemStatusFailed    ItemStatus = "failed"
	ItemStatusSkipped   ItemStatus = "skipped"
	ItemStatusCancelled ItemStatus = "cancelled"
)

// ReportFormat identifies a supported batch output report format.
type ReportFormat string

const (
	ReportFormatJSON     ReportFormat = "json"
	ReportFormatMarkdown ReportFormat = "markdown"
	ReportFormatJUnit    ReportFormat = "junit"
	ReportFormatSARIF    ReportFormat = "sarif"
)

// ParseReportFormats parses a comma-separated --report-format flag value.
func ParseReportFormats(raw string) ([]ReportFormat, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	seen := make(map[ReportFormat]struct{}, len(parts))
	out := make([]ReportFormat, 0, len(parts))
	for _, p := range parts {
		f := ReportFormat(strings.ToLower(strings.TrimSpace(p)))
		if f == "" {
			continue
		}
		switch f {
		case ReportFormatJSON, ReportFormatMarkdown, ReportFormatJUnit, ReportFormatSARIF:
			if _, ok := seen[f]; !ok {
				seen[f] = struct{}{}
				out = append(out, f)
			}
		default:
			return nil, fmt.Errorf("%w: unknown report format %q", ErrInvalidMatrix, p)
		}
	}
	return out, nil
}

// ItemOutput is the payload returned by a BatchExecutor for one matrix item.
type ItemOutput struct {
	Output  string
	CostUSD float64
	Tokens  int64
}

// BatchExecutor executes shared L0 prefix warmup and individual matrix items inside isolated workspaces.
type BatchExecutor interface {
	Warmup(ctx context.Context, prefix string) error
	ExecuteItem(ctx context.Context, item BatchItem, workspaceDir string) (ItemOutput, error)
}

// WorkspaceFactory creates and cleans up isolated per-item workspaces so concurrent matrix
// items never collide on filesystem state.
type WorkspaceFactory interface {
	Create(ctx context.Context, item BatchItem) (dir string, cleanup func() error, err error)
}

// TempDirWorkspaceFactory isolates each item into a fresh temporary directory under BaseDir,
// copying baseline files from item.Workdir when present.
type TempDirWorkspaceFactory struct {
	BaseDir        string
	KeepWorkspaces bool
}

// Create provisions an isolated directory for item and returns its cleanup callback.
func (f TempDirWorkspaceFactory) Create(_ context.Context, item BatchItem) (string, func() error, error) {
	root := f.BaseDir
	if root != "" {
		if err := os.MkdirAll(root, 0o700); err != nil {
			return "", nil, fmt.Errorf("channel: create workspace base dir: %w", err)
		}
	}
	dir, err := os.MkdirTemp(root, "gag-batch-"+sanitizeLockKey(item.ID)+"-*")
	if err != nil {
		return "", nil, fmt.Errorf("channel: create isolated workspace for %q: %w", item.ID, err)
	}
	if item.Workdir != "" {
		if info, statErr := os.Stat(item.Workdir); statErr == nil && info.IsDir() {
			if cpErr := copyDirShallow(item.Workdir, dir); cpErr != nil {
				_ = os.RemoveAll(dir)
				return "", nil, fmt.Errorf("channel: seed isolated workspace from %q: %w", item.Workdir, cpErr)
			}
		}
	}
	cleanup := func() error {
		if f.KeepWorkspaces {
			return nil
		}
		return os.RemoveAll(dir)
	}
	return dir, cleanup, nil
}

func copyDirShallow(src, dst string) error {
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if name == ".git" {
			continue
		}
		srcPath := filepath.Join(src, name)
		dstPath := filepath.Join(dst, name)
		info, lstatErr := os.Lstat(srcPath)
		if lstatErr != nil || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if info.IsDir() {
			if err := os.MkdirAll(dstPath, 0o700); err != nil {
				return err
			}
			if err := copyDirShallow(srcPath, dstPath); err != nil {
				return err
			}
			continue
		}
		if err := copyRegularFile(srcPath, dstPath); err != nil {
			return err
		}
	}
	return nil
}

func copyRegularFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

// BatchItemResult records execution telemetry, output, retries, and status for one matrix item.
type BatchItemResult struct {
	ID             string     `json:"id"`
	InputDigest    string     `json:"input_digest"`
	Status         ItemStatus `json:"status"`
	Output         string     `json:"output,omitempty"`
	Error          string     `json:"error,omitempty"`
	Workdir        string     `json:"workdir,omitempty"`
	WorkspaceDir   string     `json:"workspace_dir,omitempty"`
	CostUSD        float64    `json:"cost_usd,omitempty"`
	Tokens         int64      `json:"tokens,omitempty"`
	RateLimitTries int        `json:"rate_limit_retries,omitempty"`
	Resumed        bool       `json:"resumed,omitempty"`
	StartedAt      time.Time  `json:"started_at"`
	CompletedAt    time.Time  `json:"completed_at"`
	DurationMS     int64      `json:"duration_ms"`
}

// BatchReport is the authoritative single-source result set for all report formats.
type BatchReport struct {
	SuiteName         string            `json:"suite_name"`
	ExitCode          int               `json:"exit_code"`
	Total             int               `json:"total"`
	Passed            int               `json:"passed"`
	Failed            int               `json:"failed"`
	Skipped           int               `json:"skipped"`
	Resumed           int               `json:"resumed"`
	TotalCostUSD      float64           `json:"total_cost_usd"`
	TotalTokens       int64             `json:"total_tokens"`
	WarmupExecuted    bool              `json:"warmup_executed"`
	WarmupStartedAt   *time.Time        `json:"warmup_started_at,omitempty"`
	WarmupCompletedAt *time.Time        `json:"warmup_completed_at,omitempty"`
	WarmupError       string            `json:"warmup_error,omitempty"`
	StartedAt         time.Time         `json:"started_at"`
	CompletedAt       time.Time         `json:"completed_at"`
	DurationMS        int64             `json:"duration_ms"`
	Results           []BatchItemResult `json:"results"`
}

// CheckpointState is atomically persisted after each completed item for --resume-batch.
type CheckpointState struct {
	Version   int                        `json:"version"`
	UpdatedAt time.Time                  `json:"updated_at"`
	Items     map[string]BatchItemResult `json:"items"`
}

// BatchRunnerConfig configures the headless batch matrix executor (g exec --batch).
type BatchRunnerConfig struct {
	SuiteName           string
	SharedPrefix        string
	Concurrency         int // default 4
	FailFast            bool
	CheckpointPath      string
	Resume              bool
	MaxRateLimitRetries int           // default 4
	BaseRateLimitWait   time.Duration // default 50ms
	MaxRateLimitWait    time.Duration // default 5s
	Executor            BatchExecutor
	Workspaces          WorkspaceFactory
	Guard               *NonInteractiveGuard
	Locker              LeaseLocker
	LeaseKey            string
	LeaseOwner          string
	LeaseTTL            time.Duration
	Redactor            *redactor.Redactor
	Metrics             *telemetry.StandardMetrics
	Clock               func() time.Time
	Sleep               func(ctx context.Context, d time.Duration) error
	// OnItemCompleted is an optional hook called after each item finishes and checkpoints.
	OnItemCompleted func(res BatchItemResult)
}

// BatchRunner executes batch matrices with single shared L0 prefix warmup, bounded concurrency,
// isolated workspaces, adaptive 429 backoff, atomic checkpoints, and deterministic exit codes.
type BatchRunner struct {
	cfg      BatchRunnerConfig
	redactor *redactor.Redactor
}

// NewBatchRunner creates a BatchRunner with safe defaults.
func NewBatchRunner(cfg BatchRunnerConfig) *BatchRunner {
	if strings.TrimSpace(cfg.SuiteName) == "" {
		cfg.SuiteName = "gag-batch"
	}
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 4
	}
	if cfg.MaxRateLimitRetries <= 0 {
		cfg.MaxRateLimitRetries = 4
	}
	if cfg.BaseRateLimitWait <= 0 {
		cfg.BaseRateLimitWait = 50 * time.Millisecond
	}
	if cfg.MaxRateLimitWait <= 0 {
		cfg.MaxRateLimitWait = 5 * time.Second
	}
	if cfg.Workspaces == nil {
		cfg.Workspaces = TempDirWorkspaceFactory{}
	}
	if cfg.Clock == nil {
		cfg.Clock = func() time.Time { return time.Now().UTC() }
	}
	if cfg.Sleep == nil {
		cfg.Sleep = sleepWithContext
	}
	red := cfg.Redactor
	if red == nil {
		red = redactor.New()
	}
	return &BatchRunner{
		cfg:      cfg,
		redactor: red,
	}
}

// Run executes items according to cfg and returns the authoritative BatchReport and deterministic exit code.
func (r *BatchRunner) Run(ctx context.Context, items []BatchItem) (BatchReport, int, error) {
	started := r.cfg.Clock().UTC()
	report := BatchReport{
		SuiteName: r.cfg.SuiteName,
		Total:     len(items),
		StartedAt: started,
	}

	if len(items) == 0 || r.cfg.Executor == nil {
		report.ExitCode = ExitCodeUsage
		report.CompletedAt = r.cfg.Clock().UTC()
		return report, ExitCodeUsage, fmt.Errorf("%w: non-empty items and executor are required", ErrInvalidMatrix)
	}

	if ctx == nil {
		ctx = context.Background()
	}

	// Enforce optional scheduled cron mutex lease before doing any work.
	if r.cfg.Locker != nil {
		leaseKey := strings.TrimSpace(r.cfg.LeaseKey)
		if leaseKey == "" {
			leaseKey = r.cfg.SuiteName
		}
		leaseOwner := strings.TrimSpace(r.cfg.LeaseOwner)
		if leaseOwner == "" {
			leaseOwner = fmt.Sprintf("batch-%d", os.Getpid())
		}
		leaseTTL := r.cfg.LeaseTTL
		if leaseTTL <= 0 {
			leaseTTL = 5 * time.Minute
		}
		handle, err := r.cfg.Locker.TryAcquire(ctx, leaseKey, leaseOwner, leaseTTL)
		if err != nil {
			report.ExitCode = ExitCodeFatal
			report.CompletedAt = r.cfg.Clock().UTC()
			return report, ExitCodeFatal, err
		}
		defer func() {
			_ = r.cfg.Locker.Release(context.Background(), handle)
		}()
	}

	// Attach optional wall-clock timeout from NonInteractiveGuard.
	var runCancel context.CancelFunc
	if r.cfg.Guard != nil {
		ctx, runCancel = r.cfg.Guard.WrapContext(ctx)
	} else {
		ctx, runCancel = context.WithCancel(ctx)
	}
	defer runCancel()

	// Load existing checkpoint if --resume-batch is enabled.
	cpState := CheckpointState{
		Version: 1,
		Items:   make(map[string]BatchItemResult),
	}
	if r.cfg.Resume && r.cfg.CheckpointPath != "" {
		loaded, err := loadCheckpoint(r.cfg.CheckpointPath)
		if err != nil {
			report.ExitCode = ExitCodeFatal
			report.CompletedAt = r.cfg.Clock().UTC()
			return report, ExitCodeFatal, err
		}
		cpState = loaded
	}

	// Partition already-completed items (0 duplicate LLM calls!) vs pending items.
	results := make([]BatchItemResult, len(items))
	type workTask struct {
		index int
		item  BatchItem
	}
	var pending []workTask
	for i, item := range items {
		digest := item.InputDigest()
		if r.cfg.Resume {
			if prev, ok := cpState.Items[item.ID]; ok && prev.Status == ItemStatusPassed && (prev.InputDigest == "" || prev.InputDigest == digest) {
				prev.Resumed = true
				results[i] = prev
				continue
			}
		}
		pending = append(pending, workTask{index: i, item: item})
	}

	// Shared L0 prefix warmup ONCE strictly before concurrent fan-out when pending work exists.
	if len(pending) > 0 {
		wStart := r.cfg.Clock().UTC()
		wErr := r.cfg.Executor.Warmup(ctx, r.cfg.SharedPrefix)
		wEnd := r.cfg.Clock().UTC()
		report.WarmupExecuted = true
		report.WarmupStartedAt = &wStart
		report.WarmupCompletedAt = &wEnd
		if r.cfg.Metrics != nil {
			statusLabel := "ok"
			if wErr != nil {
				statusLabel = "error"
			}
			if r.cfg.Metrics.WarmupRequestsTotal != nil {
				r.cfg.Metrics.WarmupRequestsTotal.Inc(statusLabel)
			}
			if r.cfg.Metrics.PrefixWarmupDurationSeconds != nil {
				r.cfg.Metrics.PrefixWarmupDurationSeconds.Observe(wEnd.Sub(wStart).Seconds(), statusLabel)
			}
		}
		if wErr != nil {
			report.WarmupError, _ = r.redactor.RedactString(wErr.Error())
		}
	}

	// Fan out pending items with bounded concurrency, isolated workspaces, adaptive 429 gate, and checkpoints.
	var cpMu sync.Mutex
	var gateMu sync.Mutex
	var gateUntil time.Time
	var failFastTriggered atomic.Bool

	taskCh := make(chan workTask, len(pending))
	for _, t := range pending {
		taskCh <- t
	}
	close(taskCh)

	workers := r.cfg.Concurrency
	if workers > len(pending) {
		workers = len(pending)
	}

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for task := range taskCh {
				if ctx.Err() != nil || (r.cfg.FailFast && failFastTriggered.Load()) {
					now := r.cfg.Clock().UTC()
					res := BatchItemResult{
						ID:          task.item.ID,
						InputDigest: task.item.InputDigest(),
						Status:      ItemStatusCancelled,
						Error:       "cancelled before start",
						Workdir:     task.item.Workdir,
						StartedAt:   now,
						CompletedAt: now,
					}
					results[task.index] = res
					continue
				}

				res := r.runSingleItem(ctx, task.item, &gateMu, &gateUntil)
				results[task.index] = res

				// Persist atomic redacted checkpoint after every finished item.
				if r.cfg.CheckpointPath != "" && (res.Status == ItemStatusPassed || res.Status == ItemStatusFailed) {
					cpMu.Lock()
					cpState.UpdatedAt = r.cfg.Clock().UTC()
					cpState.Items[res.ID] = res
					_ = saveCheckpointAtomic(r.cfg.CheckpointPath, cpState, r.redactor)
					cpMu.Unlock()
				}

				if r.cfg.OnItemCompleted != nil {
					r.cfg.OnItemCompleted(res)
				}

				// Check budget hard cap if guard is wired.
				if r.cfg.Guard != nil {
					if _, budgetErr := r.cfg.Guard.RecordSpend(res.CostUSD, res.Tokens); budgetErr != nil {
						failFastTriggered.Store(true)
						runCancel()
					}
				}

				if res.Status == ItemStatusFailed && r.cfg.FailFast {
					failFastTriggered.Store(true)
					runCancel()
				}
			}
		}()
	}
	wg.Wait()

	// Tally final results and compute deterministic exit code.
	for i := range results {
		res := &results[i]
		if res.ID == "" {
			// Item was never picked up due to early cancellation.
			now := r.cfg.Clock().UTC()
			res.ID = items[i].ID
			res.InputDigest = items[i].InputDigest()
			res.Status = ItemStatusCancelled
			res.Error = "cancelled"
			res.StartedAt = now
			res.CompletedAt = now
		}
		report.TotalCostUSD += res.CostUSD
		report.TotalTokens += res.Tokens
		if res.Resumed {
			report.Resumed++
		}
		switch res.Status {
		case ItemStatusPassed:
			report.Passed++
		case ItemStatusFailed:
			report.Failed++
		default:
			report.Skipped++
		}
	}

	report.Results = results
	report.CompletedAt = r.cfg.Clock().UTC()
	report.DurationMS = report.CompletedAt.Sub(report.StartedAt).Milliseconds()

	exitCode := computeBatchExitCode(report, ctx.Err())
	report.ExitCode = exitCode
	return report, exitCode, nil
}

func computeBatchExitCode(report BatchReport, ctxErr error) int {
	if report.Passed == report.Total && report.Total > 0 {
		return ExitCodeOK
	}
	if report.Passed > 0 && (report.Failed > 0 || report.Skipped > 0) {
		return ExitCodeBatchPartialFailure
	}
	if errors.Is(ctxErr, context.DeadlineExceeded) {
		return ExitCodeTimeout
	}
	return ExitCodeError
}

func (r *BatchRunner) runSingleItem(ctx context.Context, item BatchItem, gateMu *sync.Mutex, gateUntil *time.Time) BatchItemResult {
	start := r.cfg.Clock().UTC()
	res := BatchItemResult{
		ID:          item.ID,
		InputDigest: item.InputDigest(),
		Workdir:     item.Workdir,
		StartedAt:   start,
	}

	itemCtx := ctx
	var itemCancel context.CancelFunc
	if item.Timeout > 0 {
		itemCtx, itemCancel = context.WithTimeout(ctx, item.Timeout)
		defer itemCancel()
	}

	wsDir, cleanup, wsErr := r.cfg.Workspaces.Create(itemCtx, item)
	if wsErr != nil {
		res.Status = ItemStatusFailed
		res.Error, _ = r.redactor.RedactString(wsErr.Error())
		res.CompletedAt = r.cfg.Clock().UTC()
		res.DurationMS = res.CompletedAt.Sub(start).Milliseconds()
		return res
	}
	res.WorkspaceDir = wsDir
	defer func() {
		if cleanup != nil {
			_ = cleanup()
		}
	}()

	var out ItemOutput
	var execErr error
	for attempt := 0; ; attempt++ {
		// Respect shared adaptive 429 cooldown gate across concurrent workers.
		gateMu.Lock()
		wait := gateUntil.Sub(r.cfg.Clock().UTC())
		gateMu.Unlock()
		if wait > 0 {
			if sleepErr := r.cfg.Sleep(itemCtx, wait); sleepErr != nil {
				execErr = sleepErr
				break
			}
		}

		out, execErr = r.cfg.Executor.ExecuteItem(itemCtx, item, wsDir)
		if execErr == nil {
			break
		}

		is429, retryAfter := extractRateLimit(execErr)
		if !is429 || attempt >= r.cfg.MaxRateLimitRetries || itemCtx.Err() != nil {
			break
		}

		res.RateLimitTries++
		backoff := r.computeRateLimitWait(attempt, retryAfter)
		gateMu.Lock()
		target := r.cfg.Clock().UTC().Add(backoff)
		if target.After(*gateUntil) {
			*gateUntil = target
		}
		gateMu.Unlock()

		if sleepErr := r.cfg.Sleep(itemCtx, backoff); sleepErr != nil {
			execErr = sleepErr
			break
		}
	}

	res.CostUSD = out.CostUSD
	res.Tokens = out.Tokens

	if execErr != nil {
		if errors.Is(execErr, context.Canceled) && ctx.Err() != nil {
			res.Status = ItemStatusCancelled
		} else {
			res.Status = ItemStatusFailed
		}
		res.Error, _ = r.redactor.RedactString(execErr.Error())
		res.CompletedAt = r.cfg.Clock().UTC()
		res.DurationMS = res.CompletedAt.Sub(start).Milliseconds()
		return res
	}

	if schemaErr := ValidateOutputSchema(out.Output, item.OutputSchema); schemaErr != nil {
		res.Status = ItemStatusFailed
		res.Error, _ = r.redactor.RedactString(schemaErr.Error())
		res.Output, _ = r.redactor.RedactString(out.Output)
		res.CompletedAt = r.cfg.Clock().UTC()
		res.DurationMS = res.CompletedAt.Sub(start).Milliseconds()
		return res
	}

	res.Status = ItemStatusPassed
	res.Output, _ = r.redactor.RedactString(out.Output)
	res.CompletedAt = r.cfg.Clock().UTC()
	res.DurationMS = res.CompletedAt.Sub(start).Milliseconds()
	return res
}

func extractRateLimit(err error) (bool, time.Duration) {
	var uerr *llm.UpstreamError
	if errors.As(err, &uerr) && uerr.StatusCode == http.StatusTooManyRequests {
		return true, uerr.RetryAfter
	}
	type statusCoder interface {
		HTTPStatusCode() int
	}
	var sc statusCoder
	if errors.As(err, &sc) && sc.HTTPStatusCode() == http.StatusTooManyRequests {
		return true, llm.ExtractRetryAfter(err)
	}
	return false, 0
}

func (r *BatchRunner) computeRateLimitWait(attempt int, retryAfter time.Duration) time.Duration {
	delay := r.cfg.BaseRateLimitWait << attempt
	if retryAfter > delay {
		delay = retryAfter
	}
	if delay > r.cfg.MaxRateLimitWait {
		delay = r.cfg.MaxRateLimitWait
	}
	// Add bounded 0..25% jitter to prevent synchronized thundering herd.
	jitter := time.Duration(float64(delay) * 0.25 * rand.Float64())
	delay += jitter
	if delay > r.cfg.MaxRateLimitWait {
		delay = r.cfg.MaxRateLimitWait
	}
	return delay
}

func loadCheckpoint(path string) (CheckpointState, error) {
	state := CheckpointState{
		Version: 1,
		Items:   make(map[string]BatchItemResult),
	}
	raw, err := readFileNoSymlink(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return state, nil
		}
		return state, fmt.Errorf("channel: load checkpoint %q: %w", path, err)
	}
	if len(raw) == 0 {
		return state, nil
	}
	if err := json.Unmarshal(raw, &state); err != nil {
		return state, fmt.Errorf("channel: decode checkpoint %q: %w", path, err)
	}
	if state.Items == nil {
		state.Items = make(map[string]BatchItemResult)
	}
	return state, nil
}

func saveCheckpointAtomic(path string, state CheckpointState, red *redactor.Redactor) error {
	raw, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	if red != nil {
		raw, _ = red.RedactBytes(raw)
	}
	return writeFileAtomic0600(path, raw)
}

// --- Multi-Format Report Exporters (JSON, Markdown, JUnit XSD XML, SARIF v2.1.0) ---

// RenderJSON renders the authoritative BatchReport as redacted pretty JSON.
func RenderJSON(report BatchReport, red *redactor.Redactor) ([]byte, error) {
	raw, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return nil, err
	}
	if red != nil {
		raw, _ = red.RedactBytes(raw)
	}
	return append(raw, '\n'), nil
}

// RenderMarkdown renders a concise, redacted Markdown summary table of report.
func RenderMarkdown(report BatchReport, red *redactor.Redactor) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "# Batch Report: %s\n\n", report.SuiteName)
	fmt.Fprintf(&b, "- Exit Code: `%d`\n", report.ExitCode)
	fmt.Fprintf(&b, "- Summary: %d total | %d passed | %d failed | %d skipped | %d resumed\n",
		report.Total, report.Passed, report.Failed, report.Skipped, report.Resumed)
	fmt.Fprintf(&b, "- Duration: %dms | Cost: $%.4f | Tokens: %d\n\n",
		report.DurationMS, report.TotalCostUSD, report.TotalTokens)
	b.WriteString("| ID | Status | Duration (ms) | Retries | Resumed | Detail |\n")
	b.WriteString("| --- | --- | ---: | ---: | :---: | --- |\n")
	for _, item := range report.Results {
		detail := item.Error
		if detail == "" {
			detail = item.Output
		}
		detail = strings.ReplaceAll(strings.ReplaceAll(detail, "\n", " "), "|", "\\|")
		if len(detail) > 120 {
			detail = detail[:120] + "..."
		}
		fmt.Fprintf(&b, "| %s | %s | %d | %d | %t | %s |\n",
			item.ID, item.Status, item.DurationMS, item.RateLimitTries, item.Resumed, detail)
	}
	out := b.String()
	if red != nil {
		out, _ = red.RedactString(out)
	}
	return []byte(out)
}

// JUnit XML schema structs strictly conforming to standard JUnit XSD (<testsuites>/<testsuite>/<testcase>).
type junitTestSuites struct {
	XMLName  xml.Name         `xml:"testsuites"`
	Name     string           `xml:"name,attr"`
	Tests    int              `xml:"tests,attr"`
	Failures int              `xml:"failures,attr"`
	Errors   int              `xml:"errors,attr"`
	Skipped  int              `xml:"skipped,attr"`
	Time     string           `xml:"time,attr"`
	Suites   []junitTestSuite `xml:"testsuite"`
}

type junitTestSuite struct {
	Name      string          `xml:"name,attr"`
	Tests     int             `xml:"tests,attr"`
	Failures  int             `xml:"failures,attr"`
	Errors    int             `xml:"errors,attr"`
	Skipped   int             `xml:"skipped,attr"`
	Time      string          `xml:"time,attr"`
	Timestamp string          `xml:"timestamp,attr"`
	Cases     []junitTestCase `xml:"testcase"`
}

type junitTestCase struct {
	ClassName string        `xml:"classname,attr"`
	Name      string        `xml:"name,attr"`
	Time      string        `xml:"time,attr"`
	Failure   *junitFailure `xml:"failure,omitempty"`
	Skipped   *junitSkipped `xml:"skipped,omitempty"`
	SystemOut string        `xml:"system-out,omitempty"`
}

type junitFailure struct {
	Message string `xml:"message,attr"`
	Type    string `xml:"type,attr"`
	Body    string `xml:",chardata"`
}

type junitSkipped struct {
	Message string `xml:"message,attr,omitempty"`
}

// RenderJUnitXML renders report as strictly XSD-compatible JUnit XML.
func RenderJUnitXML(report BatchReport, red *redactor.Redactor) ([]byte, error) {
	suiteName := report.SuiteName
	if suiteName == "" {
		suiteName = "gag-batch"
	}
	cases := make([]junitTestCase, 0, len(report.Results))
	for _, item := range report.Results {
		tc := junitTestCase{
			ClassName: suiteName,
			Name:      item.ID,
			Time:      fmt.Sprintf("%.3f", float64(item.DurationMS)/1000.0),
			SystemOut: item.Output,
		}
		switch item.Status {
		case ItemStatusFailed:
			tc.Failure = &junitFailure{
				Message: item.Error,
				Type:    "BatchItemFailure",
				Body:    item.Error,
			}
		case ItemStatusSkipped, ItemStatusCancelled:
			tc.Skipped = &junitSkipped{Message: item.Error}
		}
		cases = append(cases, tc)
	}

	totalSec := fmt.Sprintf("%.3f", float64(report.DurationMS)/1000.0)
	doc := junitTestSuites{
		Name:     suiteName,
		Tests:    report.Total,
		Failures: report.Failed,
		Errors:   0,
		Skipped:  report.Skipped,
		Time:     totalSec,
		Suites: []junitTestSuite{
			{
				Name:      suiteName,
				Tests:     report.Total,
				Failures:  report.Failed,
				Errors:    0,
				Skipped:   report.Skipped,
				Time:      totalSec,
				Timestamp: report.StartedAt.UTC().Format(time.RFC3339),
				Cases:     cases,
			},
		},
	}

	var buf bytes.Buffer
	buf.WriteString(xml.Header)
	enc := xml.NewEncoder(&buf)
	enc.Indent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return nil, fmt.Errorf("channel: encode junit xml: %w", err)
	}
	buf.WriteByte('\n')
	raw := buf.Bytes()
	if red != nil {
		raw, _ = red.RedactBytes(raw)
	}
	return raw, nil
}

// SARIF v2.1.0 schema structs.
type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri,omitempty"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string       `json:"id"`
	Name             string       `json:"name,omitempty"`
	ShortDescription sarifMessage `json:"shortDescription"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifMessage    `json:"message"`
	Locations []sarifLocation `json:"locations,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

// RenderSARIF renders report as valid SARIF v2.1.0 JSON.
func RenderSARIF(report BatchReport, red *redactor.Redactor) ([]byte, error) {
	results := make([]sarifResult, 0, report.Failed+report.Skipped)
	for _, item := range report.Results {
		if item.Status == ItemStatusPassed {
			continue
		}
		ruleID := "GAG-BATCH-FAIL"
		level := "error"
		msg := item.Error
		if item.Status == ItemStatusSkipped || item.Status == ItemStatusCancelled {
			ruleID = "GAG-BATCH-SKIP"
			level = "note"
			if msg == "" {
				msg = "item skipped or cancelled"
			}
		} else if msg == "" {
			msg = "batch item failed"
		}
		uri := item.Workdir
		if uri == "" {
			uri = item.ID
		}
		results = append(results, sarifResult{
			RuleID:  ruleID,
			Level:   level,
			Message: sarifMessage{Text: fmt.Sprintf("[%s] %s", item.ID, msg)},
			Locations: []sarifLocation{
				{
					PhysicalLocation: sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{URI: uri},
					},
				},
			},
		})
	}

	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:    "gag-batch",
						Version: "1.0.0",
						Rules: []sarifRule{
							{
								ID:               "GAG-BATCH-FAIL",
								Name:             "BatchItemFailure",
								ShortDescription: sarifMessage{Text: "Batch matrix execution item failed."},
							},
							{
								ID:               "GAG-BATCH-SKIP",
								Name:             "BatchItemSkipped",
								ShortDescription: sarifMessage{Text: "Batch matrix execution item was skipped or cancelled."},
							},
						},
					},
				},
				Results: results,
			},
		},
	}

	raw, err := json.MarshalIndent(log, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("channel: encode sarif: %w", err)
	}
	if red != nil {
		raw, _ = red.RedactBytes(raw)
	}
	return append(raw, '\n'), nil
}

// ExportReports writes all requested report formats derived from report atomically into outDir.
func ExportReports(report BatchReport, formats []ReportFormat, outDir string, red *redactor.Redactor) (map[ReportFormat]string, error) {
	if len(formats) == 0 {
		return nil, nil
	}
	if strings.TrimSpace(outDir) == "" {
		return nil, errors.New("channel: outDir is required to export reports")
	}
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return nil, fmt.Errorf("channel: mkdir report dir: %w", err)
	}
	if red == nil {
		red = redactor.New()
	}

	// Ensure deterministic file naming and safe parallel writing across formats.
	paths := make(map[ReportFormat]string, len(formats))
	var mu sync.Mutex
	var wg sync.WaitGroup
	var firstErr error

	sortedFormats := append([]ReportFormat(nil), formats...)
	sort.Slice(sortedFormats, func(i, j int) bool { return sortedFormats[i] < sortedFormats[j] })

	for _, format := range sortedFormats {
		wg.Add(1)
		go func(f ReportFormat) {
			defer wg.Done()
			var data []byte
			var filename string
			var err error
			switch f {
			case ReportFormatJSON:
				filename = "report.json"
				data, err = RenderJSON(report, red)
			case ReportFormatMarkdown:
				filename = "report.md"
				data = RenderMarkdown(report, red)
			case ReportFormatJUnit:
				filename = "junit.xml"
				data, err = RenderJUnitXML(report, red)
			case ReportFormatSARIF:
				filename = "report.sarif.json"
				data, err = RenderSARIF(report, red)
			default:
				err = fmt.Errorf("%w: unsupported report format %q", ErrInvalidMatrix, f)
			}
			if err == nil {
				target := filepath.Join(outDir, filename)
				if writeErr := writeFileAtomic0600(target, data); writeErr != nil {
					err = writeErr
				} else {
					mu.Lock()
					paths[f] = target
					mu.Unlock()
				}
			}
			if err != nil {
				mu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				mu.Unlock()
			}
		}(format)
	}
	wg.Wait()
	if firstErr != nil {
		return paths, firstErr
	}
	return paths, nil
}

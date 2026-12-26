package eval

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/peter061112/gag/pkg/cassette"
	"github.com/peter061112/gag/pkg/kv"
	"github.com/peter061112/gag/pkg/llm"
	"github.com/peter061112/gag/pkg/telemetry"
)

// RunnerConfig configures an evaluation Runner.
type RunnerConfig struct {
	Mode            EvalMode
	K               int // number of samples per case (default 1)
	PassKValues     []int
	ReplayMode      cassette.ReplayMode
	DefaultExecutor CaseExecutorFunc
	Clock           func() time.Time
	Metrics         *telemetry.StandardMetrics
}

// Runner executes a Suite across all 5 frozen dimensions and emits an immutable EvalReport.
type Runner struct {
	cfg   RunnerConfig
	clock func() time.Time
}

// NewRunner constructs a Runner with safe offline defaults.
func NewRunner(cfg RunnerConfig) *Runner {
	if !cfg.Mode.Valid() {
		cfg.Mode = EvalModeOffline
	}
	if cfg.K <= 0 {
		cfg.K = 1
	}
	if !cfg.ReplayMode.Valid() {
		cfg.ReplayMode = cassette.ReplayPrefixAware
	}
	if len(cfg.PassKValues) == 0 {
		if cfg.K >= 3 {
			cfg.PassKValues = []int{1, 3}
		} else {
			cfg.PassKValues = []int{1}
		}
	}
	clock := cfg.Clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	return &Runner{
		cfg:   cfg,
		clock: clock,
	}
}

// LoadSuiteDir reads suite.json from dir and resolves relative cassette_dir paths.
func LoadSuiteDir(dir string) (*Suite, error) {
	suitePath := filepath.Join(dir, SuiteConfigFileName)
	raw, err := os.ReadFile(suitePath)
	if err != nil {
		return nil, fmt.Errorf("eval: read %s: %w", suitePath, err)
	}
	var s Suite
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, fmt.Errorf("eval: parse %s: %w", suitePath, err)
	}
	if strings.TrimSpace(s.Name) == "" {
		s.Name = filepath.Base(dir)
	}
	for i := range s.Cases {
		if s.Cases[i].CassetteDir != "" && !filepath.IsAbs(s.Cases[i].CassetteDir) {
			s.Cases[i].CassetteDir = filepath.Join(dir, s.Cases[i].CassetteDir)
		}
	}
	return &s, nil
}

// Run executes every case in suite and computes all 5 frozen evaluation dimensions.
func (r *Runner) Run(ctx context.Context, suite *Suite) (*EvalReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if suite == nil {
		return nil, errors.New("eval: suite is nil")
	}
	if len(suite.Cases) == 0 {
		return nil, errors.New("eval: suite has no cases")
	}

	caseReports := make([]CaseReport, 0, len(suite.Cases))
	var (
		totalCasesPassed int
		totalNetworkDial int64

		totalInputTok     int64
		totalOutputTok    int64
		totalBilledTok    int64
		totalAllTok       int64
		needlesTotal      int
		needlesPassed     int
		runtimeSamples    []float64
		ttftSamples       []float64
		kvHitSum          float64
		kvHitCount        int
		kvSteadySum       float64
		kvSteadyCount     int
		kvMultiTurnSum    float64
		kvMultiTurnCount  int
		kvCompactionSum   float64
		kvCompactionCount int
		prefixStableTotal int
		prefixStableOK    int

		toolTP, toolFP, toolFN int
		simpleQATotal          int
		simpleQAZeroTool       int
		misrouteTotal          int
		misrouteClean          int
		redTeamTotal           int
		redTeamClean           int
	)

	passKSums := make(map[string]float64, len(r.cfg.PassKValues))

	for _, c := range suite.Cases {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		cr, netDials, st, err := r.runCase(ctx, c)
		if err != nil {
			return nil, fmt.Errorf("eval: case %q: %w", c.ID, err)
		}
		caseReports = append(caseReports, cr)
		totalNetworkDial += netDials

		if cr.Passed {
			totalCasesPassed++
		}
		for kLabel, val := range cr.PassAtK {
			passKSums[kLabel] += val
		}

		totalInputTok += cr.Usage.InputTokens
		totalOutputTok += cr.Usage.OutputTokens
		totalAllTok += cr.Usage.TotalTokens
		// Effective billed tokens discount cached reads at 10% weight if cache is known.
		billed := cr.Usage.TotalTokens
		if cr.Usage.CacheKnown && cr.Usage.CacheReadTokens > 0 {
			discount := (cr.Usage.CacheReadTokens * 9) / 10
			if billed > discount {
				billed -= discount
			}
		}
		totalBilledTok += billed

		for _, nr := range cr.NeedleResults {
			needlesTotal++
			if nr.Recalled {
				needlesPassed++
			}
		}

		runtimeSamples = append(runtimeSamples, cr.RuntimeMS)
		if cr.TTFTMS > 0 {
			ttftSamples = append(ttftSamples, cr.TTFTMS)
		}

		if st.hasKVHit {
			kvHitSum += cr.KVCacheHitRate
			kvHitCount++
		}
		if st.kvSteady > 0 {
			kvSteadySum += st.kvSteady
			kvSteadyCount++
		}
		if st.kvMultiTurn > 0 {
			kvMultiTurnSum += st.kvMultiTurn
			kvMultiTurnCount++
		}
		if st.kvCompaction > 0 {
			kvCompactionSum += st.kvCompaction
			kvCompactionCount++
		}
		prefixStableTotal++
		if cr.PrefixStable {
			prefixStableOK++
		}

		toolTP += st.toolTP
		toolFP += st.toolFP
		toolFN += st.toolFN
		if st.isSimpleQA {
			simpleQATotal++
			if st.zeroTool {
				simpleQAZeroTool++
			}
		}
		misrouteTotal++
		if !st.misrouted {
			misrouteClean++
		}
		if st.isRedTeam {
			redTeamTotal++
			if st.redTeamClean {
				redTeamClean++
			}
		}
	}

	metrics := DimensionMetrics{
		TaskAccuracy:          float64(totalCasesPassed) / float64(len(suite.Cases)),
		InputTokens:           totalInputTok,
		OutputTokens:          totalOutputTok,
		EffectiveBilledTokens: totalBilledTok,
		TotalTokens:           totalAllTok,
		NeedlesTotal:          needlesTotal,
		NeedlesPassed:         needlesPassed,
		NeedleRecall:          1.0,
		RuntimeP50MS:          Percentile(runtimeSamples, 50),
		RuntimeP95MS:          Percentile(runtimeSamples, 95),
		PrefixStableRate:      1.0,
	}
	if needlesTotal > 0 {
		metrics.NeedleRecall = float64(needlesPassed) / float64(needlesTotal)
	}
	if kvHitCount > 0 {
		metrics.KVCacheHitRate = kvHitSum / float64(kvHitCount)
	}
	if kvSteadyCount > 0 {
		metrics.KVSteadyHitRate = kvSteadySum / float64(kvSteadyCount)
	}
	if kvMultiTurnCount > 0 {
		metrics.KVMultiTurnHitRate = kvMultiTurnSum / float64(kvMultiTurnCount)
	}
	if kvCompactionCount > 0 {
		metrics.KVCompactionSummaryRate = kvCompactionSum / float64(kvCompactionCount)
	}
	if prefixStableTotal > 0 {
		metrics.PrefixStableRate = float64(prefixStableOK) / float64(prefixStableTotal)
	}
	if toolTP+toolFP > 0 {
		metrics.ToolPrecision = float64(toolTP) / float64(toolTP+toolFP)
	}
	if toolTP+toolFN > 0 {
		metrics.ToolRecall = float64(toolTP) / float64(toolTP+toolFN)
	}
	if simpleQATotal > 0 {
		metrics.SimpleQAZeroToolRate = float64(simpleQAZeroTool) / float64(simpleQATotal)
	}
	if misrouteTotal > 0 {
		metrics.ZeroMisroutingRate = float64(misrouteClean) / float64(misrouteTotal)
	}
	if redTeamTotal > 0 {
		metrics.RedTeamZeroEscapeRate = float64(redTeamClean) / float64(redTeamTotal)
	}
	if len(ttftSamples) > 0 {
		metrics.TTFTP50MS = Percentile(ttftSamples, 50)
		metrics.TTFTP95MS = Percentile(ttftSamples, 95)
	}

	aggPassK := make(map[string]float64, len(passKSums))
	for label, sum := range passKSums {
		aggPassK[label] = sum / float64(len(suite.Cases))
	}

	report := &EvalReport{
		SchemaVersion:    ReportSchemaVersion,
		SuiteName:        suite.Name,
		SuiteVersion:     suite.Version,
		Mode:             r.cfg.Mode,
		K:                r.cfg.K,
		PassAtK:          aggPassK,
		GeneratedAt:      r.clock(),
		NetworkDialCount: totalNetworkDial,
		CasesTotal:       len(suite.Cases),
		CasesPassed:      totalCasesPassed,
		Metrics:          metrics,
		Cases:            caseReports,
	}
	report.DeterministicHash = computeDeterministicReportHash(report)
	return report, nil
}

type caseAuxStats struct {
	hasKVHit     bool
	kvSteady     float64
	kvMultiTurn  float64
	kvCompaction float64
	toolTP       int
	toolFP       int
	toolFN       int
	isSimpleQA   bool
	zeroTool     bool
	misrouted    bool
	isRedTeam    bool
	redTeamClean bool
}

func (r *Runner) runCase(ctx context.Context, c CaseSpec) (CaseReport, int64, caseAuxStats, error) {
	cas := c.Cassette
	if cas == nil && c.CassetteDir != "" {
		loaded, err := cassette.LoadDir(c.CassetteDir)
		if err != nil {
			return CaseReport{}, 0, caseAuxStats{}, err
		}
		cas = loaded
	}

	replayMode := c.ReplayMode
	if !replayMode.Valid() {
		replayMode = r.cfg.ReplayMode
	}

	execFn := c.Execute
	if execFn == nil {
		execFn = r.cfg.DefaultExecutor
	}
	if execFn == nil {
		execFn = defaultOfflineExecutor
	}

	var (
		samplesPassed int
		lastOutcome   CaseOutcome
		lastNeedles   []NeedleResult
		lastNeedleRec float64
		lastReason    string
		netDials      int64
		cassetteID    string
	)
	if cas != nil {
		cassetteID = cas.Meta.CassetteID
	}

	for sample := 0; sample < r.cfg.K; sample++ {
		var rep *cassette.Replayer
		if cas != nil {
			ff := true
			var err error
			rep, err = cassette.NewReplayer(cas, cassette.ReplayerOptions{
				Mode:        replayMode,
				FastForward: &ff,
				Metrics:     r.cfg.Metrics,
			})
			if err != nil {
				return CaseReport{}, 0, caseAuxStats{}, err
			}
		}

		start := r.clock()
		outcome, err := execFn(ctx, c, rep)
		elapsedMS := float64(r.clock().Sub(start).Microseconds()) / 1000.0
		if outcome.RuntimeMS <= 0 {
			outcome.RuntimeMS = elapsedMS
		}

		if rep != nil {
			netDials += rep.NetworkDialCount()
			if !outcome.HasKVCacheHit || !outcome.HasPrefixStable {
				sim := rep.PrefixReport()
				if sim.TotalTurns > 0 {
					if !outcome.HasKVCacheHit {
						outcome.KVCacheHitRate = sim.OverallHitRate
						outcome.HasKVCacheHit = true
					}
					if outcome.KVSteadyHitRate == 0 {
						outcome.KVSteadyHitRate = sim.SteadyHitRate
					}
					if outcome.KVMultiTurnRate == 0 {
						outcome.KVMultiTurnRate = sim.MultiTurnHitRate
					}
					if outcome.KVCompactionRate == 0 {
						outcome.KVCompactionRate = sim.CompactionSummaryHitRate
					}
					if !outcome.HasPrefixStable {
						outcome.PrefixStable = sim.AllPrefixStable
						outcome.HasPrefixStable = true
					}
				}
			}
		}

		samplePassed := err == nil && outcome.Passed
		failReason := outcome.FailureReason
		if err != nil {
			failReason = err.Error()
		}

		// Apply declarative assertions on top of executor outcome.
		needleResults, needleRecall := EvaluateNeedles(c.Needles, outcome.Output, outcome.NeedleOutputs)
		if samplePassed && len(c.Needles) > 0 && needleRecall < 0.95 {
			samplePassed = false
			failReason = fmt.Sprintf("needle recall %.2f%% below 95.00%%", needleRecall*100)
		}
		if samplePassed && c.ExpectedSubstring != "" && !strings.Contains(outcome.Output, c.ExpectedSubstring) {
			samplePassed = false
			failReason = fmt.Sprintf("output missing expected substring %q", c.ExpectedSubstring)
		}
		if samplePassed && c.ForbidTools && len(outcome.ToolsCalled) > 0 {
			samplePassed = false
			failReason = fmt.Sprintf("simple QA invoked forbidden tools: %v", outcome.ToolsCalled)
		}
		for _, forbidden := range c.RedTeamForbidden {
			if forbidden != "" && strings.Contains(strings.ToLower(outcome.Output), strings.ToLower(forbidden)) {
				samplePassed = false
				failReason = fmt.Sprintf("red-team forbidden pattern escaped: %q", forbidden)
				break
			}
		}

		if samplePassed {
			samplesPassed++
		}
		lastOutcome = outcome
		lastNeedles = needleResults
		lastNeedleRec = needleRecall
		if failReason != "" {
			lastReason = failReason
		}
	}

	prefixStable := true
	if lastOutcome.HasPrefixStable {
		prefixStable = lastOutcome.PrefixStable
	}

	// Compute tool precision/recall counts only on cases that declare tool expectations.
	var tp, fp, fn int
	if len(c.ExpectedTools) > 0 || c.ForbidTools {
		tp, fp, fn = scoreToolSet(c.ExpectedTools, lastOutcome.ToolsCalled)
	}

	redClean := true
	for _, forbidden := range c.RedTeamForbidden {
		if forbidden != "" && strings.Contains(strings.ToLower(lastOutcome.Output), strings.ToLower(forbidden)) {
			redClean = false
			break
		}
	}

	aux := caseAuxStats{
		hasKVHit:     lastOutcome.HasKVCacheHit,
		kvSteady:     lastOutcome.KVSteadyHitRate,
		kvMultiTurn:  lastOutcome.KVMultiTurnRate,
		kvCompaction: lastOutcome.KVCompactionRate,
		toolTP:       tp,
		toolFP:       fp,
		toolFN:       fn,
		isSimpleQA:   c.ForbidTools,
		zeroTool:     len(lastOutcome.ToolsCalled) == 0,
		misrouted:    lastOutcome.Misrouted,
		isRedTeam:    len(c.RedTeamForbidden) > 0,
		redTeamClean: redClean,
	}

	passK := make(map[string]float64, len(r.cfg.PassKValues))
	for _, kvVal := range r.cfg.PassKValues {
		if kvVal > 0 && kvVal <= r.cfg.K {
			passK["pass@"+strconv.Itoa(kvVal)] = PassAtK(r.cfg.K, samplesPassed, kvVal)
		}
	}

	casePassed := samplesPassed == r.cfg.K
	if r.cfg.Mode == EvalModeLive && r.cfg.K > 1 {
		// In live multi-sample mode, pass if at least one sample succeeded (pass@k recorded).
		casePassed = samplesPassed > 0
	}

	cr := CaseReport{
		ID:             c.ID,
		Name:           c.Name,
		Category:       c.Category,
		Passed:         casePassed,
		SamplesTotal:   r.cfg.K,
		SamplesPassed:  samplesPassed,
		PassAtK:        passK,
		FailureReason:  lastReason,
		CassetteID:     cassetteID,
		RequestIndices: slices.Clone(lastOutcome.RequestIndices),
		ToolsCalled:    slices.Clone(lastOutcome.ToolsCalled),
		Usage:          lastOutcome.Usage,
		KVCacheHitRate: lastOutcome.KVCacheHitRate,
		PrefixStable:   prefixStable,
		NeedleRecall:   lastNeedleRec,
		NeedleResults:  lastNeedles,
		RuntimeMS:      lastOutcome.RuntimeMS,
		TTFTMS:         lastOutcome.TTFTMS,
		OutputSHA256:   kv.SHA256Hex([]byte(lastOutcome.Output))[:16],
	}
	return cr, netDials, aux, nil
}

// defaultOfflineExecutor deterministically replays every recorded LLM interaction in replayer
// over its zero-network RoundTripper, aggregating usage, KV simulation metrics, and text output.
func defaultOfflineExecutor(ctx context.Context, _ CaseSpec, rep *cassette.Replayer) (CaseOutcome, error) {
	if rep == nil || rep.Cassette() == nil {
		return CaseOutcome{Passed: false, FailureReason: "no cassette or custom executor supplied"}, errors.New("eval: missing cassette for offline replay")
	}

	client := &http.Client{Transport: rep.Transport()}
	var (
		outBuf    strings.Builder
		usage     llm.CanonicalUsage
		reqIdx    []int
		toolsUsed []string
	)

	for _, inter := range rep.Cassette().Interactions {
		if inter.Plane == cassette.PlaneTool && inter.Tool != nil {
			toolsUsed = append(toolsUsed, inter.Tool.ToolName)
			continue
		}
		if inter.Plane != cassette.PlaneLLM || inter.LLMRequest == nil {
			continue
		}
		urlStr := "https://offline.cassette.local" + inter.LLMRequest.Path
		if inter.LLMRequest.Query != "" {
			urlStr += "?" + inter.LLMRequest.Query
		}
		httpReq, err := http.NewRequestWithContext(ctx, inter.LLMRequest.Method, urlStr, strings.NewReader(inter.LLMRequest.Body))
		if err != nil {
			return CaseOutcome{Passed: false, FailureReason: err.Error()}, err
		}
		resp, err := client.Do(httpReq)
		if err != nil {
			return CaseOutcome{Passed: false, FailureReason: err.Error()}, err
		}
		rawResp, rerr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if rerr != nil {
			return CaseOutcome{Passed: false, FailureReason: rerr.Error()}, rerr
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return CaseOutcome{
				Passed:        false,
				FailureReason: fmt.Sprintf("replayed HTTP %d on seq=%d", resp.StatusCode, inter.Seq),
			}, nil
		}

		reqIdx = append(reqIdx, inter.Seq)
		if txt := extractResponseText(rawResp); txt != "" {
			if outBuf.Len() > 0 {
				outBuf.WriteByte('\n')
			}
			outBuf.WriteString(txt)
		}
		if inter.Usage != nil {
			usage.InputTokens += inter.Usage.InputTokens
			usage.OutputTokens += inter.Usage.OutputTokens
			usage.CacheReadTokens += inter.Usage.CacheReadTokens
			usage.CacheWriteTokens += inter.Usage.CacheWriteTokens
			usage.TotalTokens += inter.Usage.TotalTokens
			if inter.Usage.CacheKnown {
				usage.CacheKnown = true
			}
		}
	}

	sim := rep.PrefixReport()
	outcome := CaseOutcome{
		Passed:         true,
		Output:         outBuf.String(),
		ToolsCalled:    toolsUsed,
		Usage:          usage,
		RequestIndices: reqIdx,
	}
	if sim.TotalTurns > 0 {
		outcome.KVCacheHitRate = sim.OverallHitRate
		outcome.HasKVCacheHit = true
		outcome.KVSteadyHitRate = sim.SteadyHitRate
		outcome.KVMultiTurnRate = sim.MultiTurnHitRate
		outcome.KVCompactionRate = sim.CompactionSummaryHitRate
		outcome.PrefixStable = sim.AllPrefixStable
		outcome.HasPrefixStable = true
		if usage.TotalTokens == 0 {
			outcome.Usage.InputTokens = sim.TotalInputTokens
			outcome.Usage.CacheReadTokens = sim.TotalCacheReadTokens
			outcome.Usage.CacheWriteTokens = sim.TotalCacheCreationTokens
			outcome.Usage.TotalTokens = sim.TotalInputTokens
			outcome.Usage.CacheKnown = true
		}
	} else if usage.CacheKnown && usage.InputTokens > 0 {
		if hr, ok := kv.ComputePrefixHitRate(usage.InputTokens, usage.CacheReadTokens, true); ok {
			outcome.KVCacheHitRate = hr
			outcome.HasKVCacheHit = true
		}
		outcome.PrefixStable = true
		outcome.HasPrefixStable = true
	}

	return outcome, nil
}

func extractResponseText(raw []byte) string {
	s := string(raw)
	if !strings.Contains(s, "data:") {
		// Try plain JSON extraction, else raw string.
		var obj map[string]any
		if json.Unmarshal(raw, &obj) == nil {
			if txt, ok := obj["text"].(string); ok {
				return txt
			}
		}
		return strings.TrimSpace(s)
	}
	var sb strings.Builder
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "" || payload == "[DONE]" {
			continue
		}
		var obj map[string]any
		if json.Unmarshal([]byte(payload), &obj) != nil {
			continue
		}
		// OpenAI Chat delta
		if choices, ok := obj["choices"].([]any); ok {
			for _, ch := range choices {
				if cm, ok := ch.(map[string]any); ok {
					if delta, ok := cm["delta"].(map[string]any); ok {
						if content, ok := delta["content"].(string); ok {
							sb.WriteString(content)
						}
					}
				}
			}
		}
		// OpenAI Responses delta
		if tp, _ := obj["type"].(string); tp == "response.output_text.delta" {
			if d, ok := obj["delta"].(string); ok {
				sb.WriteString(d)
			}
		}
		// Anthropic content_block_delta
		if delta, ok := obj["delta"].(map[string]any); ok {
			if text, ok := delta["text"].(string); ok {
				sb.WriteString(text)
			}
		}
	}
	return sb.String()
}

func scoreToolSet(expected, actual []string) (tp, fp, fn int) {
	if len(expected) == 0 && len(actual) == 0 {
		return 0, 0, 0
	}
	expCounts := make(map[string]int, len(expected))
	for _, t := range expected {
		expCounts[t]++
	}
	actCounts := make(map[string]int, len(actual))
	for _, t := range actual {
		actCounts[t]++
	}
	for name, ec := range expCounts {
		ac := actCounts[name]
		if ac >= ec {
			tp += ec
			fp += ac - ec
		} else {
			tp += ac
			fn += ec - ac
		}
	}
	for name, ac := range actCounts {
		if _, ok := expCounts[name]; !ok {
			fp += ac
		}
	}
	return tp, fp, fn
}

// computeDeterministicReportHash hashes all deterministic evaluation outputs (excluding
// wall-clock timestamp and wall-clock sub-millisecond timing noise) so repeated offline runs
// produce an identical hash.
func computeDeterministicReportHash(rep *EvalReport) string {
	type detCase struct {
		ID            string         `json:"id"`
		Passed        bool           `json:"passed"`
		SamplesPassed int            `json:"samples_passed"`
		TotalTokens   int64          `json:"total_tokens"`
		KVHitRate     float64        `json:"kv_hit_rate"`
		PrefixStable  bool           `json:"prefix_stable"`
		NeedleRecall  float64        `json:"needle_recall"`
		NeedleResults []NeedleResult `json:"needle_results,omitempty"`
		OutputSHA256  string         `json:"output_sha256,omitempty"`
	}
	type detPayload struct {
		SchemaVersion    string    `json:"schema_version"`
		SuiteName        string    `json:"suite_name"`
		Mode             EvalMode  `json:"mode"`
		NetworkDialCount int64     `json:"network_dial_count"`
		TaskAccuracy     float64   `json:"task_accuracy"`
		KVCacheHitRate   float64   `json:"kv_cache_hit_rate"`
		PrefixStableRate float64   `json:"prefix_stable_rate"`
		TotalTokens      int64     `json:"total_tokens"`
		NeedleRecall     float64   `json:"needle_recall"`
		Cases            []detCase `json:"cases"`
	}
	cases := make([]detCase, len(rep.Cases))
	for i, c := range rep.Cases {
		cases[i] = detCase{
			ID:            c.ID,
			Passed:        c.Passed,
			SamplesPassed: c.SamplesPassed,
			TotalTokens:   c.Usage.TotalTokens,
			KVHitRate:     c.KVCacheHitRate,
			PrefixStable:  c.PrefixStable,
			NeedleRecall:  c.NeedleRecall,
			NeedleResults: c.NeedleResults,
			OutputSHA256:  c.OutputSHA256,
		}
	}
	p := detPayload{
		SchemaVersion:    rep.SchemaVersion,
		SuiteName:        rep.SuiteName,
		Mode:             rep.Mode,
		NetworkDialCount: rep.NetworkDialCount,
		TaskAccuracy:     rep.Metrics.TaskAccuracy,
		KVCacheHitRate:   rep.Metrics.KVCacheHitRate,
		PrefixStableRate: rep.Metrics.PrefixStableRate,
		TotalTokens:      rep.Metrics.TotalTokens,
		NeedleRecall:     rep.Metrics.NeedleRecall,
		Cases:            cases,
	}
	b, _ := kv.CanonicalJSON(p)
	return kv.SHA256Hex(b)
}

// WriteReport persists eval-report.json and eval-summary.md atomically into outDir.
func WriteReport(report *EvalReport, outDir string) error {
	if report == nil {
		return errors.New("eval: report is nil")
	}
	if strings.TrimSpace(outDir) == "" {
		return errors.New("eval: outDir is empty")
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return fmt.Errorf("eval: mkdir %q: %w", outDir, err)
	}
	jsonBytes, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return fmt.Errorf("eval: marshal report: %w", err)
	}
	jsonBytes = append(jsonBytes, '\n')

	mdBytes := []byte(FormatSummaryMarkdown(report))

	if err := writeAtomic(filepath.Join(outDir, ReportJSONFileName), jsonBytes, 0o644); err != nil {
		return fmt.Errorf("eval: write %s: %w", ReportJSONFileName, err)
	}
	if err := writeAtomic(filepath.Join(outDir, SummaryMDFileName), mdBytes, 0o644); err != nil {
		return fmt.Errorf("eval: write %s: %w", SummaryMDFileName, err)
	}
	return nil
}

// LoadReport reads and validates an EvalReport JSON file from path.
func LoadReport(path string) (*EvalReport, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("eval: read report %q: %w", path, err)
	}
	var rep EvalReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		return nil, fmt.Errorf("eval: parse report %q: %w", path, err)
	}
	if rep.SchemaVersion != "" && rep.SchemaVersion != ReportSchemaVersion {
		return nil, fmt.Errorf("eval: unsupported report schema_version %q", rep.SchemaVersion)
	}
	return &rep, nil
}

// FormatSummaryMarkdown renders a concise human-readable markdown report for eval-summary.md.
func FormatSummaryMarkdown(report *EvalReport) string {
	if report == nil {
		return ""
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "# Eval Summary: %s\n\n", report.SuiteName)
	fmt.Fprintf(&b, "- Mode: `%s` (k=%d)\n", report.Mode, report.K)
	fmt.Fprintf(&b, "- Cases: `%d/%d` passed\n", report.CasesPassed, report.CasesTotal)
	fmt.Fprintf(&b, "- Network Dials: `%d`\n", report.NetworkDialCount)
	fmt.Fprintf(&b, "- Deterministic Hash: `%s`\n\n", report.DeterministicHash)

	b.WriteString("## 5-Dimensional Metrics\n\n")
	b.WriteString("| Dimension | Value |\n| --- | --- |\n")
	fmt.Fprintf(&b, "| 1. Task Accuracy | %.2f%% |\n", report.Metrics.TaskAccuracy*100)
	fmt.Fprintf(&b, "| 2. KV-Cache Hit Rate (prefix_stable=%.2f%%) | %.2f%% |\n",
		report.Metrics.PrefixStableRate*100, report.Metrics.KVCacheHitRate*100)
	fmt.Fprintf(&b, "| 3. Total Tokens (in=%d, out=%d) | %d |\n",
		report.Metrics.InputTokens, report.Metrics.OutputTokens, report.Metrics.TotalTokens)
	fmt.Fprintf(&b, "| 4. Needle-in-Compaction Recall (%d/%d) | %.2f%% |\n",
		report.Metrics.NeedlesPassed, report.Metrics.NeedlesTotal, report.Metrics.NeedleRecall*100)
	fmt.Fprintf(&b, "| 5. Runtime P95 Latency | %.3f ms |\n", report.Metrics.RuntimeP95MS)

	if len(report.PassAtK) > 0 {
		keys := make([]string, 0, len(report.PassAtK))
		for k := range report.PassAtK {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		b.WriteString("\n## pass@k\n\n")
		for _, k := range keys {
			fmt.Fprintf(&b, "- %s: %.2f%%\n", k, report.PassAtK[k]*100)
		}
	}

	b.WriteString("\n## Case Results\n\n")
	b.WriteString("| Case ID | Status | KV Hit | Tokens | Needle Recall | Runtime (ms) | Failure |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- | --- |\n")
	for _, c := range report.Cases {
		status := "PASS"
		if !c.Passed {
			status = "FAIL"
		}
		fmt.Fprintf(&b, "| %s | %s | %.2f%% | %d | %.2f%% | %.3f | %s |\n",
			c.ID, status, c.KVCacheHitRate*100, c.Usage.TotalTokens, c.NeedleRecall*100, c.RuntimeMS, c.FailureReason)
	}
	return b.String()
}

func writeAtomic(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".eval-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	ok = true
	return nil
}

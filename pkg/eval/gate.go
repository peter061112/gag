package eval

import (
	"bytes"
	"errors"
	"fmt"
)

const floatEps = 1e-9

// DefaultGateConfig returns the 5 frozen CI regression redlines (FUN-150 §3.2):
//  1. Task Accuracy: < 100% (1.0) or drop vs baseline -> BLOCK
//  2. KV-Cache Hit Rate: drop > 2% (0.02 absolute) or prefix_stable < 100% -> BLOCK
//  3. Token Efficiency: total_tokens bloat > 10% (0.10) vs baseline -> BLOCK
//  4. Needle-in-Compaction Recall: < 95% (0.95) absolute floor -> BLOCK
//  5. Pure Runtime P95 Latency: degradation > 20% (0.20) vs baseline -> BLOCK
func DefaultGateConfig() GateConfig {
	return GateConfig{
		MinTaskAccuracy:           1.0,
		MaxTaskAccuracyDrop:       0.0,
		MaxKVCacheHitRateDrop:     0.02,
		RequireFullPrefixStable:   true,
		MaxTokenBloatRatio:        0.10,
		MinNeedleRecall:           0.95,
		MaxRuntimeP95DegradeRatio: 0.20,
	}
}

// CompareReports compares candidate (current) against baseline across all 5 frozen dimensions,
// implementing `gag eval diff --gate`. Returns ExitCode 0 when all gates pass, or ExitCode 1
// with per-dimension failure attribution if ANY redline is breached.
func CompareReports(baseline, current *EvalReport, cfg GateConfig) (*GateResult, error) {
	if baseline == nil {
		return nil, errors.New("eval: baseline report is nil")
	}
	if current == nil {
		return nil, errors.New("eval: candidate report is nil")
	}
	if cfg == (GateConfig{}) {
		cfg = DefaultGateConfig()
	}

	var diffs []DimensionDiff

	// 1. Task Accuracy (< 100% or drops vs baseline).
	accDelta := current.Metrics.TaskAccuracy - baseline.Metrics.TaskAccuracy
	accDiff := DimensionDiff{
		Dimension: DimTaskAccuracy,
		Baseline:  baseline.Metrics.TaskAccuracy,
		Candidate: current.Metrics.TaskAccuracy,
		Delta:     accDelta,
		DeltaPct:  accDelta * 100,
		Threshold: fmt.Sprintf(">= %.2f%% and drop <= %.2f%%", cfg.MinTaskAccuracy*100, cfg.MaxTaskAccuracyDrop*100),
		Passed:    true,
	}
	if current.Metrics.TaskAccuracy < cfg.MinTaskAccuracy-floatEps {
		accDiff.Passed = false
		accDiff.Reason = fmt.Sprintf("task_accuracy %.2f%% below floor %.2f%%",
			current.Metrics.TaskAccuracy*100, cfg.MinTaskAccuracy*100)
	} else if baseline.Metrics.TaskAccuracy-current.Metrics.TaskAccuracy > cfg.MaxTaskAccuracyDrop+floatEps {
		accDiff.Passed = false
		accDiff.Reason = fmt.Sprintf("task_accuracy dropped %.2f%% (baseline %.2f%% -> candidate %.2f%%, max drop %.2f%%)",
			(baseline.Metrics.TaskAccuracy-current.Metrics.TaskAccuracy)*100,
			baseline.Metrics.TaskAccuracy*100, current.Metrics.TaskAccuracy*100, cfg.MaxTaskAccuracyDrop*100)
	}
	diffs = append(diffs, accDiff)

	// 2a. KV-Cache Hit Rate (drops > 2% absolute vs baseline).
	kvDelta := current.Metrics.KVCacheHitRate - baseline.Metrics.KVCacheHitRate
	kvDrop := baseline.Metrics.KVCacheHitRate - current.Metrics.KVCacheHitRate
	kvDiff := DimensionDiff{
		Dimension: DimKVCacheHitRate,
		Baseline:  baseline.Metrics.KVCacheHitRate,
		Candidate: current.Metrics.KVCacheHitRate,
		Delta:     kvDelta,
		DeltaPct:  kvDelta * 100,
		Threshold: fmt.Sprintf("drop <= %.2f%%", cfg.MaxKVCacheHitRateDrop*100),
		Passed:    true,
	}
	if kvDrop > cfg.MaxKVCacheHitRateDrop+floatEps {
		kvDiff.Passed = false
		kvDiff.Reason = fmt.Sprintf("kv_cache_hit_rate dropped %.2fpp (baseline %.2f%% -> candidate %.2f%%, max drop %.2fpp)",
			kvDrop*100, baseline.Metrics.KVCacheHitRate*100, current.Metrics.KVCacheHitRate*100, cfg.MaxKVCacheHitRateDrop*100)
	}
	diffs = append(diffs, kvDiff)

	// 2b. Prefix Stability (prefix_stable < 100% blocks when RequireFullPrefixStable is enabled).
	if cfg.RequireFullPrefixStable {
		basePS := baseline.Metrics.PrefixStableRate
		currPS := current.Metrics.PrefixStableRate
		// Preserve compatibility with synthetic reports that omit PrefixStableRate (0) unless explicitly degraded.
		// If baseline also reports > 0 or candidate explicitly sets a non-1.0 value with Needles/cases, enforce 1.0.
		if basePS == 0 && currPS == 0 && len(baseline.Cases) == 0 && len(current.Cases) == 0 {
			basePS = 1.0
			currPS = 1.0
		}
		psDiff := DimensionDiff{
			Dimension: DimPrefixStable,
			Baseline:  basePS,
			Candidate: currPS,
			Delta:     currPS - basePS,
			DeltaPct:  (currPS - basePS) * 100,
			Threshold: "== 100.00%",
			Passed:    true,
		}
		if currPS < 1.0-floatEps {
			psDiff.Passed = false
			psDiff.Reason = fmt.Sprintf("prefix_stable %.2f%% below mandatory 100.00%%", currPS*100)
		}
		diffs = append(diffs, psDiff)
	}

	// 3. Token Efficiency / Bloat (increases > 10% vs baseline).
	baseTok := float64(baseline.Metrics.TotalTokens)
	currTok := float64(current.Metrics.TotalTokens)
	tokDelta := currTok - baseTok
	var tokBloatRatio float64
	if baseTok > 0 {
		tokBloatRatio = tokDelta / baseTok
	} else if currTok > 0 {
		tokBloatRatio = 1.0
	}
	tokDiff := DimensionDiff{
		Dimension: DimTotalTokens,
		Baseline:  baseTok,
		Candidate: currTok,
		Delta:     tokDelta,
		DeltaPct:  tokBloatRatio * 100,
		Threshold: fmt.Sprintf("bloat <= +%.2f%%", cfg.MaxTokenBloatRatio*100),
		Passed:    true,
	}
	if baseTok == 0 && currTok > 0 {
		tokDiff.Passed = false
		tokDiff.Reason = fmt.Sprintf("total_tokens increased from 0 to %.0f", currTok)
	} else if tokBloatRatio > cfg.MaxTokenBloatRatio+floatEps {
		tokDiff.Passed = false
		tokDiff.Reason = fmt.Sprintf("total_tokens bloated +%.2f%% (baseline %.0f -> candidate %.0f, max +%.2f%%)",
			tokBloatRatio*100, baseTok, currTok, cfg.MaxTokenBloatRatio*100)
	}
	diffs = append(diffs, tokDiff)

	// 4. Needle-in-Compaction Recall (< 95% absolute floor).
	needleDelta := current.Metrics.NeedleRecall - baseline.Metrics.NeedleRecall
	needleDiff := DimensionDiff{
		Dimension: DimNeedleRecall,
		Baseline:  baseline.Metrics.NeedleRecall,
		Candidate: current.Metrics.NeedleRecall,
		Delta:     needleDelta,
		DeltaPct:  needleDelta * 100,
		Threshold: fmt.Sprintf(">= %.2f%%", cfg.MinNeedleRecall*100),
		Passed:    true,
	}
	if current.Metrics.NeedleRecall < cfg.MinNeedleRecall-floatEps {
		needleDiff.Passed = false
		needleDiff.Reason = fmt.Sprintf("needle_recall %.2f%% below floor %.2f%%",
			current.Metrics.NeedleRecall*100, cfg.MinNeedleRecall*100)
	}
	diffs = append(diffs, needleDiff)

	// 5. Pure Runtime P95 Latency (degrades > 20% vs baseline).
	baseP95 := baseline.Metrics.RuntimeP95MS
	currP95 := current.Metrics.RuntimeP95MS
	p95Delta := currP95 - baseP95
	var p95DegradeRatio float64
	if baseP95 > 0 {
		p95DegradeRatio = p95Delta / baseP95
	} else if currP95 > 0 {
		p95DegradeRatio = 1.0
	}
	p95Diff := DimensionDiff{
		Dimension: DimRuntimeP95MS,
		Baseline:  baseP95,
		Candidate: currP95,
		Delta:     p95Delta,
		DeltaPct:  p95DegradeRatio * 100,
		Threshold: fmt.Sprintf("degradation <= +%.2f%%", cfg.MaxRuntimeP95DegradeRatio*100),
		Passed:    true,
	}
	if baseP95 == 0 && currP95 > 0 {
		p95Diff.Passed = false
		p95Diff.Reason = fmt.Sprintf("runtime_p95_ms increased from 0 to %.3f ms", currP95)
	} else if p95DegradeRatio > cfg.MaxRuntimeP95DegradeRatio+floatEps {
		p95Diff.Passed = false
		p95Diff.Reason = fmt.Sprintf("runtime_p95_ms degraded +%.2f%% (baseline %.3f ms -> candidate %.3f ms, max +%.2f%%)",
			p95DegradeRatio*100, baseP95, currP95, cfg.MaxRuntimeP95DegradeRatio*100)
	}
	diffs = append(diffs, p95Diff)

	var failures []DimensionDiff
	for _, d := range diffs {
		if !d.Passed {
			failures = append(failures, d)
		}
	}

	res := &GateResult{
		Passed:     len(failures) == 0,
		ExitCode:   0,
		Dimensions: diffs,
		Failures:   failures,
	}
	if !res.Passed {
		res.ExitCode = 1
	}
	res.Summary = FormatDiffMarkdown(res)
	return res, nil
}

// FormatDiffMarkdown renders a human-readable comparison table and gate verdict.
func FormatDiffMarkdown(res *GateResult) string {
	if res == nil {
		return ""
	}
	var b bytes.Buffer
	verdict := "PASS"
	if !res.Passed {
		verdict = "FAIL (BLOCKED)"
	}
	fmt.Fprintf(&b, "# Eval Diff Gate: %s (exit=%d)\n\n", verdict, res.ExitCode)
	b.WriteString("| Dimension | Baseline | Candidate | Delta | Threshold | Status | Attribution |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- | --- |\n")
	for _, d := range res.Dimensions {
		status := "PASS"
		if !d.Passed {
			status = "FAIL"
		}
		fmt.Fprintf(&b, "| %s | %.4f | %.4f | %+.4f (%+.2f%%) | %s | %s | %s |\n",
			d.Dimension, d.Baseline, d.Candidate, d.Delta, d.DeltaPct, d.Threshold, status, d.Reason)
	}
	return b.String()
}

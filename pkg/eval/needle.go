package eval

import (
	"math"
	"slices"
	"strings"
)

// EvaluateNeedles checks every structured factual probe against the post-compaction output
// (or optional probe-specific output map) and returns detailed per-probe results and recall [0,1].
func EvaluateNeedles(probes []NeedleProbe, fallbackOutput string, perProbeOutputs map[string]string) ([]NeedleResult, float64) {
	if len(probes) == 0 {
		return nil, 1.0
	}
	results := make([]NeedleResult, len(probes))
	recalled := 0
	for i, probe := range probes {
		text := fallbackOutput
		if perProbeOutputs != nil {
			if specific, ok := perProbeOutputs[probe.ID]; ok {
				text = specific
			}
		}
		matched, ok := matchNeedle(probe, text)
		if ok {
			recalled++
		}
		results[i] = NeedleResult{
			ProbeID:  probe.ID,
			Category: probe.Category,
			Expected: probe.Expected,
			Recalled: ok,
			Matched:  matched,
		}
	}
	return results, float64(recalled) / float64(len(probes))
}

func matchNeedle(probe NeedleProbe, text string) (string, bool) {
	if text == "" {
		return "", false
	}
	candidates := make([]string, 0, 1+len(probe.Aliases))
	if probe.Expected != "" {
		candidates = append(candidates, probe.Expected)
	}
	candidates = append(candidates, probe.Aliases...)

	haystack := text
	if !probe.CaseSensitive {
		haystack = strings.ToLower(text)
	}
	for _, cand := range candidates {
		if cand == "" {
			continue
		}
		needle := cand
		if !probe.CaseSensitive {
			needle = strings.ToLower(cand)
		}
		if strings.Contains(haystack, needle) {
			return cand, true
		}
	}
	return "", false
}

// Percentile computes the deterministic nearest-rank p-th percentile (0 <= p <= 100)
// over samples without mutating the input slice.
func Percentile(samples []float64, p float64) float64 {
	if len(samples) == 0 {
		return 0
	}
	cp := slices.Clone(samples)
	slices.Sort(cp)
	if p <= 0 {
		return cp[0]
	}
	if p >= 100 {
		return cp[len(cp)-1]
	}
	rank := int(math.Ceil((p / 100.0) * float64(len(cp))))
	if rank < 1 {
		rank = 1
	}
	if rank > len(cp) {
		rank = len(cp)
	}
	return cp[rank-1]
}

// PassAtK computes the unbiased pass@k estimator: 1 - C(n-c, k) / C(n, k)
// where n is total samples, c is passing samples, and k is sample budget (1 <= k <= n).
func PassAtK(n, c, k int) float64 {
	if n <= 0 || k <= 0 || c <= 0 {
		return 0
	}
	if k > n {
		k = n
	}
	if n-c < k {
		return 1.0
	}
	// Product_{i=0..k-1} (n - c - i) / (n - i)
	failProb := 1.0
	for i := 0; i < k; i++ {
		failProb *= float64(n-c-i) / float64(n-i)
	}
	val := 1.0 - failProb
	if val < 0 {
		return 0
	}
	if val > 1 {
		return 1
	}
	return val
}

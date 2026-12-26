package kv

import (
	"bytes"
	"sync"

	"github.com/peter061112/gag/pkg/telemetry"
)

// Prefix drift tiers reported in telemetry and DriftReport (FUN-107 §2.4).
const (
	TierTools   = "tools"
	TierSystem  = "system"
	TierHistory = "history"
)

// ResetReason enumerates the 4 planned prefix reset reasons that legally
// increment prefix_version without triggering an unplanned drift alarm.
type ResetReason string

const (
	ResetReasonCompaction   ResetReason = "compaction"
	ResetReasonModelSwitch  ResetReason = "model_switch"
	ResetReasonFailover     ResetReason = "failover"
	ResetReasonBranchSwitch ResetReason = "branch_switch"
)

// Valid reports whether r is one of the 4 canonical planned prefix reset reasons.
func (r ResetReason) Valid() bool {
	switch r {
	case ResetReasonCompaction, ResetReasonModelSwitch, ResetReasonFailover, ResetReasonBranchSwitch:
		return true
	default:
		return false
	}
}

// DriftCheckInput supplies the serialized Zones 1–3 bytes and prefix version
// metadata for the current turn.
type DriftCheckInput struct {
	PrefixVersion int
	ResetReason   ResetReason
	Layout        *FourZoneLayout
}

// DriftDetail captures the exact tier and byte offset of an unplanned mutation.
type DriftDetail struct {
	Tier         string `json:"tier"`
	DiffOffset   int    `json:"diff_offset"`
	ExpectedHash string `json:"expected_hash"`
	ActualHash   string `json:"actual_hash"`
}

// DriftReport summarizes the outcome of a single turn's prefix stability check.
type DriftReport struct {
	PrefixStable   bool          `json:"prefix_stable"`
	PlannedReset   bool          `json:"planned_reset,omitempty"`
	ResetReason    ResetReason   `json:"prefix_reset_reason,omitempty"`
	PrefixVersion  int           `json:"prefix_version"`
	BasePrefixHash string        `json:"base_prefix_hash"`
	TierToolsHash  string        `json:"tier_tools"`
	TierSystemHash string        `json:"tier_system"`
	TierHistory    string        `json:"tier_history"`
	DriftedTier    string        `json:"drifted_tier,omitempty"`
	DiffOffset     int           `json:"diff_offset,omitempty"`
	Details        []DriftDetail `json:"details,omitempty"`
}

// DriftGuard monitors consecutive turns for unexpected byte mutations in Zone 1
// (tools), Zone 2 (system), or the frozen prefix of Zone 3 (history), while
// recognizing the 4 planned prefix reset reasons without false alarms.
type DriftGuard struct {
	mu      sync.Mutex
	metrics *telemetry.StandardMetrics

	initialized   bool
	prefixVersion int
	baseHash      string
	toolsBytes    []byte
	toolsHash     string
	systemBytes   []byte
	systemHash    string
	historyMsgs   [][]byte
	historyHash   string
}

// NewDriftGuard constructs a DriftGuard optionally wired to telemetry.StandardMetrics.
func NewDriftGuard(metrics *telemetry.StandardMetrics) *DriftGuard {
	return &DriftGuard{metrics: metrics}
}

// Check evaluates the current turn's layout against the previously frozen baseline.
// On unplanned drift within the same prefix_version (or version bump without a
// valid ResetReason), PrefixStable is false, DiffOffset pinpoints the first
// differing byte, and gag_prefix_drift_total{tier} is incremented.
func (g *DriftGuard) Check(in DriftCheckInput) DriftReport {
	if in.Layout == nil {
		return DriftReport{PrefixStable: true, PrefixVersion: in.PrefixVersion}
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	l := in.Layout
	report := DriftReport{
		PrefixStable:   true,
		PrefixVersion:  in.PrefixVersion,
		BasePrefixHash: l.BasePrefixHash,
		TierToolsHash:  l.Zone1Hash,
		TierSystemHash: l.Zone2Hash,
		TierHistory:    l.Zone3Hash,
	}

	if !g.initialized {
		g.setBaselineLocked(in.PrefixVersion, l)
		return report
	}

	// Planned prefix reset: strictly higher prefix_version + valid canonical reason.
	if in.PrefixVersion > g.prefixVersion && in.ResetReason.Valid() {
		g.setBaselineLocked(in.PrefixVersion, l)
		report.PlannedReset = true
		report.ResetReason = in.ResetReason
		return report
	}

	// Compare frozen Zones 1, 2, and prior Zone 3 prefix byte-for-byte.
	var details []DriftDetail

	if !bytes.Equal(g.toolsBytes, l.Zone1Bytes) {
		off := firstDiffOffset(g.toolsBytes, l.Zone1Bytes)
		details = append(details, DriftDetail{
			Tier:         TierTools,
			DiffOffset:   off,
			ExpectedHash: g.toolsHash,
			ActualHash:   l.Zone1Hash,
		})
		g.incDriftMetric(TierTools)
	}

	if !bytes.Equal(g.systemBytes, l.Zone2Bytes) {
		off := firstDiffOffset(g.systemBytes, l.Zone2Bytes)
		details = append(details, DriftDetail{
			Tier:         TierSystem,
			DiffOffset:   off,
			ExpectedHash: g.systemHash,
			ActualHash:   l.Zone2Hash,
		})
		g.incDriftMetric(TierSystem)
	}

	if drifted, off := checkHistoryPrefixDrift(g.historyMsgs, l.Zone3MessageBytes); drifted {
		details = append(details, DriftDetail{
			Tier:         TierHistory,
			DiffOffset:   off,
			ExpectedHash: g.historyHash,
			ActualHash:   l.Zone3Hash,
		})
		g.incDriftMetric(TierHistory)
	}

	if len(details) > 0 {
		report.PrefixStable = false
		report.DriftedTier = details[0].Tier
		report.DiffOffset = details[0].DiffOffset
		report.Details = details
		return report
	}

	// Append-only update: prior frozen messages are byte-identical; extend tracked history.
	if len(l.Zone3MessageBytes) > len(g.historyMsgs) {
		for i := len(g.historyMsgs); i < len(l.Zone3MessageBytes); i++ {
			g.historyMsgs = append(g.historyMsgs, bytes.Clone(l.Zone3MessageBytes[i]))
		}
		g.historyHash = l.Zone3Hash
	}
	return report
}

// PrefixVersion returns the current baseline prefix_version tracked by the guard.
func (g *DriftGuard) PrefixVersion() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.prefixVersion
}

// BasePrefixHash returns the current baseline BasePrefixHash tracked by the guard.
func (g *DriftGuard) BasePrefixHash() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.baseHash
}

func (g *DriftGuard) setBaselineLocked(version int, l *FourZoneLayout) {
	g.initialized = true
	g.prefixVersion = version
	g.baseHash = l.BasePrefixHash
	g.toolsBytes = bytes.Clone(l.Zone1Bytes)
	g.toolsHash = l.Zone1Hash
	g.systemBytes = bytes.Clone(l.Zone2Bytes)
	g.systemHash = l.Zone2Hash
	g.historyMsgs = make([][]byte, len(l.Zone3MessageBytes))
	for i, mb := range l.Zone3MessageBytes {
		g.historyMsgs[i] = bytes.Clone(mb)
	}
	g.historyHash = l.Zone3Hash
}

func (g *DriftGuard) incDriftMetric(tier string) {
	if g.metrics != nil && g.metrics.PrefixDriftTotal != nil {
		g.metrics.PrefixDriftTotal.Inc(tier)
	}
}

func checkHistoryPrefixDrift(prev, curr [][]byte) (bool, int) {
	if len(prev) == 0 {
		return false, 0
	}
	offset := 0
	if len(curr) < len(prev) {
		for i := 0; i < len(curr); i++ {
			if !bytes.Equal(prev[i], curr[i]) {
				return true, offset + firstDiffOffset(prev[i], curr[i])
			}
			offset += len(prev[i]) + 1
		}
		return true, offset
	}
	for i := 0; i < len(prev); i++ {
		if !bytes.Equal(prev[i], curr[i]) {
			return true, offset + firstDiffOffset(prev[i], curr[i])
		}
		offset += len(prev[i]) + 1
	}
	return false, 0
}

func firstDiffOffset(a, b []byte) int {
	minLen := len(a)
	if len(b) < minLen {
		minLen = len(b)
	}
	for i := 0; i < minLen; i++ {
		if a[i] != b[i] {
			return i
		}
	}
	return minLen
}

// ComputePrefixHitRate computes cache_read_tokens / input_tokens strictly when
// cacheKnown is true and inputTokens > 0 (FUN-107 §2.2).
func ComputePrefixHitRate(inputTokens, cacheReadTokens int64, cacheKnown bool) (float64, bool) {
	if !cacheKnown || inputTokens <= 0 {
		return 0, false
	}
	if cacheReadTokens < 0 {
		cacheReadTokens = 0
	}
	if cacheReadTokens > inputTokens {
		cacheReadTokens = inputTokens
	}
	return float64(cacheReadTokens) / float64(inputTokens), true
}

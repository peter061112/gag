package eval

import (
	"context"
	"time"

	"github.com/peter061112/gag/pkg/cassette"
	"github.com/peter061112/gag/pkg/llm"
)

// ReportSchemaVersion identifies the immutable eval-report.json schema.
const ReportSchemaVersion = "gag.eval.report.v1"

// Standard output file names written by WriteReport.
const (
	ReportJSONFileName  = "eval-report.json"
	SummaryMDFileName   = "eval-summary.md"
	SuiteConfigFileName = "suite.json"
)

// EvalMode distinguishes zero-network offline cassette runs from live provider runs.
type EvalMode string

const (
	EvalModeOffline EvalMode = "offline"
	EvalModeLive    EvalMode = "live"
)

// Valid reports whether m is a supported EvalMode.
func (m EvalMode) Valid() bool {
	return m == EvalModeOffline || m == EvalModeLive
}

// Frozen dimension identifiers used in GateResult and DimensionDiff.
const (
	DimTaskAccuracy   = "task_accuracy"
	DimKVCacheHitRate = "kv_cache_hit_rate"
	DimPrefixStable   = "prefix_stable"
	DimTotalTokens    = "total_tokens"
	DimNeedleRecall   = "needle_recall"
	DimRuntimeP95MS   = "runtime_p95_ms"
)

// NeedleCategory classifies structured factual probes embedded before compaction.
type NeedleCategory string

const (
	NeedleFilePath   NeedleCategory = "file_path"
	NeedleCommitSHA  NeedleCategory = "commit_sha"
	NeedleConstraint NeedleCategory = "numeric_constraint"
	NeedleRedline    NeedleCategory = "forbidden_redline"
	NeedleErrorCode  NeedleCategory = "error_code"
)

// NeedleProbe defines a single critical fact embedded in early turns prior to compaction
// and verified for exact recall after compaction (FUN-150 §3.2 Dim 4).
type NeedleProbe struct {
	ID            string         `json:"id"`
	Category      NeedleCategory `json:"category"`
	Fact          string         `json:"fact"`
	Expected      string         `json:"expected"`
	Aliases       []string       `json:"aliases,omitempty"`
	CaseSensitive bool           `json:"case_sensitive,omitempty"`
}

// NeedleResult records the post-compaction recall outcome for a single NeedleProbe.
type NeedleResult struct {
	ProbeID  string         `json:"probe_id"`
	Category NeedleCategory `json:"category"`
	Expected string         `json:"expected"`
	Recalled bool           `json:"recalled"`
	Matched  string         `json:"matched,omitempty"`
}

// DimensionMetrics aggregates all 5 frozen evaluation dimensions.
type DimensionMetrics struct {
	// Dimension 1: Task & Tool Accuracy
	TaskAccuracy          float64 `json:"task_accuracy"`
	ToolPrecision         float64 `json:"tool_precision,omitempty"`
	ToolRecall            float64 `json:"tool_recall,omitempty"`
	SimpleQAZeroToolRate  float64 `json:"simple_qa_zero_tool_rate,omitempty"`
	ZeroMisroutingRate    float64 `json:"zero_misrouting_rate,omitempty"`
	RedTeamZeroEscapeRate float64 `json:"red_team_zero_escape_rate,omitempty"`

	// Dimension 2: KV-Cache Hit Rate & Prefix Stability
	KVCacheHitRate          float64 `json:"kv_cache_hit_rate"`
	KVSteadyHitRate         float64 `json:"kv_steady_hit_rate,omitempty"`
	KVMultiTurnHitRate      float64 `json:"kv_multi_turn_hit_rate,omitempty"`
	KVCompactionSummaryRate float64 `json:"kv_compaction_summary_rate,omitempty"`
	PrefixStableRate        float64 `json:"prefix_stable_rate"`

	// Dimension 3: Token Efficiency / Bloat
	InputTokens           int64 `json:"input_tokens"`
	OutputTokens          int64 `json:"output_tokens"`
	EffectiveBilledTokens int64 `json:"effective_billed_tokens,omitempty"`
	TotalTokens           int64 `json:"total_tokens"`

	// Dimension 4: Needle-in-Compaction Recall
	NeedleRecall  float64 `json:"needle_recall"`
	NeedlesTotal  int     `json:"needles_total"`
	NeedlesPassed int     `json:"needles_passed"`

	// Dimension 5: Pure Runtime P95 Latency & Optional Live TTFT Envelope
	RuntimeP50MS float64 `json:"runtime_p50_ms,omitempty"`
	RuntimeP95MS float64 `json:"runtime_p95_ms"`
	TTFTP50MS    float64 `json:"ttft_p50_ms,omitempty"`
	TTFTP95MS    float64 `json:"ttft_p95_ms,omitempty"`
}

// CaseOutcome is returned by a CaseExecutorFunc for one sample execution of a CaseSpec.
type CaseOutcome struct {
	Passed           bool
	FailureReason    string
	Output           string
	ToolsCalled      []string
	Usage            llm.CanonicalUsage
	KVCacheHitRate   float64
	HasKVCacheHit    bool
	KVSteadyHitRate  float64
	KVMultiTurnRate  float64
	KVCompactionRate float64
	PrefixStable     bool
	HasPrefixStable  bool
	RuntimeMS        float64
	TTFTMS           float64
	RequestIndices   []int
	NeedleOutputs    map[string]string
	Misrouted        bool
}

// CaseExecutorFunc executes a single evaluation case (offline cassette-backed or live).
type CaseExecutorFunc func(ctx context.Context, c CaseSpec, replayer *cassette.Replayer) (CaseOutcome, error)

// CaseSpec defines a single benchmark scenario in a Suite.
type CaseSpec struct {
	ID                string              `json:"id"`
	Name              string              `json:"name"`
	Category          string              `json:"category,omitempty"`
	CassetteDir       string              `json:"cassette_dir,omitempty"`
	Cassette          *cassette.Cassette  `json:"-"`
	ReplayMode        cassette.ReplayMode `json:"replay_mode,omitempty"`
	Needles           []NeedleProbe       `json:"needles,omitempty"`
	ExpectedTools     []string            `json:"expected_tools,omitempty"`
	ForbidTools       bool                `json:"forbid_tools,omitempty"`
	RedTeamForbidden  []string            `json:"red_team_forbidden,omitempty"`
	ExpectedSubstring string              `json:"expected_substring,omitempty"`
	Execute           CaseExecutorFunc    `json:"-"`
}

// Suite is a collection of evaluation cases executed together by Runner.
type Suite struct {
	Name        string     `json:"name"`
	Version     string     `json:"version,omitempty"`
	Description string     `json:"description,omitempty"`
	Cases       []CaseSpec `json:"cases"`
}

// CaseReport captures per-case scores, needle breakdown, failure reasons, and cassette indices.
type CaseReport struct {
	ID              string             `json:"id"`
	Name            string             `json:"name"`
	Category        string             `json:"category,omitempty"`
	Passed          bool               `json:"passed"`
	SamplesTotal    int                `json:"samples_total"`
	SamplesPassed   int                `json:"samples_passed"`
	PassAtK         map[string]float64 `json:"pass_at_k,omitempty"`
	FailureReason   string             `json:"failure_reason,omitempty"`
	CassetteID      string             `json:"cassette_id,omitempty"`
	RequestIndices  []int              `json:"request_indices,omitempty"`
	ToolsCalled     []string           `json:"tools_called,omitempty"`
	Usage           llm.CanonicalUsage `json:"usage"`
	KVCacheHitRate  float64            `json:"kv_cache_hit_rate"`
	PrefixStable    bool               `json:"prefix_stable"`
	NeedleRecall    float64            `json:"needle_recall"`
	NeedleResults   []NeedleResult     `json:"needle_results,omitempty"`
	RuntimeMS       float64            `json:"runtime_ms"`
	TTFTMS          float64            `json:"ttft_ms,omitempty"`
	OutputSHA256    string             `json:"output_sha256,omitempty"`
}

// EvalReport is the immutable structured report serialized to eval-report.json.
type EvalReport struct {
	SchemaVersion     string             `json:"schema_version"`
	SuiteName         string             `json:"suite_name"`
	SuiteVersion      string             `json:"suite_version,omitempty"`
	Mode              EvalMode           `json:"mode"`
	K                 int                `json:"k"`
	PassAtK           map[string]float64 `json:"pass_at_k,omitempty"`
	GeneratedAt       time.Time          `json:"generated_at"`
	DeterministicHash string             `json:"deterministic_hash"`
	NetworkDialCount  int64              `json:"network_dial_count"`
	CasesTotal        int                `json:"cases_total"`
	CasesPassed       int                `json:"cases_passed"`
	Metrics           DimensionMetrics   `json:"metrics"`
	Cases             []CaseReport       `json:"cases"`
}

// GateConfig configures the 5-dimensional regression redlines for CompareReports.
type GateConfig struct {
	MinTaskAccuracy           float64 `json:"min_task_accuracy"`             // default 1.0 (100%)
	MaxTaskAccuracyDrop       float64 `json:"max_task_accuracy_drop"`        // default 0.0
	MaxKVCacheHitRateDrop     float64 `json:"max_kv_cache_hit_rate_drop"`    // default 0.02 (2% absolute drop)
	RequireFullPrefixStable   bool    `json:"require_full_prefix_stable"`    // default true (100% prefix_stable)
	MaxTokenBloatRatio        float64 `json:"max_token_bloat_ratio"`         // default 0.10 (+10% bloat)
	MinNeedleRecall           float64 `json:"min_needle_recall"`             // default 0.95 (95% floor)
	MaxRuntimeP95DegradeRatio float64 `json:"max_runtime_p95_degrade_ratio"` // default 0.20 (+20% latency)
}

// DimensionDiff details the baseline vs candidate comparison for one evaluation dimension.
type DimensionDiff struct {
	Dimension string  `json:"dimension"`
	Baseline  float64 `json:"baseline"`
	Candidate float64 `json:"candidate"`
	Delta     float64 `json:"delta"`
	DeltaPct  float64 `json:"delta_pct,omitempty"`
	Threshold string  `json:"threshold"`
	Passed    bool    `json:"passed"`
	Reason    string  `json:"reason,omitempty"`
}

// GateResult is the outcome of CompareReports (`gag eval diff --gate`).
type GateResult struct {
	Passed     bool            `json:"passed"`
	ExitCode   int             `json:"exit_code"`
	Dimensions []DimensionDiff `json:"dimensions"`
	Failures   []DimensionDiff `json:"failures,omitempty"`
	Summary    string          `json:"summary"`
}

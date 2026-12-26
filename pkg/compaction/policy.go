package compaction

import (
	"errors"
	"fmt"
	"math"
)

// Default compaction policy constants aligned with FUN-108 §2.1 & §3.
const (
	DefaultTriggerRatio        = 0.85
	MinTriggerRatio            = 0.50
	MaxTriggerRatio            = 0.95
	DefaultKeepRecentMinRounds = 2
	DefaultStage1SkipRatio     = 0.70
	DefaultMaxStage3Retries    = 1

	maxOutputContextFactor = 0.45
	maxSummaryOutputCap    = 16384
	minSafetyBuffer        = 4096
	maxSafetyBuffer        = 32768
	safetyBufferFactor     = 0.03
	minTurnBuffer          = 4096
	maxTurnBuffer          = 16384
	turnBufferFactor       = 0.02
	minRecentTokens        = 12000
	maxRecentTokens        = 40000
	recentTargetFactor     = 0.15
	recentHardCapFactor    = 0.45
)

// ErrInvalidConfig is returned when compaction policy inputs or options violate bounds.
var ErrInvalidConfig = errors.New("compaction: invalid configuration")

// PolicyOptions customizes ComputePolicy derivation from (C, O).
type PolicyOptions struct {
	// MaxOutputCap is the user-configured output cap O_cfg (<= 0 defaults to O).
	MaxOutputCap int64
	// TriggerRatio is the compaction trigger fraction in [0.50, 0.95] (0 defaults to 0.85).
	TriggerRatio float64
	// KeepRecentMinRounds is N_min_rounds (<= 0 defaults to 2).
	KeepRecentMinRounds int
	// Stage1SkipRatio is the Stage 1 short-circuit fraction of T_compact (<= 0 defaults to 0.70).
	Stage1SkipRatio float64
	// MaxStage3Retries is the reactive 400 retry cap (hard max 1; nil defaults to 1).
	MaxStage3Retries *int
	// EnableCountTokensProbe enables optional Anthropic count_tokens probing in the alert band.
	EnableCountTokensProbe bool
	// EnableNativeResponsesCompact enables optional OpenAI POST /v1/responses/compact in Stage 2.
	EnableNativeResponsesCompact bool
}

// Policy holds all wall-proof safety thresholds mathematically derived from (C, O).
type Policy struct {
	C                            int64   `json:"model_max_context"`
	O                            int64   `json:"model_max_output"`
	OEff                         int64   `json:"o_eff"`
	OSummary                     int64   `json:"o_summary"`
	SBuf                         int64   `json:"s_buf"`
	UMax                         int64   `json:"u_max"`
	STurn                        int64   `json:"s_turn"`
	TCompact                     int64   `json:"t_compact"`
	TEmergency                   int64   `json:"t_emergency"`
	KRecent                      int64   `json:"k_recent"`
	TriggerRatio                 float64 `json:"trigger_ratio"`
	KeepRecentMinRounds          int     `json:"keep_recent_min_rounds"`
	Stage1SkipRatio              float64 `json:"stage1_skip_ratio"`
	MaxStage3Retries             int     `json:"max_stage3_retries"`
	EnableCountTokensProbe       bool    `json:"enable_count_tokens_probe"`
	EnableNativeResponsesCompact bool    `json:"enable_native_responses_compact"`
}

// ComputePolicy deterministically derives all 6 wall-proof safety parameters from
// model window C (model_max_context) and max output O (model_max_output):
//   1. O_eff     = min(O, O_cfg, floor(0.45 * C))
//   2. O_summary = min(O_eff, 16384)
//   3. S_buf     = clamp(floor(0.03 * C), 4096, 32768)
//   4. U_max     = C - O_eff - S_buf         (invariant: U_max + O_eff < C)
//   5. S_turn    = clamp(floor(0.02 * C), 4096, 16384)
//      T_compact = min(floor(U_max * ratio), U_max - S_turn)
//      T_emerg   = max(T_compact, U_max - max(1, S_turn/2))   (strictly < U_max)
//   6. K_recent  = min(clamp(floor(0.15 * T_compact), 12000, 40000), floor(0.45 * T_compact))
func ComputePolicy(C, O int64, opts PolicyOptions) (Policy, error) {
	if C <= 0 {
		return Policy{}, fmt.Errorf("%w: model_max_context C=%d must be positive", ErrInvalidConfig, C)
	}
	if O <= 0 {
		return Policy{}, fmt.Errorf("%w: model_max_output O=%d must be positive", ErrInvalidConfig, O)
	}

	ratio := opts.TriggerRatio
	if ratio == 0 {
		ratio = DefaultTriggerRatio
	}
	if math.IsNaN(ratio) || math.IsInf(ratio, 0) || ratio < MinTriggerRatio || ratio > MaxTriggerRatio {
		return Policy{}, fmt.Errorf("%w: trigger_ratio %.4f out of allowed range [%.2f, %.2f]",
			ErrInvalidConfig, ratio, MinTriggerRatio, MaxTriggerRatio)
	}

	minRounds := opts.KeepRecentMinRounds
	if minRounds == 0 {
		minRounds = DefaultKeepRecentMinRounds
	}
	if minRounds < 0 {
		return Policy{}, fmt.Errorf("%w: keep_recent_min_rounds %d must be non-negative", ErrInvalidConfig, minRounds)
	}

	skipRatio := opts.Stage1SkipRatio
	if skipRatio == 0 {
		skipRatio = DefaultStage1SkipRatio
	}
	if math.IsNaN(skipRatio) || math.IsInf(skipRatio, 0) || skipRatio <= 0 || skipRatio > 1.0 {
		return Policy{}, fmt.Errorf("%w: stage1_skip_ratio %.4f must be in (0, 1]", ErrInvalidConfig, skipRatio)
	}

	maxStage3 := DefaultMaxStage3Retries
	if opts.MaxStage3Retries != nil {
		maxStage3 = *opts.MaxStage3Retries
		if maxStage3 < 0 || maxStage3 > DefaultMaxStage3Retries {
			return Policy{}, fmt.Errorf("%w: max_stage3_retries %d must be in [0, %d]",
				ErrInvalidConfig, maxStage3, DefaultMaxStage3Retries)
		}
	}

	oCfg := opts.MaxOutputCap
	if oCfg <= 0 {
		oCfg = O
	}

	// 1. O_eff = min(O, O_cfg, floor(0.45 * C))
	oCapByCtx := int64(math.Floor(maxOutputContextFactor * float64(C)))
	oEff := min(O, min(oCfg, oCapByCtx))
	if oEff <= 0 {
		return Policy{}, fmt.Errorf("%w: derived O_eff=%d must be positive for C=%d", ErrInvalidConfig, oEff, C)
	}

	// 2. O_summary = min(O_eff, 16384)
	oSummary := min(oEff, int64(maxSummaryOutputCap))

	// 3. S_buf = clamp(floor(0.03 * C), 4096, 32768)
	sBuf := clampInt64(int64(math.Floor(safetyBufferFactor*float64(C))), minSafetyBuffer, maxSafetyBuffer)

	// 4. U_max = C - O_eff - S_buf
	uMax := C - oEff - sBuf
	if uMax <= 0 {
		return Policy{}, fmt.Errorf("%w: derived U_max=%d <= 0 for C=%d O=%d", ErrInvalidConfig, uMax, C, O)
	}

	// 5. S_turn & T_compact & T_emergency
	sTurn := clampInt64(int64(math.Floor(turnBufferFactor*float64(C))), minTurnBuffer, maxTurnBuffer)
	tByRatio := int64(math.Floor(float64(uMax) * ratio))
	tByTurn := uMax - sTurn
	tCompact := min(tByRatio, tByTurn)
	if tCompact <= 0 {
		return Policy{}, fmt.Errorf("%w: derived T_compact=%d <= 0 for C=%d O=%d", ErrInvalidConfig, tCompact, C, O)
	}

	emergMargin := max(int64(1), sTurn/2)
	tEmergency := max(tCompact, uMax-emergMargin)
	if tEmergency >= uMax {
		tEmergency = uMax - 1
	}

	// 6. K_recent = min(clamp(floor(0.15 * T_compact), 12000, 40000), floor(0.45 * T_compact))
	kRaw := clampInt64(int64(math.Floor(recentTargetFactor*float64(tCompact))), minRecentTokens, maxRecentTokens)
	kCap := int64(math.Floor(recentHardCapFactor * float64(tCompact)))
	kRecent := min(kRaw, kCap)

	return Policy{
		C:                            C,
		O:                            O,
		OEff:                         oEff,
		OSummary:                     oSummary,
		SBuf:                         sBuf,
		UMax:                         uMax,
		STurn:                        sTurn,
		TCompact:                     tCompact,
		TEmergency:                   tEmergency,
		KRecent:                      kRecent,
		TriggerRatio:                 ratio,
		KeepRecentMinRounds:          minRounds,
		Stage1SkipRatio:              skipRatio,
		MaxStage3Retries:             maxStage3,
		EnableCountTokensProbe:       opts.EnableCountTokensProbe,
		EnableNativeResponsesCompact: opts.EnableNativeResponsesCompact,
	}, nil
}

// Stage1SkipTarget returns floor(Stage1SkipRatio * TCompact).
func (p Policy) Stage1SkipTarget() int64 {
	return int64(math.Floor(p.Stage1SkipRatio * float64(p.TCompact)))
}

// SafetyMargin returns C - (U_max + O_eff), always strictly positive (== S_buf).
func (p Policy) SafetyMargin() int64 {
	return p.C - (p.UMax + p.OEff)
}

func clampInt64(v, lo, hi int64) int64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

package loopguard

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/telemetry"
)

// CLIExitCodeLoopCircuitOpen is the deterministic CLI exit code when a headless
// or subagent run trips the doom-loop circuit breaker (FUN-133 §2.3).
const CLIExitCodeLoopCircuitOpen = 5

// Sentinel errors returned by loopguard.
var (
	ErrLoopCircuitOpen        = errors.New("loopguard: doom-loop circuit breaker opened")
	ErrLoopGuardConfigWeaken  = errors.New("loopguard: lower-priority configuration cannot disable or weaken loopguard")
)

// Level identifies the circuit-breaker response tier.
type Level string

const (
	LevelNone  Level = "none"
	LevelWarn  Level = "warn"
	LevelBreak Level = "break"
)

// LoopKind identifies which of the 3 deterministic loop patterns matched.
type LoopKind string

const (
	LoopKindNone          LoopKind = ""
	LoopKindRepeatFailure LoopKind = "repeat_failure"
	LoopKindOscillation   LoopKind = "oscillation"
	LoopKindZeroProgress  LoopKind = "zero_progress"
)

// ExecutionMode distinguishes interactive TUI/Web sessions (which pause via ask_user.request)
// from headless/CI/Subagent runs (which fail closed with ErrLoopCircuitOpen & run.error).
type ExecutionMode string

const (
	ModeInteractive ExecutionMode = "interactive"
	ModeHeadless    ExecutionMode = "headless"
	ModeSubagent    ExecutionMode = "subagent"
)

// CircuitOpenError is returned on LevelBreak in headless/CI/subagent runs.
type CircuitOpenError struct {
	Code            string   `json:"code"`
	LoopKind        LoopKind `json:"loop_kind"`
	LoopFingerprint string   `json:"loop_fingerprint"`
	WindowSummary   string   `json:"window_summary"`
	LeafEntryID     string   `json:"leaf_entry_id,omitempty"`
	Resumable       bool     `json:"resumable"`
	CLIExitCode     int      `json:"cli_exit_code"`
}

func (e *CircuitOpenError) Error() string {
	return fmt.Sprintf("%s (%s): %s (fingerprint=%s, exit=%d, resumable=%v)",
		e.Code, e.LoopKind, e.WindowSummary, e.LoopFingerprint, e.CLIExitCode, e.Resumable)
}

// Unwrap allows callers to match via errors.Is(err, ErrLoopCircuitOpen).
func (e *CircuitOpenError) Unwrap() error {
	return ErrLoopCircuitOpen
}

// Config configures the 5-tuple sliding window doom-loop breaker.
type Config struct {
	Enabled           bool          `json:"enabled" toml:"enabled"`
	Mode              ExecutionMode `json:"mode" toml:"mode"`
	WindowSize        int           `json:"window_size" toml:"window_size"`
	RepeatFailWarn    int           `json:"repeat_fail_warn" toml:"repeat_fail_warn"`
	RepeatFailBreak   int           `json:"repeat_fail_break" toml:"repeat_fail_break"`
	OscillationWarn   int           `json:"oscillation_warn" toml:"oscillation_warn"`
	OscillationBreak  int           `json:"oscillation_break" toml:"oscillation_break"`
	ZeroProgressWarn  int           `json:"zero_progress_warn" toml:"zero_progress_warn"`
	ZeroProgressBreak int           `json:"zero_progress_break" toml:"zero_progress_break"`
	Registry          *telemetry.Registry
	AuditSink         audit.Sink
	ActorID           string
	TenantID          string
	SessionID         string
	RunID             string
}

// DefaultConfig returns the canonical FUN-133 §2.2 thresholds.
func DefaultConfig() Config {
	return Config{
		Enabled:           true,
		Mode:              ModeHeadless,
		WindowSize:        24,
		RepeatFailWarn:    3,
		RepeatFailBreak:   5,
		OscillationWarn:   2,
		OscillationBreak:  3,
		ZeroProgressWarn:  6,
		ZeroProgressBreak: 10,
	}
}

func normalizeConfig(cfg Config) Config {
	def := DefaultConfig()
	if cfg.Mode == "" {
		cfg.Mode = def.Mode
	}
	if cfg.WindowSize <= 0 {
		cfg.WindowSize = def.WindowSize
	}
	if cfg.WindowSize < 6 {
		cfg.WindowSize = 6
	}
	if cfg.RepeatFailWarn <= 0 {
		cfg.RepeatFailWarn = def.RepeatFailWarn
	}
	if cfg.RepeatFailBreak <= 0 {
		cfg.RepeatFailBreak = def.RepeatFailBreak
	}
	if cfg.RepeatFailBreak < cfg.RepeatFailWarn {
		cfg.RepeatFailBreak = cfg.RepeatFailWarn + 1
	}
	if cfg.OscillationWarn <= 0 {
		cfg.OscillationWarn = def.OscillationWarn
	}
	if cfg.OscillationBreak <= 0 {
		cfg.OscillationBreak = def.OscillationBreak
	}
	if cfg.OscillationBreak < cfg.OscillationWarn {
		cfg.OscillationBreak = cfg.OscillationWarn + 1
	}
	if cfg.ZeroProgressWarn <= 0 {
		cfg.ZeroProgressWarn = def.ZeroProgressWarn
	}
	if cfg.ZeroProgressBreak <= 0 {
		cfg.ZeroProgressBreak = def.ZeroProgressBreak
	}
	if cfg.ZeroProgressBreak < cfg.ZeroProgressWarn {
		cfg.ZeroProgressBreak = cfg.ZeroProgressWarn + 1
	}
	return cfg
}

// TightenConfig enforces the monotonic security invariant (FUN-133 §3): a lower-priority
// repo config cannot disable an enabled parent guard or raise any warn/break threshold.
func TightenConfig(parent, candidate Config) (Config, error) {
	p := normalizeConfig(parent)
	if p.Enabled && !candidate.Enabled {
		return Config{}, fmt.Errorf("%w: cannot disable system-enforced loopguard", ErrLoopGuardConfigWeaken)
	}
	if candidate.RepeatFailWarn > 0 && candidate.RepeatFailWarn > p.RepeatFailWarn {
		return Config{}, fmt.Errorf("%w: repeat_fail_warn %d > %d", ErrLoopGuardConfigWeaken, candidate.RepeatFailWarn, p.RepeatFailWarn)
	}
	if candidate.RepeatFailBreak > 0 && candidate.RepeatFailBreak > p.RepeatFailBreak {
		return Config{}, fmt.Errorf("%w: repeat_fail_break %d > %d", ErrLoopGuardConfigWeaken, candidate.RepeatFailBreak, p.RepeatFailBreak)
	}
	if candidate.OscillationWarn > 0 && candidate.OscillationWarn > p.OscillationWarn {
		return Config{}, fmt.Errorf("%w: oscillation_warn %d > %d", ErrLoopGuardConfigWeaken, candidate.OscillationWarn, p.OscillationWarn)
	}
	if candidate.OscillationBreak > 0 && candidate.OscillationBreak > p.OscillationBreak {
		return Config{}, fmt.Errorf("%w: oscillation_break %d > %d", ErrLoopGuardConfigWeaken, candidate.OscillationBreak, p.OscillationBreak)
	}
	if candidate.ZeroProgressWarn > 0 && candidate.ZeroProgressWarn > p.ZeroProgressWarn {
		return Config{}, fmt.Errorf("%w: zero_progress_warn %d > %d", ErrLoopGuardConfigWeaken, candidate.ZeroProgressWarn, p.ZeroProgressWarn)
	}
	if candidate.ZeroProgressBreak > 0 && candidate.ZeroProgressBreak > p.ZeroProgressBreak {
		return Config{}, fmt.Errorf("%w: zero_progress_break %d > %d", ErrLoopGuardConfigWeaken, candidate.ZeroProgressBreak, p.ZeroProgressBreak)
	}

	out := p
	if candidate.RepeatFailWarn > 0 {
		out.RepeatFailWarn = candidate.RepeatFailWarn
	}
	if candidate.RepeatFailBreak > 0 {
		out.RepeatFailBreak = candidate.RepeatFailBreak
	}
	if candidate.OscillationWarn > 0 {
		out.OscillationWarn = candidate.OscillationWarn
	}
	if candidate.OscillationBreak > 0 {
		out.OscillationBreak = candidate.OscillationBreak
	}
	if candidate.ZeroProgressWarn > 0 {
		out.ZeroProgressWarn = candidate.ZeroProgressWarn
	}
	if candidate.ZeroProgressBreak > 0 {
		out.ZeroProgressBreak = candidate.ZeroProgressBreak
	}
	if candidate.WindowSize > 0 {
		out.WindowSize = candidate.WindowSize
	}
	return normalizeConfig(out), nil
}

// Observation describes one executed tool step fed into Guard.Observe.
type Observation struct {
	ToolName               string
	Args                   any    // map, struct, JSON bytes, or string -> hashed canonically
	NormalizedArgsHash     string // optional precomputed args hash override
	IsError                bool
	ErrorCode              string
	ErrorMessage           string
	Output                 string
	OutputHash             string // optional precomputed output hash override
	WorkspaceStateHash     string // content/tree hash of workspace state
	WorkspaceMutationEpoch uint64 // monotonic counter incremented on workspace mutation
	TaskProgress           bool   // true when tool is update_task_list or reports forward progress
	LeafEntryID            string // optional DAG leaf entry ID for resumable circuit break
}

// StepFingerprint is the deterministic 5-tuple stored in the sliding window:
// (ToolName, NormalizedArgsHash, ErrorCode, OutputHash, WorkspaceStateHash).
type StepFingerprint struct {
	ToolName           string `json:"tool_name"`
	NormalizedArgsHash string `json:"normalized_args_hash"`
	IsError            bool   `json:"is_error"`
	ErrorCode          string `json:"error_code"`
	OutputHash         string `json:"output_hash"`
	WorkspaceStateHash string `json:"workspace_state_hash"`
	TaskProgress       bool   `json:"task_progress,omitempty"`
}

// Decision is the structured outcome of Guard.Observe.
type Decision struct {
	Level         Level                         `json:"level"`
	Kind          LoopKind                      `json:"kind,omitempty"`
	Count         int                           `json:"count,omitempty"`
	Threshold     int                           `json:"threshold,omitempty"`
	Fingerprint   string                        `json:"fingerprint,omitempty"`
	WindowSummary string                        `json:"window_summary,omitempty"`
	Zone4Nudge    string                        `json:"zone4_nudge,omitempty"`
	Notice        *events.NoticePayload         `json:"notice,omitempty"`
	AskUser       *events.AskUserRequestPayload `json:"ask_user,omitempty"`
	RunError      *events.RunErrorPayload       `json:"run_error,omitempty"`
	StopAskUser   bool                          `json:"stop_ask_user,omitempty"`
	Err           error                         `json:"-"`
}

// Guard is a thread-safe 5-tuple sliding-window doom-loop circuit breaker.
type Guard struct {
	mu                 sync.Mutex
	cfg                Config
	window             []StepFingerprint
	mutationEpoch      uint64
	lastWorkspaceState string
	seenOutputs        map[string]struct{}
	zeroProgressStreak int
	warnedEpisodes     map[string]bool // prevents spamming Zone 4 nudges for the same episode
	triggersCounter    *telemetry.CounterVec
	reqSeq             atomic.Uint64
}

// NewGuard constructs a Guard with normalized thresholds and optional telemetry/audit sinks.
func NewGuard(cfg Config) (*Guard, error) {
	norm := normalizeConfig(cfg)
	var counter *telemetry.CounterVec
	if norm.Registry != nil {
		var err error
		counter, err = norm.Registry.RegisterCounterVec(telemetry.MetricOpts{
			Name:   "gag_loopguard_triggers_total",
			Help:   "Total doom-loop breaker triggers partitioned by loop kind and escalation level.",
			Labels: []string{"kind", "level"},
		})
		if err != nil {
			return nil, err
		}
	}
	return &Guard{
		cfg:             norm,
		seenOutputs:     make(map[string]struct{}),
		warnedEpisodes:  make(map[string]bool),
		triggersCounter: counter,
	}, nil
}

// NotifyWorkspaceMutated increments the internal workspace mutation epoch and clears
// stagnant zero-progress tracking (used when an edit/patch/write changes workspace state).
func (g *Guard) NotifyWorkspaceMutated(newStateHash ...string) uint64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.mutationEpoch++
	if len(newStateHash) > 0 && newStateHash[0] != "" {
		g.lastWorkspaceState = fmt.Sprintf("%d:%s", g.mutationEpoch, newStateHash[0])
	} else {
		g.lastWorkspaceState = strconv.FormatUint(g.mutationEpoch, 10)
	}
	g.seenOutputs = make(map[string]struct{})
	g.zeroProgressStreak = 0
	g.warnedEpisodes = make(map[string]bool)
	return g.mutationEpoch
}

// Reset clears the sliding window, streak counters, and warning latches (e.g. when
// a user interactively chooses "reset and continue" after an ask_user pause).
func (g *Guard) Reset() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.window = nil
	g.seenOutputs = make(map[string]struct{})
	g.zeroProgressStreak = 0
	g.warnedEpisodes = make(map[string]bool)
}

// WindowLen returns the number of entries currently stored in the sliding window.
func (g *Guard) WindowLen() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.window)
}

// Observe records obs into the bounded sliding window and evaluates all 3 loop patterns:
//  1. Repeated identical failure without workspace progress
//  2. A-B-A-B (period 2) or A-B-C-A-B-C (period 3) alternating oscillation without net progress
//  3. Zero-progress token burn (unchanging workspace state, no new evidence, no task progress)
func (g *Guard) Observe(ctx context.Context, obs Observation) Decision {
	g.mu.Lock()
	if !g.cfg.Enabled {
		g.mu.Unlock()
		return Decision{Level: LevelNone}
	}

	fp := g.buildFingerprintLocked(obs)

	// Track workspace state progression and zero-progress streak.
	stateChanged := g.lastWorkspaceState != "" && fp.WorkspaceStateHash != g.lastWorkspaceState
	if stateChanged {
		g.seenOutputs = make(map[string]struct{})
		g.zeroProgressStreak = 0
		g.warnedEpisodes = make(map[string]bool)
	}
	g.lastWorkspaceState = fp.WorkspaceStateHash

	isTaskProgress := fp.TaskProgress || strings.EqualFold(strings.TrimSpace(fp.ToolName), "update_task_list")
	if isTaskProgress {
		g.zeroProgressStreak = 0
		g.warnedEpisodes = make(map[string]bool)
	} else if !stateChanged {
		if fp.OutputHash == "" {
			// Empty output carries zero new evidence.
			g.zeroProgressStreak++
		} else if _, alreadySeen := g.seenOutputs[fp.OutputHash]; alreadySeen {
			// Repeated output with unchanged workspace state.
			if g.zeroProgressStreak == 0 {
				// Credit the initial baseline call plus this duplicate call so N identical
				// calls hit warn at step N == ZeroProgressWarn and break at N == ZeroProgressBreak.
				g.zeroProgressStreak = 2
			} else {
				g.zeroProgressStreak++
			}
		} else {
			// Novel output discovered (e.g., pagination page N+1 or distinct search query).
			g.seenOutputs[fp.OutputHash] = struct{}{}
			g.zeroProgressStreak = 0
		}
	} else {
		// Record baseline output for the newly mutated workspace state.
		if fp.OutputHash != "" {
			g.seenOutputs[fp.OutputHash] = struct{}{}
		}
	}

	// Append to bounded sliding window.
	g.window = append(g.window, fp)
	if len(g.window) > g.cfg.WindowSize {
		excess := len(g.window) - g.cfg.WindowSize
		g.window = g.window[excess:]
	}

	// Evaluate the 3 loop patterns in priority order:
	// Pattern 1: Repeated identical failure
	// Pattern 2: Alternating oscillation (period 2 or 3)
	// Pattern 3: Zero-progress token burn
	dec := g.evaluatePatternsLocked(obs.LeafEntryID)
	counter := g.triggersCounter
	sink := g.cfg.AuditSink
	cfg := g.cfg
	g.mu.Unlock()

	if dec.Level != LevelNone {
		if counter != nil {
			counter.Inc(string(dec.Kind), string(dec.Level))
		}
		if sink != nil {
			evType := "loopguard.warn"
			highRisk := false
			exitCode := 0
			if dec.Level == LevelBreak {
				evType = "loopguard.break"
				highRisk = true
				if cfg.Mode != ModeInteractive {
					exitCode = CLIExitCodeLoopCircuitOpen
				}
			}
			_ = sink.Record(ctx, audit.Event{
				EventType:           evType,
				ActorID:             cfg.ActorID,
				TenantID:            cfg.TenantID,
				SessionID:           cfg.SessionID,
				RunID:               cfg.RunID,
				ToolName:            obs.ToolName,
				RedactedArgsSummary: fmt.Sprintf("kind=%s level=%s count=%d/%d %s", dec.Kind, dec.Level, dec.Count, dec.Threshold, dec.WindowSummary),
				ArgsSHA256:          dec.Fingerprint,
				ExitCode:            exitCode,
			}, highRisk)
		}
	}

	return dec
}

func (g *Guard) buildFingerprintLocked(obs Observation) StepFingerprint {
	argsHash := strings.TrimSpace(obs.NormalizedArgsHash)
	if argsHash == "" {
		argsHash = CanonicalArgsHash(obs.Args)
	}

	isErr := obs.IsError || strings.TrimSpace(obs.ErrorCode) != "" || strings.TrimSpace(obs.ErrorMessage) != ""
	var errKey string
	if isErr {
		errKey = NormalizedErrorHash(obs.ErrorCode, obs.ErrorMessage)
	}

	outHash := strings.TrimSpace(obs.OutputHash)
	if outHash == "" && obs.Output != "" {
		outHash = sha256Hex(obs.Output)
	}

	var wsState string
	switch {
	case obs.WorkspaceStateHash != "" && obs.WorkspaceMutationEpoch > 0:
		wsState = fmt.Sprintf("%d:%s", obs.WorkspaceMutationEpoch, obs.WorkspaceStateHash)
	case obs.WorkspaceStateHash != "":
		if g.mutationEpoch > 0 {
			wsState = fmt.Sprintf("%d:%s", g.mutationEpoch, obs.WorkspaceStateHash)
		} else {
			wsState = obs.WorkspaceStateHash
		}
	case obs.WorkspaceMutationEpoch > 0:
		wsState = strconv.FormatUint(obs.WorkspaceMutationEpoch, 10)
	default:
		wsState = strconv.FormatUint(g.mutationEpoch, 10)
	}

	return StepFingerprint{
		ToolName:           strings.TrimSpace(obs.ToolName),
		NormalizedArgsHash: argsHash,
		IsError:            isErr,
		ErrorCode:          errKey,
		OutputHash:         outHash,
		WorkspaceStateHash: wsState,
		TaskProgress:       obs.TaskProgress,
	}
}

func (g *Guard) evaluatePatternsLocked(leafEntryID string) Decision {
	// Candidate triggers across the 3 classes; pick highest Level (Break > Warn).
	type candidate struct {
		level       Level
		kind        LoopKind
		count       int
		threshold   int
		fingerprint string
		summary     string
	}
	best := candidate{level: LevelNone}

	consider := func(c candidate) {
		if c.level == LevelNone || c.level == "" {
			return
		}
		if best.level == LevelNone || best.level == "" || (c.level == LevelBreak && best.level != LevelBreak) {
			best = c
		}
	}

	// 1. Repeated identical failure without workspace state change.
	if repCount, fpStr, tool := g.detectRepeatFailureLocked(); repCount >= g.cfg.RepeatFailWarn {
		lvl := LevelWarn
		thr := g.cfg.RepeatFailWarn
		if repCount >= g.cfg.RepeatFailBreak {
			lvl = LevelBreak
			thr = g.cfg.RepeatFailBreak
		}
		consider(candidate{
			level:       lvl,
			kind:        LoopKindRepeatFailure,
			count:       repCount,
			threshold:   thr,
			fingerprint: fpStr,
			summary:     fmt.Sprintf("tool %q failed identically %d consecutive times with unchanged workspace state", tool, repCount),
		})
	}

	// 2. A-B-A-B (period 2) or A-B-C-A-B-C (period 3) alternating oscillation without net progress.
	if cycles, period, fpStr, toolsSummary := g.detectOscillationLocked(); cycles >= g.cfg.OscillationWarn {
		lvl := LevelWarn
		thr := g.cfg.OscillationWarn
		if cycles >= g.cfg.OscillationBreak {
			lvl = LevelBreak
			thr = g.cfg.OscillationBreak
		}
		consider(candidate{
			level:       lvl,
			kind:        LoopKindOscillation,
			count:       cycles,
			threshold:   thr,
			fingerprint: fpStr,
			summary:     fmt.Sprintf("period-%d tool oscillation (%s) repeated for %d cycles without net workspace progress", period, toolsSummary, cycles),
		})
	}

	// 3. Zero-progress token burn.
	if g.zeroProgressStreak >= g.cfg.ZeroProgressWarn {
		lvl := LevelWarn
		thr := g.cfg.ZeroProgressWarn
		if g.zeroProgressStreak >= g.cfg.ZeroProgressBreak {
			lvl = LevelBreak
			thr = g.cfg.ZeroProgressBreak
		}
		last := g.window[len(g.window)-1]
		fpStr := sha256Hex("zero_progress|" + last.WorkspaceStateHash + "|" + last.OutputHash)
		consider(candidate{
			level:       lvl,
			kind:        LoopKindZeroProgress,
			count:       g.zeroProgressStreak,
			threshold:   thr,
			fingerprint: fpStr,
			summary:     fmt.Sprintf("%d consecutive steps with unchanged workspace state, repeating outputs, and no task progress", g.zeroProgressStreak),
		})
	}

	if best.level == LevelNone || best.level == "" {
		return Decision{Level: LevelNone}
	}

	return g.materializeDecisionLocked(best.level, best.kind, best.count, best.threshold, best.fingerprint, best.summary, leafEntryID)
}

func (g *Guard) detectRepeatFailureLocked() (count int, fingerprint string, toolName string) {
	n := len(g.window)
	if n == 0 {
		return 0, "", ""
	}
	last := g.window[n-1]
	if !last.IsError {
		return 0, "", ""
	}

	count = 1
	for i := n - 2; i >= 0; i-- {
		cur := g.window[i]
		if !cur.IsError ||
			cur.ToolName != last.ToolName ||
			cur.NormalizedArgsHash != last.NormalizedArgsHash ||
			cur.ErrorCode != last.ErrorCode ||
			cur.WorkspaceStateHash != last.WorkspaceStateHash {
			break
		}
		count++
	}
	fp := sha256Hex("repeat_failure|" + last.ToolName + "|" + last.NormalizedArgsHash + "|" + last.ErrorCode + "|" + last.WorkspaceStateHash)
	return count, fp, last.ToolName
}

func (g *Guard) detectOscillationLocked() (cycles int, period int, fingerprint string, toolsSummary string) {
	n := len(g.window)
	if n < 4 {
		return 0, 0, "", ""
	}

	bestCycles := 0
	bestPeriod := 0
	bestFP := ""
	bestSummary := ""

	for _, p := range []int{2, 3} {
		if n < p*2 {
			continue
		}
		cycleTail := g.window[n-p:]

		// Reject degenerate A-A or A-A-A (handled by RepeatFailure / ZeroProgress).
		allSame := true
		for i := 1; i < p; i++ {
			if !sameAction(cycleTail[0], cycleTail[i]) {
				allSame = false
				break
			}
		}
		if allSame {
			continue
		}

		// Count complete consecutive matching cycles from the tail backward.
		matchedCycles := 1
		for start := n - 2*p; start >= 0; start -= p {
			match := true
			for k := 0; k < p; k++ {
				prevStep := g.window[start+k]
				tailStep := cycleTail[k]
				if !sameAction(prevStep, tailStep) {
					match = false
					break
				}
				// Require zero net workspace progress across the cycle:
				// either workspace state is stagnant or toggled back to identical state!
				if prevStep.WorkspaceStateHash != tailStep.WorkspaceStateHash {
					match = false
					break
				}
				// Also require non-novel outputs across cycles (so changing outputs don't false-trigger).
				if prevStep.OutputHash != tailStep.OutputHash {
					match = false
					break
				}
			}
			if !match {
				break
			}
			matchedCycles++
		}

		if matchedCycles >= 2 && matchedCycles > bestCycles {
			bestCycles = matchedCycles
			bestPeriod = p
			names := make([]string, p)
			var fpBuf strings.Builder
			fpBuf.WriteString("oscillation:")
			fpBuf.WriteString(strconv.Itoa(p))
			for k := 0; k < p; k++ {
				names[k] = cycleTail[k].ToolName
				fpBuf.WriteByte('|')
				fpBuf.WriteString(cycleTail[k].ToolName)
				fpBuf.WriteByte(':')
				fpBuf.WriteString(cycleTail[k].NormalizedArgsHash)
			}
			bestFP = sha256Hex(fpBuf.String())
			bestSummary = strings.Join(names, " <-> ")
		}
	}

	return bestCycles, bestPeriod, bestFP, bestSummary
}

func sameAction(a, b StepFingerprint) bool {
	return a.ToolName == b.ToolName &&
		a.NormalizedArgsHash == b.NormalizedArgsHash &&
		a.IsError == b.IsError &&
		a.ErrorCode == b.ErrorCode
}

func (g *Guard) materializeDecisionLocked(level Level, kind LoopKind, count, threshold int, fp, summary, leafEntryID string) Decision {
	dec := Decision{
		Level:         level,
		Kind:          kind,
		Count:         count,
		Threshold:     threshold,
		Fingerprint:   fp,
		WindowSummary: summary,
	}

	shortFP := fp
	if len(shortFP) > 12 {
		shortFP = shortFP[:12]
	}

	if level == LevelWarn {
		episodeKey := string(kind) + "|" + fp
		if !g.warnedEpisodes[episodeKey] {
			g.warnedEpisodes[episodeKey] = true
			dec.Zone4Nudge = fmt.Sprintf("[LOOPGUARD WARNING: %s] %s (fingerprint=%s). Do NOT repeat the exact same tool call or arguments; inspect the failure, change approach, or ask the user for clarification.",
				kind, summary, shortFP)
			dec.Notice = &events.NoticePayload{
				Level:   "warning",
				Code:    "LOOPGUARD_WARN",
				Message: fmt.Sprintf("Detected potential %s loop: %s", kind, summary),
				Details: map[string]any{
					"kind":        string(kind),
					"count":       count,
					"threshold":   threshold,
					"fingerprint": fp,
				},
			}
		}
		return dec
	}

	// LevelBreak handling: Interactive -> ask_user.request; Headless/Subagent -> run.error + ErrLoopCircuitOpen.
	if g.cfg.Mode == ModeInteractive {
		reqID := fmt.Sprintf("loop-ask-%d", g.reqSeq.Add(1))
		dec.StopAskUser = true
		dec.AskUser = &events.AskUserRequestPayload{
			RequestID: reqID,
			Title:     fmt.Sprintf("LoopGuard paused execution (%s)", kind),
			Questions: []events.AskUserQuestion{
				{
					ID:         "loopguard_action",
					Prompt:     fmt.Sprintf("%s (fingerprint: %s). How would you like to proceed?", summary, shortFP),
					AllowOther: true,
					Options: []events.AskUserOption{
						{
							ID:          "provide_guidance",
							Label:       "Provide new direction and continue",
							Description: "Supply guidance to break out of the repeating pattern.",
							Recommended: true,
						},
						{
							ID:          "reset_and_continue",
							Label:       "Reset loop window and retry",
							Description: "Clear loopguard history and allow the agent to continue.",
						},
						{
							ID:          "abort",
							Label:       "Stop run safely",
							Description: "Pause and preserve the current checkpoint for later --resume.",
						},
					},
				},
			},
		}
		return dec
	}

	// Headless / CI / Subagent fail-closed circuit open.
	errObj := &CircuitOpenError{
		Code:            "ERR_LOOP_CIRCUIT_OPEN",
		LoopKind:        kind,
		LoopFingerprint: fp,
		WindowSummary:   summary,
		LeafEntryID:     leafEntryID,
		Resumable:       true,
		CLIExitCode:     CLIExitCodeLoopCircuitOpen,
	}
	dec.Err = errObj
	dec.RunError = &events.RunErrorPayload{
		Code:         errObj.Code,
		Message:      errObj.Error(),
		PartialSaved: true,
		Resumable:    true,
		LeafEntryID:  leafEntryID,
		Details: map[string]any{
			"loop_kind":        string(kind),
			"loop_fingerprint": fp,
			"window_summary":   summary,
			"count":            count,
			"threshold":        threshold,
			"cli_exit_code":    CLIExitCodeLoopCircuitOpen,
		},
	}
	return dec
}

// CanonicalArgsHash computes a deterministic SHA-256 hex hash over args after
// recursively sorting all object keys so semantically identical JSON produces
// identical hashes regardless of key insertion order or whitespace.
func CanonicalArgsHash(args any) string {
	if args == nil {
		return sha256Hex("null")
	}
	var normalized any
	switch v := args.(type) {
	case string:
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			return sha256Hex("")
		}
		if json.Valid([]byte(trimmed)) {
			if err := json.Unmarshal([]byte(trimmed), &normalized); err == nil {
				return sha256Hex(string(marshalCanonicalJSON(normalized)))
			}
		}
		return sha256Hex(trimmed)
	case []byte:
		trimmed := bytes.TrimSpace(v)
		if len(trimmed) == 0 {
			return sha256Hex("")
		}
		if json.Valid(trimmed) {
			if err := json.Unmarshal(trimmed, &normalized); err == nil {
				return sha256Hex(string(marshalCanonicalJSON(normalized)))
			}
		}
		return sha256Hex(string(trimmed))
	default:
		raw, err := json.Marshal(v)
		if err != nil {
			return sha256Hex(fmt.Sprintf("%v", v))
		}
		if err := json.Unmarshal(raw, &normalized); err != nil {
			return sha256Hex(string(raw))
		}
		return sha256Hex(string(marshalCanonicalJSON(normalized)))
	}
}

func marshalCanonicalJSON(v any) []byte {
	var buf bytes.Buffer
	writeCanonicalJSON(&buf, v)
	return buf.Bytes()
}

func writeCanonicalJSON(buf *bytes.Buffer, v any) {
	switch val := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			kb, _ := json.Marshal(k)
			buf.Write(kb)
			buf.WriteByte(':')
			writeCanonicalJSON(buf, val[k])
		}
		buf.WriteByte('}')
	case []any:
		buf.WriteByte('[')
		for i, elem := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeCanonicalJSON(buf, elem)
		}
		buf.WriteByte(']')
	default:
		b, _ := json.Marshal(val)
		buf.Write(b)
	}
}

var (
	reISOTimestamp = regexp.MustCompile(`\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b`)
	reHexAddress   = regexp.MustCompile(`\b0x[0-9a-fA-F]{6,16}\b`)
	reUUID         = regexp.MustCompile(`\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b`)
	reTempPath     = regexp.MustCompile(`(?:/tmp|/var/folders|/private/tmp)/[^\s:'"]+`)
	reLineCol      = regexp.MustCompile(`:\d+(?::\d+)?\b`)
	rePID          = regexp.MustCompile(`(?i)\bpid[=:\s]+\d+\b`)
	reMultiSpace   = regexp.MustCompile(`\s+`)
)

// NormalizeError strips volatile timestamps, hex memory addresses, UUIDs, temporary
// directory paths, volatile line/column numbers, and PIDs from an error message so
// equivalent recurring failures hash identically.
func NormalizeError(msg string) string {
	s := strings.TrimSpace(msg)
	if s == "" {
		return ""
	}
	s = reISOTimestamp.ReplaceAllString(s, "<TS>")
	s = reUUID.ReplaceAllString(s, "<UUID>")
	s = reHexAddress.ReplaceAllString(s, "<ADDR>")
	s = reTempPath.ReplaceAllString(s, "<TMP>")
	s = reLineCol.ReplaceAllString(s, ":<LINE>")
	s = rePID.ReplaceAllString(s, "pid=<PID>")
	s = reMultiSpace.ReplaceAllString(s, " ")
	return strings.TrimSpace(s)
}

// NormalizedErrorHash hashes errorCode + NormalizeError(errorMessage).
func NormalizedErrorHash(errorCode, errorMessage string) string {
	code := strings.TrimSpace(errorCode)
	norm := NormalizeError(errorMessage)
	if code == "" && norm == "" {
		return "error"
	}
	return sha256Hex(code + "|" + norm)
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

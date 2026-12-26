package scratch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync"

	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/spi"
)

// ToolDescriptor describes tool metadata including subagent-only visibility.
type ToolDescriptor struct {
	Name                  string `json:"name"`
	Description           string `json:"description"`
	VisibleOnlyToSubagent bool   `json:"visible_only_to_subagent"`
}

// SubmitSummaryToolDescriptor returns the canonical subagent-only descriptor for submit_summary.
func SubmitSummaryToolDescriptor() ToolDescriptor {
	return ToolDescriptor{
		Name:                  "submit_summary",
		Description:           "Submit structured, redacted findings and early-stop the subagent loop.",
		VisibleOnlyToSubagent: true,
	}
}

// FilterToolsForScope returns only tools visible to the caller scope.
// Top-level parent sessions (isSubagent=false) never see VisibleOnlyToSubagent tools such as submit_summary.
func FilterToolsForScope(tools []ToolDescriptor, isSubagent bool) []ToolDescriptor {
	out := make([]ToolDescriptor, 0, len(tools))
	for _, t := range tools {
		if t.VisibleOnlyToSubagent && !isSubagent {
			continue
		}
		out = append(out, t)
	}
	return out
}

// EvidenceItem captures one structured citation submitted by a subagent.
type EvidenceItem struct {
	File   string `json:"file"`
	Symbol string `json:"symbol"`
	Line   int    `json:"line"`
	Detail string `json:"detail"`
	URL    string `json:"url"`
}

// SubmitSummaryInput is the raw input schema passed by a subagent to submit_summary.
type SubmitSummaryInput struct {
	Summary     string         `json:"summary"`
	KeyFindings []string       `json:"key_findings"`
	Evidence    []EvidenceItem `json:"evidence"`
	Metrics     map[string]any `json:"metrics"`
	Gaps        []string       `json:"gaps"`
	AttachFiles []string       `json:"attach_files"`
}

// AttachedFileSnapshot holds an immutable, redacted snapshot of a scratch file taken BEFORE cleanup.
type AttachedFileSnapshot struct {
	Path          string `json:"path"`
	SizeBytes     int    `json:"size_bytes"`
	SHA256        string `json:"sha256"`
	Content       string `json:"content"`
	Truncated     bool   `json:"truncated"`
	RedactedCount int    `json:"redacted_count"`
}

// WorkspaceDiffSummary strongly associates isolated sandbox mutations and patch artifacts.
type WorkspaceDiffSummary struct {
	BaseTreeHash      string   `json:"base_tree_hash"`
	HeadTreeHash      string   `json:"head_tree_hash"`
	BaseCommitSHA     string   `json:"base_commit_sha,omitempty"`
	Added             []string `json:"added"`
	Modified          []string `json:"modified"`
	Deleted           []string `json:"deleted"`
	Renamed           []string `json:"renamed"`
	ChangedFilesCount int      `json:"changed_files_count"`
	TotalInsertions   int      `json:"total_insertions"`
	TotalDeletions    int      `json:"total_deletions"`
	PatchArtifactID   string   `json:"patch_artifact_id,omitempty"`
}

// BuildWorkspaceDiffSummary derives a compact, non-nil WorkspaceDiffSummary from spi.WorkspaceDiff.
// Returns nil only when diff is nil or contains zero mutations.
func BuildWorkspaceDiffSummary(diff *spi.WorkspaceDiff, patchArtifactID string) *WorkspaceDiffSummary {
	if diff == nil {
		return nil
	}
	added := nonNilStrings(diff.Added)
	modified := nonNilStrings(diff.Modified)
	deleted := nonNilStrings(diff.Deleted)
	renamed := nonNilStrings(diff.Renamed)

	changed := len(added) + len(modified) + len(deleted) + len(renamed)
	if changed == 0 && len(diff.Files) == 0 && diff.UnifiedPatch == "" {
		return nil
	}
	if changed == 0 {
		changed = len(diff.Files)
	}
	var ins, del int
	for _, f := range diff.Files {
		ins += f.Insertions
		del += f.Deletions
	}
	return &WorkspaceDiffSummary{
		BaseTreeHash:      diff.BaseTreeHash,
		HeadTreeHash:      diff.HeadTreeHash,
		BaseCommitSHA:     diff.BaseCommitSHA,
		Added:             added,
		Modified:          modified,
		Deleted:           deleted,
		Renamed:           renamed,
		ChangedFilesCount: changed,
		TotalInsertions:   ins,
		TotalDeletions:    del,
		PatchArtifactID:   patchArtifactID,
	}
}

// SubmittedSummary is the normalized, redacted, bounded summary payload returned to the parent.
// Every slice and map field is guaranteed non-nil so JSON output never contains null arrays/objects.
type SubmittedSummary struct {
	SummarySource        string                 `json:"summary_source"`
	StopReason           string                 `json:"stop_reason"`
	TerminationReason    string                 `json:"termination_reason"`
	Summary              string                 `json:"summary"`
	KeyFindings          []string               `json:"key_findings"`
	Evidence             []EvidenceItem         `json:"evidence"`
	Metrics              map[string]any         `json:"metrics"`
	Gaps                 []string               `json:"gaps"`
	AttachFiles          []AttachedFileSnapshot `json:"attach_files"`
	RedactedCount        int                    `json:"redacted_count"`
	TruncatedFields      []string               `json:"truncated_fields"`
	WorkspaceDiffSummary *WorkspaceDiffSummary  `json:"workspace_diff_summary,omitempty"`
	PatchArtifactID      string                 `json:"patch_artifact_id,omitempty"`
}

// FieldViolation describes one field-level schema bound error returned in strict mode.
type FieldViolation struct {
	Field   string `json:"field"`
	Actual  int    `json:"actual"`
	Limit   int    `json:"limit"`
	Message string `json:"message"`
}

// SummaryValidationError reports one or more field bound violations so the model can correct its call.
type SummaryValidationError struct {
	Violations []FieldViolation `json:"violations"`
}

func (e *SummaryValidationError) Error() string {
	parts := make([]string, len(e.Violations))
	for i, v := range e.Violations {
		parts[i] = fmt.Sprintf("%s (%s)", v.Field, v.Message)
	}
	return "submit_summary validation failed: " + strings.Join(parts, "; ")
}

// SubmitSummaryOptions configures redaction, bounds handling, and scope enforcement.
type SubmitSummaryOptions struct {
	IsSubagent   bool
	StrictBounds bool
	Scratch      *ScratchDir
	Redactor     *redactor.Redactor
	Diff         *spi.WorkspaceDiff
	PatchID      string
}

// ValidateSubmitSummaryInput performs strict pre-submission schema bound checks and returns
// a *SummaryValidationError listing every violated ceiling.
func ValidateSubmitSummaryInput(in SubmitSummaryInput, scratch *ScratchDir) error {
	var violations []FieldViolation
	if len(in.Summary) > MaxSummaryBytes {
		violations = append(violations, FieldViolation{
			Field:   "summary",
			Actual:  len(in.Summary),
			Limit:   MaxSummaryBytes,
			Message: fmt.Sprintf("%d bytes exceeds limit %d", len(in.Summary), MaxSummaryBytes),
		})
	}
	if len(in.KeyFindings) > MaxKeyFindings {
		violations = append(violations, FieldViolation{
			Field:   "key_findings",
			Actual:  len(in.KeyFindings),
			Limit:   MaxKeyFindings,
			Message: fmt.Sprintf("%d items exceeds limit %d", len(in.KeyFindings), MaxKeyFindings),
		})
	}
	if len(in.Evidence) > MaxEvidenceItems {
		violations = append(violations, FieldViolation{
			Field:   "evidence",
			Actual:  len(in.Evidence),
			Limit:   MaxEvidenceItems,
			Message: fmt.Sprintf("%d items exceeds limit %d", len(in.Evidence), MaxEvidenceItems),
		})
	}
	if len(in.Metrics) > 0 {
		raw, err := json.Marshal(in.Metrics)
		if err != nil {
			violations = append(violations, FieldViolation{
				Field:   "metrics",
				Message: "unserializable metrics: " + err.Error(),
			})
		} else if len(raw) > MaxMetricsBytes {
			violations = append(violations, FieldViolation{
				Field:   "metrics",
				Actual:  len(raw),
				Limit:   MaxMetricsBytes,
				Message: fmt.Sprintf("%d bytes exceeds limit %d", len(raw), MaxMetricsBytes),
			})
		}
	}
	if len(in.Gaps) > MaxGaps {
		violations = append(violations, FieldViolation{
			Field:   "gaps",
			Actual:  len(in.Gaps),
			Limit:   MaxGaps,
			Message: fmt.Sprintf("%d items exceeds limit %d", len(in.Gaps), MaxGaps),
		})
	}
	if len(in.AttachFiles) > MaxAttachFiles {
		violations = append(violations, FieldViolation{
			Field:   "attach_files",
			Actual:  len(in.AttachFiles),
			Limit:   MaxAttachFiles,
			Message: fmt.Sprintf("%d files exceeds limit %d", len(in.AttachFiles), MaxAttachFiles),
		})
	}
	if scratch != nil {
		for _, p := range in.AttachFiles {
			raw, err := scratch.ReadFile(p)
			if err != nil {
				violations = append(violations, FieldViolation{
					Field:   "attach_files",
					Message: fmt.Sprintf("unreadable attachment %q: %v", p, err),
				})
				continue
			}
			if len(raw) > MaxAttachFileBytes {
				violations = append(violations, FieldViolation{
					Field:   "attach_files." + p,
					Actual:  len(raw),
					Limit:   MaxAttachFileBytes,
					Message: fmt.Sprintf("attachment %q is %d bytes (max %d)", p, len(raw), MaxAttachFileBytes),
				})
			}
		}
	}
	if len(violations) > 0 {
		return &SummaryValidationError{Violations: violations}
	}
	return nil
}

// SubmitSummary processes a submit_summary tool call:
// 1. Enforces subagent-only visibility.
// 2. Validates or safely truncates all fields against frozen ceilings.
// 3. Snapshots referenced scratch attachments BEFORE directory cleanup.
// 4. Redacts ALL fields (summary, key_findings, evidence, metrics, gaps, attach_files) via pkg/security/redactor.
// 5. Associates isolated WorkspaceDiff & patch_artifact_id when present.
func SubmitSummary(in SubmitSummaryInput, opts SubmitSummaryOptions) (SubmittedSummary, error) {
	if !opts.IsSubagent {
		return SubmittedSummary{}, ErrToolNotVisible
	}
	red := opts.Redactor
	if red == nil {
		red = redactor.New()
	}
	if opts.StrictBounds {
		if err := ValidateSubmitSummaryInput(in, opts.Scratch); err != nil {
			return SubmittedSummary{}, err
		}
	}

	truncatedFields := make([]string, 0)
	totalRedactions := 0

	// 1. Summary
	redSummary, hits := red.RedactString(in.Summary)
	totalRedactions += hits
	cleanSummary, trunc := TruncateUTF8(redSummary, MaxSummaryBytes)
	if trunc {
		truncatedFields = append(truncatedFields, "summary")
	}

	// 2. KeyFindings
	findingsIn := in.KeyFindings
	if len(findingsIn) > MaxKeyFindings {
		findingsIn = findingsIn[:MaxKeyFindings]
		truncatedFields = append(truncatedFields, "key_findings")
	}
	findings := make([]string, 0, len(findingsIn))
	for _, f := range findingsIn {
		rf, h := red.RedactString(f)
		totalRedactions += h
		rf, fTrunc := TruncateUTF8(rf, 1024)
		if fTrunc {
			truncatedFields = appendUnique(truncatedFields, "key_findings")
		}
		findings = append(findings, rf)
	}

	// 3. Evidence
	evIn := in.Evidence
	if len(evIn) > MaxEvidenceItems {
		evIn = evIn[:MaxEvidenceItems]
		truncatedFields = append(truncatedFields, "evidence")
	}
	evidence := make([]EvidenceItem, 0, len(evIn))
	for _, ev := range evIn {
		file, h1 := red.RedactString(ev.File)
		sym, h2 := red.RedactString(ev.Symbol)
		detail, h3 := red.RedactString(ev.Detail)
		rawURL := ev.URL
		uRedacted, h4 := red.RedactString(rawURL)
		if rawURL != "" {
			sanitized := redactor.SanitizeURL(rawURL)
			if sanitized != rawURL {
				uRedacted, _ = red.RedactString(sanitized)
				if h4 == 0 {
					h4 = 1
				}
			}
		}
		totalRedactions += h1 + h2 + h3 + h4
		detail, dTrunc := TruncateUTF8(detail, 1024)
		if dTrunc {
			truncatedFields = appendUnique(truncatedFields, "evidence")
		}
		evidence = append(evidence, EvidenceItem{
			File:   file,
			Symbol: sym,
			Line:   ev.Line,
			Detail: detail,
			URL:    uRedacted,
		})
	}

	// 4. Metrics (recursive redaction + <= 16 KiB serialized cap)
	metrics, mHits, mTrunc := redactAndBoundMetrics(in.Metrics, red, MaxMetricsBytes)
	totalRedactions += mHits
	if mTrunc {
		truncatedFields = append(truncatedFields, "metrics")
	}

	// 5. Gaps
	gapsIn := in.Gaps
	if len(gapsIn) > MaxGaps {
		gapsIn = gapsIn[:MaxGaps]
		truncatedFields = append(truncatedFields, "gaps")
	}
	gaps := make([]string, 0, len(gapsIn))
	for _, g := range gapsIn {
		rg, h := red.RedactString(g)
		totalRedactions += h
		rg, gTrunc := TruncateUTF8(rg, 1024)
		if gTrunc {
			truncatedFields = appendUnique(truncatedFields, "gaps")
		}
		gaps = append(gaps, rg)
	}

	// 6. AttachFiles (snapshot + redact BEFORE scratch cleanup)
	attachments := make([]AttachedFileSnapshot, 0)
	if len(in.AttachFiles) > 0 {
		if opts.Scratch == nil {
			return SubmittedSummary{}, fmt.Errorf("%w: attach_files requested without scratch workspace", spi.ErrInvalidArgument)
		}
		snaps, attachTrunc, err := opts.Scratch.SnapshotAttachments(
			in.AttachFiles,
			MaxAttachFiles,
			MaxAttachFileBytes,
			opts.StrictBounds,
			red,
		)
		if err != nil {
			return SubmittedSummary{}, err
		}
		attachments = snaps
		if attachTrunc {
			truncatedFields = append(truncatedFields, "attach_files")
		}
		for _, a := range attachments {
			totalRedactions += a.RedactedCount
		}
	}

	diffSummary := BuildWorkspaceDiffSummary(opts.Diff, opts.PatchID)
	patchID := opts.PatchID
	if diffSummary == nil {
		patchID = ""
	}

	return SubmittedSummary{
		SummarySource:        SummarySourceSubmitted,
		StopReason:           StopReasonSummarySubmitted,
		TerminationReason:    StopReasonSummarySubmitted,
		Summary:              cleanSummary,
		KeyFindings:          findings,
		Evidence:             evidence,
		Metrics:              metrics,
		Gaps:                 gaps,
		AttachFiles:          attachments,
		RedactedCount:        totalRedactions,
		TruncatedFields:      truncatedFields,
		WorkspaceDiffSummary: diffSummary,
		PatchArtifactID:      patchID,
	}, nil
}

func redactAndBoundMetrics(in map[string]any, red *redactor.Redactor, maxBytes int) (map[string]any, int, bool) {
	if len(in) == 0 {
		return map[string]any{}, 0, false
	}
	val, hits := redactAny(in, red)
	m, ok := val.(map[string]any)
	if !ok {
		return map[string]any{}, hits, false
	}
	raw, err := json.Marshal(m)
	if err == nil && len(raw) <= maxBytes {
		return m, hits, false
	}
	// Deterministically drop largest/last keys until serialized JSON <= maxBytes.
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	bounded := make(map[string]any)
	bounded["_truncated"] = true
	for _, k := range keys {
		bounded[k] = m[k]
		cand, err := json.Marshal(bounded)
		if err != nil || len(cand) > maxBytes {
			delete(bounded, k)
		}
	}
	return bounded, hits, true
}

func redactAny(v any, red *redactor.Redactor) (any, int) {
	switch x := v.(type) {
	case string:
		return red.RedactString(x)
	case []string:
		out := make([]any, len(x))
		total := 0
		for i, s := range x {
			rs, h := red.RedactString(s)
			out[i] = rs
			total += h
		}
		return out, total
	case []any:
		out := make([]any, len(x))
		total := 0
		for i, it := range x {
			rv, h := redactAny(it, red)
			out[i] = rv
			total += h
		}
		return out, total
	case map[string]any:
		out := make(map[string]any, len(x))
		total := 0
		for k, val := range x {
			rk, hk := red.RedactString(k)
			rv, hv := redactAny(val, red)
			out[rk] = rv
			total += hk + hv
		}
		return out, total
	default:
		return v, 0
	}
}

func appendUnique(list []string, item string) []string {
	for _, x := range list {
		if x == item {
			return list
		}
	}
	return append(list, item)
}

func nonNilStrings(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

// --- Synthesized Fallback & Early-Stop Loop Controller ---

// ToolObservation records a compact summary of a recent tool execution for fallback synthesis.
type ToolObservation struct {
	ToolName string `json:"tool_name"`
	File     string `json:"file,omitempty"`
	Detail   string `json:"detail"`
	ExitCode int    `json:"exit_code,omitempty"`
}

// FallbackSynthesisInput supplies context when a subagent exits without calling submit_summary.
type FallbackSynthesisInput struct {
	TerminationReason    string
	LastAssistantMessage string
	Observations         []ToolObservation
	Err                  error
	Diff                 *spi.WorkspaceDiff
	PatchArtifactID      string
	Redactor             *redactor.Redactor
}

// SynthesizeFallbackSummary deterministically builds a complete, redacted, zero-null
// SubmittedSummary with SummarySource="synthesized" when a subagent terminates abnormally.
func SynthesizeFallbackSummary(in FallbackSynthesisInput) SubmittedSummary {
	red := in.Redactor
	if red == nil {
		red = redactor.New()
	}
	reason := strings.TrimSpace(in.TerminationReason)
	if reason == "" {
		reason = StopReasonError
	}

	totalRedactions := 0
	var summaryParts []string
	summaryParts = append(summaryParts, fmt.Sprintf("Subagent terminated without calling submit_summary (reason=%s).", reason))
	if msg := strings.TrimSpace(in.LastAssistantMessage); msg != "" {
		rMsg, h := red.RedactString(msg)
		totalRedactions += h
		summaryParts = append(summaryParts, "Last assistant message: "+rMsg)
	}
	if in.Err != nil {
		rErr, h := red.RedactString(in.Err.Error())
		totalRedactions += h
		summaryParts = append(summaryParts, "Error: "+rErr)
	}

	findings := make([]string, 0)
	evidence := make([]EvidenceItem, 0)
	// Preserve most recent observations up to frozen caps.
	startIdx := 0
	if len(in.Observations) > MaxEvidenceItems {
		startIdx = len(in.Observations) - MaxEvidenceItems
	}
	for _, obs := range in.Observations[startIdx:] {
		rDetail, h1 := red.RedactString(obs.Detail)
		rFile, h2 := red.RedactString(obs.File)
		totalRedactions += h1 + h2
		rDetail, _ = TruncateUTF8(rDetail, 512)
		evidence = append(evidence, EvidenceItem{
			File:   rFile,
			Symbol: obs.ToolName,
			Detail: rDetail,
		})
		if len(findings) < MaxKeyFindings && rDetail != "" {
			findings = append(findings, fmt.Sprintf("[%s] %s", obs.ToolName, rDetail))
		}
	}

	summaryText, _ := TruncateUTF8(strings.Join(summaryParts, "\n"), MaxSummaryBytes)
	gaps := []string{fmt.Sprintf("Subagent stopped before explicit submit_summary (%s); summary synthesized from latest observations.", reason)}
	diffSummary := BuildWorkspaceDiffSummary(in.Diff, in.PatchArtifactID)
	patchID := in.PatchArtifactID
	if diffSummary == nil {
		patchID = ""
	}

	return SubmittedSummary{
		SummarySource:        SummarySourceSynthesized,
		StopReason:           reason,
		TerminationReason:    reason,
		Summary:              summaryText,
		KeyFindings:          findings,
		Evidence:             evidence,
		Metrics:              map[string]any{"observations_captured": len(evidence)},
		Gaps:                 gaps,
		AttachFiles:          []AttachedFileSnapshot{},
		RedactedCount:        totalRedactions,
		TruncatedFields:      []string{},
		WorkspaceDiffSummary: diffSummary,
		PatchArtifactID:      patchID,
	}
}

// SubagentLoopStepResult is returned by a single simulated or real ReAct LLM step.
type SubagentLoopStepResult struct {
	AssistantMessage string
	ToolCalls        int
	SubmitInput      *SubmitSummaryInput
	Observations     []ToolObservation
	Done             bool
}

// SubagentLoopConfig governs a subagent ReAct execution with early-stop & scratch lifecycle.
type SubagentLoopConfig struct {
	MaxSteps     int
	MaxToolCalls int
	Scratch      *ScratchDir
	Redactor     *redactor.Redactor
	StrictBounds bool
	Diff         *spi.WorkspaceDiff
	PatchID      string
}

// SubagentLoopOutcome captures the terminal result of RunSubagentLoop.
type SubagentLoopOutcome struct {
	Summary      SubmittedSummary
	LLMCalls     int
	ToolCalls    int
	EarlyStopped bool
}

// RunSubagentLoop runs a bounded subagent ReAct loop with submit_summary early-stop
// (saving 1 LLM turn), pre-cleanup attachment snapshotting, deterministic fallback synthesis,
// and guaranteed defer scratch cleanup (respecting RetainScratchOnDormant).
func RunSubagentLoop(
	ctx context.Context,
	cfg SubagentLoopConfig,
	stepFn func(ctx context.Context, step int, scratch *ScratchDir) (SubagentLoopStepResult, error),
) SubagentLoopOutcome {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg.MaxSteps <= 0 {
		cfg.MaxSteps = DefaultMaxSteps
	}
	if cfg.MaxToolCalls <= 0 {
		cfg.MaxToolCalls = DefaultMaxToolCalls
	}
	if cfg.Scratch == nil {
		cfg.Scratch = NewScratchDir(ScratchConfig{})
	}
	if cfg.Redactor == nil {
		cfg.Redactor = redactor.New()
	}
	defer func() {
		_ = cfg.Scratch.Cleanup()
	}()

	var outcome SubagentLoopOutcome
	var lastMsg string
	var observations []ToolObservation
	var termReason string
	var lastErr error

	for step := 1; step <= cfg.MaxSteps; step++ {
		if err := ctx.Err(); err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				termReason = StopReasonTimeout
			} else {
				termReason = StopReasonCancelled
			}
			lastErr = err
			break
		}

		outcome.LLMCalls++
		stepRes, err := stepFn(ctx, step, cfg.Scratch)
		if stepRes.AssistantMessage != "" {
			lastMsg = stepRes.AssistantMessage
		}
		if len(stepRes.Observations) > 0 {
			observations = append(observations, stepRes.Observations...)
		}
		outcome.ToolCalls += stepRes.ToolCalls

		if err != nil {
			lastErr = err
			if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrTimeoutExceeded) {
				termReason = StopReasonTimeout
			} else if errors.Is(err, context.Canceled) {
				termReason = StopReasonCancelled
			} else {
				termReason = StopReasonError
			}
			break
		}

		// Early-stop immediately when submit_summary succeeds (saves 1 LLM turn!).
		if stepRes.SubmitInput != nil {
			submitted, subErr := SubmitSummary(*stepRes.SubmitInput, SubmitSummaryOptions{
				IsSubagent:   true,
				StrictBounds: cfg.StrictBounds,
				Scratch:      cfg.Scratch,
				Redactor:     cfg.Redactor,
				Diff:         cfg.Diff,
				PatchID:      cfg.PatchID,
			})
			if subErr == nil {
				outcome.Summary = submitted
				outcome.EarlyStopped = true
				return outcome
			}
			lastErr = subErr
			observations = append(observations, ToolObservation{
				ToolName: "submit_summary",
				Detail:   subErr.Error(),
			})
		}

		if outcome.ToolCalls > cfg.MaxToolCalls {
			termReason = StopReasonMaxToolCalls
			break
		}
		if stepRes.Done {
			termReason = StopReasonError
			break
		}
		if step == cfg.MaxSteps {
			termReason = StopReasonMaxSteps
		}
	}

	if termReason == "" {
		termReason = StopReasonMaxSteps
	}
	outcome.Summary = SynthesizeFallbackSummary(FallbackSynthesisInput{
		TerminationReason:    termReason,
		LastAssistantMessage: lastMsg,
		Observations:         observations,
		Err:                  lastErr,
		Diff:                 cfg.Diff,
		PatchArtifactID:      cfg.PatchID,
		Redactor:             cfg.Redactor,
	})
	return outcome
}

// --- Parent DispatchSubagentOutput Contract ---

// SubagentTaskResult captures one child subagent's structured outcome inside DispatchSubagentOutput.
type SubagentTaskResult struct {
	TaskID               string                `json:"task_id"`
	Name                 string                `json:"name,omitempty"`
	Role                 string                `json:"role,omitempty"`
	Status               spi.SubagentStatus    `json:"status"`
	Summary              SubmittedSummary      `json:"summary"`
	Error                string                `json:"error,omitempty"`
	Steps                int                   `json:"steps"`
	ToolCalls            int                   `json:"tool_calls"`
	DurationMS           int64                 `json:"duration_ms"`
	WorkspaceDiffSummary *WorkspaceDiffSummary `json:"workspace_diff_summary,omitempty"`
	PatchArtifactID      string                `json:"patch_artifact_id,omitempty"`
}

// DispatchTelemetry captures scheduler concurrency and KV-cache metrics returned to the parent.
type DispatchTelemetry struct {
	PeakConcurrency int     `json:"peak_concurrency"`
	GoroutineCount  int     `json:"goroutine_count"`
	ProcessCount    int     `json:"process_count"`
	PrefixReused    bool    `json:"prefix_reused"`
	CacheHitPct     float64 `json:"cache_hit_pct"`
	PID             int     `json:"pid"`
}

// DispatchSubagentOutput is the aggregated structured result returned to the parent Agent.
type DispatchSubagentOutput struct {
	Results             []SubagentTaskResult `json:"results"`
	AggregatedSummary   string               `json:"aggregated_summary"`
	AggregatedTruncated bool                 `json:"aggregated_truncated"`
	PeakConcurrency     int                  `json:"peak_concurrency"`
	GoroutineCount      int                  `json:"goroutine_count"`
	ProcessCount        int                  `json:"process_count"`
	PrefixReused        bool                 `json:"prefix_reused"`
	CacheHitPct         float64              `json:"cache_hit_pct"`
	PID                 int                  `json:"pid"`
	TotalTasks          int                  `json:"total_tasks"`
	SucceededTasks      int                  `json:"succeeded_tasks"`
	FailedTasks         int                  `json:"failed_tasks"`
}

// BuildDispatchSubagentOutput aggregates child subagent results into a redacted,
// <= 16 KiB Markdown summary with complete scheduler telemetry and zero nil slices.
func BuildDispatchSubagentOutput(
	results []SubagentTaskResult,
	telem DispatchTelemetry,
	red *redactor.Redactor,
) (DispatchSubagentOutput, error) {
	if len(results) > DefaultMaxTasks {
		return DispatchSubagentOutput{}, fmt.Errorf("%w: %d results exceed max_tasks=%d", ErrBatchLimitExceeded, len(results), DefaultMaxTasks)
	}
	if red == nil {
		red = redactor.New()
	}

	normalized := make([]SubagentTaskResult, len(results))
	var succeeded, failed int
	var md strings.Builder
	md.WriteString("## Subagent Aggregated Summary\n\n")

	for i, r := range results {
		nr := normalizeTaskResult(r)
		if nr.Status == spi.SubagentStatusCompleted {
			succeeded++
		} else {
			failed++
		}
		normalized[i] = nr

		label := nr.Name
		if label == "" {
			label = nr.TaskID
		}
		md.WriteString(fmt.Sprintf("### %d. %s (`%s`, source=`%s`, stop=`%s`)\n",
			i+1, label, nr.Status, nr.Summary.SummarySource, nr.Summary.StopReason))
		if nr.Summary.Summary != "" {
			md.WriteString(nr.Summary.Summary)
			md.WriteString("\n")
		}
		for _, f := range nr.Summary.KeyFindings {
			md.WriteString("- ")
			md.WriteString(f)
			md.WriteString("\n")
		}
		if nr.WorkspaceDiffSummary != nil {
			md.WriteString(fmt.Sprintf("- Workspace Diff: %d changed file(s), head=`%s`, patch=`%s`\n",
				nr.WorkspaceDiffSummary.ChangedFilesCount,
				nr.WorkspaceDiffSummary.HeadTreeHash,
				nr.PatchArtifactID))
		}
		if nr.Error != "" {
			md.WriteString("- Error: ")
			md.WriteString(nr.Error)
			md.WriteString("\n")
		}
		md.WriteString("\n")
	}

	redMD, _ := red.RedactString(md.String())
	aggSummary, aggTrunc := TruncateUTF8(redMD, MaxAggregatedSummaryBytes)

	gCount := telem.GoroutineCount
	if gCount <= 0 {
		gCount = runtime.NumGoroutine()
	}
	pid := telem.PID
	if pid <= 0 {
		pid = os.Getpid()
	}
	peak := telem.PeakConcurrency
	if peak <= 0 && len(normalized) > 0 {
		peak = len(normalized)
	}

	return DispatchSubagentOutput{
		Results:             normalized,
		AggregatedSummary:   aggSummary,
		AggregatedTruncated: aggTrunc,
		PeakConcurrency:     peak,
		GoroutineCount:      gCount,
		ProcessCount:        telem.ProcessCount,
		PrefixReused:        telem.PrefixReused,
		CacheHitPct:         telem.CacheHitPct,
		PID:                 pid,
		TotalTasks:          len(normalized),
		SucceededTasks:      succeeded,
		FailedTasks:         failed,
	}, nil
}

func normalizeTaskResult(r SubagentTaskResult) SubagentTaskResult {
	if r.Summary.KeyFindings == nil {
		r.Summary.KeyFindings = []string{}
	}
	if r.Summary.Evidence == nil {
		r.Summary.Evidence = []EvidenceItem{}
	}
	if r.Summary.Metrics == nil {
		r.Summary.Metrics = map[string]any{}
	}
	if r.Summary.Gaps == nil {
		r.Summary.Gaps = []string{}
	}
	if r.Summary.AttachFiles == nil {
		r.Summary.AttachFiles = []AttachedFileSnapshot{}
	}
	if r.Summary.TruncatedFields == nil {
		r.Summary.TruncatedFields = []string{}
	}
	if r.WorkspaceDiffSummary == nil && r.Summary.WorkspaceDiffSummary != nil {
		r.WorkspaceDiffSummary = r.Summary.WorkspaceDiffSummary
	}
	if r.PatchArtifactID == "" && r.Summary.PatchArtifactID != "" {
		r.PatchArtifactID = r.Summary.PatchArtifactID
	}
	if r.Summary.WorkspaceDiffSummary == nil && r.WorkspaceDiffSummary != nil {
		r.Summary.WorkspaceDiffSummary = r.WorkspaceDiffSummary
	}
	if r.Summary.PatchArtifactID == "" && r.PatchArtifactID != "" {
		r.Summary.PatchArtifactID = r.PatchArtifactID
	}
	return r
}

// TurnScratchManager manages lazy parent-turn scratch workspaces isolated from
// concurrent subagent scratch directories, tracking directory materialization count.
type TurnScratchManager struct {
	mu          sync.Mutex
	baseDir     string
	createCount int
	active      map[string]*ScratchDir
}

// NewTurnScratchManager constructs a TurnScratchManager rooted under baseDir.
func NewTurnScratchManager(baseDir string) *TurnScratchManager {
	return &TurnScratchManager{
		baseDir: baseDir,
		active:  make(map[string]*ScratchDir),
	}
}

// BeginTurn allocates a lazy ScratchDir for a parent turn (zero dirs created until first write).
func (m *TurnScratchManager) BeginTurn(turnID string, retainOnDormant bool) *ScratchDir {
	m.mu.Lock()
	defer m.mu.Unlock()
	sc := NewScratchDir(ScratchConfig{
		BaseDir:                m.baseDir,
		Prefix:                 "gag-turn-" + sanitizePrefix(turnID) + "-",
		RetainScratchOnDormant: retainOnDormant,
	})
	sc.onCreateHook = func(_ string) {
		m.mu.Lock()
		m.createCount++
		m.mu.Unlock()
	}
	m.active[turnID] = sc
	return sc
}

// EndTurn cleans up the turn's scratch workspace (respecting RetainScratchOnDormant if dormant).
func (m *TurnScratchManager) EndTurn(turnID string) error {
	m.mu.Lock()
	sc, ok := m.active[turnID]
	if ok && (!sc.Stats().Dormant || !sc.Stats().RetainScratchOnDormant) {
		delete(m.active, turnID)
	}
	m.mu.Unlock()
	if !ok {
		return nil
	}
	return sc.Cleanup()
}

// DestroyAll unconditionally removes all managed turn scratch workspaces (including dormant ones).
func (m *TurnScratchManager) DestroyAll() error {
	m.mu.Lock()
	items := make([]*ScratchDir, 0, len(m.active))
	for id, sc := range m.active {
		items = append(items, sc)
		delete(m.active, id)
	}
	m.mu.Unlock()
	var firstErr error
	for _, sc := range items {
		if err := sc.Destroy(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// CreatedDirCount returns the total number of scratch directories actually materialized on disk.
func (m *TurnScratchManager) CreatedDirCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.createCount
}

func sanitizePrefix(s string) string {
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < 24; i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return "t"
	}
	return b.String()
}

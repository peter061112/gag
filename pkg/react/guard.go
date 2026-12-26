package react

import (
	"context"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/llm"
)

// Guard and final task reconciliation hard caps (FUN-109 §2.4).
const (
	MaxGuardRetries        = 3
	MaxFinalTaskPlanItems  = 10
	MaxFinalTaskTitleRunes = 80
)

// FinishGuardInput supplies full run context to built-in and custom OnBeforeFinish guards.
type FinishGuardInput struct {
	SessionID                string
	RunID                    string
	TurnIndex                int
	UserPrompt               string
	AssistantText            string
	StopReason               llm.StopReason
	RawStopReason            string
	ActiveDomainCapabilities []string
	TotalToolCalls           int
	LocalCodeROCalled        bool
	ExecutedTools            []string
	Tasks                    []events.TaskItem
	LastToolHadRecoverable   bool
	LastRecoverableToolName  string
	LastRecoverableToolError string
	RetryAttempt             int // 0-based count of prior guard retries in this user turn
}

// IsPureL0NeutralQA reports whether this turn qualifies for the zero-overhead
// L0NeutralOnly bypass: zero active L1 domain capabilities, zero tool calls
// (specifically excluding any session that invoked local_code_ro), and no task plan.
func (in FinishGuardInput) IsPureL0NeutralQA() bool {
	return len(in.ActiveDomainCapabilities) == 0 &&
		in.TotalToolCalls == 0 &&
		!in.LocalCodeROCalled &&
		len(in.Tasks) == 0
}

// IsSafetyRefusal reports whether the upstream provider stopped due to refusal or content_filter.
func (in FinishGuardInput) IsSafetyRefusal() bool {
	if in.StopReason == llm.StopReasonContentFilter {
		return true
	}
	raw := strings.ToLower(strings.TrimSpace(in.RawStopReason))
	return raw == "refusal" || raw == "content_filter"
}

// FinishGuardVerdict is the decision returned by an OnBeforeFinish guard.
type FinishGuardVerdict struct {
	Allow       bool
	GuardName   string
	Reason      string
	RetryPrompt string // Injected purely into Zone 4 when Allow == false
}

// FinishGuardFunc validates whether the assistant may cleanly conclude its turn.
type FinishGuardFunc func(ctx context.Context, in FinishGuardInput) FinishGuardVerdict

// NamedFinishGuard pairs a business/domain finish guard with its stable identifier.
type NamedFinishGuard struct {
	Name string
	Fn   FinishGuardFunc
}

// GuardChain evaluates the deterministic OnBeforeFinish pipeline:
//  1. Safety refusal bypass (0 retries)
//  2. Pure L0 neutral Q&A bypass (0 retries; bypassed ONLY when 0 L1 caps, 0 tool calls, 0 tasks)
//  3. Built-in guards: promissory_incomplete_exit, unfinished_task_list, recoverable_tool_error_abandoned
//  4. Host-registered custom domain guards (WithFinishGuard)
type GuardChain struct {
	maxRetries   int
	customGuards []NamedFinishGuard
}

// NewGuardChain constructs a GuardChain capped strictly at <= MaxGuardRetries (3).
func NewGuardChain(maxRetries int, custom []NamedFinishGuard) *GuardChain {
	if maxRetries <= 0 || maxRetries > MaxGuardRetries {
		maxRetries = MaxGuardRetries
	}
	cp := make([]NamedFinishGuard, len(custom))
	copy(cp, custom)
	return &GuardChain{
		maxRetries:   maxRetries,
		customGuards: cp,
	}
}

// MaxRetries returns the effective retry cap (strictly <= 3).
func (g *GuardChain) MaxRetries() int {
	return g.maxRetries
}

// Evaluate checks whether the assistant may finish or must retry with a Zone 4 corrective nudge.
// Returns (verdict, bypassed).
func (g *GuardChain) Evaluate(ctx context.Context, in FinishGuardInput) (FinishGuardVerdict, bool) {
	// 1. Safety refusal bypass: never loop on refusal/content_filter.
	if in.IsSafetyRefusal() {
		return FinishGuardVerdict{Allow: true, GuardName: "refusal_bypass"}, true
	}

	// 2. Pure L0 neutral Q&A bypass (strictly requires 0 L1 caps, 0 tool calls, 0 tasks).
	// If local_code_ro was called (TotalToolCalls > 0), L0NeutralOnly is false and guards run!
	if in.IsPureL0NeutralQA() {
		return FinishGuardVerdict{Allow: true, GuardName: "l0_neutral_bypass"}, true
	}

	// 3. Built-in guards.
	if v := guardPromissoryIncompleteExit(in); !v.Allow {
		return v, false
	}
	if v := guardUnfinishedTaskList(in); !v.Allow {
		return v, false
	}
	if v := guardRecoverableToolErrorAbandoned(in); !v.Allow {
		return v, false
	}

	// 4. Custom domain guards (only invoked when non-bypassed; for L0 local_code_ro with
	// no active L1 capabilities, still allow host custom guards if registered).
	for _, cg := range g.customGuards {
		if cg.Fn == nil {
			continue
		}
		v := cg.Fn(ctx, in)
		if v.GuardName == "" {
			v.GuardName = cg.Name
		}
		if !v.Allow {
			if strings.TrimSpace(v.RetryPrompt) == "" {
				v.RetryPrompt = fmt.Sprintf("[GOAL GUARD: %s] %s. Complete the required verification/action or clearly state why it is blocked.", v.GuardName, v.Reason)
			}
			return v, false
		}
	}

	return FinishGuardVerdict{Allow: true}, false
}

var promissoryPhrases = []string{
	"接下来我将",
	"接下来我会",
	"马上为您修改",
	"马上修改",
	"稍后执行",
	"请回复继续",
	"回复继续",
	"下一步我将",
	"我将继续",
	"next i will",
	"i will now",
	"i'll now",
	"i will proceed to",
	"please reply to continue",
	"reply to continue",
	"will apply the changes shortly",
	"i'll apply the changes next",
}

func guardPromissoryIncompleteExit(in FinishGuardInput) FinishGuardVerdict {
	lower := strings.ToLower(strings.TrimSpace(in.AssistantText))
	if lower == "" {
		return FinishGuardVerdict{Allow: true}
	}
	// Only trigger when we are in an active work context (L1 capability active, tools were called, or tasks exist).
	activeWork := len(in.ActiveDomainCapabilities) > 0 || in.TotalToolCalls > 0 || in.LocalCodeROCalled || len(in.Tasks) > 0
	if !activeWork {
		return FinishGuardVerdict{Allow: true}
	}
	for _, phrase := range promissoryPhrases {
		if strings.Contains(lower, phrase) {
			return FinishGuardVerdict{
				Allow:     false,
				GuardName: "promissory_incomplete_exit",
				Reason:    fmt.Sprintf("assistant emitted promissory incomplete exit phrase %q without executing tools", phrase),
				RetryPrompt: "[GOAL GUARD: promissory_incomplete_exit] Do not stop with a promise to act later (" +
					phrase + "). Execute the remaining tool calls now or explicitly explain the concrete blocker preventing completion.",
			}
		}
	}
	return FinishGuardVerdict{Allow: true}
}

func guardUnfinishedTaskList(in FinishGuardInput) FinishGuardVerdict {
	var unfinished []string
	for _, item := range in.Tasks {
		st := strings.ToLower(strings.TrimSpace(item.Status))
		if st == "pending" || st == "in_progress" {
			label := item.Title
			if label == "" {
				label = item.ID
			}
			unfinished = append(unfinished, fmt.Sprintf("%s (%s)", label, st))
		}
	}
	if len(unfinished) == 0 {
		return FinishGuardVerdict{Allow: true}
	}
	return FinishGuardVerdict{
		Allow:     false,
		GuardName: "unfinished_task_list",
		Reason:    fmt.Sprintf("%d task(s) remain unfinished: %s", len(unfinished), strings.Join(unfinished, ", ")),
		RetryPrompt: fmt.Sprintf("[GOAL GUARD: unfinished_task_list] The task list still has unfinished items (%s). Complete them now or explicitly update their status via update_task_list with a clear explanation.",
			strings.Join(unfinished, "; ")),
	}
}

var blockerAckTokens = []string{
	"blocked",
	"cannot proceed",
	"unable to",
	"failed because",
	"error:",
	"permission denied",
	"阻塞",
	"无法完成",
	"失败原因",
	"报错",
}

func guardRecoverableToolErrorAbandoned(in FinishGuardInput) FinishGuardVerdict {
	if !in.LastToolHadRecoverable {
		return FinishGuardVerdict{Allow: true}
	}
	lower := strings.ToLower(strings.TrimSpace(in.AssistantText))
	for _, tok := range blockerAckTokens {
		if strings.Contains(lower, tok) {
			return FinishGuardVerdict{Allow: true}
		}
	}
	return FinishGuardVerdict{
		Allow:     false,
		GuardName: "recoverable_tool_error_abandoned",
		Reason:    fmt.Sprintf("last tool %q returned a recoverable error (%s) that was neither retried nor reported as a blocker", in.LastRecoverableToolName, in.LastRecoverableToolError),
		RetryPrompt: fmt.Sprintf("[GOAL GUARD: recoverable_tool_error_abandoned] Tool %q failed with a recoverable error (%s). Fix the arguments and retry the tool call, or explicitly explain the blocker to the user.",
			in.LastRecoverableToolName, in.LastRecoverableToolError),
	}
}

// IsRecoverableToolError classifies whether a tool error is recoverable by the model
// (e.g. invalid arguments, transient error, stale offset, lock contention).
func IsRecoverableToolError(errCode, msg string) bool {
	code := strings.ToLower(strings.TrimSpace(errCode))
	switch code {
	case "invalid_arguments", "truncated_json", "invalid_json_syntax", "double_encoded_json",
		"stream_aborted", "strict_meta_tool_rejected", "unknown_tool",
		"capability_not_active", "deferred_tool_route", "file_modified_externally",
		"stale_offset", "transient_error", "lock_conflict", "timeout":
		return true
	case "tool_disabled", "permission_denied", "err_taint_escalation_blocked":
		return false
	}
	lower := strings.ToLower(msg)
	return strings.Contains(lower, "invalid argument") ||
		strings.Contains(lower, "timeout") ||
		strings.Contains(lower, "try again") ||
		strings.Contains(lower, "retry") ||
		strings.Contains(lower, "stale") ||
		strings.Contains(lower, "modified externally") ||
		strings.Contains(lower, "lock")
}

// ReconcileFinalTaskPlan converges the in-memory task list before emitting run.done
// (FUN-109 §2.4):
//   - Hard caps item count to <= 10 (1..10 when non-empty)
//   - Truncates every title safely at UTF-8 rune boundaries to <= 80 runes
//   - Converges lingering "in_progress" entries into terminal state ("completed" on
//     normal completion, "interrupted" on error/termination).
func ReconcileFinalTaskPlan(tasks []events.TaskItem, succeeded bool) []events.TaskItem {
	if len(tasks) == 0 {
		return nil
	}
	limit := len(tasks)
	if limit > MaxFinalTaskPlanItems {
		limit = MaxFinalTaskPlanItems
	}
	out := make([]events.TaskItem, 0, limit)
	for i := 0; i < limit; i++ {
		item := tasks[i]
		if strings.TrimSpace(item.ID) == "" {
			item.ID = fmt.Sprintf("task-%d", i+1)
		}
		item.Title = truncateRunesUTF8(strings.TrimSpace(item.Title), MaxFinalTaskTitleRunes)
		if item.Title == "" {
			item.Title = item.ID
		}
		st := strings.ToLower(strings.TrimSpace(item.Status))
		switch st {
		case "", "in_progress":
			if succeeded {
				item.Status = "completed"
			} else {
				item.Status = "interrupted"
			}
		case "done":
			item.Status = "completed"
		default:
			item.Status = st
		}
		out = append(out, item)
	}
	return out
}

func truncateRunesUTF8(s string, maxRunes int) string {
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	runes := []rune(s)
	return string(runes[:maxRunes])
}

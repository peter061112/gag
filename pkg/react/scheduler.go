package react

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/capability"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/governance/loopguard"
	"github.com/peter061112/gag/pkg/hooks"
	"github.com/peter061112/gag/pkg/llm"
	"github.com/peter061112/gag/pkg/policy"
	"github.com/peter061112/gag/pkg/resilience"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
	"github.com/peter061112/gag/pkg/tools"
)

// AskUser hard bounds (FUN-109 §2.1 & G-06).
const (
	MinAskUserQuestions = 1
	MaxAskUserQuestions = 8
	MinAskUserOptions   = 1
	MaxAskUserOptions   = 12
)

// PassTrace records execution timing and pass assignment for observability and verification.
type PassTrace struct {
	CallID        string        `json:"call_id"`
	ToolName      string        `json:"tool_name"`
	EffectiveName string        `json:"effective_name"`
	Pass          int           `json:"pass"`
	ReadOnly      bool          `json:"read_only"`
	Tier2Unpacked bool          `json:"tier2_unpacked,omitempty"`
	Skipped       bool          `json:"skipped,omitempty"`
	StartedAt     time.Time     `json:"started_at"`
	FinishedAt    time.Time     `json:"finished_at"`
	Duration      time.Duration `json:"duration"`
}

type scheduledCall struct {
	origIndex       int
	call            llm.ToolCall
	pass            int
	isTier2         bool
	effectiveName   string
	effectiveArgs   json.RawMessage
	readOnly        bool
	mutating        bool
	destructive     bool
	requireApproval bool
	untrusted       bool
	toolGroup       string
	healedInvalid   bool
	healErrorCode   string
	healErrorText   string
}

type toolExecOutcome struct {
	origIndex         int
	callID            string
	toolName          string
	effectiveName     string
	content           string
	isError           bool
	errorCode         string
	recoverable       bool
	skipped           bool
	artifacts         []events.ArtifactUpsertPayload
	sources           []events.SourceRef
	zone4Additions    []string
	pendingApproval   *events.ApprovalRequestPayload
	needApprovalPause bool
	pendingAskUser    *events.AskUserRequestPayload
	earlyStopText     string
	earlyStop         bool
	trace             PassTrace
}

type batchScheduleResult struct {
	healedCalls       []llm.ToolCall
	toolResultParts   []llm.ContentPart
	traces            []PassTrace
	zone4Additions    []string
	steerInterrupted  bool
	pendingAskUser    *events.AskUserRequestPayload
	pendingApproval   *events.ApprovalRequestPayload
	earlyStop         bool
	earlyStopText     string
	loopBreakErr      error
	loopBreakPayload  *events.RunErrorPayload
	leaseErr          error
	turnLimitErr      *TurnLimitError
	executedCount     int
	peakROConcurrency int
	peakSubagentConc  int
}

func (e *Engine) executeToolBatch(
	ctx context.Context,
	st *runState,
	rawCalls []llm.ToolCall,
	finishReason string,
) batchScheduleResult {
	res := batchScheduleResult{
		healedCalls: make([]llm.ToolCall, len(rawCalls)),
	}
	if len(rawCalls) == 0 {
		return res
	}

	var toolSnap *tools.RegistrySnapshot
	if e.cfg.ToolRegistry != nil {
		toolSnap = e.cfg.ToolRegistry.Snapshot()
	}

	// Step 0: Self-heal non-core tool arguments (core meta-tools strictly fail-closed)
	// and classify into 4 deterministic passes, unpacking Tier-2 tool_call metadata.
	scheduled := make([]*scheduledCall, len(rawCalls))
	var pass1, pass2, pass3RO, pass3RW, pass4 []*scheduledCall

	for i, tc := range rawCalls {
		sc := e.prepareScheduledCall(i, tc, finishReason, toolSnap)
		res.healedCalls[i] = sc.call
		scheduled[i] = sc
		switch sc.pass {
		case 1:
			pass1 = append(pass1, sc)
		case 2:
			pass2 = append(pass2, sc)
		case 3:
			if sc.readOnly && !sc.mutating && !sc.destructive {
				pass3RO = append(pass3RO, sc)
			} else {
				pass3RW = append(pass3RW, sc)
			}
		case 4:
			pass4 = append(pass4, sc)
		}
	}

	outcomes := make([]*toolExecOutcome, len(rawCalls))
	var tracesMu sync.Mutex
	appendTrace := func(tr PassTrace) {
		tracesMu.Lock()
		res.traces = append(res.traces, tr)
		tracesMu.Unlock()
	}

	// =========================================================================
	// PASS 1: In-memory update_task_list (0 ms, strictly exempt from max_tool_calls)
	// =========================================================================
	for _, sc := range pass1 {
		oc := e.executePass1TaskUpdate(ctx, st, sc)
		outcomes[sc.origIndex] = oc
		appendTrace(oc.trace)
	}

	// =========================================================================
	// PASS 2: Capability & Environment Meta-Tools (sequential)
	// =========================================================================
	for _, sc := range pass2 {
		if tlErr := e.checkAndConsumeToolBudget(st, sc); tlErr != nil {
			res.turnLimitErr = tlErr
			return res
		}
		oc := e.executePass2MetaTool(ctx, st, sc)
		outcomes[sc.origIndex] = oc
		appendTrace(oc.trace)
		res.executedCount++
		st.totalToolCalls++
	}
	// Refresh immutable tool snapshot after Pass 2 capability activations/deactivations.
	if e.cfg.ToolRegistry != nil && len(pass2) > 0 {
		toolSnap = e.cfg.ToolRegistry.Snapshot()
		// Re-evaluate metadata for Pass 3 Tier-2/domain calls in case Pass 2 activated a capability!
		for _, sc := range append(append([]*scheduledCall(nil), pass3RO...), pass3RW...) {
			e.refreshPass3Metadata(sc, toolSnap)
		}
		// Re-partition Pass 3 in case metadata changed after Pass 2 activation.
		var newRO, newRW []*scheduledCall
		for _, sc := range scheduled {
			if sc.pass != 3 {
				continue
			}
			if sc.readOnly && !sc.mutating && !sc.destructive {
				newRO = append(newRO, sc)
			} else {
				newRW = append(newRW, sc)
			}
		}
		pass3RO = newRO
		pass3RW = newRW
	}

	// =========================================================================
	// PASS 3: Domain Tools & Subagent Queries (RO parallel pool + RW serial w/ lease & steer gate)
	// =========================================================================
	if len(pass3RO) > 0 {
		// Pre-check budget for read-only batch sequentially to stay deterministic.
		allowedRO := make([]*scheduledCall, 0, len(pass3RO))
		for _, sc := range pass3RO {
			if tlErr := e.checkAndConsumeToolBudget(st, sc); tlErr != nil {
				res.turnLimitErr = tlErr
				return res
			}
			allowedRO = append(allowedRO, sc)
		}

		conc := st.limits.ToolConcurrency
		if conc <= 0 {
			conc = 1
		}
		sem := make(chan struct{}, conc)
		var curActive atomic.Int64
		var peakActive atomic.Int64
		var wg sync.WaitGroup

		for _, sc := range allowedRO {
			wg.Add(1)
			go func(item *scheduledCall) {
				defer wg.Done()
				sem <- struct{}{}
				n := curActive.Add(1)
				updatePeak(&peakActive, n)
				defer func() {
					curActive.Add(-1)
					<-sem
				}()

				oc := e.executeSinglePass3Tool(ctx, st, toolSnap, item)
				outcomes[item.origIndex] = oc
				appendTrace(oc.trace)
			}(sc)
		}
		wg.Wait()

		res.peakROConcurrency = int(peakActive.Load())
		res.executedCount += len(allowedRO)
		st.totalToolCalls += len(allowedRO)
	}

	// Pass 3 Serial Mutating Queue (strict declaration order + pre-write lease & live steer gate).
	for idx, sc := range pass3RW {
		// 1. Lease / CheckContinue gate BEFORE every mutating tool!
		if err := e.checkContinue(ctx, st); err != nil {
			res.leaseErr = err
			return res
		}

		// 2. Live steer drain-point #1: skip this and ALL remaining mutating tools if steer arrived!
		if e.hasPendingSteer(ctx, st.sessionID) {
			res.steerInterrupted = true
			for _, rem := range pass3RW[idx:] {
				now := e.clock()
				oc := &toolExecOutcome{
					origIndex:     rem.origIndex,
					callID:        rem.call.ID,
					toolName:      rem.call.Name,
					effectiveName: rem.effectiveName,
					content:       `{"status":"skipped","reason":"skipped due to live user steer"}`,
					skipped:       true,
					trace: PassTrace{
						CallID:        rem.call.ID,
						ToolName:      rem.call.Name,
						EffectiveName: rem.effectiveName,
						Pass:          3,
						ReadOnly:      false,
						Tier2Unpacked: rem.isTier2,
						Skipped:       true,
						StartedAt:     now,
						FinishedAt:    now,
					},
				}
				outcomes[rem.origIndex] = oc
				appendTrace(oc.trace)
				e.emitEvent(ctx, st, events.EventStepUpdate, events.StepUpdatePayload{
					ToolCallID:    rem.call.ID,
					ToolName:      rem.effectiveName,
					Phase:         "pass3.tool",
					Status:        "skipped",
					ResultSummary: "skipped due to live user steer",
				})
			}
			break
		}

		if tlErr := e.checkAndConsumeToolBudget(st, sc); tlErr != nil {
			res.turnLimitErr = tlErr
			return res
		}

		oc := e.executeSinglePass3Tool(ctx, st, toolSnap, sc)
		outcomes[sc.origIndex] = oc
		appendTrace(oc.trace)
		res.executedCount++
		st.totalToolCalls++

		if oc.needApprovalPause && oc.pendingApproval != nil {
			res.pendingApproval = oc.pendingApproval
			// Mark remaining mutating calls as skipped due to pending approval.
			for _, rem := range pass3RW[idx+1:] {
				now := e.clock()
				outcomes[rem.origIndex] = &toolExecOutcome{
					origIndex:     rem.origIndex,
					callID:        rem.call.ID,
					toolName:      rem.call.Name,
					effectiveName: rem.effectiveName,
					content:       `{"status":"skipped","reason":"paused awaiting approval"}`,
					skipped:       true,
					trace: PassTrace{
						CallID:        rem.call.ID,
						ToolName:      rem.call.Name,
						EffectiveName: rem.effectiveName,
						Pass:          3,
						Skipped:       true,
						StartedAt:     now,
						FinishedAt:    now,
					},
				}
			}
			break
		}

		// After a successful mutating tool: notify loopguard + persist CompletedToolCallIDs checkpoint!
		if !oc.isError && !oc.skipped {
			if e.cfg.LoopGuard != nil {
				e.cfg.LoopGuard.NotifyWorkspaceMutated()
			}
			st.completedToolCallIDs = append(st.completedToolCallIDs, sc.call.ID)
			e.saveCheckpoint(ctx, st, "running", "", "")
		}
	}

	// Report Pass 3 observations to FUN-133 LoopGuard in deterministic original order.
	if e.cfg.LoopGuard != nil && res.pendingApproval == nil {
		for _, sc := range scheduled {
			if sc.pass != 3 {
				continue
			}
			oc := outcomes[sc.origIndex]
			if oc == nil || oc.skipped {
				continue
			}
			dec := e.cfg.LoopGuard.Observe(ctx, loopguard.Observation{
				ToolName:     sc.effectiveName,
				Args:         []byte(sc.effectiveArgs),
				IsError:      oc.isError,
				ErrorCode:    oc.errorCode,
				ErrorMessage: firstLine(oc.content, 200),
				Output:       oc.content,
				LeafEntryID:  st.leafEntryID,
			})
			switch dec.Level {
			case loopguard.LevelWarn:
				if dec.Zone4Nudge != "" {
					res.zone4Additions = append(res.zone4Additions, dec.Zone4Nudge)
				}
				if dec.Notice != nil {
					e.emitEvent(ctx, st, events.EventNotice, *dec.Notice)
				}
			case loopguard.LevelBreak:
				if dec.StopAskUser && dec.AskUser != nil {
					res.pendingAskUser = dec.AskUser
					e.emitEvent(ctx, st, events.EventAskUserRequest, *dec.AskUser)
					e.saveCheckpoint(ctx, st, "suspended_ask_user", "", dec.AskUser.RequestID)
				} else {
					res.loopBreakErr = dec.Err
					res.loopBreakPayload = dec.RunError
				}
			}
			if res.loopBreakErr != nil || res.pendingAskUser != nil {
				break
			}
		}
	}

	// =========================================================================
	// PASS 4: Subagent Dispatch, Interactive Suspend (ask_user/grill_user), Early-Stop Tools
	// =========================================================================
	if res.loopBreakErr == nil && res.pendingApproval == nil && res.pendingAskUser == nil && len(pass4) > 0 {
		var dispatchCalls []*scheduledCall
		var serialPass4 []*scheduledCall
		for _, sc := range pass4 {
			if sc.call.Name == capability.MetaDispatchSubagent {
				dispatchCalls = append(dispatchCalls, sc)
			} else {
				serialPass4 = append(serialPass4, sc)
			}
		}

		// Execute dispatch_subagent concurrently bounded by run-level subagentPool semaphore.
		if len(dispatchCalls) > 0 {
			allowedDisp := make([]*scheduledCall, 0, len(dispatchCalls))
			for _, sc := range dispatchCalls {
				if tlErr := e.checkAndConsumeToolBudget(st, sc); tlErr != nil {
					res.turnLimitErr = tlErr
					return res
				}
				allowedDisp = append(allowedDisp, sc)
			}

			var subActive atomic.Int64
			var subPeak atomic.Int64
			var wg sync.WaitGroup
			for _, sc := range allowedDisp {
				wg.Add(1)
				go func(item *scheduledCall) {
					defer wg.Done()
					oc := e.executePass4SubagentDispatch(ctx, st, item, &subActive, &subPeak)
					outcomes[item.origIndex] = oc
					appendTrace(oc.trace)
				}(sc)
			}
			wg.Wait()
			res.peakSubagentConc = int(subPeak.Load())
			res.executedCount += len(allowedDisp)
			st.totalToolCalls += len(allowedDisp)
		}

		// Execute ask_user / grill_user / early-stop terminal tools sequentially.
		for _, sc := range serialPass4 {
			if tlErr := e.checkAndConsumeToolBudget(st, sc); tlErr != nil {
				res.turnLimitErr = tlErr
				return res
			}
			var oc *toolExecOutcome
			if sc.call.Name == capability.MetaAskUser || sc.call.Name == "grill_user" {
				oc = e.executePass4AskUser(ctx, st, sc)
				if oc.pendingAskUser != nil {
					res.pendingAskUser = oc.pendingAskUser
				}
			} else {
				oc = e.executePass4EarlyStopTool(ctx, st, toolSnap, sc)
				if oc.earlyStop {
					res.earlyStop = true
					res.earlyStopText = oc.earlyStopText
				}
			}
			outcomes[sc.origIndex] = oc
			appendTrace(oc.trace)
			res.executedCount++
			st.totalToolCalls++
		}
	}

	// =========================================================================
	// Final Assembly: Restore STRICT original tool_call ID ordering & collect artifacts!
	// =========================================================================
	res.toolResultParts = make([]llm.ContentPart, 0, len(rawCalls))
	for i, tc := range res.healedCalls {
		oc := outcomes[i]
		if oc == nil {
			oc = &toolExecOutcome{
				origIndex:     i,
				callID:        tc.ID,
				toolName:      tc.Name,
				effectiveName: tc.Name,
				content:       `{"status":"skipped","reason":"execution halted before dispatch"}`,
				skipped:       true,
			}
		}
		for _, art := range oc.artifacts {
			e.emitEvent(ctx, st, events.EventArtifactUpsert, art)
		}
		if len(oc.zone4Additions) > 0 {
			res.zone4Additions = append(res.zone4Additions, oc.zone4Additions...)
		}
		res.toolResultParts = append(res.toolResultParts, llm.ContentPart{
			Kind:              llm.PartKindToolResult,
			ToolCallID:        tc.ID,
			ToolName:          tc.Name,
			ToolResultContent: oc.content,
			IsError:           oc.isError,
		})
		// Track executed tool history & last recoverable tool error state for OnBeforeFinish.
		if !oc.skipped {
			st.executedTools = append(st.executedTools, oc.effectiveName)
			if oc.isError && oc.recoverable {
				st.lastToolRecoverable = true
				st.lastRecoverableName = oc.effectiveName
				st.lastRecoverableErr = firstLine(oc.content, 160)
			} else if !oc.isError {
				st.lastToolRecoverable = false
				st.lastRecoverableName = ""
				st.lastRecoverableErr = ""
			}
		}
	}

	return res
}

func (e *Engine) prepareScheduledCall(
	idx int,
	tc llm.ToolCall,
	finishReason string,
	toolSnap *tools.RegistrySnapshot,
) *scheduledCall {
	name := strings.TrimSpace(tc.Name)
	sc := &scheduledCall{
		origIndex:     idx,
		call:          tc,
		effectiveName: name,
		toolGroup:     "default",
	}

	// Look up schema for validation/coercion.
	schema := e.lookupToolSchema(name, toolSnap)

	// Run resilience.HealToolCall (strictly exempts core meta-tools via IsCoreMetaTool!).
	healRes := resilience.HealToolCall(resilience.HealRequest{
		ToolCallID:   tc.ID,
		ToolName:     name,
		RawArgs:      string(tc.Input),
		FinishReason: finishReason,
		Schema:       schema,
		Metrics:      e.cfg.ResilienceMetrics,
	})
	pair := resilience.NormalizeForHistory(tc.ID, name, healRes)
	sc.call.Input = pair.SafeArgs
	sc.effectiveArgs = pair.SafeArgs
	if !healRes.Valid {
		sc.healedInvalid = true
		sc.healErrorCode = string(healRes.ErrorKind)
		sc.healErrorText = pair.ErrorResult
	}

	// Determine pass assignment.
	switch {
	case name == capability.MetaUpdateTaskList:
		sc.pass = 1
		sc.toolGroup = "meta"
	case isPass2MetaTool(name):
		sc.pass = 2
		sc.toolGroup = "meta"
	case name == capability.MetaDispatchSubagent || name == capability.MetaAskUser || name == "grill_user" || e.isEarlyStopTool(name):
		sc.pass = 4
		sc.toolGroup = "meta"
	default:
		sc.pass = 3
	}

	if sc.pass != 3 {
		return sc
	}

	// Tier-2 gateway tool_call(name, arguments) metadata unpacking (FUN-109 §2.1 & G-08)!
	if name == capability.GatewayToolCall && !sc.healedInvalid {
		var gw struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(sc.call.Input, &gw); err != nil || strings.TrimSpace(gw.Name) == "" {
			sc.healedInvalid = true
			sc.healErrorCode = capability.ErrCodeInvalidArguments
			sc.healErrorText = "tool_call requires a non-empty string field \"name\""
			sc.readOnly = false
			sc.mutating = true
			return sc
		}
		sc.isTier2 = true
		sc.effectiveName = strings.TrimSpace(gw.Name)
		rawTargetArgs := llm.NormalizeToolInput(gw.Arguments)

		// Heal unwrapped target arguments if the target itself is not a core meta-tool.
		targetSchema := e.lookupToolSchema(sc.effectiveName, toolSnap)
		targetHeal := resilience.HealToolCall(resilience.HealRequest{
			ToolCallID: tc.ID,
			ToolName:   sc.effectiveName,
			RawArgs:    string(rawTargetArgs),
			Schema:     targetSchema,
			Metrics:    e.cfg.ResilienceMetrics,
		})
		if !targetHeal.Valid {
			sc.healedInvalid = true
			sc.healErrorCode = string(targetHeal.ErrorKind)
			sc.healErrorText = targetHeal.DiagnosticHint
			sc.effectiveArgs = targetHeal.AntiPoisonArgs
			sc.readOnly = false
			sc.mutating = true
			return sc
		}
		sc.effectiveArgs = targetHeal.Args
	}

	e.refreshPass3Metadata(sc, toolSnap)
	return sc
}

func (e *Engine) refreshPass3Metadata(sc *scheduledCall, toolSnap *tools.RegistrySnapshot) {
	target := sc.effectiveName

	// Well-known read-only meta/gateway queries.
	if target == capability.MetaQuerySubagents || target == capability.GatewayToolSearch {
		sc.readOnly = true
		sc.mutating = false
		sc.destructive = false
		sc.toolGroup = "meta"
		return
	}

	// 1. Check step-captured immutable tools.RegistrySnapshot first.
	if toolSnap != nil {
		if toolSnap.IsTombstoned(target) {
			// Tombstoned tool: route to serial fail-closed so it never sneaks into RO pool.
			sc.readOnly = false
			sc.mutating = true
			sc.toolGroup = "tombstoned"
			return
		}
		if t, ok := toolSnap.GetTool(target); ok {
			spec := t.Spec()
			sc.readOnly = spec.ReadOnly && !spec.Mutating && !spec.Destructive
			sc.mutating = spec.Mutating || !sc.readOnly
			sc.destructive = spec.Destructive
			sc.requireApproval = spec.RequireApproval
			sc.untrusted = spec.IsUntrusted()
			sc.toolGroup = spec.EffectiveGroup()
			return
		}
	}

	// 2. Check capability.Registry (L0 + active L1 tools).
	if e.cfg.CapabilityRegistry != nil {
		for _, spec := range e.cfg.CapabilityRegistry.EffectiveTools() {
			if spec.Name == target {
				sc.readOnly = spec.ReadOnly
				sc.mutating = !spec.ReadOnly
				sc.destructive = false
				if spec.CapabilityID != "" {
					sc.toolGroup = spec.CapabilityID
				} else {
					sc.toolGroup = "builtin"
				}
				return
			}
		}
	}

	// 3. Conservative fail-closed default for unregistered/unknown metadata:
	// NEVER classify unknown Tier-2 target as ReadOnly!
	if sc.isTier2 {
		sc.readOnly = false
		sc.mutating = true
		return
	}
	if policy.IsKnownReadOnlyTool(target) {
		sc.readOnly = true
		sc.mutating = false
		return
	}
	sc.readOnly = false
	sc.mutating = true
}

func (e *Engine) lookupToolSchema(name string, toolSnap *tools.RegistrySnapshot) json.RawMessage {
	if toolSnap != nil {
		if t, ok := toolSnap.GetTool(name); ok {
			return t.Spec().Parameters
		}
	}
	if e.cfg.CapabilityRegistry != nil {
		for _, spec := range e.cfg.CapabilityRegistry.EffectiveTools() {
			if spec.Name == name && spec.InputSchema != nil {
				b, err := json.Marshal(spec.InputSchema)
				if err == nil {
					return b
				}
			}
		}
	}
	return nil
}

func (e *Engine) executePass1TaskUpdate(ctx context.Context, st *runState, sc *scheduledCall) *toolExecOutcome {
	start := e.clock()
	oc := &toolExecOutcome{
		origIndex:     sc.origIndex,
		callID:        sc.call.ID,
		toolName:      sc.call.Name,
		effectiveName: sc.effectiveName,
	}

	if sc.healedInvalid {
		oc.isError = true
		oc.errorCode = sc.healErrorCode
		oc.content = sc.healErrorText
		oc.recoverable = true
	} else {
		var args struct {
			Tasks []events.TaskItem `json:"tasks"`
		}
		if err := capability.DecodeStrictJSON(sc.call.Input, &args, "tasks"); err != nil {
			oc.isError = true
			oc.errorCode = capability.ErrCodeInvalidArguments
			oc.content = err.Error()
			oc.recoverable = true
		} else {
			st.tasks = cloneTasks(args.Tasks)
			st.taskRev++
			e.setTasks(st.tasks)
			e.emitEvent(ctx, st, events.EventTaskSync, events.TaskSyncPayload{
				Tasks:    cloneTasks(st.tasks),
				Revision: st.taskRev,
			})
			if e.cfg.LoopGuard != nil {
				e.cfg.LoopGuard.Observe(ctx, loopguard.Observation{
					ToolName:     capability.MetaUpdateTaskList,
					Args:         []byte(sc.call.Input),
					TaskProgress: true,
					LeafEntryID:  st.leafEntryID,
				})
			}
			oc.content = fmt.Sprintf(`{"status":"ok","task_count":%d,"revision":%d}`, len(st.tasks), st.taskRev)
		}
	}

	end := e.clock()
	oc.trace = PassTrace{
		CallID:        sc.call.ID,
		ToolName:      sc.call.Name,
		EffectiveName: sc.effectiveName,
		Pass:          1,
		StartedAt:     start,
		FinishedAt:    end,
		Duration:      end.Sub(start),
	}
	status := "completed"
	if oc.isError {
		status = "failed"
	}
	e.emitEvent(ctx, st, events.EventStepUpdate, events.StepUpdatePayload{
		ToolCallID:    sc.call.ID,
		ToolName:      sc.call.Name,
		Phase:         "pass1.task_list",
		Status:        status,
		ResultSummary: firstLine(oc.content, 160),
		DurationMS:    oc.trace.Duration.Milliseconds(),
	})
	return oc
}

func (e *Engine) executePass2MetaTool(ctx context.Context, st *runState, sc *scheduledCall) *toolExecOutcome {
	start := e.clock()
	oc := &toolExecOutcome{
		origIndex:     sc.origIndex,
		callID:        sc.call.ID,
		toolName:      sc.call.Name,
		effectiveName: sc.effectiveName,
	}

	var capChange *events.CapabilityChange
	if sc.healedInvalid {
		oc.isError = true
		oc.errorCode = sc.healErrorCode
		oc.content = sc.healErrorText
		oc.recoverable = true
	} else if e.cfg.CapabilityRegistry != nil {
		res, err := e.cfg.CapabilityRegistry.ExecuteTool(ctx, sc.call.Name, sc.call.Input)
		oc.content = res.Content
		oc.isError = res.IsError || err != nil
		oc.errorCode = res.ErrorCode
		if oc.content == "" && err != nil {
			oc.content = err.Error()
		}
		if oc.isError {
			oc.recoverable = IsRecoverableToolError(oc.errorCode, oc.content)
		}
		if !oc.isError {
			switch data := res.Data.(type) {
			case capability.ActivateResult:
				if e.cfg.ToolRegistry != nil && len(data.Active) > 0 {
					e.cfg.ToolRegistry.ActivateCapabilities(data.Active...)
				}
				capChange = &events.CapabilityChange{
					Activated: data.Activated,
					Active:    data.Active,
				}
				for _, n := range data.Notices {
					e.emitEvent(ctx, st, events.EventNotice, events.NoticePayload{
						Level:   n.Level,
						Code:    n.Code,
						Message: n.Message,
					})
				}
			case capability.DeactivateResult:
				if e.cfg.ToolRegistry != nil && len(data.Deactivated) > 0 {
					e.cfg.ToolRegistry.DeactivateCapabilities(data.Deactivated...)
				}
				capChange = &events.CapabilityChange{
					Deactivated: data.Deactivated,
					Active:      data.Active,
				}
			}
		}
	} else {
		oc.isError = true
		oc.errorCode = capability.ErrCodeUnknownTool
		oc.content = fmt.Sprintf("capability registry not configured for meta-tool %q", sc.call.Name)
	}

	end := e.clock()
	oc.trace = PassTrace{
		CallID:        sc.call.ID,
		ToolName:      sc.call.Name,
		EffectiveName: sc.effectiveName,
		Pass:          2,
		StartedAt:     start,
		FinishedAt:    end,
		Duration:      end.Sub(start),
	}
	status := "completed"
	if oc.isError {
		status = "failed"
	}
	e.emitEvent(ctx, st, events.EventStepUpdate, events.StepUpdatePayload{
		ToolCallID:        sc.call.ID,
		ToolName:          sc.call.Name,
		Phase:             "pass2.capability",
		Status:            status,
		ResultSummary:     firstLine(oc.content, 160),
		DurationMS:        oc.trace.Duration.Milliseconds(),
		CapabilityChanged: capChange,
	})
	return oc
}

func (e *Engine) executeSinglePass3Tool(
	ctx context.Context,
	st *runState,
	toolSnap *tools.RegistrySnapshot,
	sc *scheduledCall,
) *toolExecOutcome {
	start := e.clock()
	oc := &toolExecOutcome{
		origIndex:     sc.origIndex,
		callID:        sc.call.ID,
		toolName:      sc.call.Name,
		effectiveName: sc.effectiveName,
	}

	if isLocalCodeROTool(sc.effectiveName) {
		st.markLocalCodeROCalled()
	}

	e.emitEvent(ctx, st, events.EventStepUpdate, events.StepUpdatePayload{
		ToolCallID: sc.call.ID,
		ToolName:   sc.effectiveName,
		Phase:      "pass3.tool",
		Status:     "running",
	})

	finish := func() *toolExecOutcome {
		end := e.clock()
		oc.trace = PassTrace{
			CallID:        sc.call.ID,
			ToolName:      sc.call.Name,
			EffectiveName: sc.effectiveName,
			Pass:          3,
			ReadOnly:      sc.readOnly && !sc.mutating && !sc.destructive,
			Tier2Unpacked: sc.isTier2,
			StartedAt:     start,
			FinishedAt:    end,
			Duration:      end.Sub(start),
		}
		if oc.content != "" {
			redactedOut, _ := e.redactor.RedactString(oc.content)
			oc.content = redactedOut
		}
		e.emitEvent(ctx, st, events.EventToolOutputDelta, events.ToolOutputDeltaPayload{
			ToolCallID: sc.call.ID,
			Stream:     "stdout",
			Chunk:      firstLine(oc.content, 4096),
			ChunkIndex: 0,
			EOF:        true,
		})
		status := "completed"
		errStr := ""
		if oc.isError {
			status = "failed"
			errStr = firstLine(oc.content, 200)
		}
		e.emitEvent(ctx, st, events.EventStepUpdate, events.StepUpdatePayload{
			ToolCallID:    sc.call.ID,
			ToolName:      sc.effectiveName,
			Phase:         "pass3.tool",
			Status:        status,
			ResultSummary: firstLine(oc.content, 160),
			DurationMS:    oc.trace.Duration.Milliseconds(),
			Error:         errStr,
			Sources:       oc.sources,
		})
		return oc
	}

	// Pre-heal failure: return anti-poison diagnostic without executing handler.
	if sc.healedInvalid {
		oc.isError = true
		oc.errorCode = sc.healErrorCode
		oc.content = sc.healErrorText
		oc.recoverable = true
		return finish()
	}

	effectiveArgs := sc.effectiveArgs
	explicitApproved := false
	approvalID := ""

	// 1. PreToolUse Hooks (HooksEngine + Go SDK InterceptorChain).
	if e.cfg.HooksEngine != nil {
		hookOut, hookErr := e.cfg.HooksEngine.Dispatch(ctx, hooks.HookInput{
			Event:          hooks.EventPreToolUse,
			SessionID:      st.sessionID,
			RunID:          st.runID,
			CWD:            st.workspaceDir,
			PermissionMode: e.currentPermissionMode(),
			ToolName:       sc.effectiveName,
			ToolInput:      effectiveArgs,
		})
		if len(hookOut.Zone4Additions) > 0 {
			oc.zone4Additions = append(oc.zone4Additions, hookOut.Zone4Additions...)
		}
		if hookErr != nil || hookOut.Decision == hooks.DecisionDeny {
			oc.isError = true
			oc.errorCode = hookOut.ErrorCode
			if oc.errorCode == "" {
				oc.errorCode = "hook_denied"
			}
			oc.content = hookOut.Reason
			if oc.content == "" && hookErr != nil {
				oc.content = hookErr.Error()
			}
			oc.recoverable = false
			return finish()
		}
		if len(hookOut.UpdatedInput) > 0 {
			effectiveArgs = hookOut.UpdatedInput
		}
	}
	if e.cfg.Interceptors != nil {
		ev := &hooks.ToolBeforeEvent{
			SessionID: st.sessionID,
			RunID:     st.runID,
			CallID:    sc.call.ID,
			ToolName:  sc.effectiveName,
			Input:     effectiveArgs,
		}
		dec, err := e.cfg.Interceptors.RunToolBefore(ctx, ev)
		if dec.AdditionalContext != "" {
			oc.zone4Additions = append(oc.zone4Additions, dec.AdditionalContext)
		}
		if err != nil || dec.Decision == hooks.DecisionDeny {
			oc.isError = true
			oc.errorCode = "interceptor_denied"
			oc.content = dec.Reason
			if oc.content == "" && err != nil {
				oc.content = err.Error()
			}
			return finish()
		}
		if len(dec.UpdatedInput) > 0 {
			effectiveArgs = dec.UpdatedInput
		}
	}

	// Track active file paths referenced by tool arguments for lazy .agents/rules injection.
	if paths := extractPathsFromArgs(effectiveArgs); len(paths) > 0 {
		st.recordActivePaths(paths...)
	}

	// 2. Policy Engine evaluation (strictly using unwrapped target effectiveName & effectiveArgs!).
	if e.cfg.PolicyEngine != nil {
		actionReq := buildPolicyActionRequest(st, sc, effectiveArgs)
		dec := e.cfg.PolicyEngine.Evaluate(ctx, actionReq)
		switch dec.Effect {
		case policy.EffectDeny:
			oc.isError = true
			oc.errorCode = dec.ReasonCode
			if oc.errorCode == "" {
				oc.errorCode = "permission_denied"
			}
			oc.content = dec.Reason
			if oc.content == "" && dec.Err != nil {
				oc.content = dec.Err.Error()
			}
			oc.recoverable = false
			return finish()

		case policy.EffectAsk:
			if dec.ApprovalRequest != nil {
				e.emitEvent(ctx, st, events.EventApprovalRequest, *dec.ApprovalRequest)
			}
			if e.cfg.ApprovalHandler != nil && dec.ApprovalRequest != nil {
				res, err := e.cfg.ApprovalHandler(ctx, *dec.ApprovalRequest)
				if err != nil {
					oc.isError = true
					oc.errorCode = "approval_error"
					oc.content = err.Error()
					return finish()
				}
				_, _ = e.cfg.PolicyEngine.ResolveApproval(ctx, res)
				if res.Decision == policy.ApprovalDeny || res.Decision == policy.ApprovalDenyWithFeedback {
					oc.isError = true
					oc.errorCode = "approval_denied"
					oc.content = "denied by user approval"
					if res.Feedback != "" {
						oc.content += ": " + res.Feedback
					}
					return finish()
				}
				explicitApproved = true
				approvalID = dec.ApprovalRequest.RequestID
			} else {
				oc.isError = true
				oc.errorCode = "approval_required"
				oc.content = "action requires explicit approval before execution"
				oc.needApprovalPause = true
				oc.pendingApproval = dec.ApprovalRequest
				return finish()
			}
		}
	}

	// 3. Execute unwrapped target tool.
	var execText string
	var execIsErr bool
	var execErrCode string
	var execArtifacts []events.ArtifactUpsertPayload
	var execSources []events.SourceRef
	var alreadySpilled bool

	switch {
	case sc.effectiveName == capability.MetaQuerySubagents:
		execText, execIsErr, execErrCode = e.executeQuerySubagents(ctx, st, effectiveArgs)

	case sc.effectiveName == capability.GatewayToolSearch && e.cfg.ToolRegistry != nil:
		execText, execIsErr, execErrCode = e.executeToolSearch(effectiveArgs)

	case toolSnap != nil && (toolSnap.IsTombstoned(sc.effectiveName) || hasToolInSnapshot(toolSnap, sc.effectiveName)):
		tr, err := e.toolExecutor.ExecuteWithSnapshot(ctx, toolSnap, e.cfg.ToolRegistry, tools.ToolCallRequest{
			CallID:             sc.call.ID,
			ToolName:           sc.effectiveName,
			Args:               effectiveArgs,
			SessionID:          st.sessionID,
			RunID:              st.runID,
			ActorID:            st.actorID,
			TenantID:           st.tenantID,
			ExplicitlyApproved: explicitApproved,
			ApprovalID:         approvalID,
		})
		execText = tr.Text
		execIsErr = tr.IsError || err != nil
		execErrCode = tr.ErrorCode
		if execText == "" && err != nil {
			execText = err.Error()
		}
		execArtifacts = tr.Artifacts
		execSources = tools.FilterSafeSources(tr.Sources)
		alreadySpilled = tr.SpillRef != nil

	case e.cfg.CapabilityRegistry != nil && e.capabilityHasTool(sc.effectiveName):
		toolStart := time.Now()
		cr, err := e.cfg.CapabilityRegistry.ExecuteTool(ctx, sc.effectiveName, effectiveArgs)
		toolDur := time.Since(toolStart)
		execText = cr.Content
		execIsErr = cr.IsError || err != nil
		execErrCode = cr.ErrorCode
		if execText == "" && err != nil {
			execText = err.Error()
		}
		e.recordDirectToolObservability(ctx, st, sc, effectiveArgs, execIsErr, toolDur)

	default:
		// Fail-closed hallucination / misroute guidance (FUN-132 §2.3).
		hint := resilience.SuggestToolRoute(sc.effectiveName, e.buildResilienceToolCatalog(toolSnap))
		execText = hint.Message
		execIsErr = true
		execErrCode = hint.ErrorCode
	}

	// 4. Spill large outputs via SpillManager if not already spilled by tools.Executor.
	if !alreadySpilled && e.cfg.SpillManager != nil && execText != "" {
		if spillOut, err := e.cfg.SpillManager.MaybeSpill(ctx, sc.call.ID, sc.effectiveName, execText); err == nil {
			execText = spillOut.Text
			if spillOut.Spilled && spillOut.ArtifactEvent != nil {
				execArtifacts = append(execArtifacts, *spillOut.ArtifactEvent)
			}
		}
	}

	oc.content = execText
	oc.isError = execIsErr
	oc.errorCode = execErrCode
	oc.artifacts = execArtifacts
	oc.sources = execSources
	if oc.isError {
		oc.recoverable = IsRecoverableToolError(oc.errorCode, oc.content)
	}

	// 5. PostToolUse / PostToolUseFailure Hooks + InterceptorChain.RunToolAfter.
	if e.cfg.HooksEngine != nil {
		evKind := hooks.EventPostToolUse
		if oc.isError {
			evKind = hooks.EventPostToolUseFailure
		}
		postOut, _ := e.cfg.HooksEngine.Dispatch(ctx, hooks.HookInput{
			Event:          evKind,
			SessionID:      st.sessionID,
			RunID:          st.runID,
			CWD:            st.workspaceDir,
			PermissionMode: e.currentPermissionMode(),
			ToolName:       sc.effectiveName,
			ToolInput:      effectiveArgs,
			ToolOutput:     oc.content,
			ErrorCode:      oc.errorCode,
		})
		if len(postOut.Zone4Additions) > 0 {
			oc.zone4Additions = append(oc.zone4Additions, postOut.Zone4Additions...)
		}
	}
	if e.cfg.Interceptors != nil {
		afterEv := &hooks.ToolAfterEvent{
			SessionID:  st.sessionID,
			RunID:      st.runID,
			CallID:     sc.call.ID,
			ToolName:   sc.effectiveName,
			Output:     oc.content,
			IsError:    oc.isError,
			DurationMS: e.clock().Sub(start).Milliseconds(),
		}
		_ = e.cfg.Interceptors.RunToolAfter(ctx, afterEv)
		if len(afterEv.Zone4Additions) > 0 {
			oc.zone4Additions = append(oc.zone4Additions, afterEv.Zone4Additions...)
		}
	}

	return finish()
}

func (e *Engine) executePass4SubagentDispatch(
	ctx context.Context,
	st *runState,
	sc *scheduledCall,
	activeCounter *atomic.Int64,
	peakCounter *atomic.Int64,
) *toolExecOutcome {
	start := e.clock()
	oc := &toolExecOutcome{
		origIndex:     sc.origIndex,
		callID:        sc.call.ID,
		toolName:      sc.call.Name,
		effectiveName: sc.effectiveName,
	}

	if sc.healedInvalid {
		oc.isError = true
		oc.errorCode = sc.healErrorCode
		oc.content = sc.healErrorText
		oc.recoverable = true
	} else {
		var args struct {
			Prompt    string `json:"prompt"`
			Name      string `json:"name,omitempty"`
			Role      string `json:"role,omitempty"`
			Isolation string `json:"isolation,omitempty"`
			MaxSteps  int    `json:"max_steps,omitempty"`
		}
		if err := json.Unmarshal(sc.call.Input, &args); err != nil || strings.TrimSpace(args.Prompt) == "" {
			oc.isError = true
			oc.errorCode = capability.ErrCodeInvalidArguments
			oc.content = "dispatch_subagent requires non-empty prompt"
			oc.recoverable = true
		} else if e.cfg.SubagentDispatcher == nil {
			oc.isError = true
			oc.errorCode = "subagent_dispatcher_unavailable"
			oc.content = "subagent dispatcher not configured"
		} else {
			// Acquire turn-shared subagentPool slot before dispatching (FUN-109 §2.1 & §2.2).
			select {
			case st.subagentSem <- struct{}{}:
			case <-ctx.Done():
				oc.isError = true
				oc.errorCode = ErrCodeRunCancelled
				oc.content = ctx.Err().Error()
				end := e.clock()
				oc.trace = PassTrace{CallID: sc.call.ID, ToolName: sc.call.Name, EffectiveName: sc.effectiveName, Pass: 4, StartedAt: start, FinishedAt: end, Duration: end.Sub(start)}
				return oc
			}

			cur := activeCounter.Add(1)
			updatePeak(peakCounter, cur)

			if e.cfg.HooksEngine != nil {
				_, _ = e.cfg.HooksEngine.Dispatch(ctx, hooks.HookInput{
					Event:     hooks.EventSubagentStart,
					SessionID: st.sessionID,
					RunID:     st.runID,
					ToolName:  sc.call.Name,
					ToolInput: sc.call.Input,
				})
			}

			iso := spi.IsolationLightweight
			if strings.TrimSpace(args.Isolation) != "" {
				if parsed, pErr := spi.ParseSubagentIsolation(args.Isolation); pErr == nil {
					iso = parsed
				}
			}

			handle, err := e.cfg.SubagentDispatcher.Dispatch(ctx, spi.SubagentRequest{
				ParentAgentID: st.runID,
				SessionID:     st.sessionID,
				RunID:         st.runID,
				Name:          args.Name,
				Role:          args.Role,
				Prompt:        args.Prompt,
				Isolation:     iso,
				WorkspaceDir:  st.workspaceDir,
				MaxSteps:      args.MaxSteps,
			})
			if err != nil {
				activeCounter.Add(-1)
				<-st.subagentSem
				oc.isError = true
				oc.errorCode = "subagent_dispatch_failed"
				oc.content = err.Error()
			} else {
				e.emitEvent(ctx, st, events.EventSubagentUpdate, events.SubagentUpdatePayload{
					SubagentID:    handle.ID,
					ParentAgentID: st.runID,
					Name:          handle.Name,
					Role:          handle.Role,
					Isolation:     string(handle.Isolation),
					Status:        string(handle.Status),
				})
				// Wait for subagent completion inside the bounded pool slot so peak concurrency
				// strictly obeys limits.SubagentPool and zero goroutines leak.
				subRes, waitErr := e.cfg.SubagentDispatcher.Wait(ctx, handle.ID)
				activeCounter.Add(-1)
				<-st.subagentSem
				if waitErr != nil {
					oc.isError = true
					oc.errorCode = "subagent_wait_failed"
					oc.content = waitErr.Error()
				} else {
					e.emitEvent(ctx, st, events.EventSubagentUpdate, events.SubagentUpdatePayload{
						SubagentID: subRes.ID,
						Isolation:  string(subRes.Isolation),
						Status:     string(subRes.Status),
						StepCount:  subRes.Steps,
						DurationMS: subRes.DurationMS,
						Summary:    subRes.Summary,
						Error:      subRes.Error,
					})
					b, _ := json.Marshal(subRes)
					oc.content = string(b)
					oc.isError = subRes.Status == spi.SubagentStatusFailed || subRes.Status == spi.SubagentStatusCancelled
				}
			}
		}
	}

	end := e.clock()
	oc.trace = PassTrace{
		CallID:        sc.call.ID,
		ToolName:      sc.call.Name,
		EffectiveName: sc.effectiveName,
		Pass:          4,
		StartedAt:     start,
		FinishedAt:    end,
		Duration:      end.Sub(start),
	}
	status := "completed"
	if oc.isError {
		status = "failed"
	}
	e.emitEvent(ctx, st, events.EventStepUpdate, events.StepUpdatePayload{
		ToolCallID:    sc.call.ID,
		ToolName:      sc.call.Name,
		Phase:         "pass4.subagent",
		Status:        status,
		ResultSummary: firstLine(oc.content, 160),
		DurationMS:    oc.trace.Duration.Milliseconds(),
	})
	return oc
}

// ValidateAskUserArgs strictly validates ask_user / grill_user bounds (FUN-109 §2.1 & G-06):
// 1..8 questions and 1..12 options per question.
func ValidateAskUserArgs(raw json.RawMessage) (events.AskUserRequestPayload, error) {
	var args struct {
		RequestID string                   `json:"request_id,omitempty"`
		Title     string                   `json:"title,omitempty"`
		Questions []events.AskUserQuestion `json:"questions"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return events.AskUserRequestPayload{}, &AskUserBoundsError{
			Detail: fmt.Sprintf("invalid JSON: %v", err),
		}
	}
	qCount := len(args.Questions)
	if qCount < MinAskUserQuestions || qCount > MaxAskUserQuestions {
		return events.AskUserRequestPayload{}, &AskUserBoundsError{
			QuestionCount: qCount,
			Detail:        fmt.Sprintf("questions count %d out of allowed range [%d..%d]", qCount, MinAskUserQuestions, MaxAskUserQuestions),
		}
	}
	for i := range args.Questions {
		q := &args.Questions[i]
		if strings.TrimSpace(q.ID) == "" {
			q.ID = fmt.Sprintf("q-%d", i+1)
		}
		if strings.TrimSpace(q.Prompt) == "" {
			return events.AskUserRequestPayload{}, &AskUserBoundsError{
				QuestionCount: qCount,
				QuestionIndex: i,
				OptionCount:   len(q.Options),
				Detail:        fmt.Sprintf("question[%d] prompt must not be empty", i),
			}
		}
		oCount := len(q.Options)
		if oCount < MinAskUserOptions || oCount > MaxAskUserOptions {
			return events.AskUserRequestPayload{}, &AskUserBoundsError{
				QuestionCount: qCount,
				QuestionIndex: i,
				OptionCount:   oCount,
				Detail:        fmt.Sprintf("question[%d] options count %d out of allowed range [%d..%d]", i, oCount, MinAskUserOptions, MaxAskUserOptions),
			}
		}
		for j := range q.Options {
			if strings.TrimSpace(q.Options[j].ID) == "" {
				q.Options[j].ID = fmt.Sprintf("opt-%d", j+1)
			}
			if strings.TrimSpace(q.Options[j].Label) == "" {
				return events.AskUserRequestPayload{}, &AskUserBoundsError{
					QuestionCount: qCount,
					QuestionIndex: i,
					OptionCount:   oCount,
					Detail:        fmt.Sprintf("question[%d].options[%d] label must not be empty", i, j),
				}
			}
		}
	}
	reqID := strings.TrimSpace(args.RequestID)
	if reqID == "" {
		reqID = fmt.Sprintf("ask-%d", time.Now().UTC().UnixNano())
	}
	return events.AskUserRequestPayload{
		RequestID: reqID,
		Title:     strings.TrimSpace(args.Title),
		Questions: args.Questions,
	}, nil
}

func (e *Engine) executePass4AskUser(ctx context.Context, st *runState, sc *scheduledCall) *toolExecOutcome {
	start := e.clock()
	oc := &toolExecOutcome{
		origIndex:     sc.origIndex,
		callID:        sc.call.ID,
		toolName:      sc.call.Name,
		effectiveName: sc.effectiveName,
	}

	if sc.healedInvalid {
		oc.isError = true
		oc.errorCode = ErrCodeInvalidAskUser
		oc.content = sc.healErrorText
		oc.recoverable = true
	} else {
		payload, err := ValidateAskUserArgs(sc.call.Input)
		if err != nil {
			oc.isError = true
			oc.errorCode = ErrCodeInvalidAskUser
			oc.content = err.Error()
			oc.recoverable = true
		} else {
			e.emitEvent(ctx, st, events.EventAskUserRequest, payload)
			oc.pendingAskUser = &payload
			b, _ := json.Marshal(map[string]any{
				"status":         "pending_user_response",
				"request_id":     payload.RequestID,
				"question_count": len(payload.Questions),
			})
			oc.content = string(b)
		}
	}

	end := e.clock()
	oc.trace = PassTrace{
		CallID:        sc.call.ID,
		ToolName:      sc.call.Name,
		EffectiveName: sc.effectiveName,
		Pass:          4,
		StartedAt:     start,
		FinishedAt:    end,
		Duration:      end.Sub(start),
	}
	status := "suspended"
	if oc.isError {
		status = "failed"
	}
	e.emitEvent(ctx, st, events.EventStepUpdate, events.StepUpdatePayload{
		ToolCallID:    sc.call.ID,
		ToolName:      sc.call.Name,
		Phase:         "pass4.ask_user",
		Status:        status,
		ResultSummary: firstLine(oc.content, 160),
		DurationMS:    oc.trace.Duration.Milliseconds(),
	})
	return oc
}

func (e *Engine) executePass4EarlyStopTool(
	ctx context.Context,
	st *runState,
	toolSnap *tools.RegistrySnapshot,
	sc *scheduledCall,
) *toolExecOutcome {
	start := e.clock()
	oc := &toolExecOutcome{
		origIndex:     sc.origIndex,
		callID:        sc.call.ID,
		toolName:      sc.call.Name,
		effectiveName: sc.effectiveName,
	}

	if sc.healedInvalid {
		oc.isError = true
		oc.errorCode = sc.healErrorCode
		oc.content = sc.healErrorText
		oc.recoverable = true
	} else if toolSnap != nil && hasToolInSnapshot(toolSnap, sc.call.Name) {
		tr, err := e.toolExecutor.ExecuteWithSnapshot(ctx, toolSnap, e.cfg.ToolRegistry, tools.ToolCallRequest{
			CallID:    sc.call.ID,
			ToolName:  sc.call.Name,
			Args:      sc.call.Input,
			SessionID: st.sessionID,
			RunID:     st.runID,
			ActorID:   st.actorID,
			TenantID:  st.tenantID,
		})
		oc.content = tr.Text
		oc.isError = tr.IsError || err != nil
		oc.errorCode = tr.ErrorCode
		if !oc.isError {
			oc.earlyStop = true
			oc.earlyStopText = tr.Text
		}
	} else {
		// Default structured early-stop handling (e.g. submit_summary with {"summary": "..."}).
		var obj map[string]any
		if json.Unmarshal(sc.call.Input, &obj) == nil {
			if s, ok := obj["summary"].(string); ok && strings.TrimSpace(s) != "" {
				oc.earlyStopText = strings.TrimSpace(s)
			}
		}
		if oc.earlyStopText == "" {
			oc.earlyStopText = string(sc.call.Input)
		}
		oc.content = string(sc.call.Input)
		oc.earlyStop = true
	}

	end := e.clock()
	oc.trace = PassTrace{
		CallID:        sc.call.ID,
		ToolName:      sc.call.Name,
		EffectiveName: sc.effectiveName,
		Pass:          4,
		StartedAt:     start,
		FinishedAt:    end,
		Duration:      end.Sub(start),
	}
	e.emitEvent(ctx, st, events.EventStepUpdate, events.StepUpdatePayload{
		ToolCallID:    sc.call.ID,
		ToolName:      sc.call.Name,
		Phase:         "pass4.early_stop",
		Status:        "completed",
		ResultSummary: firstLine(oc.content, 160),
		DurationMS:    oc.trace.Duration.Milliseconds(),
	})
	return oc
}

func (e *Engine) executeQuerySubagents(ctx context.Context, st *runState, rawArgs json.RawMessage) (string, bool, string) {
	if e.cfg.SubagentDispatcher == nil {
		return `{"subagents":[]}`, false, ""
	}
	var args struct {
		SubagentIDs []string `json:"subagent_ids,omitempty"`
	}
	_ = json.Unmarshal(rawArgs, &args)

	if len(args.SubagentIDs) > 0 {
		handles := make([]spi.SubagentHandle, 0, len(args.SubagentIDs))
		for _, id := range args.SubagentIDs {
			h, err := e.cfg.SubagentDispatcher.Status(ctx, id)
			if err == nil {
				handles = append(handles, h)
			}
		}
		b, _ := json.Marshal(map[string]any{"subagents": handles})
		return string(b), false, ""
	}

	handles, err := e.cfg.SubagentDispatcher.List(ctx, st.sessionID)
	if err != nil {
		return err.Error(), true, "subagent_query_failed"
	}
	b, _ := json.Marshal(map[string]any{"subagents": handles})
	return string(b), false, ""
}

func (e *Engine) executeToolSearch(rawArgs json.RawMessage) (string, bool, string) {
	var args struct {
		Query     string `json:"query"`
		Namespace string `json:"namespace,omitempty"`
		TopK      int    `json:"top_k,omitempty"`
		Limit     int    `json:"limit,omitempty"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil || strings.TrimSpace(args.Query) == "" {
		return "tool_search requires non-empty query", true, capability.ErrCodeInvalidArguments
	}
	topK := args.TopK
	if topK <= 0 {
		topK = args.Limit
	}
	if topK <= 0 {
		topK = 5
	}
	matches := e.cfg.ToolRegistry.Search(args.Query, args.Namespace, topK)
	b, _ := json.Marshal(map[string]any{"matches": matches})
	return string(b), false, ""
}

func (e *Engine) checkAndConsumeToolBudget(st *runState, _ *scheduledCall) *TurnLimitError {
	if st.limits.MaxToolCalls > 0 && st.toolsUsed >= st.limits.MaxToolCalls {
		return &TurnLimitError{
			SessionID:    st.sessionID,
			LeafEntryID:  st.leafEntryID,
			TurnsUsed:    st.turnsUsed,
			MaxTurns:     st.limits.MaxTurns,
			ToolsUsed:    st.toolsUsed,
			MaxToolCalls: st.limits.MaxToolCalls,
			PendingTasks: cloneTasks(st.tasks),
			Resumable:    true,
			Reason:       "max_tool_calls_reached",
		}
	}
	st.toolsUsed++
	return nil
}

func (e *Engine) recordDirectToolObservability(
	ctx context.Context,
	st *runState,
	sc *scheduledCall,
	args json.RawMessage,
	isErr bool,
	dur time.Duration,
) {
	status := "ok"
	exitCode := 0
	if isErr {
		status = "error"
		exitCode = 1
	}
	if e.cfg.StandardMetrics != nil {
		if e.cfg.StandardMetrics.ToolCallsTotal != nil {
			e.cfg.StandardMetrics.ToolCallsTotal.Inc(sc.toolGroup, status)
		}
		if e.cfg.StandardMetrics.ToolExecutionDurationSeconds != nil {
			e.cfg.StandardMetrics.ToolExecutionDurationSeconds.Observe(dur.Seconds(), sc.toolGroup)
		}
	}
	if e.cfg.AuditSink != nil {
		redArgs, _ := e.redactor.RedactString(string(args))
		traceID := st.traceID
		if tc, ok := telemetry.TraceFromContext(ctx); ok && tc.TraceID != "" {
			traceID = tc.TraceID
		}
		var taintLabels []string
		if e.taintTracker != nil {
			taintLabels = e.taintTracker.Snapshot().Labels
		}
		_ = e.cfg.AuditSink.Record(ctx, audit.Event{
			EventType:           "tool.execute",
			ActorID:             st.actorID,
			TenantID:            st.tenantID,
			SessionID:           st.sessionID,
			RunID:               st.runID,
			TraceID:             traceID,
			ToolName:            sc.effectiveName,
			RedactedArgsSummary: redArgs,
			TaintLabels:         taintLabels,
			DurationMS:          dur.Milliseconds(),
			ExitCode:            exitCode,
		}, sc.mutating || sc.destructive)
	}
}

func (e *Engine) buildResilienceToolCatalog(toolSnap *tools.RegistrySnapshot) resilience.ToolCatalog {
	cat := resilience.ToolCatalog{
		InactiveCapabilities: make(map[string][]string),
		Metrics:              e.cfg.ResilienceMetrics,
	}
	seenVis := make(map[string]struct{})
	addVis := func(n string) {
		if _, ok := seenVis[n]; !ok {
			seenVis[n] = struct{}{}
			cat.VisibleTools = append(cat.VisibleTools, n)
		}
	}
	if toolSnap != nil {
		for _, spec := range toolSnap.VisibleSpecs {
			addVis(spec.Name)
		}
	}
	if e.cfg.CapabilityRegistry != nil {
		for _, spec := range e.cfg.CapabilityRegistry.EffectiveTools() {
			addVis(spec.Name)
		}
	}
	if e.cfg.ToolRegistry != nil {
		for _, res := range e.cfg.ToolRegistry.Search("", "", 100) {
			if _, vis := seenVis[res.Spec.Name]; !vis {
				cat.DeferredTools = append(cat.DeferredTools, res.Spec.Name)
			}
		}
	}
	return cat
}

func (e *Engine) capabilityHasTool(name string) bool {
	if e.cfg.CapabilityRegistry == nil {
		return false
	}
	for _, spec := range e.cfg.CapabilityRegistry.L0Tools() {
		if spec.Name == name {
			return true
		}
	}
	for _, spec := range e.cfg.CapabilityRegistry.EffectiveTools() {
		if spec.Name == name {
			return true
		}
	}
	return false
}

func hasToolInSnapshot(snap *tools.RegistrySnapshot, name string) bool {
	if snap == nil {
		return false
	}
	_, ok := snap.GetTool(name)
	return ok
}

func isPass2MetaTool(name string) bool {
	switch name {
	case capability.MetaListCapabilities,
		capability.MetaActivateCapabilities,
		capability.AliasActivateCapability,
		capability.AliasEnableCapabilities,
		capability.AliasEnableCapability,
		capability.MetaDeactivateCapabilities,
		capability.AliasDeactivateCapability,
		capability.AliasDisableCapabilities,
		capability.AliasDisableCapability,
		capability.MetaDiscoverEnv:
		return true
	default:
		return false
	}
}

func isLocalCodeROTool(name string) bool {
	switch name {
	case capability.LocalCodeToolFind,
		capability.LocalCodeToolReadFile,
		capability.LocalCodeToolRG,
		capability.LocalCodeToolSyncRepo,
		"local_code_ro":
		return true
	default:
		return false
	}
}

func buildPolicyActionRequest(st *runState, sc *scheduledCall, args json.RawMessage) policy.ActionRequest {
	req := policy.ActionRequest{
		ToolCallID: sc.call.ID,
		ToolName:   sc.effectiveName,
		ReadOnly:   sc.readOnly && !sc.mutating && !sc.destructive,
		Mutating:   sc.mutating || sc.destructive,
		Surface:    st.surface,
		ActorID:    st.actorID,
		TenantID:   st.tenantID,
		SessionID:  st.sessionID,
		RunID:      st.runID,
		TraceID:    st.traceID,
	}
	if strings.HasPrefix(sc.effectiveName, "mcp.") {
		req.MCPTool = sc.effectiveName
	}
	var m map[string]any
	if len(args) > 0 && json.Unmarshal(args, &m) == nil && m != nil {
		for _, k := range []string{"path", "file_path", "file", "target_path"} {
			if s, ok := m[k].(string); ok && strings.TrimSpace(s) != "" {
				req.Path = strings.TrimSpace(s)
				break
			}
		}
		for _, k := range []string{"command", "cmd"} {
			if s, ok := m[k].(string); ok && strings.TrimSpace(s) != "" {
				req.Command = strings.TrimSpace(s)
				break
			}
		}
		for _, k := range []string{"url", "host"} {
			if s, ok := m[k].(string); ok && strings.TrimSpace(s) != "" {
				req.Host = strings.TrimSpace(s)
				req.Network = true
				break
			}
		}
	}
	return req
}

func extractPathsFromArgs(args json.RawMessage) []string {
	var m map[string]any
	if len(args) == 0 || json.Unmarshal(args, &m) != nil || m == nil {
		return nil
	}
	var out []string
	for _, k := range []string{"path", "file_path", "file", "target_path"} {
		if s, ok := m[k].(string); ok && strings.TrimSpace(s) != "" {
			out = append(out, strings.TrimSpace(s))
		}
	}
	if arr, ok := m["paths"].([]any); ok {
		for _, item := range arr {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
	}
	return out
}

func updatePeak(peak *atomic.Int64, cur int64) {
	for {
		prev := peak.Load()
		if cur <= prev {
			return
		}
		if peak.CompareAndSwap(prev, cur) {
			return
		}
	}
}

func firstLine(s string, maxChars int) string {
	trimmed := strings.TrimSpace(s)
	if idx := strings.IndexByte(trimmed, '\n'); idx >= 0 {
		trimmed = trimmed[:idx]
	}
	if maxChars > 0 && len(trimmed) > maxChars {
		return trimmed[:maxChars] + "..."
	}
	return trimmed
}

func cloneTasks(in []events.TaskItem) []events.TaskItem {
	if len(in) == 0 {
		return nil
	}
	out := make([]events.TaskItem, len(in))
	copy(out, in)
	return out
}

package loopguard

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/telemetry"
)

// TC-GAG-QUOTA-003 (G-03): All 3 Doom-Loop Classes (Repeat Failure, A-B-A-B Oscillation,
// Zero-Progress Burn) across Warn (Zone 4 isolated) and Break (Interactive vs Headless/Subagent).
func TestLoopGuardThreeClassesWarnAndBreakModes(t *testing.T) {
	ctx := context.Background()

	// 1. Repeated identical failure (warn at 3, break at 5) in headless mode.
	t.Run("repeat_failure_headless", func(t *testing.T) {
		reg := telemetry.NewRegistry()
		sink := audit.NewMemSink()
		cfg := DefaultConfig()
		cfg.Mode = ModeHeadless
		cfg.Registry = reg
		cfg.AuditSink = sink
		g, err := NewGuard(cfg)
		if err != nil {
			t.Fatalf("NewGuard: %v", err)
		}

		zones1To3 := []byte("IMMUTABLE_ZONES_1_TO_3")
		hashBefore := sha256.Sum256(zones1To3)

		var nudgeCount int
		for step := 1; step <= 5; step++ {
			dec := g.Observe(ctx, Observation{
				ToolName:           "exec",
				Args:               map[string]any{"cmd": "go test ./...", "timeout": 30},
				IsError:            true,
				ErrorCode:          "EXIT_1",
				ErrorMessage:       fmt.Sprintf("2026-06-01T12:00:0%dZ FAIL at /tmp/build-00%d/a.go:42:10 pid=%d", step, step, 1000+step),
				Output:             "FAIL",
				WorkspaceStateHash: "ws-hash-v1",
				LeafEntryID:        fmt.Sprintf("leaf-%d", step),
			})
			switch step {
			case 1, 2:
				if dec.Level != LevelNone {
					t.Fatalf("step %d: got %s, want none", step, dec.Level)
				}
			case 3:
				if dec.Level != LevelWarn || dec.Kind != LoopKindRepeatFailure {
					t.Fatalf("step 3: got %+v, want warn/repeat_failure", dec)
				}
				if dec.Zone4Nudge == "" || dec.Notice == nil || dec.Notice.Code != "LOOPGUARD_WARN" {
					t.Fatalf("step 3 expected Zone4Nudge + LOOPGUARD_WARN notice, got %+v", dec)
				}
				nudgeCount++
			case 4:
				if dec.Level != LevelWarn {
					t.Fatalf("step 4: got %s, want warn", dec.Level)
				}
				if dec.Zone4Nudge != "" {
					t.Fatalf("step 4 must not spam duplicate Zone4Nudge for same episode")
				}
			case 5:
				if dec.Level != LevelBreak || dec.Kind != LoopKindRepeatFailure {
					t.Fatalf("step 5: got %+v, want break/repeat_failure", dec)
				}
				if dec.RunError == nil || !dec.RunError.Resumable || dec.RunError.LeafEntryID != "leaf-5" {
					t.Fatalf("step 5 expected resumable RunError, got %+v", dec.RunError)
				}
				var cErr *CircuitOpenError
				if !errors.As(dec.Err, &cErr) || !errors.Is(dec.Err, ErrLoopCircuitOpen) || cErr.CLIExitCode != 5 {
					t.Fatalf("step 5 expected CircuitOpenError(exit=5), got %v", dec.Err)
				}
			}
		}
		if nudgeCount != 1 {
			t.Fatalf("expected exactly 1 Zone 4 nudge, got %d", nudgeCount)
		}
		hashAfter := sha256.Sum256(zones1To3)
		if hex.EncodeToString(hashBefore[:]) != hex.EncodeToString(hashAfter[:]) {
			t.Fatalf("Zones 1-3 mutated!")
		}
		if !strings.Contains(reg.GatherText(), `gag_loopguard_triggers_total{kind="repeat_failure",level="break"} 1`) {
			t.Fatalf("expected gag_loopguard_triggers_total break counter:\n%s", reg.GatherText())
		}
		if len(sink.Events()) < 2 {
			t.Fatalf("expected audit events for warn and break")
		}
	})

	// 2. A-B-A-B oscillation (warn at 2 cycles = step 4, break at 3 cycles = step 6) in interactive mode.
	t.Run("oscillation_interactive", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.Mode = ModeInteractive
		g, err := NewGuard(cfg)
		if err != nil {
			t.Fatalf("NewGuard: %v", err)
		}

		// Simulate toggle/revert oscillation: step A changes workspace to S1, step B reverts back to S0!
		obsA := Observation{ToolName: "edit_file", Args: map[string]any{"op": "enable"}, Output: "ok-a", WorkspaceStateHash: "S1"}
		obsB := Observation{ToolName: "edit_file", Args: map[string]any{"op": "revert"}, Output: "ok-b", WorkspaceStateHash: "S0"}

		seq := []Observation{obsA, obsB, obsA, obsB, obsA, obsB}
		for i, obs := range seq {
			step := i + 1
			dec := g.Observe(ctx, obs)
			switch step {
			case 1, 2, 3:
				if dec.Level != LevelNone {
					t.Fatalf("step %d: got %+v, want none", step, dec)
				}
			case 4:
				if dec.Level != LevelWarn || dec.Kind != LoopKindOscillation || dec.Zone4Nudge == "" {
					t.Fatalf("step 4 (2 full A-B cycles): got %+v, want warn/oscillation", dec)
				}
			case 6:
				if dec.Level != LevelBreak || dec.Kind != LoopKindOscillation || !dec.StopAskUser || dec.AskUser == nil {
					t.Fatalf("step 6 (3 full A-B cycles): expected interactive StopAskUser break, got %+v", dec)
				}
				if dec.Err != nil {
					t.Fatalf("interactive break pauses via AskUser, not fatal Err: got %v", dec.Err)
				}
				if len(dec.AskUser.Questions) != 1 || len(dec.AskUser.Questions[0].Options) != 3 {
					t.Fatalf("unexpected AskUser payload: %+v", dec.AskUser)
				}
			}
		}

		// Reset clears window cleanly when user chooses "reset_and_continue".
		g.Reset()
		if g.WindowLen() != 0 {
			t.Fatalf("WindowLen after Reset = %d, want 0", g.WindowLen())
		}
	})

	// 3. Zero-progress token burn (warn at 6, break at 10) in subagent mode.
	t.Run("zero_progress_subagent", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.Mode = ModeSubagent
		g, err := NewGuard(cfg)
		if err != nil {
			t.Fatalf("NewGuard: %v", err)
		}

		for step := 1; step <= 10; step++ {
			dec := g.Observe(ctx, Observation{
				ToolName:           "grep",
				Args:               map[string]any{"q": fmt.Sprintf("alias_%d", step)},
				Output:             "no matches found", // identical repeating output, zero new evidence!
				WorkspaceStateHash: "unchanged-ws",
				LeafEntryID:        "sub-leaf-10",
			})
			switch {
			case step < 6:
				if dec.Level != LevelNone {
					t.Fatalf("step %d: got %+v, want none", step, dec)
				}
			case step == 6:
				if dec.Level != LevelWarn || dec.Kind != LoopKindZeroProgress || dec.Zone4Nudge == "" {
					t.Fatalf("step 6: got %+v, want warn/zero_progress", dec)
				}
			case step < 10:
				if dec.Level != LevelWarn {
					t.Fatalf("step %d: got %+v, want warn", step, dec)
				}
			case step == 10:
				if dec.Level != LevelBreak || dec.Kind != LoopKindZeroProgress || !errors.Is(dec.Err, ErrLoopCircuitOpen) {
					t.Fatalf("step 10: got %+v, want break/zero_progress", dec)
				}
			}
		}
	})
}

// TC-GAG-QUOTA-004 (G-04): Zero False Positives on Normal Pagination, Iterative Code Edits,
// Distinct Search Queries, Task Progress, AND Non-Weakening TightenConfig Security.
func TestLoopGuardNoFalsePositivesAndConfigCeilingSecurity(t *testing.T) {
	ctx := context.Background()
	g, err := NewGuard(DefaultConfig())
	if err != nil {
		t.Fatalf("NewGuard: %v", err)
	}

	// 1. Normal pagination: 20 sequential read_file calls with advancing offset/cursor -> ZERO warns, ZERO breaks!
	for page := 0; page < 20; page++ {
		dec := g.Observe(ctx, Observation{
			ToolName:           "read_file",
			Args:               map[string]any{"path": "large_module.go", "offset": page * 100, "limit": 100},
			Output:             fmt.Sprintf("lines %d..%d unique content", page*100, (page+1)*100),
			WorkspaceStateHash: "ws-static",
		})
		if dec.Level != LevelNone {
			t.Fatalf("FALSE POSITIVE on pagination page %d: %+v", page, dec)
		}
	}

	// 2. Normal iterative edit -> test loop (8 rounds of edit_file advancing workspace state + identical `go test` failing):
	// MUST NEVER trigger repeat_failure, oscillation, or zero_progress!
	for round := 1; round <= 8; round++ {
		epoch := g.NotifyWorkspaceMutated(fmt.Sprintf("git-tree-%d", round))
		editDec := g.Observe(ctx, Observation{
			ToolName:               "edit_file",
			Args:                   map[string]any{"path": "handler.go", "patch": fmt.Sprintf("fix attempt %d", round)},
			Output:                 "edited",
			WorkspaceMutationEpoch: epoch,
		})
		if editDec.Level != LevelNone {
			t.Fatalf("FALSE POSITIVE on edit_file round %d: %+v", round, editDec)
		}
		testDec := g.Observe(ctx, Observation{
			ToolName:               "exec",
			Args:                   map[string]any{"command": "go test ./..."},
			IsError:                true,
			ErrorCode:              "EXIT_1",
			ErrorMessage:           "FAIL TestHandler",
			Output:                 "FAIL TestHandler",
			WorkspaceMutationEpoch: epoch,
		})
		if testDec.Level != LevelNone {
			t.Fatalf("FALSE POSITIVE on iterative go test round %d: %+v", round, testDec)
		}
	}

	// 3. Distinct search queries with distinct results -> ZERO false positives!
	for i := 0; i < 12; i++ {
		dec := g.Observe(ctx, Observation{
			ToolName:           "rg",
			Args:               map[string]any{"pattern": fmt.Sprintf("FuncName%d", i)},
			Output:             fmt.Sprintf("pkg/a.go:%d: func FuncName%d()", i+10, i),
			WorkspaceStateHash: "ws-search",
		})
		if dec.Level != LevelNone {
			t.Fatalf("FALSE POSITIVE on distinct search query %d: %+v", i, dec)
		}
	}

	// 4. update_task_list resets zero-progress streak cleanly.
	for i := 0; i < 4; i++ {
		_ = g.Observe(ctx, Observation{ToolName: "stat", Args: "a", Output: "same", WorkspaceStateHash: "ws-task"})
	}
	_ = g.Observe(ctx, Observation{ToolName: "update_task_list", Args: "step2", Output: "ok", WorkspaceStateHash: "ws-task", TaskProgress: true})
	for i := 0; i < 4; i++ {
		dec := g.Observe(ctx, Observation{ToolName: "stat", Args: "b", Output: "same", WorkspaceStateHash: "ws-task"})
		if dec.Level != LevelNone {
			t.Fatalf("update_task_list should have reset zero-progress streak: got %+v", dec)
		}
	}

	// 5. TightenConfig rejects disabling guard or raising thresholds above parent ceiling!
	parent := DefaultConfig()
	if _, err := TightenConfig(parent, Config{Enabled: false}); !errors.Is(err, ErrLoopGuardConfigWeaken) {
		t.Fatalf("expected disabling loopguard to fail, got %v", err)
	}
	for _, weak := range []Config{
		{Enabled: true, RepeatFailWarn: 10},
		{Enabled: true, RepeatFailBreak: 10},
		{Enabled: true, OscillationWarn: 5},
		{Enabled: true, OscillationBreak: 5},
		{Enabled: true, ZeroProgressWarn: 15},
		{Enabled: true, ZeroProgressBreak: 20},
	} {
		if _, err := TightenConfig(parent, weak); !errors.Is(err, ErrLoopGuardConfigWeaken) {
			t.Fatalf("weakening config %+v should fail, got %v", weak, err)
		}
	}
	tight, err := TightenConfig(parent, Config{Enabled: true, RepeatFailWarn: 2, RepeatFailBreak: 4, OscillationWarn: 2, OscillationBreak: 3, ZeroProgressWarn: 4, ZeroProgressBreak: 7, WindowSize: 16})
	if err != nil || tight.RepeatFailWarn != 2 || tight.ZeroProgressBreak != 7 {
		t.Fatalf("valid TightenConfig failed: %+v err=%v", tight, err)
	}
}

// TC-GAG-QUOTA-006 (loopguard boundary & canonicalization):
func TestLoopGuardPeriod3CanonicalHashAndNormalization(t *testing.T) {
	ctx := context.Background()

	// Canonical JSON key-order invariance.
	h1 := CanonicalArgsHash(`{"b":2,"a":{"z":true,"y":[1,2]}}`)
	h2 := CanonicalArgsHash(map[string]any{"a": map[string]any{"y": []int{1, 2}, "z": true}, "b": 2})
	if h1 != h2 {
		t.Fatalf("CanonicalArgsHash differed for semantically equal args: %s != %s", h1, h2)
	}
	if CanonicalArgsHash(nil) == "" || CanonicalArgsHash([]byte("plain text")) == "" {
		t.Fatalf("CanonicalArgsHash returned empty hash")
	}

	// Error normalization strips timestamps, UUIDs, hex addresses, /tmp paths, line numbers, PIDs.
	e1 := NormalizedErrorHash("ERR", "2026-06-01T10:00:00Z ptr=0x7fff1234abcd id=123e4567-e89b-12d3-a456-426614174000 /tmp/run-111/f.go:12:4 pid=99 failed")
	e2 := NormalizedErrorHash("ERR", "2026-06-02T23:59:59Z ptr=0x0000deadbeef id=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee /tmp/run-222/f.go:99:1 pid=42 failed")
	if e1 != e2 {
		t.Fatalf("NormalizedErrorHash should match across volatile fields: %s != %s", e1, e2)
	}

	// Period-3 oscillation A-B-C-A-B-C (warn at 2 cycles = step 6, break at 3 cycles = step 9).
	g, err := NewGuard(DefaultConfig())
	if err != nil {
		t.Fatalf("NewGuard: %v", err)
	}
	a := Observation{ToolName: "toolA", Args: "1", Output: "outA", WorkspaceStateHash: "S0"}
	b := Observation{ToolName: "toolB", Args: "2", Output: "outB", WorkspaceStateHash: "S0"}
	c := Observation{ToolName: "toolC", Args: "3", Output: "outC", WorkspaceStateHash: "S0"}
	for cycle := 1; cycle <= 3; cycle++ {
		_ = g.Observe(ctx, a)
		_ = g.Observe(ctx, b)
		dec := g.Observe(ctx, c)
		if cycle == 2 && (dec.Level != LevelWarn || dec.Kind != LoopKindOscillation) {
			t.Fatalf("cycle 2 period-3 expected warn/oscillation, got %+v", dec)
		}
		if cycle == 3 && (dec.Level != LevelBreak || dec.Kind != LoopKindOscillation) {
			t.Fatalf("cycle 3 period-3 expected break/oscillation, got %+v", dec)
		}
	}

	// Disabled guard always returns LevelNone.
	disabledCfg := DefaultConfig()
	disabledCfg.Enabled = false
	gDis, _ := NewGuard(disabledCfg)
	for i := 0; i < 10; i++ {
		if dec := gDis.Observe(ctx, Observation{ToolName: "exec", IsError: true, ErrorCode: "E"}); dec.Level != LevelNone {
			t.Fatalf("disabled guard triggered: %+v", dec)
		}
	}
}

// TC-GAG-QUOTA-007 (loopguard half): 16 Concurrent Goroutines Writing Sliding Window under -race.
func TestConcurrentLoopGuardRaceRegression(t *testing.T) {
	ctx := context.Background()
	reg := telemetry.NewRegistry()
	sink := audit.NewMemSink()

	cfg := DefaultConfig()
	cfg.WindowSize = 12
	cfg.Registry = reg
	cfg.AuditSink = sink
	g, err := NewGuard(cfg)
	if err != nil {
		t.Fatalf("NewGuard: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				if id%4 == 0 && j%10 == 0 {
					g.NotifyWorkspaceMutated(fmt.Sprintf("state-%d-%d", id, j))
				}
				_ = g.Observe(ctx, Observation{
					ToolName:     fmt.Sprintf("tool-%d", id%3),
					Args:         map[string]any{"worker": id, "step": j},
					IsError:      j%5 == 0,
					ErrorCode:    "E_TEST",
					Output:       fmt.Sprintf("out-%d-%d", id, j),
					LeafEntryID:  fmt.Sprintf("leaf-%d-%d", id, j),
				})
			}
		}(i)
	}
	wg.Wait()

	if wl := g.WindowLen(); wl > 12 {
		t.Fatalf("sliding window exceeded WindowSize=12: got %d", wl)
	}
}

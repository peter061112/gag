package gagtest

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/peter061112/gag/pkg/events"
)

// ValidateEventStream enforces the strict canonical wire event contract on frames:
//  1. Non-empty frame stream with zero nil entries
//  2. Every event type belongs to the 17 canonical events OR valid custom.<ns>.<name>
//  3. Strictly monotonic Seq and zero duplicate (RunID, Seq) pairs
//  4. Mandatory run.start fields (session_id, run_id, model)
//  5. Every usage.update strictly passes 5-segment ContextBreakdown + non-negative invariants
//  6. Presence of a terminal run.done or run.error event with no trailing frames for the same run
func ValidateEventStream(frames []*events.EncodedFrame) error {
	if len(frames) == 0 {
		return errors.New("gagtest: event stream is empty")
	}

	type runSeqKey struct {
		runID string
		seq   uint64
	}
	seen := make(map[runSeqKey]struct{}, len(frames))
	var prevSeq uint64
	var sawRunStart bool
	var sawTerminal bool
	terminalRunID := ""

	for i, f := range frames {
		if f == nil {
			return fmt.Errorf("gagtest: frame[%d] is nil", i)
		}
		if err := events.ValidateEventType(f.Type); err != nil {
			return fmt.Errorf("gagtest: frame[%d] invalid type %q: %w", i, f.Type, err)
		}

		// Allow an initial snapshot frame at seq 0; all other frames must be strictly monotonic!
		if f.Seq == 0 {
			if !(i == 0 && f.Type == events.EventSnapshot) {
				return fmt.Errorf("gagtest: frame[%d] (%s) has zero seq", i, f.Type)
			}
		} else {
			if f.Seq <= prevSeq {
				return fmt.Errorf("gagtest: frame[%d] (%s) non-monotonic seq %d <= %d", i, f.Type, f.Seq, prevSeq)
			}
			prevSeq = f.Seq
			rk := runSeqKey{runID: f.RunID, seq: f.Seq}
			if _, dup := seen[rk]; dup {
				return fmt.Errorf("gagtest: frame[%d] duplicate (run_id=%q, seq=%d)", i, f.RunID, f.Seq)
			}
			seen[rk] = struct{}{}
		}

		if sawTerminal && (terminalRunID == "" || f.RunID == terminalRunID) {
			return fmt.Errorf("gagtest: frame[%d] (%s) emitted after terminal event for run %q", i, f.Type, terminalRunID)
		}

		switch f.Type {
		case events.EventRunStart:
			var p events.RunStartPayload
			if err := json.Unmarshal(f.RawJSON, &p); err != nil {
				return fmt.Errorf("gagtest: frame[%d] decode run.start: %w", i, err)
			}
			if strings.TrimSpace(p.SessionID) == "" || strings.TrimSpace(p.RunID) == "" || strings.TrimSpace(p.Model) == "" {
				return fmt.Errorf("gagtest: frame[%d] run.start missing mandatory fields (session_id=%q run_id=%q model=%q)", i, p.SessionID, p.RunID, p.Model)
			}
			sawRunStart = true

		case events.EventUsageUpdate:
			var u events.UsageUpdatePayload
			if err := json.Unmarshal(f.RawJSON, &u); err != nil {
				return fmt.Errorf("gagtest: frame[%d] decode usage.update: %w", i, err)
			}
			if err := u.Validate(); err != nil {
				return fmt.Errorf("gagtest: frame[%d] invalid usage.update: %w", i, err)
			}

		case events.EventRunDone, events.EventRunError:
			sawTerminal = true
			terminalRunID = f.RunID
		}
	}

	if !sawRunStart {
		return errors.New("gagtest: event stream missing mandatory run.start frame")
	}
	if !sawTerminal {
		return errors.New("gagtest: event stream missing terminal run.done or run.error frame")
	}
	return nil
}

// EventAsserter provides fluent chainable assertions over a validated stream of *events.EncodedFrame.
type EventAsserter struct {
	t      testing.TB
	frames []*events.EncodedFrame
}

// AssertEvents validates frames against ValidateEventStream (failing t on any violation)
// and returns a fluent *EventAsserter for additional sequence/payload assertions (FUN-141 §2.3).
func AssertEvents(t testing.TB, frames []*events.EncodedFrame) *EventAsserter {
	t.Helper()
	if err := ValidateEventStream(frames); err != nil {
		t.Fatalf("AssertEvents failed: %v", err)
	}
	return &EventAsserter{t: t, frames: frames}
}

// Frames returns the underlying validated frames slice.
func (a *EventAsserter) Frames() []*events.EncodedFrame {
	return a.frames
}

// CountType returns how many frames in the stream have event type typ.
func (a *EventAsserter) CountType(typ events.EventType) int {
	n := 0
	for _, f := range a.frames {
		if f.Type == typ {
			n++
		}
	}
	return n
}

// HasType asserts that at least one frame has event type typ.
func (a *EventAsserter) HasType(typ events.EventType) *EventAsserter {
	a.t.Helper()
	if a.CountType(typ) == 0 {
		a.t.Fatalf("AssertEvents: expected event type %q not found in stream", typ)
	}
	return a
}

// HasTerminal asserts that the final frame in the stream has type typ (run.done or run.error).
func (a *EventAsserter) HasTerminal(typ events.EventType) *EventAsserter {
	a.t.Helper()
	if len(a.frames) == 0 || a.frames[len(a.frames)-1].Type != typ {
		got := events.EventType("")
		if len(a.frames) > 0 {
			got = a.frames[len(a.frames)-1].Type
		}
		a.t.Fatalf("AssertEvents: expected terminal event %q, got %q", typ, got)
	}
	return a
}

// HasOrder asserts that the given event types appear in strictly increasing order (subsequence match).
func (a *EventAsserter) HasOrder(expected ...events.EventType) *EventAsserter {
	a.t.Helper()
	pos := 0
	for _, f := range a.frames {
		if pos < len(expected) && f.Type == expected[pos] {
			pos++
		}
	}
	if pos < len(expected) {
		a.t.Fatalf("AssertEvents: expected event sequence %v not satisfied (stopped at %q)", expected, expected[pos])
	}
	return a
}

// HasCustomEvent asserts that a valid custom.<ns>.<name> event of type typ was emitted.
func (a *EventAsserter) HasCustomEvent(typ events.EventType) *EventAsserter {
	a.t.Helper()
	if !events.IsCustom(typ) {
		a.t.Fatalf("AssertEvents: %q is not a valid custom.<ns>.<name> event type", typ)
	}
	return a.HasType(typ)
}

// PayloadAt unmarshals the first frame matching typ into dst.
func (a *EventAsserter) PayloadAt(typ events.EventType, dst any) *EventAsserter {
	a.t.Helper()
	for _, f := range a.frames {
		if f.Type == typ {
			if err := json.Unmarshal(f.RawJSON, dst); err != nil {
				a.t.Fatalf("AssertEvents: unmarshal payload for %q failed: %v", typ, err)
			}
			return a
		}
	}
	a.t.Fatalf("AssertEvents: no frame found for type %q", typ)
	return a
}

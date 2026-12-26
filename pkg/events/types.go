package events

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// EventType identifies the canonical wire event type carried on the streaming bus.
type EventType string

// 14 canonical control-plane event types (never dropped for slow subscribers).
const (
	EventSnapshot         EventType = "snapshot"
	EventRunStart         EventType = "run.start"
	EventStepUpdate       EventType = "step.update"
	EventSubagentUpdate   EventType = "subagent.update"
	EventTaskSync         EventType = "task.sync"
	EventArtifactUpsert   EventType = "artifact.upsert"
	EventUsageUpdate      EventType = "usage.update"
	EventCompactionNotice EventType = "compaction.notice"
	EventNotice           EventType = "notice"
	EventAskUserRequest   EventType = "ask_user.request"
	EventApprovalRequest  EventType = "approval.request"
	EventSteerEvent       EventType = "steer.event"
	EventRunDone          EventType = "run.done"
	EventRunError         EventType = "run.error"
)

// 3 canonical coalescable delta event types.
const (
	EventThinkDelta      EventType = "think.delta"
	EventContentDelta    EventType = "content.delta"
	EventToolOutputDelta EventType = "tool.output.delta"
)

// SnapshotReason classifies why a snapshot baseline frame was emitted.
type SnapshotReason string

const (
	SnapshotReasonInitial      SnapshotReason = "initial"
	SnapshotReasonRingOverflow SnapshotReason = "ring_overflow"
	SnapshotReasonBridgeResync SnapshotReason = "bridge_resync"
)

// Valid reports whether r is a canonical SnapshotReason.
func (r SnapshotReason) Valid() bool {
	switch r {
	case SnapshotReasonInitial, SnapshotReasonRingOverflow, SnapshotReasonBridgeResync:
		return true
	default:
		return false
	}
}

// CompactionPhase classifies the lifecycle phase of a compaction.notice event.
type CompactionPhase string

const (
	CompactionPhaseStart  CompactionPhase = "start"
	CompactionPhaseDone   CompactionPhase = "done"
	CompactionPhaseFailed CompactionPhase = "failed"
)

// Valid reports whether p is a canonical CompactionPhase.
func (p CompactionPhase) Valid() bool {
	switch p {
	case CompactionPhaseStart, CompactionPhaseDone, CompactionPhaseFailed:
		return true
	default:
		return false
	}
}

// SteerPhase classifies the delivery lifecycle phase of a steer.event notification.
type SteerPhase string

const (
	SteerPhaseAck      SteerPhase = "ack"
	SteerPhaseInjected SteerPhase = "injected"
	SteerPhaseQueued   SteerPhase = "queued"
)

// Valid reports whether p is a canonical SteerPhase.
func (p SteerPhase) Valid() bool {
	switch p {
	case SteerPhaseAck, SteerPhaseInjected, SteerPhaseQueued:
		return true
	default:
		return false
	}
}

// Sentinel errors returned by pkg/events helpers.
var (
	ErrInvalidEventType = errors.New("events: invalid event type")
	ErrFrameTooLarge    = errors.New("events: frame exceeds 64 KiB limit")
	ErrInvalidPayload   = errors.New("events: invalid event payload")
	ErrEmptyRawJSON     = errors.New("events: empty raw JSON payload")
	ErrSubscriberLagged = errors.New("events: subscriber lagged behind stream")
)

var customEventPattern = regexp.MustCompile(`^custom\.[a-z][a-z0-9_-]{0,31}\.[a-z][a-z0-9_.-]{0,63}$`)

var controlEventList = [...]EventType{
	EventSnapshot,
	EventRunStart,
	EventStepUpdate,
	EventSubagentUpdate,
	EventTaskSync,
	EventArtifactUpsert,
	EventUsageUpdate,
	EventCompactionNotice,
	EventNotice,
	EventAskUserRequest,
	EventApprovalRequest,
	EventSteerEvent,
	EventRunDone,
	EventRunError,
}

var deltaEventList = [...]EventType{
	EventThinkDelta,
	EventContentDelta,
	EventToolOutputDelta,
}

// ControlEventTypes returns a defensive copy of all 14 canonical control event types.
func ControlEventTypes() []EventType {
	out := make([]EventType, len(controlEventList))
	copy(out, controlEventList[:])
	return out
}

// DeltaEventTypes returns a defensive copy of all 3 canonical delta event types.
func DeltaEventTypes() []EventType {
	out := make([]EventType, len(deltaEventList))
	copy(out, deltaEventList[:])
	return out
}

// CanonicalEventTypes returns a defensive copy of all 17 canonical event types.
func CanonicalEventTypes() []EventType {
	out := make([]EventType, 0, len(controlEventList)+len(deltaEventList))
	out = append(out, controlEventList[:]...)
	out = append(out, deltaEventList[:]...)
	return out
}

// IsControl reports whether t is one of the 14 canonical control-plane events.
func IsControl(t EventType) bool {
	switch t {
	case EventSnapshot,
		EventRunStart,
		EventStepUpdate,
		EventSubagentUpdate,
		EventTaskSync,
		EventArtifactUpsert,
		EventUsageUpdate,
		EventCompactionNotice,
		EventNotice,
		EventAskUserRequest,
		EventApprovalRequest,
		EventSteerEvent,
		EventRunDone,
		EventRunError:
		return true
	default:
		return false
	}
}

// IsDelta reports whether t is one of the 3 canonical coalescable delta events.
func IsDelta(t EventType) bool {
	switch t {
	case EventThinkDelta, EventContentDelta, EventToolOutputDelta:
		return true
	default:
		return false
	}
}

// IsCanonical reports whether t is one of the 17 canonical wire events.
func IsCanonical(t EventType) bool {
	return IsControl(t) || IsDelta(t)
}

// IsCustom reports whether t matches the custom.<ns>.<name> extension namespace.
func IsCustom(t EventType) bool {
	return customEventPattern.MatchString(string(t))
}

// IsGuaranteedDelivery reports whether t receives non-droppable control delivery semantics.
// All 14 canonical control events and valid custom.<ns>.<name> events are never dropped.
func IsGuaranteedDelivery(t EventType) bool {
	return IsControl(t) || IsCustom(t)
}

// ValidateEventType verifies that t is either one of the 17 canonical types
// or a syntactically valid custom.<ns>.<name> extension event type.
func ValidateEventType(t EventType) error {
	if IsCanonical(t) || IsCustom(t) {
		return nil
	}
	return fmt.Errorf("%w: %q", ErrInvalidEventType, string(t))
}

// IsSafeSourceURL enforces the http:// and https:// URL scheme allowlist for sources[].
func IsSafeSourceURL(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return false
	}
	return strings.TrimSpace(u.Host) != ""
}

// FilterSafeSources returns a new slice containing only SourceRef entries
// whose URL passes IsSafeSourceURL, stripping dangerous schemes such as
// javascript:, data:, or file:.
func FilterSafeSources(in []SourceRef) []SourceRef {
	if len(in) == 0 {
		return nil
	}
	out := make([]SourceRef, 0, len(in))
	for _, src := range in {
		if IsSafeSourceURL(src.URL) {
			out = append(out, src)
		}
	}
	return out
}

package ha

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/spi"
)

// LeaseStatus represents the lifecycle state of a distributed run lease row.
type LeaseStatus string

const (
	LeaseStatusRunning                LeaseStatus = "running"
	LeaseStatusReleased               LeaseStatus = "released"
	LeaseStatusInterruptedRecoverable LeaseStatus = "interrupted_recoverable"
)

// LeaseRecord captures the persisted state of a distributed run lease.
type LeaseRecord struct {
	Token     spi.LeaseToken `json:"token"`
	TTL       time.Duration  `json:"ttl"`
	Status    LeaseStatus    `json:"status"`
	UpdatedAt time.Time      `json:"updated_at"`
}

// ReclaimedLease describes an expired zombie lease atomically claimed by LeaseReaper.
type ReclaimedLease struct {
	OwnerID        string         `json:"owner_id"`
	SessionID      string         `json:"session_id"`
	RunID          string         `json:"run_id"`
	PreviousNodeID string         `json:"previous_node_id"`
	PreviousFence  uint64         `json:"previous_fence"`
	ExpiredAt      time.Time      `json:"expired_at"`
	Policy         RecoveryPolicy `json:"policy"`
	// NewToken is populated only when Policy == PolicyAutoResume.
	NewToken spi.LeaseToken `json:"new_token,omitempty"`
}

// LeaseReclaimer is implemented by all distributed RunCoordinator drivers
// (memory, postgres, redis) to allow LeaseReaper to atomically claim expired
// running leases without double-reclamation across healthy replicas.
type LeaseReclaimer interface {
	ClaimExpiredLeases(
		ctx context.Context,
		now time.Time,
		limit int,
		policy RecoveryPolicy,
		claimNodeID string,
		resumeTTL time.Duration,
	) ([]ReclaimedLease, error)
}

// LeaseInspector provides read-only introspection of active lease counts for
// observability, chaos verification, and graceful-drain assertions.
type LeaseInspector interface {
	ActiveLeaseCount(ownerID string) int
}

// FrameConsumer receives pre-encoded immutable event frames for local fan-out
// (e.g. satisfied by a local StreamBroker without importing pkg/stream).
type FrameConsumer interface {
	PublishPreEncodedFrame(frame *events.EncodedFrame)
}

// FrameConsumerFunc adapts a function to FrameConsumer.
type FrameConsumerFunc func(frame *events.EncodedFrame)

// PublishPreEncodedFrame implements FrameConsumer.
func (f FrameConsumerFunc) PublishPreEncodedFrame(frame *events.EncodedFrame) {
	if f != nil {
		f(frame)
	}
}

// StoredEvent is a persisted raw event entry stored in the durable event log
// (FUN-139) for cross-Pod catch-up and > 8 KiB PostgreSQL NOTIFY offload.
type StoredEvent struct {
	OwnerID   string           `json:"owner_id"`
	SessionID string           `json:"session_id"`
	RunID     string           `json:"run_id"`
	Seq       uint64           `json:"seq"`
	Type      events.EventType `json:"type"`
	TraceID   string           `json:"trace_id,omitempty"`
	RawJSON   []byte           `json:"raw_json"`
	CreatedAt time.Time        `json:"created_at"`
}

// EventLogStore persists and queries ordered raw event frames by monotonic event_seq.
type EventLogStore interface {
	AppendEvent(ctx context.Context, ev StoredEvent) error
	GetEvent(ctx context.Context, sessionID string, seq uint64) (StoredEvent, error)
	ListEventsAfter(ctx context.Context, ownerID, sessionID string, afterSeq uint64) ([]StoredEvent, error)
}

// MemEventLogStore is a thread-safe in-memory EventLogStore for tests and single-node setups.
type MemEventLogStore struct {
	mu     sync.RWMutex
	events map[string][]StoredEvent // keyed by sessionID
}

// NewMemEventLogStore creates an empty MemEventLogStore.
func NewMemEventLogStore() *MemEventLogStore {
	return &MemEventLogStore{
		events: make(map[string][]StoredEvent),
	}
}

// AppendEvent appends a raw event entry into the session log, deduplicating identical seq values.
func (s *MemEventLogStore) AppendEvent(ctx context.Context, ev StoredEvent) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if strings.TrimSpace(ev.SessionID) == "" || ev.Seq == 0 {
		return fmt.Errorf("%w: session_id and positive seq are required", spi.ErrInvalidArgument)
	}
	cp := ev
	cp.RawJSON = bytes.Clone(ev.RawJSON)
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = time.Now().UTC()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	list := s.events[ev.SessionID]
	for i := range list {
		if list[i].Seq == ev.Seq {
			list[i] = cp
			return nil
		}
	}
	list = append(list, cp)
	slices.SortFunc(list, func(a, b StoredEvent) int {
		if a.Seq < b.Seq {
			return -1
		}
		if a.Seq > b.Seq {
			return 1
		}
		return 0
	})
	s.events[ev.SessionID] = list
	return nil
}

// GetEvent fetches a single persisted event by (sessionID, seq).
func (s *MemEventLogStore) GetEvent(ctx context.Context, sessionID string, seq uint64) (StoredEvent, error) {
	if ctx != nil && ctx.Err() != nil {
		return StoredEvent{}, ctx.Err()
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, ev := range s.events[sessionID] {
		if ev.Seq == seq {
			cp := ev
			cp.RawJSON = bytes.Clone(ev.RawJSON)
			return cp, nil
		}
	}
	return StoredEvent{}, spi.ErrNotFound
}

// ListEventsAfter returns all persisted events for (ownerID, sessionID) with seq > afterSeq
// in strictly increasing seq order. If ownerID is non-empty, events belonging to other owners are excluded.
func (s *MemEventLogStore) ListEventsAfter(ctx context.Context, ownerID, sessionID string, afterSeq uint64) ([]StoredEvent, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	list := s.events[sessionID]
	out := make([]StoredEvent, 0, len(list))
	for _, ev := range list {
		if ev.Seq <= afterSeq {
			continue
		}
		if ownerID != "" && ev.OwnerID != "" && ev.OwnerID != ownerID {
			continue
		}
		cp := ev
		cp.RawJSON = bytes.Clone(ev.RawJSON)
		out = append(out, cp)
	}
	return out, nil
}

func validateLeaseRequest(req spi.LeaseRequest) (time.Duration, error) {
	if strings.TrimSpace(req.OwnerID) == "" ||
		strings.TrimSpace(req.SessionID) == "" ||
		strings.TrimSpace(req.RunID) == "" ||
		strings.TrimSpace(req.NodeID) == "" {
		return 0, fmt.Errorf("%w: owner_id, session_id, run_id, and node_id are required", spi.ErrInvalidArgument)
	}
	if req.Limits.MaxUserConcurrent < 0 || req.Limits.HourlyRuns < 0 || req.Limits.DailyRuns < 0 {
		return 0, fmt.Errorf("%w: quota limits must be non-negative", spi.ErrInvalidArgument)
	}
	ttl := req.TTL
	if ttl <= 0 {
		ttl = DefaultLeaseTTL
	}
	return ttl, nil
}

package ha

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/spi"
)

// ResumeRequest carries the fresh lease token and recovered checkpoint handed to
// LeaseReaperConfig.ResumeHandler under PolicyAutoResume.
type ResumeRequest struct {
	OwnerID       string
	SessionID     string
	RunID         string
	Token         spi.LeaseToken
	Checkpoint    spi.RunCheckpoint
	HasCheckpoint bool
	PreviousNode  string
	PreviousFence uint64
}

// ReapOutcome summarizes one zombie run processed by LeaseReaper.ReapOnce.
type ReapOutcome struct {
	Reclaimed    ReclaimedLease
	Checkpoint   *spi.RunCheckpoint
	Resumed      bool
	EmittedFrame *events.EncodedFrame
	ResumeErr    error
}

// LeaseReaperConfig configures a distributed zombie run reaper.
type LeaseReaperConfig struct {
	NodeID        string
	Coordinator   spi.RunCoordinator
	Reclaimer     LeaseReclaimer // optional when Coordinator implements LeaseReclaimer
	Store         spi.Store
	Policy        RecoveryPolicy // default PolicyMarkInterrupted
	Interval      time.Duration  // default 15s
	BatchSize     int            // default 64
	ResumeTTL     time.Duration  // default 30s
	Bridge        *ClusterStreamBridge
	OnEvent       func(ownerID, sessionID string, frame *events.EncodedFrame)
	OnInterrupted func(ctx context.Context, rec ReclaimedLease, cp *spi.RunCheckpoint)
	ResumeHandler func(ctx context.Context, req ResumeRequest) error
	Metrics       *Metrics
	Clock         func() time.Time
}

// LeaseReaper idempotently scans expired running leases across healthy replicas
// and executes either PolicyMarkInterrupted (default safe) or PolicyAutoResume.
type LeaseReaper struct {
	cfg       LeaseReaperConfig
	reclaimer LeaseReclaimer

	mu      sync.Mutex
	started bool
	stopCh  chan struct{}
	doneCh  chan struct{}
}

// NewLeaseReaper constructs a LeaseReaper.
func NewLeaseReaper(cfg LeaseReaperConfig) (*LeaseReaper, error) {
	if strings.TrimSpace(cfg.NodeID) == "" {
		return nil, fmt.Errorf("%w: reaper node_id is required", spi.ErrInvalidArgument)
	}
	reclaimer := cfg.Reclaimer
	if reclaimer == nil && cfg.Coordinator != nil {
		if r, ok := cfg.Coordinator.(LeaseReclaimer); ok {
			reclaimer = r
		}
	}
	if reclaimer == nil {
		return nil, ErrCoordinatorUnsupported
	}
	if cfg.Policy == "" {
		cfg.Policy = PolicyMarkInterrupted
	}
	if !cfg.Policy.Valid() {
		return nil, fmt.Errorf("%w: invalid recovery policy %q", spi.ErrInvalidArgument, cfg.Policy)
	}
	if cfg.Interval <= 0 {
		cfg.Interval = DefaultReaperInterval
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = DefaultReaperBatch
	}
	if cfg.ResumeTTL <= 0 {
		cfg.ResumeTTL = DefaultLeaseTTL
	}
	if cfg.Clock == nil {
		cfg.Clock = func() time.Time { return time.Now().UTC() }
	}
	return &LeaseReaper{
		cfg:       cfg,
		reclaimer: reclaimer,
	}, nil
}

// ReapOnce executes one idempotent reclamation pass over expired running leases.
func (r *LeaseReaper) ReapOnce(ctx context.Context) ([]ReapOutcome, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if ctx == nil {
		ctx = context.Background()
	}

	now := r.cfg.Clock().UTC()
	claimed, err := r.reclaimer.ClaimExpiredLeases(
		ctx,
		now,
		r.cfg.BatchSize,
		r.cfg.Policy,
		r.cfg.NodeID,
		r.cfg.ResumeTTL,
	)
	if err != nil {
		return nil, err
	}
	if len(claimed) == 0 {
		return nil, nil
	}

	outcomes := make([]ReapOutcome, 0, len(claimed))
	for _, rec := range claimed {
		outcome := ReapOutcome{Reclaimed: rec}

		var cp spi.RunCheckpoint
		var hasCP bool
		if r.cfg.Store != nil {
			loaded, loadErr := r.cfg.Store.LoadCheckpoint(ctx, rec.OwnerID, rec.RunID)
			if loadErr == nil {
				cp = loaded
				hasCP = true
			} else if !errors.Is(loadErr, spi.ErrNotFound) {
				outcome.ResumeErr = loadErr
			}
		}

		r.cfg.Metrics.IncReaperReclaimed(string(r.cfg.Policy))

		switch r.cfg.Policy {
		case PolicyMarkInterrupted:
			if hasCP {
				cp.Status = string(LeaseStatusInterruptedRecoverable)
				cp.CheckpointSeq++
				cp.UpdatedAt = now
				_ = r.cfg.Store.SaveCheckpoint(ctx, cp)
				cpCopy := cp
				outcome.Checkpoint = &cpCopy
			}

			frame := r.buildInterruptedFrame(ctx, rec, cp, hasCP)
			outcome.EmittedFrame = frame
			if frame != nil {
				if r.cfg.OnEvent != nil {
					r.cfg.OnEvent(rec.OwnerID, rec.SessionID, frame)
				}
				if r.cfg.Bridge != nil {
					_ = r.cfg.Bridge.PublishFrame(ctx, rec.OwnerID, rec.SessionID, frame)
				}
			}
			if r.cfg.OnInterrupted != nil {
				r.cfg.OnInterrupted(ctx, rec, outcome.Checkpoint)
			}

		case PolicyAutoResume:
			if hasCP {
				cpCopy := cp
				outcome.Checkpoint = &cpCopy
			}
			if r.cfg.ResumeHandler == nil {
				outcome.ResumeErr = fmt.Errorf("%w: auto_resume requires ResumeHandler", spi.ErrInvalidArgument)
				if r.cfg.Coordinator != nil && rec.NewToken.Key.Valid() {
					_ = r.cfg.Coordinator.ReleaseLease(context.WithoutCancel(ctx), rec.NewToken)
				}
			} else {
				req := ResumeRequest{
					OwnerID:       rec.OwnerID,
					SessionID:     rec.SessionID,
					RunID:         rec.RunID,
					Token:         rec.NewToken,
					Checkpoint:    cp,
					HasCheckpoint: hasCP,
					PreviousNode:  rec.PreviousNodeID,
					PreviousFence: rec.PreviousFence,
				}
				if err := r.cfg.ResumeHandler(ctx, req); err != nil {
					outcome.ResumeErr = err
					if r.cfg.Coordinator != nil && rec.NewToken.Key.Valid() {
						_ = r.cfg.Coordinator.ReleaseLease(context.WithoutCancel(ctx), rec.NewToken)
					}
				} else {
					outcome.Resumed = true
				}
			}
		}

		outcomes = append(outcomes, outcome)
	}
	return outcomes, nil
}

// Start launches the periodic background reaping loop. Calling Start twice is a no-op.
func (r *LeaseReaper) Start(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	r.mu.Lock()
	if r.started {
		r.mu.Unlock()
		return
	}
	r.started = true
	r.stopCh = make(chan struct{})
	r.doneCh = make(chan struct{})
	stopCh := r.stopCh
	doneCh := r.doneCh
	r.mu.Unlock()

	go func() {
		defer close(doneCh)
		ticker := time.NewTicker(r.cfg.Interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-stopCh:
				return
			case <-ticker.C:
				_, _ = r.ReapOnce(ctx)
			}
		}
	}()
}

// Stop terminates the background reaping loop and waits for it to exit cleanly.
func (r *LeaseReaper) Stop() {
	r.mu.Lock()
	if !r.started {
		r.mu.Unlock()
		return
	}
	r.started = false
	stopCh := r.stopCh
	doneCh := r.doneCh
	r.mu.Unlock()

	close(stopCh)
	<-doneCh
}

func (r *LeaseReaper) buildInterruptedFrame(ctx context.Context, rec ReclaimedLease, cp spi.RunCheckpoint, hasCP bool) *events.EncodedFrame {
	var seq uint64 = 1
	if r.cfg.Store != nil {
		if next, err := r.cfg.Store.NextEventSeq(ctx, rec.OwnerID, rec.SessionID); err == nil && next > 0 {
			seq = next
		}
	}
	if seq <= cp.CheckpointSeq {
		seq = cp.CheckpointSeq + 1
	}

	payload := events.RunErrorPayload{
		Code:         ErrCodeRunInterrupted,
		Message:      fmt.Sprintf("run %s interrupted after lease expiration on node %s; resume available", rec.RunID, rec.PreviousNodeID),
		PartialSaved: hasCP,
		Resumable:    true,
		LeafEntryID:  cp.LeafEntryID,
		Details: map[string]any{
			"status":                  string(LeaseStatusInterruptedRecoverable),
			"previous_node_id":        rec.PreviousNodeID,
			"previous_fence_token":    rec.PreviousFence,
			"reclaimed_by_node_id":    r.cfg.NodeID,
			"completed_tool_call_ids": cp.CompletedToolCallIDs,
		},
	}
	frame, err := events.EncodeFrame(seq, events.EventRunError, rec.RunID, "", payload)
	if err != nil {
		return nil
	}
	return frame
}

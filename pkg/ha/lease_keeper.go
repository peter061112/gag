package ha

import (
	"context"
	"fmt"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/spi"
)

// LeaseKeeperConfig configures a background TTL/2 renewal and split-brain guard.
type LeaseKeeperConfig struct {
	Coordinator    spi.RunCoordinator
	Token          spi.LeaseToken
	TTL            time.Duration
	JitterFraction float64 // default 0.10 (+/- 10% around TTL/2)
	TraceID        string
	LeafEntryID    func() string
	NextSeq        func() uint64
	OnLeaseLost    func(err error)
	OnRunError     func(frame *events.EncodedFrame)
	Metrics        *Metrics
	ReleaseTimeout time.Duration // default 3s
}

// LeaseKeeper maintains a distributed run lease with a TTL/2 (+jitter) background
// renewal heartbeat, bridges directly to FUN-109 CheckContinue(ctx), trips
// immediate split-brain cancellation + EventRunError emission upon lease loss,
// and synchronously releases the lease upon explicit Stop.
type LeaseKeeper struct {
	cfg      LeaseKeeperConfig
	runCtx   context.Context
	cancel   context.CancelFunc
	stopCh   chan struct{}
	doneCh   chan struct{}
	stopOnce sync.Once
	lostOnce sync.Once
	lost     atomic.Bool
	renews   atomic.Int64
	mu       sync.RWMutex
	lostErr  error
}

// StartLeaseKeeper creates a derived cancellable run context and spawns the
// TTL/2 heartbeat renewal goroutine.
func StartLeaseKeeper(parent context.Context, cfg LeaseKeeperConfig) (*LeaseKeeper, context.Context, error) {
	if cfg.Coordinator == nil {
		return nil, nil, fmt.Errorf("%w: coordinator is required", spi.ErrInvalidArgument)
	}
	if !cfg.Token.Key.Valid() || cfg.Token.RunID == "" || cfg.Token.NodeID == "" {
		return nil, nil, fmt.Errorf("%w: valid lease token is required", spi.ErrInvalidArgument)
	}
	if parent == nil {
		parent = context.Background()
	}
	if cfg.TTL <= 0 {
		if d := cfg.Token.ExpiresAt.Sub(cfg.Token.AcquiredAt); d > 0 {
			cfg.TTL = d
		} else {
			cfg.TTL = DefaultLeaseTTL
		}
	}
	if cfg.JitterFraction < 0 || cfg.JitterFraction >= 0.5 {
		cfg.JitterFraction = DefaultJitterFraction
	}
	if cfg.ReleaseTimeout <= 0 {
		cfg.ReleaseTimeout = 3 * time.Second
	}

	runCtx, cancel := context.WithCancel(parent)
	k := &LeaseKeeper{
		cfg:    cfg,
		runCtx: runCtx,
		cancel: cancel,
		stopCh: make(chan struct{}),
		doneCh: make(chan struct{}),
	}
	go k.renewLoop()
	return k, runCtx, nil
}

// Token returns the held LeaseToken.
func (k *LeaseKeeper) Token() spi.LeaseToken {
	return k.cfg.Token
}

// RenewCount returns the number of successful background RenewLease calls.
func (k *LeaseKeeper) RenewCount() int64 {
	return k.renews.Load()
}

// Lost reports whether lease loss has been detected.
func (k *LeaseKeeper) Lost() bool {
	return k.lost.Load()
}

// CheckContinue bridges directly into FUN-109 collaborative CheckContinue(ctx).
// It verifies lease ownership before LLM turns, mutating tools, and commits.
func (k *LeaseKeeper) CheckContinue(ctx context.Context) error {
	return k.VerifyStage(ctx, "check_continue")
}

// VerifyStage performs an immediate VerifyLease fence check for a named execution
// stage (e.g. "llm_step", "mutating_tool", "persist"). On failure it immediately
// cancels the run context, emits canonical events.EventRunError, invokes
// OnLeaseLost, and returns spi.ErrLeaseLost.
func (k *LeaseKeeper) VerifyStage(ctx context.Context, stage string) error {
	if k.lost.Load() {
		return spi.ErrLeaseLost
	}
	if ctx == nil {
		ctx = k.runCtx
	}
	if err := ctx.Err(); err != nil {
		if k.lost.Load() {
			return spi.ErrLeaseLost
		}
		return err
	}
	if err := k.cfg.Coordinator.VerifyLease(ctx, k.cfg.Token); err != nil {
		if stage == "" {
			stage = "verify"
		}
		k.triggerLeaseLost(stage, err)
		return spi.ErrLeaseLost
	}
	return nil
}

// Stop halts background renewal, cancels the run context, and synchronously calls
// ReleaseLease so the distributed slot is freed immediately for rapid cross-Pod retries.
func (k *LeaseKeeper) Stop(ctx context.Context) error {
	k.stopOnce.Do(func() {
		close(k.stopCh)
		k.cancel()
	})
	<-k.doneCh

	if k.lost.Load() {
		return nil
	}
	base := context.Background()
	if ctx != nil {
		base = context.WithoutCancel(ctx)
	}
	relCtx, cancel := context.WithTimeout(base, k.cfg.ReleaseTimeout)
	defer cancel()
	return k.cfg.Coordinator.ReleaseLease(relCtx, k.cfg.Token)
}

func (k *LeaseKeeper) renewLoop() {
	defer close(k.doneCh)
	timer := time.NewTimer(k.nextInterval())
	defer timer.Stop()

	for {
		select {
		case <-k.stopCh:
			return
		case <-k.runCtx.Done():
			return
		case <-timer.C:
			if k.lost.Load() {
				return
			}
			if err := k.cfg.Coordinator.RenewLease(k.runCtx, k.cfg.Token); err != nil {
				// If explicitly stopped concurrently, exit silently without false lease-loss alarm.
				select {
				case <-k.stopCh:
					return
				default:
				}
				k.triggerLeaseLost("renew", err)
				return
			}
			k.renews.Add(1)
			timer.Reset(k.nextInterval())
		}
	}
}

func (k *LeaseKeeper) nextInterval() time.Duration {
	base := k.cfg.TTL / 2
	if base < time.Millisecond {
		base = time.Millisecond
	}
	if k.cfg.JitterFraction <= 0 {
		return base
	}
	// Uniform jitter in [-JitterFraction, +JitterFraction].
	delta := (rand.Float64()*2 - 1) * k.cfg.JitterFraction
	d := time.Duration(float64(base) * (1 + delta))
	if d < time.Millisecond {
		d = time.Millisecond
	}
	return d
}

func (k *LeaseKeeper) triggerLeaseLost(stage string, cause error) {
	k.lostOnce.Do(func() {
		k.lost.Store(true)
		k.mu.Lock()
		k.lostErr = cause
		k.mu.Unlock()

		k.cfg.Metrics.IncLeaseLost(stage)
		k.cancel()

		if k.cfg.OnRunError != nil {
			var seq uint64 = 1
			if k.cfg.NextSeq != nil {
				if n := k.cfg.NextSeq(); n > 0 {
					seq = n
				}
			}
			var leaf string
			if k.cfg.LeafEntryID != nil {
				leaf = k.cfg.LeafEntryID()
			}
			frame, err := events.EncodeFrame(seq, events.EventRunError, k.cfg.Token.RunID, k.cfg.TraceID, events.RunErrorPayload{
				Code:         ErrCodeLeaseLost,
				Message:      fmt.Sprintf("distributed lease lost during %s: %v", stage, cause),
				PartialSaved: leaf != "",
				Resumable:    true,
				LeafEntryID:  leaf,
				Details: map[string]any{
					"stage":       stage,
					"node_id":     k.cfg.Token.NodeID,
					"fence_token": k.cfg.Token.FenceToken,
				},
			})
			if err == nil {
				k.cfg.OnRunError(frame)
			}
		}
		if k.cfg.OnLeaseLost != nil {
			k.cfg.OnLeaseLost(spi.ErrLeaseLost)
		}
	})
}

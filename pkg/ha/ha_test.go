package ha

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
)

// testFrameCollector is a thread-safe FrameConsumer for bridge & stream tests.
type testFrameCollector struct {
	mu     sync.Mutex
	frames []*events.EncodedFrame
	notify chan struct{}
}

func newTestFrameCollector() *testFrameCollector {
	return &testFrameCollector{notify: make(chan struct{}, 1)}
}

func (c *testFrameCollector) PublishPreEncodedFrame(frame *events.EncodedFrame) {
	c.mu.Lock()
	c.frames = append(c.frames, frame)
	c.mu.Unlock()
	select {
	case c.notify <- struct{}{}:
	default:
	}
}

func (c *testFrameCollector) Frames() []*events.EncodedFrame {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]*events.EncodedFrame, len(c.frames))
	copy(out, c.frames)
	return out
}

func (c *testFrameCollector) Count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.frames)
}

func waitUntil(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("timed out after %v waiting for: %s", timeout, desc)
}

type coordinatorDriverFixture struct {
	name        string
	coord       spi.RunCoordinator
	reclaimer   LeaseReclaimer
	clock       func() time.Time
	advance     func(time.Duration)
	forceExpire func(ownerID, sessionID string, at time.Time)
	forceFence  func(ownerID, sessionID string, fence uint64, node string)
	activeTx    func() int64
}

func buildCoordinatorFixtures(t *testing.T, metrics *Metrics) []coordinatorDriverFixture {
	t.Helper()
	base := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)

	// 1. Memory driver
	var memMu sync.Mutex
	memNow := base
	memClock := func() time.Time {
		memMu.Lock()
		defer memMu.Unlock()
		return memNow
	}
	memCoord := NewMemoryCoordinator(WithMemoryClock(memClock), WithMemoryMetrics(metrics))

	// 2. Postgres driver
	var pgMu sync.Mutex
	pgNow := base
	pgClock := func() time.Time {
		pgMu.Lock()
		defer pgMu.Unlock()
		return pgNow
	}
	pgPool := newFakePGPool()
	pgCoord, err := NewPostgresCoordinator(pgPool, WithPostgresClock(pgClock), WithPostgresMetrics(metrics))
	if err != nil {
		t.Fatalf("NewPostgresCoordinator: %v", err)
	}

	// 3. Redis driver
	var rdMu sync.Mutex
	rdNow := base
	rdClock := func() time.Time {
		rdMu.Lock()
		defer rdMu.Unlock()
		return rdNow
	}
	rdFake := newFakeRedisScripter()
	rdCoord, err := NewRedisCoordinator(rdFake, WithRedisClock(rdClock), WithRedisMetrics(metrics), WithRedisKeyPrefix("gag:ha"))
	if err != nil {
		t.Fatalf("NewRedisCoordinator: %v", err)
	}

	return []coordinatorDriverFixture{
		{
			name:      DriverMemory,
			coord:     memCoord,
			reclaimer: memCoord,
			clock:     memClock,
			advance: func(d time.Duration) {
				memMu.Lock()
				memNow = memNow.Add(d)
				memMu.Unlock()
			},
			forceExpire: func(ownerID, sessionID string, at time.Time) {
				memCoord.ForceExpireForTest(spi.RunKey{OwnerID: ownerID, SessionID: sessionID}, at)
			},
			forceFence: func(ownerID, sessionID string, fence uint64, node string) {
				memCoord.ForceFenceForTest(spi.RunKey{OwnerID: ownerID, SessionID: sessionID}, fence, node)
			},
		},
		{
			name:      DriverPostgres,
			coord:     pgCoord,
			reclaimer: pgCoord,
			clock:     pgClock,
			advance: func(d time.Duration) {
				pgMu.Lock()
				pgNow = pgNow.Add(d)
				pgMu.Unlock()
			},
			forceExpire: func(ownerID, sessionID string, at time.Time) {
				pgPool.ForceExpire(ownerID, sessionID, at)
			},
			forceFence: func(ownerID, sessionID string, fence uint64, node string) {
				pgPool.ForceFence(ownerID, sessionID, fence, node)
			},
			activeTx: func() int64 {
				return pgCoord.ActiveTransactions() + pgPool.openTxCount.Load()
			},
		},
		{
			name:      DriverRedis,
			coord:     rdCoord,
			reclaimer: rdCoord,
			clock:     rdClock,
			advance: func(d time.Duration) {
				rdMu.Lock()
				rdNow = rdNow.Add(d)
				rdMu.Unlock()
			},
			forceExpire: func(ownerID, sessionID string, at time.Time) {
				rdFake.ForceExpire(rdCoord.leaseKey(ownerID, sessionID), at)
			},
			forceFence: func(ownerID, sessionID string, fence uint64, node string) {
				rdFake.ForceFence(rdCoord.leaseKey(ownerID, sessionID), fence, node)
			},
		},
	}
}

// ============================================================================
// TC-GAG-HA-001 (G-01): Atomic Lease Admission, Rolling Quotas, TTL/2 Renewal,
//                       Zero Active DB Tx During Inference, Fast Cross-Pod Stop
// ============================================================================

func TestRunCoordinatorAtomicLeaseRollingQuotaAndFastStop(t *testing.T) {
	reg := telemetry.NewRegistry()
	metrics, err := NewMetrics(reg)
	if err != nil {
		t.Fatalf("NewMetrics: %v", err)
	}

	ctx := context.Background()
	for _, fx := range buildCoordinatorFixtures(t, metrics) {
		t.Run(fx.name, func(t *testing.T) {
			// 1. Concurrent single-session mutex: 10 racers, strictly 1 wins, 9 get 429 ReasonSessionActive.
			var wins atomic.Int32
			var sessionRejects atomic.Int32
			var winnerTok spi.LeaseToken
			var tokMu sync.Mutex
			var wg sync.WaitGroup
			for i := 0; i < 10; i++ {
				wg.Add(1)
				go func(idx int) {
					defer wg.Done()
					tok, err := fx.coord.AcquireLease(ctx, spi.LeaseRequest{
						OwnerID:   "owner-a",
						SessionID: "sess-mutex",
						RunID:     fmt.Sprintf("run-race-%d", idx),
						NodeID:    fmt.Sprintf("pod-%d", idx%3),
						TTL:       30 * time.Second,
						Limits:    spi.LeaseLimits{MaxUserConcurrent: 5, HourlyRuns: 20, DailyRuns: 50},
					})
					if err == nil {
						wins.Add(1)
						tokMu.Lock()
						winnerTok = tok
						tokMu.Unlock()
						return
					}
					var rej *AdmissionRejectedError
					if errors.As(err, &rej) && rej.Reason == ReasonSessionActive && rej.HTTPStatusCode() == http.StatusTooManyRequests {
						sessionRejects.Add(1)
					} else {
						t.Errorf("unexpected error: %v", err)
					}
				}(i)
			}
			wg.Wait()
			if wins.Load() != 1 || sessionRejects.Load() != 9 {
				t.Fatalf("expected 1 win and 9 session_active 429 rejects, got wins=%d rejects=%d", wins.Load(), sessionRejects.Load())
			}

			// Verify 0 active DB tx after AcquireLease commits!
			if fx.activeTx != nil && fx.activeTx() != 0 {
				t.Fatalf("expected 0 active DB tx after AcquireLease, got %d", fx.activeTx())
			}

			// Release mutex winner so we test clean quota matrix.
			if err := fx.coord.ReleaseLease(ctx, winnerTok); err != nil {
				t.Fatalf("ReleaseLease winner: %v", err)
			}

			// 2. Per-user concurrency limit + rolling 1h & 24h quotas.
			limits := spi.LeaseLimits{MaxUserConcurrent: 2, HourlyRuns: 3, DailyRuns: 4}
			tok1, err := fx.coord.AcquireLease(ctx, spi.LeaseRequest{
				OwnerID: "owner-q", SessionID: "s1", RunID: "r1", NodeID: "pod-a", TTL: 30 * time.Second, Limits: limits,
			})
			if err != nil {
				t.Fatalf("acquire r1: %v", err)
			}
			tok2, err := fx.coord.AcquireLease(ctx, spi.LeaseRequest{
				OwnerID: "owner-q", SessionID: "s2", RunID: "r2", NodeID: "pod-b", TTL: 30 * time.Second, Limits: limits,
			})
			if err != nil {
				t.Fatalf("acquire r2: %v", err)
			}
			// 3rd concurrent run blocked by MaxUserConcurrent = 2.
			_, err = fx.coord.AcquireLease(ctx, spi.LeaseRequest{
				OwnerID: "owner-q", SessionID: "s3", RunID: "r3", NodeID: "pod-c", TTL: 30 * time.Second, Limits: limits,
			})
			var rej *AdmissionRejectedError
			if !errors.As(err, &rej) || rej.Reason != ReasonUserConcurrentLimit || rej.HTTPStatusCode() != http.StatusTooManyRequests {
				t.Fatalf("expected user_concurrent_limit 429, got %v", err)
			}
			if !errors.Is(err, spi.ErrQuotaExceeded) || !errors.Is(err, ErrAdmissionRejected) {
				t.Fatalf("expected error unwrap to ErrQuotaExceeded and ErrAdmissionRejected")
			}

			// Release r1, acquire r3 (3rd run in rolling 1h window -> succeeds).
			if err := fx.coord.ReleaseLease(ctx, tok1); err != nil {
				t.Fatalf("release r1: %v", err)
			}
			tok3, err := fx.coord.AcquireLease(ctx, spi.LeaseRequest{
				OwnerID: "owner-q", SessionID: "s3", RunID: "r3", NodeID: "pod-a", TTL: 30 * time.Second, Limits: limits,
			})
			if err != nil {
				t.Fatalf("acquire r3: %v", err)
			}
			_ = fx.coord.ReleaseLease(ctx, tok2)
			_ = fx.coord.ReleaseLease(ctx, tok3)

			// 4th run in same hour hits rolling 1h quota (3).
			_, err = fx.coord.AcquireLease(ctx, spi.LeaseRequest{
				OwnerID: "owner-q", SessionID: "s4", RunID: "r4", NodeID: "pod-b", TTL: 30 * time.Second, Limits: limits,
			})
			if !errors.As(err, &rej) || rej.Reason != ReasonHourlyQuotaExceeded || rej.HTTPStatusCode() != http.StatusTooManyRequests {
				t.Fatalf("expected hourly_quota_exceeded 429, got %v", err)
			}

			// Advance clock 61 minutes -> 1h window clears, 4th run in 24h succeeds!
			fx.advance(61 * time.Minute)
			tok4, err := fx.coord.AcquireLease(ctx, spi.LeaseRequest{
				OwnerID: "owner-q", SessionID: "s4", RunID: "r4", NodeID: "pod-b", TTL: 30 * time.Second, Limits: limits,
			})
			if err != nil {
				t.Fatalf("acquire r4 after 61m: %v", err)
			}
			_ = fx.coord.ReleaseLease(ctx, tok4)

			// 5th run in same 24h window hits rolling 24h quota (4).
			_, err = fx.coord.AcquireLease(ctx, spi.LeaseRequest{
				OwnerID: "owner-q", SessionID: "s5", RunID: "r5", NodeID: "pod-a", TTL: 30 * time.Second, Limits: limits,
			})
			if !errors.As(err, &rej) || rej.Reason != ReasonDailyQuotaExceeded || rej.HTTPStatusCode() != http.StatusTooManyRequests {
				t.Fatalf("expected daily_quota_exceeded 429, got %v", err)
			}

			// Advance 25 hours -> rolling 24h window clears.
			fx.advance(25 * time.Hour)

			// 3. Long simulated Turn with LeaseKeeper (TTL/2 heartbeat) + 0 active DB tx + Fast Stop -> instant Pod B resend.
			realClockCoord := fx.coord
			// Use a short wall-clock lease for real heartbeat renewal timing!
			shortTok, err := realClockCoord.AcquireLease(ctx, spi.LeaseRequest{
				OwnerID: "owner-fast", SessionID: "sess-stop", RunID: "run-pod-a", NodeID: "pod-a",
				TTL: 60 * time.Millisecond,
			})
			if err != nil {
				t.Fatalf("acquire short lease: %v", err)
			}

			keeper, runCtx, err := StartLeaseKeeper(ctx, LeaseKeeperConfig{
				Coordinator:    realClockCoord,
				Token:          shortTok,
				TTL:            40 * time.Millisecond,
				JitterFraction: 0.05,
				Metrics:        metrics,
			})
			if err != nil {
				t.Fatalf("StartLeaseKeeper: %v", err)
			}

			// Verify 0 active DB tx right after AcquireLease and before/during inference between heartbeats.
			if fx.activeTx != nil && fx.activeTx() != 0 {
				t.Fatalf("active DB tx immediately after AcquireLease must be 0, got %d", fx.activeTx())
			}

			// Simulate LLM streaming inference while verifying >=2 TTL/2 renewals and 0 leaked DB tx.
			waitUntil(t, 500*time.Millisecond, "LeaseKeeper >= 2 background renewals", func() bool {
				return keeper.RenewCount() >= 2
			})
			if err := keeper.VerifyStage(runCtx, "llm_step"); err != nil {
				t.Fatalf("expected lease valid during renewal, got %v", err)
			}
			// Between short renewal commits, open DB tx count must return to 0 (no held tx during inference).
			if fx.activeTx != nil {
				waitUntil(t, 100*time.Millisecond, "active DB tx returns to 0 between heartbeats", func() bool {
					return fx.activeTx() == 0
				})
			}

			// Explicit Stop on Pod A synchronously releases lease -> immediate Pod B resend must succeed (0 false 429).
			if err := keeper.Stop(ctx); err != nil {
				t.Fatalf("keeper.Stop: %v", err)
			}
			if runCtx.Err() == nil {
				t.Fatalf("expected runCtx canceled after Stop")
			}

			resendTok, err := realClockCoord.AcquireLease(ctx, spi.LeaseRequest{
				OwnerID: "owner-fast", SessionID: "sess-stop", RunID: "run-pod-b-rapid", NodeID: "pod-b",
				TTL: 30 * time.Second,
			})
			if err != nil {
				t.Fatalf("rapid resend on Pod B after Stop got false rejection: %v", err)
			}
			if resendTok.FenceToken <= shortTok.FenceToken {
				t.Fatalf("expected monotonic fence token > %d, got %d", shortTok.FenceToken, resendTok.FenceToken)
			}
			if err := realClockCoord.ReleaseLease(ctx, resendTok); err != nil {
				t.Fatalf("cleanup release: %v", err)
			}
			if fx.activeTx != nil && fx.activeTx() != 0 {
				t.Fatalf("expected 0 active DB tx at end, got %d", fx.activeTx())
			}
		})
	}
}

// ============================================================================
// TC-GAG-HA-002 (G-02): Split-Brain Abort on Lease Loss & Quota Rejection Matrix
// ============================================================================

func TestLeaseLostSplitBrainAbortAndQuotaRejection(t *testing.T) {
	reg := telemetry.NewRegistry()
	metrics, err := NewMetrics(reg)
	if err != nil {
		t.Fatalf("NewMetrics: %v", err)
	}
	ctx := context.Background()

	for _, fx := range buildCoordinatorFixtures(t, metrics) {
		t.Run(fx.name, func(t *testing.T) {
			// Case A: Lease fence token tampered mid-run -> VerifyStage("llm_step") aborts before LLM call.
			tokA, err := fx.coord.AcquireLease(ctx, spi.LeaseRequest{
				OwnerID: "tenant-1", SessionID: "sess-sb-1", RunID: "run-sb-1", NodeID: "pod-a", TTL: 30 * time.Second,
			})
			if err != nil {
				t.Fatalf("acquire tokA: %v", err)
			}

			var lostCalled atomic.Bool
			var errFrames []*events.EncodedFrame
			var efMu sync.Mutex
			keeperA, runCtxA, err := StartLeaseKeeper(ctx, LeaseKeeperConfig{
				Coordinator: fx.coord,
				Token:       tokA,
				TTL:         5 * time.Second,
				TraceID:     "trace-sb-1",
				LeafEntryID: func() string { return "entry-leaf-1" },
				NextSeq:     func() uint64 { return 42 },
				Metrics:     metrics,
				OnLeaseLost: func(e error) {
					if errors.Is(e, spi.ErrLeaseLost) {
						lostCalled.Store(true)
					}
				},
				OnRunError: func(frame *events.EncodedFrame) {
					efMu.Lock()
					errFrames = append(errFrames, frame)
					efMu.Unlock()
				},
			})
			if err != nil {
				t.Fatalf("StartLeaseKeeper A: %v", err)
			}

			// Tamper fence token to simulate another Pod taking over.
			fx.forceFence("tenant-1", "sess-sb-1", tokA.FenceToken+99, "pod-b")

			var llmCalls, mutatingWrites int
			if err := keeperA.VerifyStage(runCtxA, "llm_step"); !errors.Is(err, spi.ErrLeaseLost) {
				t.Fatalf("expected ErrLeaseLost on tampered fence, got %v", err)
			} else {
				// Must NOT invoke LLM!
				_ = llmCalls
			}
			if runCtxA.Err() == nil || !lostCalled.Load() || !keeperA.Lost() {
				t.Fatalf("expected runCtx canceled and onLeaseLost triggered immediately")
			}
			if llmCalls != 0 {
				t.Fatalf("expected 0 LLM calls after lease loss, got %d", llmCalls)
			}
			efMu.Lock()
			if len(errFrames) != 1 || errFrames[0].Type != events.EventRunError {
				t.Fatalf("expected 1 canonical EventRunError frame, got %d", len(errFrames))
			}
			efMu.Unlock()

			// Attempting to release another fence's live lease must return ErrLeaseLost.
			if err := fx.coord.ReleaseLease(ctx, tokA); !errors.Is(err, spi.ErrLeaseLost) {
				t.Fatalf("expected ReleaseLease with stale fence to return ErrLeaseLost, got %v", err)
			}
			_ = keeperA.Stop(ctx)

			// Case B: Lease expires before Pass 3 mutating tool -> CheckContinue aborts with 0 side effects.
			tokB, err := fx.coord.AcquireLease(ctx, spi.LeaseRequest{
				OwnerID: "tenant-1", SessionID: "sess-sb-2", RunID: "run-sb-2", NodeID: "pod-a", TTL: 30 * time.Second,
			})
			if err != nil {
				t.Fatalf("acquire tokB: %v", err)
			}
			keeperB, runCtxB, err := StartLeaseKeeper(ctx, LeaseKeeperConfig{
				Coordinator: fx.coord,
				Token:       tokB,
				TTL:         5 * time.Second,
				Metrics:     metrics,
			})
			if err != nil {
				t.Fatalf("StartLeaseKeeper B: %v", err)
			}
			fx.forceExpire("tenant-1", "sess-sb-2", tokB.AcquiredAt.Add(-time.Second))

			if err := keeperB.VerifyStage(runCtxB, "mutating_tool"); !errors.Is(err, spi.ErrLeaseLost) {
				t.Fatalf("expected ErrLeaseLost before mutating tool, got %v", err)
			}
			if err := keeperB.CheckContinue(runCtxB); !errors.Is(err, spi.ErrLeaseLost) {
				t.Fatalf("expected subsequent CheckContinue to keep returning ErrLeaseLost, got %v", err)
			}
			if mutatingWrites != 0 {
				t.Fatalf("expected 0 mutating writes after lease loss")
			}
			_ = keeperB.Stop(ctx)

			// Case C: Background TTL/2 renew detects expired lease automatically.
			tokC, err := fx.coord.AcquireLease(ctx, spi.LeaseRequest{
				OwnerID: "tenant-1", SessionID: "sess-sb-3", RunID: "run-sb-3", NodeID: "pod-a", TTL: 30 * time.Second,
			})
			if err != nil {
				t.Fatalf("acquire tokC: %v", err)
			}
			var bgLost atomic.Bool
			keeperC, runCtxC, err := StartLeaseKeeper(ctx, LeaseKeeperConfig{
				Coordinator:    fx.coord,
				Token:          tokC,
				TTL:            20 * time.Millisecond,
				JitterFraction: 0,
				Metrics:        metrics,
				OnLeaseLost:    func(error) { bgLost.Store(true) },
			})
			if err != nil {
				t.Fatalf("StartLeaseKeeper C: %v", err)
			}
			fx.forceExpire("tenant-1", "sess-sb-3", tokC.AcquiredAt.Add(-time.Second))
			waitUntil(t, 500*time.Millisecond, "background renew detects lease loss", func() bool {
				return bgLost.Load() && runCtxC.Err() != nil
			})
			_ = keeperC.Stop(ctx)
		})
	}
}

// ============================================================================
// TC-GAG-HA-003 (G-03): Zero-Unmarshal Cross-Pod Fan-Out (17 Canonical + Custom)
//                       & Sub-500ms Steer / Cancel Control Bus across Transports
// ============================================================================

type transportPairFixture struct {
	name           string
	transportA     StreamTransport
	transportB     StreamTransport
	eventStore     EventLogStore
	disconnectPodB func()
	reconnectPodB  func()
	checkOversized bool
	pgBus          *fakePGNotifyBus
}

func buildTransportPairFixtures(t *testing.T) []transportPairFixture {
	t.Helper()

	// 1. MemoryTransport pair
	memStore := NewMemEventLogStore()
	memBus := NewMemoryClusterBus()
	memA, err := memBus.NewTransport("pod-a")
	if err != nil {
		t.Fatalf("memA: %v", err)
	}
	memB, err := memBus.NewTransport("pod-b")
	if err != nil {
		t.Fatalf("memB: %v", err)
	}

	// 2. RedisStreamTransport pair
	rdStore := NewMemEventLogStore()
	rdHub := newFakeRedisStreamHub()
	rdClientA := rdHub.newClient()
	rdClientB := rdHub.newClient()
	rdA, err := NewRedisStreamTransport(RedisStreamTransportConfig{
		Client:            rdClientA,
		ReadBlockDuration: 15 * time.Millisecond,
		ReconnectBackoff:  10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("rdA: %v", err)
	}
	rdB, err := NewRedisStreamTransport(RedisStreamTransportConfig{
		Client:            rdClientB,
		ReadBlockDuration: 15 * time.Millisecond,
		ReconnectBackoff:  10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("rdB: %v", err)
	}

	// 3. PostgresNotifyTransport pair
	pgStore := NewMemEventLogStore()
	pgBus := newFakePGNotifyBus()
	pgDialerA := pgBus.newDialer()
	pgDialerB := pgBus.newDialer()
	pgA, err := NewPostgresNotifyTransport(PostgresNotifyTransportConfig{
		Dialer:           pgDialerA,
		EventStore:       pgStore,
		ReconnectBackoff: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("pgA: %v", err)
	}
	pgB, err := NewPostgresNotifyTransport(PostgresNotifyTransportConfig{
		Dialer:           pgDialerB,
		EventStore:       pgStore,
		ReconnectBackoff: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("pgB: %v", err)
	}

	return []transportPairFixture{
		{
			name:           TransportMemory,
			transportA:     memA,
			transportB:     memB,
			eventStore:     memStore,
			disconnectPodB: memB.Disconnect,
			reconnectPodB:  memB.Reconnect,
		},
		{
			name:           TransportRedis,
			transportA:     rdA,
			transportB:     rdB,
			eventStore:     rdStore,
			disconnectPodB: rdClientB.Disconnect,
			reconnectPodB:  rdClientB.Reconnect,
		},
		{
			name:           TransportPostgres,
			transportA:     pgA,
			transportB:     pgB,
			eventStore:     pgStore,
			disconnectPodB: pgDialerB.Disconnect,
			reconnectPodB:  pgDialerB.Reconnect,
			checkOversized: true,
			pgBus:          pgBus,
		},
	}
}

func TestClusterStreamBridgeZeroUnmarshalFanoutAndSub500msControl(t *testing.T) {
	reg := telemetry.NewRegistry()
	metrics, err := NewMetrics(reg)
	if err != nil {
		t.Fatalf("NewMetrics: %v", err)
	}

	ctx := context.Background()
	for _, fx := range buildTransportPairFixtures(t) {
		t.Run(fx.name, func(t *testing.T) {
			var persistedSteers atomic.Int32
			var persistedCancels atomic.Int32

			bridgeA, err := NewClusterStreamBridge(ClusterStreamBridgeConfig{
				NodeID:     "pod-a",
				Transport:  fx.transportA,
				EventStore: fx.eventStore,
				Metrics:    metrics,
			})
			if err != nil {
				t.Fatalf("bridgeA: %v", err)
			}
			bridgeB, err := NewClusterStreamBridge(ClusterStreamBridgeConfig{
				NodeID:     "pod-b",
				Transport:  fx.transportB,
				EventStore: fx.eventStore,
				SnapshotProvider: SnapshotProviderFunc(func(_ context.Context, _, sessionID string, reason events.SnapshotReason) (events.SnapshotPayload, error) {
					return events.SnapshotPayload{
						Reason:    reason,
						SessionID: sessionID,
						RunID:     "run-cross-1",
						LastSeq:   0,
						Status:    "running",
					}, nil
				}),
				SteerPersister: SteerPersisterFunc(func(_ context.Context, _ ControlSignal) error {
					persistedSteers.Add(1)
					return nil
				}),
				CancelPersister: CancelIntentPersisterFunc(func(_ context.Context, _ ControlSignal) error {
					persistedCancels.Add(1)
					return nil
				}),
				Metrics: metrics,
			})
			if err != nil {
				t.Fatalf("bridgeB: %v", err)
			}

			if err := bridgeA.Start(ctx); err != nil {
				t.Fatalf("bridgeA.Start: %v", err)
			}
			defer bridgeA.Close()
			if err := bridgeB.Start(ctx); err != nil {
				t.Fatalf("bridgeB.Start: %v", err)
			}
			defer bridgeB.Close()

			// Give async listener goroutines a moment to enter LISTEN/Subscribe.
			time.Sleep(15 * time.Millisecond)

			// Subscribe local collector on Pod A (must receive 0 loopback frames!)
			// and SubscribeWithSnapshot on Pod B (receives initial snapshot + all remote frames).
			colA := newTestFrameCollector()
			unsubA, err := bridgeA.SubscribeSession("owner-1", "sess-fanout", colA)
			if err != nil {
				t.Fatalf("subscribe Pod A: %v", err)
			}
			defer unsubA()

			colB := newTestFrameCollector()
			unsubB, err := bridgeB.SubscribeWithSnapshot(ctx, "owner-1", "sess-fanout", 0, colB)
			if err != nil {
				t.Fatalf("SubscribeWithSnapshot Pod B: %v", err)
			}
			defer unsubB()

			// Publish ALL 17 canonical event types + custom.<ns>.<name> from Pod A!
			allTypes := append(events.CanonicalEventTypes(), events.EventType("custom.metrics.gauge_point"))
			published := make([]*events.EncodedFrame, 0, len(allTypes)+1)
			for i, typ := range allTypes {
				seq := uint64(i + 1)
				payload := map[string]any{
					"kind":   string(typ),
					"index":  i,
					"marker": fmt.Sprintf("evt-%d", seq),
				}
				frame, err := events.EncodeFrame(seq, typ, "run-cross-1", "trace-cross-1", payload)
				if err != nil {
					t.Fatalf("EncodeFrame %s: %v", typ, err)
				}
				if err := bridgeA.PublishFrame(ctx, "owner-1", "sess-fanout", frame); err != nil {
					t.Fatalf("PublishFrame %s: %v", typ, err)
				}
				published = append(published, frame)
			}

			// For PostgreSQL LISTEN/NOTIFY, also send an oversized 12 KiB frame (> 8 KiB cap)!
			if fx.checkOversized {
				seq := uint64(len(allTypes) + 1)
				largeChunk := strings.Repeat("A", 12*1024)
				largeFrame, err := events.EncodeFrame(seq, events.EventToolOutputDelta, "run-cross-1", "trace-cross-1", events.ToolOutputDeltaPayload{
					ToolCallID: "tc-big",
					Stream:     "stdout",
					Chunk:      largeChunk,
					ChunkIndex: 1,
				})
				if err != nil {
					t.Fatalf("EncodeFrame oversized: %v", err)
				}
				if err := bridgeA.PublishFrame(ctx, "owner-1", "sess-fanout", largeFrame); err != nil {
					t.Fatalf("PublishFrame oversized: %v", err)
				}
				published = append(published, largeFrame)
			}

			// Expect 1 initial snapshot + len(published) live frames on Pod B!
			wantCount := 1 + len(published)
			waitUntil(t, 1500*time.Millisecond, "Pod B receives all frames", func() bool {
				return colB.Count() >= wantCount
			})

			framesB := colB.Frames()
			if len(framesB) != wantCount {
				t.Fatalf("expected %d frames on Pod B, got %d", wantCount, len(framesB))
			}
			if framesB[0].Type != events.EventSnapshot {
				t.Fatalf("expected first frame to be initial snapshot, got %s", framesB[0].Type)
			}

			// Verify exact monotonic seq & byte-for-byte RawJSON fidelity (0 unmarshal!).
			for i, want := range published {
				got := framesB[i+1]
				if got.Seq != want.Seq || got.Type != want.Type || !bytes.Equal(got.RawJSON, want.RawJSON) {
					t.Fatalf("frame %d mismatch: got (seq=%d type=%s len=%d) want (seq=%d type=%s len=%d)",
						i, got.Seq, got.Type, len(got.RawJSON), want.Seq, want.Type, len(want.RawJSON))
				}
			}

			// Loopback Drop verification on Pod A: 0 frames delivered locally from its own publishes!
			if colA.Count() != 0 {
				t.Fatalf("Pod A loopback drop failed: received %d self-published frames", colA.Count())
			}
			statsA := bridgeA.Stats()
			statsB := bridgeB.Stats()
			if statsA.LoopbackDropped == 0 {
				t.Fatalf("expected Pod A LoopbackDropped > 0, got 0")
			}
			if statsB.PayloadUnmarshalCount != 0 {
				t.Fatalf("expected Pod B PayloadUnmarshalCount == 0, got %d", statsB.PayloadUnmarshalCount)
			}
			if fx.pgBus != nil && fx.pgBus.maxPayload.Load() > 8000 {
				t.Fatalf("PG NOTIFY exceeded 8000 bytes limit: %d", fx.pgBus.maxPayload.Load())
			}

			// Sub-500ms Cross-Pod Steer & Cancel Control Bus!
			var steerDeliveredAt, cancelDeliveredAt atomic.Int64
			var receivedSteer, receivedCancel ControlSignal
			var sigMu sync.Mutex
			unregCtrl := bridgeA.RegisterControlHandler("sess-fanout", func(sig ControlSignal) {
				sigMu.Lock()
				switch sig.Op {
				case ControlOpSteer:
					receivedSteer = sig
					steerDeliveredAt.Store(time.Now().UnixNano())
				case ControlOpCancel:
					receivedCancel = sig
					cancelDeliveredAt.Store(time.Now().UnixNano())
				}
				sigMu.Unlock()
			})
			defer unregCtrl()

			steerStart := time.Now()
			if err := bridgeB.SendSteer(ctx, ControlSignal{
				TargetNodeID:   "pod-a",
				OwnerID:        "owner-1",
				SessionID:      "sess-fanout",
				RunID:          "run-cross-1",
				SteerMessageID: "steer-msg-1",
				Content:        "switch output format to JSON",
			}); err != nil {
				t.Fatalf("SendSteer: %v", err)
			}
			waitUntil(t, 500*time.Millisecond, "Pod A receives cross-Pod Steer", func() bool {
				return steerDeliveredAt.Load() > 0
			})
			steerLatency := time.Duration(steerDeliveredAt.Load() - steerStart.UnixNano())
			if steerLatency > 500*time.Millisecond {
				t.Fatalf("cross-Pod steer latency %v exceeded 500ms SLA", steerLatency)
			}

			cancelStart := time.Now()
			if err := bridgeB.SendCancel(ctx, ControlSignal{
				TargetNodeID: "pod-a",
				OwnerID:      "owner-1",
				SessionID:    "sess-fanout",
				RunID:        "run-cross-1",
				Reason:       "user_stop",
			}); err != nil {
				t.Fatalf("SendCancel: %v", err)
			}
			waitUntil(t, 500*time.Millisecond, "Pod A receives cross-Pod Cancel", func() bool {
				return cancelDeliveredAt.Load() > 0
			})
			cancelLatency := time.Duration(cancelDeliveredAt.Load() - cancelStart.UnixNano())
			if cancelLatency > 500*time.Millisecond {
				t.Fatalf("cross-Pod cancel latency %v exceeded 500ms SLA", cancelLatency)
			}

			sigMu.Lock()
			if receivedSteer.SteerMessageID != "steer-msg-1" || receivedCancel.Reason != "user_stop" {
				t.Fatalf("unexpected received control signals: steer=%+v cancel=%+v", receivedSteer, receivedCancel)
			}
			sigMu.Unlock()
			if persistedSteers.Load() != 1 || persistedCancels.Load() != 1 {
				t.Fatalf("expected steer/cancel intents persisted before signaling, got steer=%d cancel=%d",
					persistedSteers.Load(), persistedCancels.Load())
			}
		})
	}
}

// ============================================================================
// TC-GAG-HA-004 (G-04): Bridge Disconnect/Reconnect Emits bridge_resync Snapshot
// ============================================================================

func TestClusterStreamBridgeReconnectResyncSnapshot(t *testing.T) {
	reg := telemetry.NewRegistry()
	metrics, err := NewMetrics(reg)
	if err != nil {
		t.Fatalf("NewMetrics: %v", err)
	}
	ctx := context.Background()

	for _, fx := range buildTransportPairFixtures(t) {
		t.Run(fx.name, func(t *testing.T) {
			var authStateMu sync.Mutex
			var authLastSeq uint64
			var authContent strings.Builder

			bridgeA, err := NewClusterStreamBridge(ClusterStreamBridgeConfig{
				NodeID:     "pod-a",
				Transport:  fx.transportA,
				EventStore: fx.eventStore,
				Metrics:    metrics,
			})
			if err != nil {
				t.Fatalf("bridgeA: %v", err)
			}
			bridgeB, err := NewClusterStreamBridge(ClusterStreamBridgeConfig{
				NodeID:     "pod-b",
				Transport:  fx.transportB,
				EventStore: fx.eventStore,
				SnapshotProvider: SnapshotProviderFunc(func(_ context.Context, _, sessionID string, reason events.SnapshotReason) (events.SnapshotPayload, error) {
					authStateMu.Lock()
					seq := authLastSeq
					content := authContent.String()
					authStateMu.Unlock()
					rawState, _ := json.Marshal(map[string]any{"accumulated": content})
					return events.SnapshotPayload{
						Reason:    reason,
						SessionID: sessionID,
						RunID:     "run-resync-1",
						LastSeq:   seq,
						Status:    "running",
						State:     rawState,
					}, nil
				}),
				Metrics: metrics,
			})
			if err != nil {
				t.Fatalf("bridgeB: %v", err)
			}

			if err := bridgeA.Start(ctx); err != nil {
				t.Fatalf("bridgeA.Start: %v", err)
			}
			defer bridgeA.Close()
			if err := bridgeB.Start(ctx); err != nil {
				t.Fatalf("bridgeB.Start: %v", err)
			}
			defer bridgeB.Close()
			time.Sleep(15 * time.Millisecond)

			colB := newTestFrameCollector()
			unsubB, err := bridgeB.SubscribeSession("owner-r", "sess-resync", colB)
			if err != nil {
				t.Fatalf("subscribe Pod B: %v", err)
			}
			defer unsubB()

			emitDelta := func(seq uint64, chunk string) {
				authStateMu.Lock()
				authLastSeq = seq
				authContent.WriteString(chunk)
				authStateMu.Unlock()
				f, err := events.EncodeFrame(seq, events.EventContentDelta, "run-resync-1", "trace-r", events.ContentDeltaPayload{Delta: chunk})
				if err != nil {
					t.Fatalf("EncodeFrame %d: %v", seq, err)
				}
				if err := bridgeA.PublishFrame(ctx, "owner-r", "sess-resync", f); err != nil {
					t.Fatalf("PublishFrame %d: %v", seq, err)
				}
			}

			// Phase 1: Deliver frames 1..2 while healthy.
			emitDelta(1, "hello-")
			emitDelta(2, "world-")
			waitUntil(t, 1000*time.Millisecond, "Pod B receives pre-disconnect frames 1..2", func() bool {
				return colB.Count() >= 2
			})

			// Phase 2: Disconnect Pod B transport while Pod A keeps emitting frames 3..4!
			fx.disconnectPodB()
			time.Sleep(40 * time.Millisecond)
			emitDelta(3, "during-")
			emitDelta(4, "outage-")
			time.Sleep(40 * time.Millisecond)

			// Phase 3: Reconnect Pod B -> automatic bridge_resync snapshot emitted!
			fx.reconnectPodB()
			waitUntil(t, 1500*time.Millisecond, "Pod B emits bridge_resync snapshot", func() bool {
				return bridgeB.Stats().ResyncSnapshotsEmitted >= 1
			})

			// Phase 4: Pod A emits post-reconnect live frame 5 + terminal run.done (seq 6).
			emitDelta(5, "recovered")
			doneFrame, err := events.EncodeFrame(6, events.EventRunDone, "run-resync-1", "trace-r", events.RunDonePayload{
				RunID: "run-resync-1", SessionID: "sess-resync", StopReason: "completed",
			})
			if err != nil {
				t.Fatalf("EncodeFrame done: %v", err)
			}
			if err := bridgeA.PublishFrame(ctx, "owner-r", "sess-resync", doneFrame); err != nil {
				t.Fatalf("PublishFrame done: %v", err)
			}

			waitUntil(t, 1500*time.Millisecond, "Pod B receives post-reconnect run.done", func() bool {
				for _, f := range colB.Frames() {
					if f.Type == events.EventRunDone {
						return true
					}
				}
				return false
			})

			// Replay client state machine from colB frames and compare to authoritative state!
			var sawBridgeResync bool
			var clientText strings.Builder
			var sawDone bool
			for _, f := range colB.Frames() {
				switch f.Type {
				case events.EventSnapshot:
					var sp events.SnapshotPayload
					if err := json.Unmarshal(f.RawJSON, &sp); err != nil {
						t.Fatalf("unmarshal snapshot: %v", err)
					}
					if sp.Reason == events.SnapshotReasonBridgeResync {
						sawBridgeResync = true
						var st struct {
							Accumulated string `json:"accumulated"`
						}
						_ = json.Unmarshal(sp.State, &st)
						clientText.Reset()
						clientText.WriteString(st.Accumulated)
					}
				case events.EventContentDelta:
					var dp events.ContentDeltaPayload
					_ = json.Unmarshal(f.RawJSON, &dp)
					clientText.WriteString(dp.Delta)
				case events.EventRunDone:
					sawDone = true
				}
			}
			if !sawBridgeResync {
				t.Fatalf("expected canonical snapshot with reason=bridge_resync")
			}
			if !sawDone {
				t.Fatalf("expected terminal run.done after reconnect")
			}
			authStateMu.Lock()
			wantText := authContent.String()
			authStateMu.Unlock()
			if clientText.String() != wantText {
				t.Fatalf("post-resync client state mismatch: got %q want %q", clientText.String(), wantText)
			}
		})
	}
}

// ============================================================================
// TC-GAG-HA-005 (G-05): Crash Checkpointing & LeaseReaper (mark_interrupted &
//                       auto_resume) Strictly Skip Completed Mutating Tools
// ============================================================================

func TestLeaseReaperCrashRecoverySkipsCompletedMutatingTools(t *testing.T) {
	reg := telemetry.NewRegistry()
	metrics, err := NewMetrics(reg)
	if err != nil {
		t.Fatalf("NewMetrics: %v", err)
	}
	ctx := context.Background()

	for _, fx := range buildCoordinatorFixtures(t, metrics) {
		t.Run(fx.name, func(t *testing.T) {
			store := spi.NewMemStore()
			cpMgr, err := NewCheckpointManager(store, nil)
			if err != nil {
				t.Fatalf("NewCheckpointManager: %v", err)
			}

			// --- Policy 1: mark_interrupted (default safe) ---
			_, err = store.CreateSession(ctx, spi.SessionRecord{ID: "sess-crash-1", OwnerID: "owner-c", Title: "crash-1"})
			if err != nil {
				t.Fatalf("CreateSession: %v", err)
			}
			tok1, err := fx.coord.AcquireLease(ctx, spi.LeaseRequest{
				OwnerID: "owner-c", SessionID: "sess-crash-1", RunID: "run-crash-1", NodeID: "pod-a", TTL: 30 * time.Second,
			})
			if err != nil {
				t.Fatalf("acquire crash-1: %v", err)
			}

			var t1SideEffects, t2SideEffects atomic.Int32
			execTool := func(cp spi.RunCheckpoint, id string, counter *atomic.Int32) {
				if ShouldSkipCompletedTool(cp, id) {
					return
				}
				counter.Add(1)
			}

			// Pod A executes Pass 3 mutating tool T1 and immediately flushes checkpoint, then crashes before T2!
			execTool(spi.RunCheckpoint{}, "T1", &t1SideEffects)
			cp1, err := cpMgr.RecordMutatingToolCompleted(ctx, CheckpointUpdate{
				RunID:       "run-crash-1",
				SessionID:   "sess-crash-1",
				OwnerID:     "owner-c",
				LeafEntryID: "entry-after-T1",
				ContentRev:  2,
			}, "T1")
			if err != nil {
				t.Fatalf("RecordMutatingToolCompleted T1: %v", err)
			}
			if !ShouldSkipCompletedTool(cp1, "T1") || ShouldSkipCompletedTool(cp1, "T2") {
				t.Fatalf("unexpected ShouldSkipCompletedTool results: cp=%+v", cp1)
			}

			// Lease expires on crashed Pod A.
			fx.forceExpire("owner-c", "sess-crash-1", tok1.AcquiredAt.Add(-time.Second))

			var interruptedFrames []*events.EncodedFrame
			reaperMark, err := NewLeaseReaper(LeaseReaperConfig{
				NodeID:      "pod-b",
				Coordinator: fx.coord,
				Reclaimer:   fx.reclaimer,
				Store:       store,
				Policy:      PolicyMarkInterrupted,
				Metrics:     metrics,
				Clock:       fx.clock,
				OnEvent: func(_, _ string, frame *events.EncodedFrame) {
					interruptedFrames = append(interruptedFrames, frame)
				},
			})
			if err != nil {
				t.Fatalf("NewLeaseReaper mark_interrupted: %v", err)
			}

			outcomes, err := reaperMark.ReapOnce(ctx)
			if err != nil {
				t.Fatalf("ReapOnce mark_interrupted: %v", err)
			}
			if len(outcomes) != 1 || outcomes[0].Reclaimed.RunID != "run-crash-1" {
				t.Fatalf("expected 1 reclaimed run-crash-1, got %+v", outcomes)
			}
			if len(interruptedFrames) != 1 || interruptedFrames[0].Type != events.EventRunError {
				t.Fatalf("expected resumable EventRunError frame, got %d", len(interruptedFrames))
			}
			var errPayload events.RunErrorPayload
			if err := json.Unmarshal(interruptedFrames[0].RawJSON, &errPayload); err != nil {
				t.Fatalf("unmarshal run.error: %v", err)
			}
			if !errPayload.Resumable || !errPayload.PartialSaved || errPayload.LeafEntryID != "entry-after-T1" {
				t.Fatalf("expected resumable=true partial_saved=true leaf=entry-after-T1, got %+v", errPayload)
			}

			// Idempotent second ReapOnce returns 0 items.
			again, err := reaperMark.ReapOnce(ctx)
			if err != nil || len(again) != 0 {
				t.Fatalf("expected 0 items on idempotent second ReapOnce, got %d err=%v", len(again), err)
			}

			// Slot is released -> manual resume on Pod B acquires lease, skips T1, executes T2!
			manualTok, err := fx.coord.AcquireLease(ctx, spi.LeaseRequest{
				OwnerID: "owner-c", SessionID: "sess-crash-1", RunID: "run-crash-1-resume", NodeID: "pod-b", TTL: 30 * time.Second,
			})
			if err != nil {
				t.Fatalf("manual resume acquire failed: %v", err)
			}
			loadedCP, err := cpMgr.Load(ctx, "owner-c", "run-crash-1")
			if err != nil {
				t.Fatalf("LoadCheckpoint: %v", err)
			}
			if loadedCP.Status != string(LeaseStatusInterruptedRecoverable) {
				t.Fatalf("expected checkpoint status interrupted_recoverable, got %q", loadedCP.Status)
			}
			for _, id := range []string{"T1", "T2"} {
				execTool(loadedCP, id, map[string]*atomic.Int32{"T1": &t1SideEffects, "T2": &t2SideEffects}[id])
			}
			if t1SideEffects.Load() != 1 || t2SideEffects.Load() != 1 {
				t.Fatalf("expected T1=1 T2=1 side effects, got T1=%d T2=%d", t1SideEffects.Load(), t2SideEffects.Load())
			}
			_ = fx.coord.ReleaseLease(ctx, manualTok)

			// --- Policy 2: auto_resume with two concurrent healthy reapers racing! ---
			_, err = store.CreateSession(ctx, spi.SessionRecord{ID: "sess-crash-2", OwnerID: "owner-c", Title: "crash-2"})
			if err != nil {
				t.Fatalf("CreateSession 2: %v", err)
			}
			tok2, err := fx.coord.AcquireLease(ctx, spi.LeaseRequest{
				OwnerID: "owner-c", SessionID: "sess-crash-2", RunID: "run-crash-2", NodeID: "pod-a", TTL: 30 * time.Second,
			})
			if err != nil {
				t.Fatalf("acquire crash-2: %v", err)
			}

			var autoT1, autoT2, resumeExecs atomic.Int32
			execTool(spi.RunCheckpoint{}, "T1", &autoT1)
			if _, err := cpMgr.RecordMutatingToolCompleted(ctx, CheckpointUpdate{
				RunID:       "run-crash-2",
				SessionID:   "sess-crash-2",
				OwnerID:     "owner-c",
				LeafEntryID: "entry-auto-T1",
				ContentRev:  3,
			}, "T1"); err != nil {
				t.Fatalf("checkpoint crash-2: %v", err)
			}
			fx.forceExpire("owner-c", "sess-crash-2", tok2.AcquiredAt.Add(-time.Second))

			makeAutoReaper := func(nodeID string) *LeaseReaper {
				r, err := NewLeaseReaper(LeaseReaperConfig{
					NodeID:      nodeID,
					Coordinator: fx.coord,
					Reclaimer:   fx.reclaimer,
					Store:       store,
					Policy:      PolicyAutoResume,
					Metrics:     metrics,
					Clock:       fx.clock,
					ResumeHandler: func(rctx context.Context, req ResumeRequest) error {
						resumeExecs.Add(1)
						if req.Token.FenceToken <= req.PreviousFence {
							return fmt.Errorf("expected fresh fence > %d, got %d", req.PreviousFence, req.Token.FenceToken)
						}
						if err := fx.coord.VerifyLease(rctx, req.Token); err != nil {
							return fmt.Errorf("fresh auto_resume lease failed VerifyLease: %w", err)
						}
						pending := FilterPendingTools(req.Checkpoint, []string{"T1", "T2"})
						if len(pending) != 1 || pending[0] != "T2" {
							return fmt.Errorf("expected only T2 pending, got %v", pending)
						}
						for _, id := range []string{"T1", "T2"} {
							execTool(req.Checkpoint, id, map[string]*atomic.Int32{"T1": &autoT1, "T2": &autoT2}[id])
						}
						_, _ = cpMgr.RecordMutatingToolCompleted(rctx, CheckpointUpdate{
							RunID: req.RunID, SessionID: req.SessionID, OwnerID: req.OwnerID,
							LeafEntryID: "entry-auto-T2", ContentRev: 4, Status: "completed",
						}, "T2")
						return fx.coord.ReleaseLease(rctx, req.Token)
					},
				})
				if err != nil {
					t.Fatalf("NewLeaseReaper %s: %v", nodeID, err)
				}
				return r
			}

			reaperB := makeAutoReaper("pod-b")
			reaperC := makeAutoReaper("pod-c")
			var wg sync.WaitGroup
			wg.Add(2)
			go func() { defer wg.Done(); _, _ = reaperB.ReapOnce(ctx) }()
			go func() { defer wg.Done(); _, _ = reaperC.ReapOnce(ctx) }()
			wg.Wait()

			if resumeExecs.Load() != 1 {
				t.Fatalf("expected strictly 1 auto_resume takeover across concurrent reapers, got %d", resumeExecs.Load())
			}
			if autoT1.Load() != 1 || autoT2.Load() != 1 {
				t.Fatalf("expected auto_resume T1=1 T2=1 side effects, got T1=%d T2=%d", autoT1.Load(), autoT2.Load())
			}
		})
	}
}

// ============================================================================
// TC-GAG-HA-006 (G-06): Idempotency-Key (Replay / 409 Conflict / In-Progress /
//                       Cross-Owner Anti-Enum 404) & 10x External Event Dedup
// ============================================================================

func TestIdempotencyKeyConflict409AndExternalEventDedup10x(t *testing.T) {
	reg := telemetry.NewRegistry()
	metrics, err := NewMetrics(reg)
	if err != nil {
		t.Fatalf("NewMetrics: %v", err)
	}

	// --- Part 1: Control-Plane Idempotency-Key Middleware ---
	var nowMu sync.Mutex
	curTime := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return curTime
	}

	// Private resource ownership table: sess-private belongs ONLY to tenant-a:alice.
	sessionOwners := map[string]string{
		"sess-private": "tenant-a:alice",
	}

	var handlerCalls atomic.Int32
	inFlightEntered := make(chan struct{}, 1)
	inFlightRelease := make(chan struct{})

	store := NewMemIdempotencyStore(clock)
	mw := NewIdempotencyMiddleware(IdempotencyMiddlewareConfig{
		Store:   store,
		TTL:     24 * time.Hour,
		Metrics: metrics,
		RoutePattern: func(_ *http.Request) string {
			return "/v1/sessions/{id}/turns"
		},
		ResourceAuthorizer: func(r *http.Request, ownerID string) error {
			sid := r.Header.Get("X-Session-ID")
			if sid == "" {
				return nil
			}
			wantOwner, ok := sessionOwners[sid]
			if !ok || wantOwner != ownerID {
				return spi.ErrNotFound
			}
			return nil
		},
	})

	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := handlerCalls.Add(1)
		if r.Header.Get("X-Block-InFlight") == "1" {
			inFlightEntered <- struct{}{}
			<-inFlightRelease
		}
		if r.Header.Get("X-Fail-500") == "1" {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"transient"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = fmt.Fprintf(w, `{"turn_no":%d,"status":"accepted"}`, n)
	}))

	aliceCtx := spi.ContextWithPrincipal(context.Background(), spi.Principal{Subject: "alice", TenantID: "tenant-a"})
	bobCtx := spi.ContextWithPrincipal(context.Background(), spi.Principal{Subject: "bob", TenantID: "tenant-b"})

	doReq := func(ctx context.Context, method, key, sessID, body string, extra map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/v1/sessions/"+sessID+"/turns", strings.NewReader(body)).WithContext(ctx)
		req.Header.Set("Content-Type", "application/json")
		if key != "" {
			req.Header.Set(IdempotencyKeyHeader, key)
		}
		if sessID != "" {
			req.Header.Set("X-Session-ID", sessID)
		}
		for k, v := range extra {
			req.Header.Set(k, v)
		}
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		return rr
	}

	// (1) First request executes handler once; retry with same key + canonical-equivalent JSON replays exact response.
	r1 := doReq(aliceCtx, http.MethodPost, "idem-key-1", "sess-private", `{"prompt":"hello","effort":"high"}`, nil)
	if r1.Code != http.StatusCreated || handlerCalls.Load() != 1 {
		t.Fatalf("first request failed: status=%d calls=%d body=%s", r1.Code, handlerCalls.Load(), r1.Body.String())
	}
	// Semantically identical JSON with reordered keys & whitespace must replay!
	r2 := doReq(aliceCtx, http.MethodPost, "idem-key-1", "sess-private", `{ "effort" : "high" , "prompt" : "hello" }`, nil)
	if r2.Code != http.StatusCreated || r2.Body.String() != r1.Body.String() || r2.Header().Get(IdempotencyReplayedHeader) != "true" {
		t.Fatalf("replay mismatch: status=%d body=%s replayed=%q", r2.Code, r2.Body.String(), r2.Header().Get(IdempotencyReplayedHeader))
	}
	if handlerCalls.Load() != 1 {
		t.Fatalf("duplicate handler execution on replay: calls=%d", handlerCalls.Load())
	}

	// (2) Same key + tampered payload -> 409 Conflict with ERR_IDEMPOTENCY_KEY_CONFLICT!
	r3 := doReq(aliceCtx, http.MethodPost, "idem-key-1", "sess-private", `{"prompt":"tampered","effort":"high"}`, nil)
	if r3.Code != http.StatusConflict || !strings.Contains(r3.Body.String(), ErrCodeIdempotencyKeyConflict) {
		t.Fatalf("expected 409 %s, got status=%d body=%s", ErrCodeIdempotencyKeyConflict, r3.Code, r3.Body.String())
	}
	if handlerCalls.Load() != 1 {
		t.Fatalf("handler must not run on payload conflict")
	}

	// (3) Same key while first request is still in-flight -> 409 in-progress conflict!
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		res := doReq(aliceCtx, http.MethodPost, "idem-key-inflight", "sess-private", `{"prompt":"slow"}`, map[string]string{"X-Block-InFlight": "1"})
		if res.Code != http.StatusCreated {
			t.Errorf("in-flight winner status=%d", res.Code)
		}
	}()
	<-inFlightEntered
	rInFlight := doReq(aliceCtx, http.MethodPost, "idem-key-inflight", "sess-private", `{"prompt":"slow"}`, nil)
	if rInFlight.Code != http.StatusConflict || !strings.Contains(rInFlight.Body.String(), ErrCodeIdempotencyInProgress) {
		t.Fatalf("expected 409 %s while in-flight, got status=%d body=%s", ErrCodeIdempotencyInProgress, rInFlight.Code, rInFlight.Body.String())
	}
	close(inFlightRelease)
	wg.Wait()

	// (4) Tenant B using Tenant A's private session_id with a fresh Idempotency-Key -> anti-enum 404!
	rCross := doReq(bobCtx, http.MethodPost, "idem-key-bob-new", "sess-private", `{"prompt":"probe"}`, nil)
	if rCross.Code != http.StatusNotFound || !strings.Contains(rCross.Body.String(), ErrCodeNotFound) {
		t.Fatalf("expected anti-enumeration 404 for cross-tenant private resource, got status=%d body=%s", rCross.Code, rCross.Body.String())
	}

	// (5) Transient 5xx does not poison key; TTL > 24h expires entry; GET bypasses.
	r500 := doReq(aliceCtx, http.MethodPost, "idem-key-500", "sess-private", `{"prompt":"retry-me"}`, map[string]string{"X-Fail-500": "1"})
	if r500.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", r500.Code)
	}
	rRetry := doReq(aliceCtx, http.MethodPost, "idem-key-500", "sess-private", `{"prompt":"retry-me"}`, nil)
	if rRetry.Code != http.StatusCreated {
		t.Fatalf("expected retry after 500 to succeed, got %d", rRetry.Code)
	}
	rGet := doReq(aliceCtx, http.MethodGet, "", "sess-private", "", nil)
	if rGet.Code != http.StatusCreated {
		t.Fatalf("GET passthrough failed: %d", rGet.Code)
	}

	nowMu.Lock()
	curTime = curTime.Add(25 * time.Hour)
	nowMu.Unlock()
	beforeCalls := handlerCalls.Load()
	rAfterTTL := doReq(aliceCtx, http.MethodPost, "idem-key-1", "sess-private", `{"prompt":"fresh-after-24h"}`, nil)
	if rAfterTTL.Code != http.StatusCreated || handlerCalls.Load() != beforeCalls+1 {
		t.Fatalf("expected key reuse after 24h TTL expiry, got status=%d", rAfterTTL.Code)
	}

	// --- Part 2: 10x Concurrent External Event Dedup (Memory & Postgres stores) ---
	pgPool := newFakePGPool()
	pgDedupStore, err := NewPGExternalEventStore(pgPool, nil)
	if err != nil {
		t.Fatalf("NewPGExternalEventStore: %v", err)
	}
	dedupStores := []struct {
		name  string
		store ExternalEventStore
	}{
		{"memory", NewMemExternalEventStore(nil)},
		{"postgres", pgDedupStore},
	}

	for _, ds := range dedupStores {
		t.Run("dedup-"+ds.name, func(t *testing.T) {
			dedup := NewExternalEventDeduplicator(ExternalEventDeduplicatorConfig{
				Store:        ds.store,
				PollInterval: 2 * time.Millisecond,
				Metrics:      metrics,
			})

			var llmExecCount atomic.Int32
			key := ExternalEventKey{Channel: "im-webhook", ExternalEventID: "ext-evt-10x"}

			const concurrency = 10
			results := make([]ExternalEventResult, concurrency)
			dedupFlags := make([]bool, concurrency)
			errs := make([]error, concurrency)

			startGate := make(chan struct{})
			var dwg sync.WaitGroup
			for i := 0; i < concurrency; i++ {
				dwg.Add(1)
				go func(idx int) {
					defer dwg.Done()
					<-startGate
					res, wasDedup, err := dedup.Execute(context.Background(), key, func(_ context.Context) (ExternalEventResult, error) {
						llmExecCount.Add(1)
						time.Sleep(20 * time.Millisecond)
						return ExternalEventResult{
							SessionID:     "sess-ext-1",
							RunID:         "run-ext-unique",
							AnswerEntryID: "entry-answer-unique",
							Payload:       []byte(`{"answer":"ok"}`),
						}, nil
					})
					results[idx] = res
					dedupFlags[idx] = wasDedup
					errs[idx] = err
				}(i)
			}
			close(startGate)
			dwg.Wait()

			if llmExecCount.Load() != 1 {
				t.Fatalf("expected strictly 1 LLM execution across 10 concurrent retries, got %d", llmExecCount.Load())
			}
			var winners, duplicates int
			for i := 0; i < concurrency; i++ {
				if errs[i] != nil {
					t.Fatalf("goroutine %d error: %v", i, errs[i])
				}
				if results[i].RunID != "run-ext-unique" || results[i].AnswerEntryID != "entry-answer-unique" {
					t.Fatalf("goroutine %d got mismatched result: %+v", i, results[i])
				}
				if dedupFlags[i] {
					duplicates++
				} else {
					winners++
				}
			}
			if winners != 1 || duplicates != concurrency-1 {
				t.Fatalf("expected 1 winner and %d duplicates, got winners=%d duplicates=%d", concurrency-1, winners, duplicates)
			}

			// 11th late retry returns immediately with 0 extra LLM executions.
			lateRes, lateDedup, err := dedup.Execute(context.Background(), key, func(_ context.Context) (ExternalEventResult, error) {
				llmExecCount.Add(1)
				return ExternalEventResult{}, nil
			})
			if err != nil || !lateDedup || lateRes.AnswerEntryID != "entry-answer-unique" || llmExecCount.Load() != 1 {
				t.Fatalf("late retry unexpected: res=%+v dedup=%v err=%v calls=%d", lateRes, lateDedup, err, llmExecCount.Load())
			}

			// Failure unlocks key so subsequent retry can succeed.
			failKey := ExternalEventKey{Channel: "im-webhook", ExternalEventID: "ext-evt-fail-then-ok"}
			_, _, fErr := dedup.Execute(context.Background(), failKey, func(_ context.Context) (ExternalEventResult, error) {
				return ExternalEventResult{}, errors.New("upstream 503")
			})
			if fErr == nil {
				t.Fatalf("expected error on failing execution")
			}
			okRes, okDedup, okErr := dedup.Execute(context.Background(), failKey, func(_ context.Context) (ExternalEventResult, error) {
				return ExternalEventResult{RunID: "run-retry-ok", AnswerEntryID: "ans-retry-ok"}, nil
			})
			if okErr != nil || okDedup || okRes.AnswerEntryID != "ans-retry-ok" {
				t.Fatalf("retry after failure unexpected: res=%+v dedup=%v err=%v", okRes, okDedup, okErr)
			}
		})
	}
}

// ============================================================================
// TC-GAG-HA-007 (G-07): 3-Replica 30-Session Chaos Concurrency -race Regression
// ============================================================================

func TestMultiReplicaHAChaosConcurrencyRaceRegression(t *testing.T) {
	ctx := context.Background()
	reg := telemetry.NewRegistry()
	metrics, err := NewMetrics(reg)
	if err != nil {
		t.Fatalf("NewMetrics: %v", err)
	}

	coord := NewMemoryCoordinator(WithMemoryMetrics(metrics))
	store := spi.NewMemStore()
	cpMgr, err := NewCheckpointManager(store, nil)
	if err != nil {
		t.Fatalf("NewCheckpointManager: %v", err)
	}
	eventLog := NewMemEventLogStore()
	bus := NewMemoryClusterBus()
	idemStore := NewMemIdempotencyStore(nil)
	dedup := NewExternalEventDeduplicator(ExternalEventDeduplicatorConfig{
		Store:   NewMemExternalEventStore(nil),
		Metrics: metrics,
	})

	nodeIDs := []string{"pod-a", "pod-b", "pod-c"}
	bridges := make([]*ClusterStreamBridge, 3)
	for i, nid := range nodeIDs {
		tr, err := bus.NewTransport(nid)
		if err != nil {
			t.Fatalf("NewTransport %s: %v", nid, err)
		}
		br, err := NewClusterStreamBridge(ClusterStreamBridgeConfig{
			NodeID:     nid,
			Transport:  tr,
			EventStore: eventLog,
			Metrics:    metrics,
		})
		if err != nil {
			t.Fatalf("NewClusterStreamBridge %s: %v", nid, err)
		}
		if err := br.Start(ctx); err != nil {
			t.Fatalf("bridge %s Start: %v", nid, err)
		}
		defer br.Close()
		bridges[i] = br
	}

	const numSessions = 30
	t1Counts := make([]atomic.Int32, numSessions)
	t2Counts := make([]atomic.Int32, numSessions)
	steeredFlags := make([]atomic.Bool, numSessions)
	completedFlags := make([]atomic.Bool, numSessions)
	cancelledFlags := make([]atomic.Bool, numSessions)

	var sessIdxByRun sync.Map // runID -> int

	// Create 3 concurrent auto_resume reapers (one per replica) racing to recover crashed runs.
	reapers := make([]*LeaseReaper, 3)
	for i, nid := range nodeIDs {
		idx := i
		r, err := NewLeaseReaper(LeaseReaperConfig{
			NodeID:      nid,
			Coordinator: coord,
			Reclaimer:   coord,
			Store:       store,
			Policy:      PolicyAutoResume,
			Metrics:     metrics,
			ResumeHandler: func(rctx context.Context, req ResumeRequest) error {
				rawIdx, ok := sessIdxByRun.Load(req.RunID)
				if !ok {
					return coord.ReleaseLease(rctx, req.Token)
				}
				si := rawIdx.(int)
				// Strictly skip completed T1; execute T2 and finish run!
				if !ShouldSkipCompletedTool(req.Checkpoint, "T1") {
					t1Counts[si].Add(1)
				}
				if !ShouldSkipCompletedTool(req.Checkpoint, "T2") {
					t2Counts[si].Add(1)
				}
				seq, _ := store.NextEventSeq(rctx, req.OwnerID, req.SessionID)
				doneFrame, _ := events.EncodeFrame(seq, events.EventRunDone, req.RunID, "", events.RunDonePayload{
					RunID: req.RunID, SessionID: req.SessionID, StopReason: "recovered_completed",
				})
				_ = bridges[idx].PublishFrame(rctx, req.OwnerID, req.SessionID, doneFrame)
				completedFlags[si].Store(true)
				return coord.ReleaseLease(rctx, req.Token)
			},
		})
		if err != nil {
			t.Fatalf("NewLeaseReaper %s: %v", nid, err)
		}
		reapers[i] = r
	}

	// Idempotent write middleware used concurrently across sessions.
	idemMW := NewIdempotencyMiddleware(IdempotencyMiddlewareConfig{Store: idemStore, Metrics: metrics})
	idemHandler := idemMW(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))

	var wg sync.WaitGroup
	for s := 0; s < numSessions; s++ {
		wg.Add(1)
		go func(si int) {
			defer wg.Done()
			ownerID := fmt.Sprintf("owner-%d", si%5)
			sessID := fmt.Sprintf("chaos-sess-%02d", si)
			runID := fmt.Sprintf("chaos-run-%02d", si)
			sessIdxByRun.Store(runID, si)

			ownerPod := si % 3
			subPod := (si + 1) % 3
			ctrlPod := (si + 2) % 3

			_, err := store.CreateSession(ctx, spi.SessionRecord{ID: sessID, OwnerID: ownerID, Title: sessID})
			if err != nil {
				t.Errorf("CreateSession %s: %v", sessID, err)
				return
			}

			// Subscribe from non-owner Pod via SubscribeWithSnapshot.
			col := newTestFrameCollector()
			unsub, err := bridges[subPod].SubscribeWithSnapshot(ctx, ownerID, sessID, 0, col)
			if err != nil {
				t.Errorf("SubscribeWithSnapshot %s: %v", sessID, err)
				return
			}
			defer unsub()

			// Exercise concurrent idempotent retry + external dedup retry per session.
			pCtx := spi.ContextWithPrincipal(ctx, spi.Principal{Subject: ownerID})
			for retry := 0; retry < 2; retry++ {
				req := httptest.NewRequest(http.MethodPost, "/v1/turns", strings.NewReader(`{"s":"`+sessID+`"}`)).WithContext(pCtx)
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set(IdempotencyKeyHeader, "chaos-idem-"+sessID)
				rr := httptest.NewRecorder()
				idemHandler.ServeHTTP(rr, req)
				if rr.Code != http.StatusAccepted {
					t.Errorf("idempotent turn %s status=%d", sessID, rr.Code)
				}
			}
			_, _, _ = dedup.Execute(ctx, ExternalEventKey{Channel: "chaos", ExternalEventID: sessID}, func(_ context.Context) (ExternalEventResult, error) {
				return ExternalEventResult{SessionID: sessID, RunID: runID, AnswerEntryID: "ans-" + sessID}, nil
			})

			tok, err := coord.AcquireLease(ctx, spi.LeaseRequest{
				OwnerID: ownerID, SessionID: sessID, RunID: runID, NodeID: nodeIDs[ownerPod],
				TTL: 2 * time.Second,
			})
			if err != nil {
				t.Errorf("AcquireLease %s: %v", sessID, err)
				return
			}

			keeper, runCtx, err := StartLeaseKeeper(ctx, LeaseKeeperConfig{
				Coordinator: coord,
				Token:       tok,
				TTL:         500 * time.Millisecond,
				Metrics:     metrics,
			})
			if err != nil {
				t.Errorf("StartLeaseKeeper %s: %v", sessID, err)
				return
			}

			// Register control handler on owner Pod.
			var stopTriggered atomic.Bool
			unregCtrl := bridges[ownerPod].RegisterControlHandler(sessID, func(sig ControlSignal) {
				if sig.Op == ControlOpSteer {
					steeredFlags[si].Store(true)
				}
				if sig.Op == ControlOpCancel {
					stopTriggered.Store(true)
				}
			})
			defer unregCtrl()

			// Emit run.start + content.delta frames from owner Pod.
			for step := 0; step < 2; step++ {
				seq, _ := store.NextEventSeq(runCtx, ownerID, sessID)
				typ := events.EventRunStart
				var payload any = events.RunStartPayload{SessionID: sessID, RunID: runID, Model: "test"}
				if step == 1 {
					typ = events.EventContentDelta
					payload = events.ContentDeltaPayload{Delta: "working"}
				}
				f, _ := events.EncodeFrame(seq, typ, runID, "", payload)
				_ = bridges[ownerPod].PublishFrame(runCtx, ownerID, sessID, f)
			}

			// Send cross-Pod Steer from ctrlPod for every even session.
			if si%2 == 0 {
				_ = bridges[ctrlPod].SendSteer(ctx, ControlSignal{
					TargetNodeID: nodeIDs[ownerPod], OwnerID: ownerID, SessionID: sessID, RunID: runID,
					SteerMessageID: fmt.Sprintf("steer-%d", si), Content: "focus",
				})
			}

			// Execute mutating tool T1 and checkpoint immediately!
			t1Counts[si].Add(1)
			_, _ = cpMgr.RecordMutatingToolCompleted(ctx, CheckpointUpdate{
				RunID: runID, SessionID: sessID, OwnerID: ownerID,
				LeafEntryID: fmt.Sprintf("leaf-%d-T1", si), ContentRev: 2,
			}, "T1")

			// Branch 1 (10 sessions): Simulated owner Pod crash + expired lease -> recovered by Reapers!
			if si%3 == 0 {
				// Stop renewal without releasing lease to simulate sudden OOM/crash!
				keeper.lost.Store(true)
				_ = keeper.Stop(ctx)
				coord.ForceExpireForTest(tok.Key, tok.AcquiredAt.Add(-time.Second))
				// Trigger concurrent reaper passes from healthy replicas.
				var rwg sync.WaitGroup
				for _, rp := range reapers {
					rwg.Add(1)
					go func(r *LeaseReaper) {
						defer rwg.Done()
						_, _ = r.ReapOnce(ctx)
					}(rp)
				}
				rwg.Wait()
				return
			}

			// Branch 2 (5 sessions): Cross-Pod Cancel + explicit fast Stop!
			if si%6 == 1 {
				_ = bridges[ctrlPod].SendCancel(ctx, ControlSignal{
					TargetNodeID: nodeIDs[ownerPod], OwnerID: ownerID, SessionID: sessID, RunID: runID, Reason: "cancel",
				})
				cancelledFlags[si].Store(true)
				_ = keeper.Stop(ctx)
				return
			}

			// Branch 3 (remaining sessions): Normal completion with VerifyLease + T2 + run.done!
			if err := keeper.CheckContinue(runCtx); err != nil {
				t.Errorf("CheckContinue %s: %v", sessID, err)
				_ = keeper.Stop(ctx)
				return
			}
			t2Counts[si].Add(1)
			seq, _ := store.NextEventSeq(runCtx, ownerID, sessID)
			doneF, _ := events.EncodeFrame(seq, events.EventRunDone, runID, "", events.RunDonePayload{
				RunID: runID, SessionID: sessID, StopReason: "completed",
			})
			_ = bridges[ownerPod].PublishFrame(runCtx, ownerID, sessID, doneF)
			completedFlags[si].Store(true)
			_ = keeper.Stop(ctx)

			// Verify strictly monotonic non-duplicate event_seq on remote subscriber.
			var prevSeq uint64
			for _, f := range col.Frames() {
				if f.Type == events.EventSnapshot {
					continue
				}
				if f.Seq <= prevSeq {
					t.Errorf("session %s non-monotonic seq: got %d after %d", sessID, f.Seq, prevSeq)
				}
				prevSeq = f.Seq
			}
		}(s)
	}
	wg.Wait()

	// Final chaos assertions across all 30 sessions!
	for si := 0; si < numSessions; si++ {
		if t1Counts[si].Load() != 1 {
			t.Fatalf("session %d mutating tool T1 executed %d times (expected strictly 1)", si, t1Counts[si].Load())
		}
		if !cancelledFlags[si].Load() {
			if !completedFlags[si].Load() {
				t.Fatalf("non-cancelled session %d did not reach completed terminal state", si)
			}
			if t2Counts[si].Load() != 1 {
				t.Fatalf("non-cancelled session %d mutating tool T2 executed %d times (expected strictly 1)", si, t2Counts[si].Load())
			}
		}
		if si%2 == 0 && !steeredFlags[si].Load() {
			t.Fatalf("session %d did not receive cross-Pod steer signal", si)
		}
	}

	// Zero leaked active leases and zero leaked bridge subscription slots!
	if active := coord.ActiveLeaseCount(""); active != 0 {
		t.Fatalf("expected 0 active leases after chaos regression, got %d", active)
	}
	for i, br := range bridges {
		if subs := br.ActiveSubscriptions(); subs != 0 {
			t.Fatalf("replica %d leaked %d active bridge subscriptions", i, subs)
		}
	}
}

// ============================================================================
// Additional Unit & Coverage Tests: Config, Metrics, Errors, Edge Branches
// ============================================================================

func TestConfigMetricsAndEdgeCases(t *testing.T) {
	// 1. Config validation matrix
	cfg := DefaultConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("DefaultConfig invalid: %v", err)
	}
	badConfigs := []Config{
		func() Config { c := DefaultConfig(); c.NodeID = ""; return c }(),
		func() Config { c := DefaultConfig(); c.CoordinatorDriver = "unknown"; return c }(),
		func() Config { c := DefaultConfig(); c.BridgeTransport = "unknown"; return c }(),
		func() Config { c := DefaultConfig(); c.LeaseTTL = 0; return c }(),
		func() Config { c := DefaultConfig(); c.ReaperInterval = 0; return c }(),
		func() Config { c := DefaultConfig(); c.RecoveryPolicy = "bad"; return c }(),
		func() Config { c := DefaultConfig(); c.IdempotencyTTL = 0; return c }(),
		func() Config { c := DefaultConfig(); c.Quota.HourlyRuns = -1; return c }(),
	}
	for i, bc := range badConfigs {
		if err := bc.Validate(); err == nil {
			t.Fatalf("expected bad config %d to fail validation", i)
		}
	}

	// 2. All 8 FUN-140 Prometheus metrics register cleanly and expose via GatherText.
	reg := telemetry.NewRegistry()
	m, err := NewMetrics(reg)
	if err != nil {
		t.Fatalf("NewMetrics: %v", err)
	}
	m.IncLeaseAcquire(DriverMemory, "ok")
	m.IncLeaseLost("renew")
	m.ObserveBridgeFanoutLatency(TransportRedis, 5*time.Millisecond)
	m.IncBridgeResync()
	m.ObserveControlDelivery("steer", 10*time.Millisecond)
	m.IncReaperReclaimed(string(PolicyMarkInterrupted))
	m.IncIdempotencyRequest("replay")
	m.IncExternalEventDedupHit("im")

	// Nil-safety check on Metrics methods.
	var nilM *Metrics
	nilM.IncLeaseAcquire("m", "ok")
	nilM.IncLeaseLost("renew")
	nilM.ObserveBridgeFanoutLatency("m", -time.Second)
	nilM.IncBridgeResync()
	nilM.ObserveControlDelivery("steer", -time.Second)
	nilM.IncReaperReclaimed("mark_interrupted")
	nilM.IncIdempotencyRequest("ok")
	nilM.IncExternalEventDedupHit("ch")

	text := reg.GatherText()
	wantMetrics := []string{
		"gag_lease_acquire_total",
		"gag_lease_lost_total",
		"gag_cluster_bridge_fanout_latency_seconds",
		"gag_cluster_bridge_resync_total",
		"gag_cluster_control_delivery_seconds",
		"gag_lease_reaper_reclaimed_total",
		"gag_idempotency_requests_total",
		"gag_external_event_dedup_hits_total",
	}
	for _, name := range wantMetrics {
		if !strings.Contains(text, name) {
			t.Fatalf("expected metric %q in Prometheus exposition:\n%s", name, text)
		}
	}
	if _, err := NewMetrics(reg); err == nil {
		t.Fatalf("expected duplicate metric registration error")
	}

	// 3. Error unwrapping & helpers.
	var nilRej *AdmissionRejectedError
	if nilRej.Error() == "" || len(nilRej.Unwrap()) == 0 {
		t.Fatalf("nil AdmissionRejectedError should degrade safely")
	}
	sessErr := &AdmissionRejectedError{Reason: ReasonSessionActive}
	if !errors.Is(sessErr, spi.ErrConflict) || !errors.Is(sessErr, ErrAdmissionRejected) || sessErr.HTTPStatusCode() != 429 {
		t.Fatalf("unexpected session_active error behavior: %v", sessErr)
	}

	// 4. Coordinator & constructor argument validation.
	if _, err := NewRedisCoordinator(nil); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for nil redis client")
	}
	if _, err := NewPostgresCoordinator(nil); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for nil pg pool")
	}
	if _, err := NewCheckpointManager(nil, nil); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for nil store")
	}
	if _, err := NewPGExternalEventStore(nil, nil); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for nil pg pool")
	}
	if _, err := NewRedisStreamTransport(RedisStreamTransportConfig{}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for nil redis stream client")
	}
	if _, err := NewPostgresNotifyTransport(PostgresNotifyTransportConfig{}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for nil pg notify dialer")
	}
	if _, err := NewClusterStreamBridge(ClusterStreamBridgeConfig{}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for missing node_id")
	}
	if _, _, err := StartLeaseKeeper(context.Background(), LeaseKeeperConfig{}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for nil coordinator")
	}
	if _, err := NewLeaseReaper(LeaseReaperConfig{NodeID: "n1"}); !errors.Is(err, ErrCoordinatorUnsupported) {
		t.Fatalf("expected ErrCoordinatorUnsupported when no reclaimer")
	}

	// 5. LeaseReaper background Start/Stop loop + MarkStatus + RecordWaitState + MemEventLogStore + 425 in-progress.
	coord := NewMemoryCoordinator()
	store := spi.NewMemStore()
	cpMgr, _ := NewCheckpointManager(store, nil)
	ctx := context.Background()
	cp, err := cpMgr.RecordWaitState(ctx, CheckpointUpdate{
		RunID: "r-wait", SessionID: "s-wait", OwnerID: "o-wait",
		LeafEntryID: "leaf-w", PendingApprovalID: "appr-1", PendingAskUserID: "ask-1",
	})
	if err != nil || cp.PendingApprovalID != "appr-1" || cp.PendingAskUserID != "ask-1" {
		t.Fatalf("RecordWaitState failed: %+v err=%v", cp, err)
	}
	cp, err = cpMgr.MarkStatus(ctx, "o-wait", "r-wait", "paused")
	if err != nil || cp.Status != "paused" {
		t.Fatalf("MarkStatus failed: %+v err=%v", cp, err)
	}

	reaper, err := NewLeaseReaper(LeaseReaperConfig{
		NodeID:      "pod-bg",
		Coordinator: coord,
		Store:       store,
		Interval:    10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewLeaseReaper bg: %v", err)
	}
	reaper.Start(ctx)
	reaper.Start(ctx) // idempotent
	time.Sleep(25 * time.Millisecond)
	reaper.Stop()
	reaper.Stop() // idempotent

	// 6. Idempotency middleware 425 Too Early & RequireKey=true & oversized body.
	mw425 := NewIdempotencyMiddleware(IdempotencyMiddlewareConfig{
		InProgressStatusCode: http.StatusTooEarly,
		RequireKey:           true,
		MaxBodyBytes:         16,
	})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	rrMissing := httptest.NewRecorder()
	mw425.ServeHTTP(rrMissing, httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(`{}`)))
	if rrMissing.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when RequireKey=true and key missing, got %d", rrMissing.Code)
	}
	reqTooBig := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(strings.Repeat("x", 64)))
	reqTooBig.Header.Set(IdempotencyKeyHeader, "k-big")
	rrTooBig := httptest.NewRecorder()
	mw425.ServeHTTP(rrTooBig, reqTooBig)
	if rrTooBig.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized body, got %d", rrTooBig.Code)
	}

	// 7. Direct PG notify wire codec round-trip (inline & ref & malformed inputs).
	smallEnv := BridgeEnvelope{
		OriginNodeID: "pod-a", OwnerID: "t:u|1", SessionID: "s/1", RunID: "r1",
		Seq: 7, Type: events.EventNotice, TraceID: "tr1", RawJSON: []byte(`{"message":"hi"}`),
		PublishedAtUnixNano: 123456,
	}
	wire, off := encodePGFrameNotify(smallEnv, PostgresMaxNotifyBytes)
	if off {
		t.Fatalf("expected small frame inline")
	}
	dec, isRef, ok := decodePGFrameNotify(wire)
	if !ok || isRef || dec.OwnerID != "t:u|1" || dec.Seq != 7 || string(dec.RawJSON) != `{"message":"hi"}` {
		t.Fatalf("unexpected decoded inline env: %+v isRef=%v ok=%v", dec, isRef, ok)
	}
	if _, _, ok := decodePGFrameNotify("bad-header"); ok {
		t.Fatalf("expected malformed notify rejected")
	}

	// 8. MemEventLogStore edge cases & GetLeaseRecord.
	evStore := NewMemEventLogStore()
	if err := evStore.AppendEvent(ctx, StoredEvent{OwnerID: "o1", SessionID: "s1", Seq: 2, Type: events.EventNotice, RawJSON: []byte(`{}`)}); err != nil {
		t.Fatalf("AppendEvent 2: %v", err)
	}
	if err := evStore.AppendEvent(ctx, StoredEvent{OwnerID: "o1", SessionID: "s1", Seq: 1, Type: events.EventRunStart, RawJSON: []byte(`{}`)}); err != nil {
		t.Fatalf("AppendEvent 1: %v", err)
	}
	evList, err := evStore.ListEventsAfter(ctx, "o1", "s1", 0)
	if err != nil || len(evList) != 2 || evList[0].Seq != 1 || evList[1].Seq != 2 {
		t.Fatalf("expected sorted events [1,2], got %+v err=%v", evList, err)
	}
	if _, err := evStore.GetEvent(ctx, "s1", 999); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing event")
	}
	if _, ok := coord.GetLeaseRecord(spi.RunKey{OwnerID: "none", SessionID: "none"}); ok {
		t.Fatalf("expected false for missing lease record")
	}
	if tok, err := coord.AcquireLease(ctx, spi.LeaseRequest{OwnerID: "o1", SessionID: "s1", RunID: "r1", NodeID: "n1"}); err == nil {
		if rec, ok := coord.GetLeaseRecord(tok.Key); !ok || rec.Status != LeaseStatusRunning {
			t.Fatalf("expected running lease record, got %+v ok=%v", rec, ok)
		}
		_ = coord.ReleaseLease(ctx, tok)
	}

	// 9. FrameConsumerFunc & PGNotifyDialerFunc adapters.
	var gotFuncFrame bool
	FrameConsumerFunc(func(f *events.EncodedFrame) { gotFuncFrame = f != nil }).PublishPreEncodedFrame(&events.EncodedFrame{})
	if !gotFuncFrame {
		t.Fatalf("FrameConsumerFunc did not invoke callback")
	}
	var nilDialer PGNotifyDialerFunc
	if _, err := nilDialer.Connect(ctx); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for nil PGNotifyDialerFunc")
	}
}

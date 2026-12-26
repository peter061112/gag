package ha

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/redis/go-redis/v9"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/spi"
)

// ============================================================================
// Fault-Injecting Helpers for Error-Path Coverage
// ============================================================================

type errRedisScripter struct {
	reply any
	err   error
}

func (e errRedisScripter) Eval(_ context.Context, _ string, _ []string, _ ...any) *redis.Cmd {
	return redis.NewCmdResult(e.reply, e.err)
}
func (e errRedisScripter) EvalSha(_ context.Context, _ string, _ []string, _ ...any) *redis.Cmd {
	return redis.NewCmdResult(e.reply, e.err)
}
func (e errRedisScripter) EvalRO(_ context.Context, _ string, _ []string, _ ...any) *redis.Cmd {
	return redis.NewCmdResult(e.reply, e.err)
}
func (e errRedisScripter) EvalShaRO(_ context.Context, _ string, _ []string, _ ...any) *redis.Cmd {
	return redis.NewCmdResult(e.reply, e.err)
}
func (e errRedisScripter) ScriptExists(_ context.Context, hashes ...string) *redis.BoolSliceCmd {
	return redis.NewBoolSliceResult(make([]bool, len(hashes)), e.err)
}
func (e errRedisScripter) ScriptLoad(_ context.Context, _ string) *redis.StringCmd {
	return redis.NewStringResult("", e.err)
}

type failingPGPool struct {
	beginErr  error
	execErr   error
	queryErr  error
	rowErr    error
	commitErr error
}

func (p *failingPGPool) BeginTx(_ context.Context, _ pgx.TxOptions) (pgx.Tx, error) {
	if p.beginErr != nil {
		return nil, p.beginErr
	}
	return &failingPGTx{pool: p}, nil
}

type failingPGTx struct{ pool *failingPGPool }

func (t *failingPGTx) Begin(_ context.Context) (pgx.Tx, error) { return t, nil }
func (t *failingPGTx) Commit(_ context.Context) error          { return t.pool.commitErr }
func (t *failingPGTx) Rollback(_ context.Context) error        { return nil }
func (t *failingPGTx) CopyFrom(_ context.Context, _ pgx.Identifier, _ []string, _ pgx.CopyFromSource) (int64, error) {
	return 0, errors.New("unsupported")
}
func (t *failingPGTx) SendBatch(_ context.Context, _ *pgx.Batch) pgx.BatchResults { return nil }
func (t *failingPGTx) LargeObjects() pgx.LargeObjects                             { return pgx.LargeObjects{} }
func (t *failingPGTx) Prepare(_ context.Context, _, _ string) (*pgconn.StatementDescription, error) {
	return nil, errors.New("unsupported")
}
func (t *failingPGTx) Exec(_ context.Context, _ string, _ ...any) (pgconn.CommandTag, error) {
	if t.pool.execErr != nil {
		return pgconn.CommandTag{}, t.pool.execErr
	}
	return pgconn.NewCommandTag("UPDATE 1"), nil
}
func (t *failingPGTx) Query(_ context.Context, _ string, _ ...any) (pgx.Rows, error) {
	if t.pool.queryErr != nil {
		return nil, t.pool.queryErr
	}
	return &fakePGRows{}, nil
}
func (t *failingPGTx) QueryRow(_ context.Context, _ string, _ ...any) pgx.Row {
	return &fakePGRow{err: t.pool.rowErr}
}
func (t *failingPGTx) Conn() *pgx.Conn { return nil }

type errIdemStore struct{ err error }

func (s errIdemStore) Begin(_ context.Context, _ IdempotencyScope, _ string, _ time.Duration) (IdempotencyAction, *StoredHTTPResponse, error) {
	return 0, nil, s.err
}
func (s errIdemStore) Complete(_ context.Context, _ IdempotencyScope, _ StoredHTTPResponse) error {
	return s.err
}
func (s errIdemStore) Abort(_ context.Context, _ IdempotencyScope) error { return s.err }

type errEventLogStore struct{ err error }

func (s errEventLogStore) AppendEvent(_ context.Context, _ StoredEvent) error { return s.err }
func (s errEventLogStore) GetEvent(_ context.Context, _ string, _ uint64) (StoredEvent, error) {
	return StoredEvent{}, s.err
}
func (s errEventLogStore) ListEventsAfter(_ context.Context, _, _ string, _ uint64) ([]StoredEvent, error) {
	return nil, s.err
}

// ============================================================================
// Coordinator Edge Cases (Memory, Redis, Postgres)
// ============================================================================

func TestCoordinatorEdgePathsAllDrivers(t *testing.T) {
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	ctx := context.Background()

	// 1. All 3 drivers: canceled context, invalid args, expired/missing release, invalid reclaim args.
	for _, fx := range buildCoordinatorFixtures(t, nil) {
		t.Run(fx.name, func(t *testing.T) {
			if _, err := fx.coord.AcquireLease(canceledCtx, spi.LeaseRequest{}); !errors.Is(err, context.Canceled) {
				t.Fatalf("expected context.Canceled on AcquireLease, got %v", err)
			}
			if _, err := fx.coord.AcquireLease(ctx, spi.LeaseRequest{}); !errors.Is(err, spi.ErrInvalidArgument) {
				t.Fatalf("expected ErrInvalidArgument on empty LeaseRequest, got %v", err)
			}
			if _, err := fx.coord.AcquireLease(ctx, spi.LeaseRequest{
				OwnerID: "o", SessionID: "s", RunID: "r", NodeID: "n",
				Limits: spi.LeaseLimits{DailyRuns: -1},
			}); !errors.Is(err, spi.ErrInvalidArgument) {
				t.Fatalf("expected ErrInvalidArgument on negative limit, got %v", err)
			}
			if err := fx.coord.RenewLease(canceledCtx, spi.LeaseToken{}); !errors.Is(err, context.Canceled) {
				t.Fatalf("expected context.Canceled on RenewLease, got %v", err)
			}
			if err := fx.coord.VerifyLease(canceledCtx, spi.LeaseToken{}); !errors.Is(err, context.Canceled) {
				t.Fatalf("expected context.Canceled on VerifyLease, got %v", err)
			}
			if err := fx.coord.ReleaseLease(canceledCtx, spi.LeaseToken{}); !errors.Is(err, context.Canceled) {
				t.Fatalf("expected context.Canceled on ReleaseLease, got %v", err)
			}

			// Release on missing lease is idempotent nil.
			missingTok := spi.LeaseToken{Key: spi.RunKey{OwnerID: "o-miss", SessionID: "s-miss"}, RunID: "r", NodeID: "n", FenceToken: 1}
			if err := fx.coord.ReleaseLease(ctx, missingTok); err != nil {
				t.Fatalf("release missing lease should be nil, got %v", err)
			}
			if err := fx.coord.RenewLease(ctx, missingTok); !errors.Is(err, spi.ErrLeaseLost) {
				t.Fatalf("renew missing lease should be ErrLeaseLost, got %v", err)
			}

			// Release on expired lease owned by caller succeeds idempotently.
			tok, err := fx.coord.AcquireLease(ctx, spi.LeaseRequest{
				OwnerID: "o-exp", SessionID: "s-exp", RunID: "r-exp", NodeID: "n1", TTL: time.Second,
			})
			if err != nil {
				t.Fatalf("acquire o-exp: %v", err)
			}
			fx.forceExpire("o-exp", "s-exp", tok.AcquiredAt.Add(-time.Second))
			if err := fx.coord.ReleaseLease(ctx, tok); err != nil {
				t.Fatalf("release own expired lease should succeed, got %v", err)
			}

			// Release on already interrupted_recoverable lease is idempotent nil.
			tok2, err := fx.coord.AcquireLease(ctx, spi.LeaseRequest{
				OwnerID: "o-int", SessionID: "s-int", RunID: "r-int", NodeID: "n1", TTL: time.Second,
			})
			if err != nil {
				t.Fatalf("acquire o-int: %v", err)
			}
			fx.forceExpire("o-int", "s-int", tok2.AcquiredAt.Add(-time.Second))
			if _, err := fx.reclaimer.ClaimExpiredLeases(ctx, fx.clock(), 10, PolicyMarkInterrupted, "n2", 0); err != nil {
				t.Fatalf("claim o-int: %v", err)
			}
			if err := fx.coord.ReleaseLease(ctx, tok2); err != nil {
				t.Fatalf("release interrupted lease should be nil, got %v", err)
			}

			// ClaimExpiredLeases validation branches.
			if _, err := fx.reclaimer.ClaimExpiredLeases(canceledCtx, time.Time{}, 0, PolicyMarkInterrupted, "n1", 0); !errors.Is(err, context.Canceled) {
				t.Fatalf("expected context.Canceled on ClaimExpiredLeases, got %v", err)
			}
			if _, err := fx.reclaimer.ClaimExpiredLeases(ctx, time.Time{}, 0, RecoveryPolicy("bad"), "n1", 0); !errors.Is(err, spi.ErrInvalidArgument) {
				t.Fatalf("expected ErrInvalidArgument on bad policy, got %v", err)
			}
			if _, err := fx.reclaimer.ClaimExpiredLeases(ctx, time.Time{}, 0, PolicyAutoResume, "", 0); !errors.Is(err, spi.ErrInvalidArgument) {
				t.Fatalf("expected ErrInvalidArgument on empty claimNodeID, got %v", err)
			}
			// Zero time/limit/resumeTTL default cleanly.
			if _, err := fx.reclaimer.ClaimExpiredLeases(ctx, time.Time{}, 0, PolicyMarkInterrupted, "n1", 0); err != nil {
				t.Fatalf("ClaimExpiredLeases defaults failed: %v", err)
			}
		})
	}

	// 2. MemoryCoordinator specific helpers (ActiveLeaseCount by owner, ForceExpire/ForceFence miss, limit slice).
	mem := NewMemoryCoordinator()
	if mem.ForceExpireForTest(spi.RunKey{OwnerID: "x", SessionID: "y"}, time.Now()) {
		t.Fatalf("expected false on missing ForceExpireForTest")
	}
	if mem.ForceFenceForTest(spi.RunKey{OwnerID: "x", SessionID: "y"}, 9, "n") {
		t.Fatalf("expected false on missing ForceFenceForTest")
	}
	t1, _ := mem.AcquireLease(ctx, spi.LeaseRequest{OwnerID: "alice", SessionID: "s1", RunID: "r1", NodeID: "n1"})
	t2, _ := mem.AcquireLease(ctx, spi.LeaseRequest{OwnerID: "bob", SessionID: "s2", RunID: "r2", NodeID: "n1"})
	if mem.ActiveLeaseCount("alice") != 1 || mem.ActiveLeaseCount("bob") != 1 || mem.ActiveLeaseCount("") != 2 {
		t.Fatalf("unexpected ActiveLeaseCount")
	}
	mem.ForceExpireForTest(t1.Key, t1.AcquiredAt.Add(-2*time.Second))
	mem.ForceExpireForTest(t2.Key, t2.AcquiredAt.Add(-time.Second))
	if mem.ActiveLeaseCount("alice") != 0 {
		t.Fatalf("expected 0 active for expired alice lease")
	}
	// Limit=1 tests candidate truncation & sorting.
	claimed, err := mem.ClaimExpiredLeases(ctx, time.Now().UTC(), 1, PolicyMarkInterrupted, "n2", 0)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("expected 1 claimed with limit=1, got %d err=%v", len(claimed), err)
	}

	// 3. RedisCoordinator fault injection & type conversion helpers.
	req := spi.LeaseRequest{OwnerID: "o", SessionID: "s", RunID: "r", NodeID: "n"}
	tok := spi.LeaseToken{Key: spi.RunKey{OwnerID: "o", SessionID: "s"}, RunID: "r", NodeID: "n", FenceToken: 1}
	redisErrCases := []struct {
		name string
		s    errRedisScripter
	}{
		{"script_error", errRedisScripter{err: errors.New("boom")}},
		{"bad_reply_type", errRedisScripter{reply: "not-a-slice"}},
		{"malformed_ok", errRedisScripter{reply: []any{"OK", int64(1)}}},
		{"bad_fence", errRedisScripter{reply: []any{"OK", "not-uint", int64(1), int64(2)}}},
		{"bad_acq", errRedisScripter{reply: []any{"OK", int64(1), "not-int", int64(2)}}},
		{"bad_exp", errRedisScripter{reply: []any{"OK", int64(1), int64(1), "not-int"}}},
		{"unknown_status", errRedisScripter{reply: []any{"WEIRD", "x"}}},
	}
	for _, tc := range redisErrCases {
		rc, _ := NewRedisCoordinator(tc.s)
		if _, err := rc.AcquireLease(ctx, req); err == nil {
			t.Fatalf("redis case %s expected AcquireLease error", tc.name)
		}
	}
	rcErr, _ := NewRedisCoordinator(errRedisScripter{err: errors.New("redis down")})
	if err := rcErr.RenewLease(ctx, tok); err == nil {
		t.Fatalf("expected RenewLease error")
	}
	if err := rcErr.VerifyLease(ctx, tok); err == nil {
		t.Fatalf("expected VerifyLease error")
	}
	if err := rcErr.ReleaseLease(ctx, tok); err == nil {
		t.Fatalf("expected ReleaseLease error")
	}
	if _, err := rcErr.ClaimExpiredLeases(ctx, time.Now(), 5, PolicyMarkInterrupted, "n1", 0); err == nil {
		t.Fatalf("expected ClaimExpiredLeases error")
	}
	rcNonSlice, _ := NewRedisCoordinator(errRedisScripter{reply: "not-rows"})
	if rows, err := rcNonSlice.ClaimExpiredLeases(ctx, time.Now(), 5, PolicyMarkInterrupted, "n1", 0); err != nil || rows != nil {
		t.Fatalf("expected nil rows for non-slice reclaim reply, got %v %v", rows, err)
	}
	// Type conversion helper coverage.
	for _, v := range []any{int64(7), int(7), uint64(7), "7", float64(7)} {
		if n, err := asInt64(v); err != nil || n != 7 {
			t.Fatalf("asInt64(%T) failed: %d %v", v, n, err)
		}
		if u, err := asUint64(v); err != nil || u != 7 {
			t.Fatalf("asUint64(%T) failed: %d %v", v, u, err)
		}
	}
	if _, err := asUint64(int64(-1)); err == nil {
		t.Fatalf("expected error for negative int64")
	}
	if _, err := asUint64(int(-1)); err == nil {
		t.Fatalf("expected error for negative int")
	}

	// 4. PostgresCoordinator fault injection paths.
	pgErrPools := []*failingPGPool{
		{beginErr: errors.New("begin failed")},
		{execErr: errors.New("exec failed")},
		{rowErr: errors.New("row failed")},
		{rowErr: pgx.ErrNoRows, commitErr: errors.New("commit failed")},
		{queryErr: errors.New("query failed")},
	}
	for i, fp := range pgErrPools {
		pc, _ := NewPostgresCoordinator(fp)
		_, _ = pc.AcquireLease(ctx, req)
		_ = pc.RenewLease(ctx, tok)
		_ = pc.VerifyLease(ctx, tok)
		_ = pc.ReleaseLease(ctx, tok)
		_, _ = pc.ClaimExpiredLeases(ctx, time.Now(), 5, PolicyMarkInterrupted, "n1", 0)
		if pc.ActiveTransactions() != 0 {
			t.Fatalf("pg fault pool %d leaked active tx: %d", i, pc.ActiveTransactions())
		}
	}
}

// ============================================================================
// Bridge, Transports, LeaseKeeper, Reaper, Checkpoint, Idempotency & Dedup Edge Cases
// ============================================================================

func TestBridgeTransportsAndMiddlewareEdgePaths(t *testing.T) {
	ctx := context.Background()
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()

	// 1. Bridge buffering overlap during SubscribeWithSnapshot + NodeID + SetDefaultControlHandler + error branches.
	bus := NewMemoryClusterBus()
	if _, err := bus.NewTransport(""); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for empty node_id")
	}
	trA, _ := bus.NewTransport("pod-a")
	trB, _ := bus.NewTransport("pod-b")
	evStore := NewMemEventLogStore()

	brA, _ := NewClusterStreamBridge(ClusterStreamBridgeConfig{NodeID: "pod-a", Transport: trA, EventStore: evStore})
	if brA.NodeID() != "pod-a" {
		t.Fatalf("unexpected NodeID: %s", brA.NodeID())
	}
	if err := brA.Start(ctx); err != nil {
		t.Fatalf("brA.Start: %v", err)
	}
	// Double start is idempotent.
	if err := brA.Start(ctx); err != nil {
		t.Fatalf("brA second Start: %v", err)
	}

	// Pre-populate seq 1 in event store, then trigger live seq 1 (duplicate) and seq 2 (fresh)
	// WHILE Pod B's SnapshotProvider is executing (exercises buffering & flushBufferAfter!).
	f1, _ := events.EncodeFrame(1, events.EventContentDelta, "r1", "", events.ContentDeltaPayload{Delta: "one"})
	f2, _ := events.EncodeFrame(2, events.EventContentDelta, "r1", "", events.ContentDeltaPayload{Delta: "two"})
	_ = evStore.AppendEvent(ctx, StoredEvent{OwnerID: "o1", SessionID: "s-buf", RunID: "r1", Seq: 1, Type: f1.Type, RawJSON: f1.RawJSON})

	brB, _ := NewClusterStreamBridge(ClusterStreamBridgeConfig{
		NodeID:     "pod-b",
		Transport:  trB,
		EventStore: evStore,
		SnapshotProvider: SnapshotProviderFunc(func(sctx context.Context, _, sessionID string, reason events.SnapshotReason) (events.SnapshotPayload, error) {
			// Inject live frames while SubscribeWithSnapshot is in buffering mode!
			_ = brA.PublishFrame(sctx, "o1", sessionID, f1) // duplicate seq=1 -> skipped
			_ = brA.PublishFrame(sctx, "o1", sessionID, f2) // fresh seq=2 -> delivered after flush
			return events.SnapshotPayload{Reason: reason, SessionID: sessionID, RunID: "r1", LastSeq: 0}, nil
		}),
	})
	_ = brB.Start(ctx)

	col := newTestFrameCollector()
	unsub, err := brB.SubscribeWithSnapshot(ctx, "o1", "s-buf", 0, col)
	if err != nil {
		t.Fatalf("SubscribeWithSnapshot overlap: %v", err)
	}
	frames := col.Frames()
	// Expected: snapshot(seq=0), seq=1 (from store, duplicate buffered seq=1 dropped), seq=2 (flushed from buffer)!
	if len(frames) != 3 || frames[0].Type != events.EventSnapshot || frames[1].Seq != 1 || frames[2].Seq != 2 {
		t.Fatalf("unexpected buffered snapshot handoff frames: len=%d", len(frames))
	}
	// Delivering a duplicate older seq after flush is dropped; delivering nil frame is ignored.
	_ = brA.PublishFrame(ctx, "o1", "s-buf", f1)
	if col.Count() != 3 {
		t.Fatalf("expected duplicate seq=1 dropped after flush, got count=%d", col.Count())
	}
	unsub()

	// Default control handler + target mismatch ignored.
	var defaultCtrlGot atomic.Int32
	brA.SetDefaultControlHandler(func(sig ControlSignal) {
		defaultCtrlGot.Add(1)
	})
	_ = brB.SendSteer(ctx, ControlSignal{TargetNodeID: "pod-other", SessionID: "s-other"}) // ignored by pod-a
	_ = brB.SendSteer(ctx, ControlSignal{TargetNodeID: "pod-a", SessionID: "s-unregistered", Content: "hi"})
	if defaultCtrlGot.Load() != 1 {
		t.Fatalf("expected default control handler invoked once, got %d", defaultCtrlGot.Load())
	}

	// Bridge validation & error branches.
	if err := brA.PublishFrame(canceledCtx, "o", "s", f1); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled")
	}
	if err := brA.PublishFrame(ctx, "o", "s", nil); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("expected invalid arg for nil frame")
	}
	if err := brA.PublishFrame(ctx, "o", "", f1); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("expected invalid arg for empty session")
	}
	if _, err := brA.SubscribeSession("o", "", col); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("expected invalid arg for empty session")
	}
	if _, err := brA.SubscribeWithSnapshot(canceledCtx, "o", "s", 0, col); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled")
	}
	if _, err := brA.SubscribeWithSnapshot(ctx, "o", "", 0, col); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("expected invalid arg")
	}
	if err := brA.SendSteer(canceledCtx, ControlSignal{SessionID: "s"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled")
	}
	if err := brA.SendSteer(ctx, ControlSignal{}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("expected invalid arg")
	}
	if err := brA.SendCancel(canceledCtx, ControlSignal{SessionID: "s"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled")
	}
	if err := brA.SendCancel(ctx, ControlSignal{}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("expected invalid arg")
	}

	// Failing persisters & snapshot provider & event store.
	boom := errors.New("persister boom")
	trC, _ := bus.NewTransport("pod-c")
	brFail, _ := NewClusterStreamBridge(ClusterStreamBridgeConfig{
		NodeID:     "pod-c",
		Transport:  trC,
		EventStore: errEventLogStore{err: boom},
		SnapshotProvider: SnapshotProviderFunc(func(_ context.Context, _, _ string, _ events.SnapshotReason) (events.SnapshotPayload, error) {
			return events.SnapshotPayload{}, boom
		}),
		SteerPersister:  SteerPersisterFunc(func(_ context.Context, _ ControlSignal) error { return boom }),
		CancelPersister: CancelIntentPersisterFunc(func(_ context.Context, _ ControlSignal) error { return boom }),
	})
	_ = brFail.Start(ctx)
	if err := brFail.PublishFrame(ctx, "o", "s", f1); err == nil {
		t.Fatalf("expected PublishFrame EventStore error")
	}
	if _, err := brFail.SubscribeWithSnapshot(ctx, "o", "s", 0, col); err == nil {
		t.Fatalf("expected SnapshotProvider error")
	}
	if _, err := brFail.SubscribeWithSnapshot(ctx, "o", "s", 1, col); err == nil {
		t.Fatalf("expected ListEventsAfter error")
	}
	if err := brFail.SendSteer(ctx, ControlSignal{SessionID: "s"}); err == nil {
		t.Fatalf("expected SteerPersister error")
	}
	if err := brFail.SendCancel(ctx, ControlSignal{SessionID: "s"}); err == nil {
		t.Fatalf("expected CancelPersister error")
	}
	_ = brFail.Close()

	// Closed bridge & disconnected transport errors.
	trB.Disconnect()
	if err := brB.PublishFrame(ctx, "o", "s", f1); !errors.Is(err, ErrTransportDisconnected) {
		t.Fatalf("expected ErrTransportDisconnected on PublishFrame, got %v", err)
	}
	if err := brB.SendSteer(ctx, ControlSignal{SessionID: "s"}); !errors.Is(err, ErrTransportDisconnected) {
		t.Fatalf("expected ErrTransportDisconnected on SendSteer, got %v", err)
	}
	_ = brA.Close()
	_ = brA.Close() // idempotent
	_ = brB.Close()
	if err := brA.Start(ctx); !errors.Is(err, ErrBridgeClosed) {
		t.Fatalf("expected ErrBridgeClosed on Start after Close")
	}
	if err := brA.PublishFrame(ctx, "o", "s", f1); !errors.Is(err, ErrBridgeClosed) {
		t.Fatalf("expected ErrBridgeClosed")
	}
	if _, err := brA.SubscribeSession("o", "s", col); !errors.Is(err, ErrBridgeClosed) {
		t.Fatalf("expected ErrBridgeClosed")
	}
	if _, err := brA.SubscribeWithSnapshot(ctx, "o", "s", 0, col); !errors.Is(err, ErrBridgeClosed) {
		t.Fatalf("expected ErrBridgeClosed")
	}
	if err := brA.SendSteer(ctx, ControlSignal{SessionID: "s"}); !errors.Is(err, ErrBridgeClosed) {
		t.Fatalf("expected ErrBridgeClosed")
	}
	if err := brA.SendCancel(ctx, ControlSignal{SessionID: "s"}); !errors.Is(err, ErrBridgeClosed) {
		t.Fatalf("expected ErrBridgeClosed")
	}
	// Direct MemoryTransport closed/canceled checks.
	if err := trA.Start(canceledCtx, StreamTransportHandlers{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled")
	}
	if err := trA.Start(ctx, StreamTransportHandlers{}); !errors.Is(err, ErrBridgeClosed) {
		t.Fatalf("expected ErrBridgeClosed")
	}
	if err := trA.PublishFrame(ctx, BridgeEnvelope{}); !errors.Is(err, ErrBridgeClosed) {
		t.Fatalf("expected ErrBridgeClosed")
	}
	if err := trA.PublishControl(ctx, ControlSignal{}); !errors.Is(err, ErrBridgeClosed) {
		t.Fatalf("expected ErrBridgeClosed")
	}
	_ = trA.Close()

	// 2. RedisStreamTransport adapter + edge cases.
	if AdaptRedisStreamClient(nil) != nil {
		t.Fatalf("expected nil for AdaptRedisStreamClient(nil)")
	}
	realClient := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1"})
	defer realClient.Close()
	adapted := AdaptRedisStreamClient(realClient)
	_ = adapted.XAdd(canceledCtx, &redis.XAddArgs{Stream: "s", Values: map[string]any{"a": "b"}})
	_ = adapted.XRead(canceledCtx, &redis.XReadArgs{Streams: []string{"s", "0-0"}})
	_ = adapted.Publish(canceledCtx, "ch", "msg")
	ps := adapted.SubscribePubSub(canceledCtx, "ch")
	_ = ps.Close()

	rdHub := newFakeRedisStreamHub()
	rdTr, _ := NewRedisStreamTransport(RedisStreamTransportConfig{Client: rdHub.newClient()})
	_ = rdTr.Start(ctx, StreamTransportHandlers{})
	_ = rdTr.Start(ctx, StreamTransportHandlers{}) // idempotent
	_ = rdTr.Close()
	_ = rdTr.Close() // idempotent
	if err := rdTr.Start(ctx, StreamTransportHandlers{}); !errors.Is(err, ErrBridgeClosed) {
		t.Fatalf("expected ErrBridgeClosed on RedisStreamTransport")
	}
	if err := rdTr.PublishFrame(ctx, BridgeEnvelope{}); !errors.Is(err, ErrBridgeClosed) {
		t.Fatalf("expected ErrBridgeClosed")
	}
	if err := rdTr.PublishControl(ctx, ControlSignal{}); !errors.Is(err, ErrBridgeClosed) {
		t.Fatalf("expected ErrBridgeClosed")
	}
	if _, ok := decodeRedisStreamValues(nil); ok {
		t.Fatalf("expected false for empty redis stream values")
	}
	if _, ok := decodeRedisStreamValues(map[string]any{"raw": "{}", "seq": "bad"}); ok {
		t.Fatalf("expected false for bad seq")
	}
	if valueAsString([]byte("hi")) != "hi" || valueAsString(nil) != "" || valueAsString(42) != "42" {
		t.Fatalf("unexpected valueAsString results")
	}
	if sleepCtx(canceledCtx, time.Second) {
		t.Fatalf("expected sleepCtx false on canceled ctx")
	}

	// 3. PostgresNotifyTransport edge cases.
	pgBus := newFakePGNotifyBus()
	pgDialer := pgBus.newDialer()
	pgTrNoStore, _ := NewPostgresNotifyTransport(PostgresNotifyTransportConfig{Dialer: pgDialer})
	if err := pgTrNoStore.PublishFrame(ctx, BridgeEnvelope{
		OriginNodeID: "p", SessionID: "s", Seq: 1, Type: events.EventNotice,
		RawJSON: []byte(strings.Repeat("x", PostgresMaxNotifyBytes+100)),
	}); err == nil {
		t.Fatalf("expected error for oversized PG notify without EventStore")
	}
	_ = pgTrNoStore.Start(ctx, StreamTransportHandlers{})
	_ = pgTrNoStore.Start(ctx, StreamTransportHandlers{}) // idempotent
	_ = pgTrNoStore.Close()
	_ = pgTrNoStore.Close()
	if err := pgTrNoStore.Start(ctx, StreamTransportHandlers{}); !errors.Is(err, ErrBridgeClosed) {
		t.Fatalf("expected ErrBridgeClosed")
	}
	if err := pgTrNoStore.PublishFrame(ctx, BridgeEnvelope{}); !errors.Is(err, ErrBridgeClosed) {
		t.Fatalf("expected ErrBridgeClosed")
	}
	if err := pgTrNoStore.PublishControl(ctx, ControlSignal{}); !errors.Is(err, ErrBridgeClosed) {
		t.Fatalf("expected ErrBridgeClosed")
	}
	// DialerFunc non-nil invocation + decodePGFrameNotify malformed branches.
	fnDialer := PGNotifyDialerFunc(pgDialer.Connect)
	c, err := fnDialer.Connect(ctx)
	if err != nil {
		t.Fatalf("PGNotifyDialerFunc: %v", err)
	}
	_ = c.Close(ctx)
	badNotifies := []string{
		"v2|a|b|c|d|1|notice|t|0|inline\n{}",
		"v1|%ZZ|b|c|d|1|notice|t|0|inline\n{}",
		"v1|a|%ZZ|c|d|1|notice|t|0|inline\n{}",
		"v1|a|b|%ZZ|d|1|notice|t|0|inline\n{}",
		"v1|a|b|c|%ZZ|1|notice|t|0|inline\n{}",
		"v1|a|b|c|d|badseq|notice|t|0|inline\n{}",
		"v1|a|b|c|d|1|%ZZ|t|0|inline\n{}",
		"v1|a|b|c|d|1|notice|%ZZ|0|inline\n{}",
		"v1|a|b|c|d|1|notice|t|badts|inline\n{}",
		"v1|a|b|c|d|1|notice|t|0|inline\n",
		"v1|a|b|c|d|1|notice|t|0|badmode\n{}",
	}
	for i, bn := range badNotifies {
		if _, _, ok := decodePGFrameNotify(bn); ok {
			t.Fatalf("expected bad notify %d rejected", i)
		}
	}

	// 4. LeaseKeeper edge cases (Token, nil parent, zero TTL, VerifyStage empty stage & canceled ctx, Stop nil ctx).
	coord := NewMemoryCoordinator()
	tok, _ := coord.AcquireLease(ctx, spi.LeaseRequest{OwnerID: "ok", SessionID: "sk", RunID: "rk", NodeID: "nk", TTL: 50 * time.Millisecond})
	if _, _, err := StartLeaseKeeper(ctx, LeaseKeeperConfig{Coordinator: coord}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for invalid token")
	}
	keeper, _, err := StartLeaseKeeper(nil, LeaseKeeperConfig{
		Coordinator: coord, Token: tok, JitterFraction: 0.9, // triggers default clamp
	})
	if err != nil {
		t.Fatalf("StartLeaseKeeper nil parent: %v", err)
	}
	if keeper.Token().RunID != "rk" {
		t.Fatalf("unexpected keeper Token()")
	}
	if err := keeper.VerifyStage(canceledCtx, ""); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from VerifyStage, got %v", err)
	}
	if err := keeper.VerifyStage(nil, ""); err != nil {
		t.Fatalf("VerifyStage(nil, empty) failed: %v", err)
	}
	if err := keeper.Stop(nil); err != nil {
		t.Fatalf("Stop(nil) failed: %v", err)
	}

	// 5. LeaseReaper edge cases: auto_resume with nil ResumeHandler / failing ResumeHandler + mark_interrupted with OnInterrupted & Bridge.
	store := spi.NewMemStore()
	_, _ = store.CreateSession(ctx, spi.SessionRecord{ID: "s-rp", OwnerID: "o-rp", Title: "rp"})
	rtok, _ := coord.AcquireLease(ctx, spi.LeaseRequest{OwnerID: "o-rp", SessionID: "s-rp", RunID: "r-rp", NodeID: "p1", TTL: time.Second})
	coord.ForceExpireForTest(rtok.Key, rtok.AcquiredAt.Add(-time.Second))

	if _, err := NewLeaseReaper(LeaseReaperConfig{NodeID: "p2", Coordinator: coord, Policy: "bad"}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for bad reaper policy")
	}
	// Nil ResumeHandler -> releases freshly claimed lease cleanly!
	rpNil, _ := NewLeaseReaper(LeaseReaperConfig{NodeID: "p2", Coordinator: coord, Store: store, Policy: PolicyAutoResume})
	if _, err := rpNil.ReapOnce(canceledCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled")
	}
	outs, err := rpNil.ReapOnce(ctx)
	if err != nil || len(outs) != 1 || outs[0].ResumeErr == nil || coord.ActiveLeaseCount("o-rp") != 0 {
		t.Fatalf("expected nil ResumeHandler to fail and release lease: outs=%+v active=%d", outs, coord.ActiveLeaseCount("o-rp"))
	}

	// Failing ResumeHandler -> releases freshly claimed lease cleanly!
	rtok2, _ := coord.AcquireLease(ctx, spi.LeaseRequest{OwnerID: "o-rp", SessionID: "s-rp", RunID: "r-rp2", NodeID: "p1", TTL: time.Second})
	coord.ForceExpireForTest(rtok2.Key, rtok2.AcquiredAt.Add(-time.Second))
	rpFail, _ := NewLeaseReaper(LeaseReaperConfig{
		NodeID: "p2", Coordinator: coord, Store: store, Policy: PolicyAutoResume,
		ResumeHandler: func(_ context.Context, _ ResumeRequest) error { return errors.New("resume boom") },
	})
	outs2, err := rpFail.ReapOnce(ctx)
	if err != nil || len(outs2) != 1 || outs2[0].ResumeErr == nil || coord.ActiveLeaseCount("o-rp") != 0 {
		t.Fatalf("expected failing ResumeHandler to release lease")
	}

	// OnInterrupted hook invoked!
	rtok3, _ := coord.AcquireLease(ctx, spi.LeaseRequest{OwnerID: "o-rp", SessionID: "s-rp", RunID: "r-rp3", NodeID: "p1", TTL: time.Second})
	coord.ForceExpireForTest(rtok3.Key, rtok3.AcquiredAt.Add(-time.Second))
	var hooked atomic.Bool
	rpHook, _ := NewLeaseReaper(LeaseReaperConfig{
		NodeID: "p2", Coordinator: coord, Store: store, Policy: PolicyMarkInterrupted,
		OnInterrupted: func(_ context.Context, _ ReclaimedLease, _ *spi.RunCheckpoint) { hooked.Store(true) },
	})
	_, _ = rpHook.ReapOnce(ctx)
	if !hooked.Load() {
		t.Fatalf("expected OnInterrupted hook invoked")
	}

	// 6. CheckpointManager edge cases.
	cpMgr, _ := NewCheckpointManager(store, nil)
	if _, err := cpMgr.RecordMutatingToolCompleted(ctx, CheckpointUpdate{RunID: "r", SessionID: "s", OwnerID: "o"}, ""); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for empty toolCallID")
	}
	if _, err := cpMgr.RecordToolBatchCompleted(canceledCtx, CheckpointUpdate{RunID: "r", SessionID: "s", OwnerID: "o"}, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled")
	}
	if _, err := cpMgr.RecordToolBatchCompleted(ctx, CheckpointUpdate{}, nil); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument")
	}
	cpDup, err := cpMgr.RecordToolBatchCompleted(ctx, CheckpointUpdate{
		RunID: "r-dup", SessionID: "s-rp", OwnerID: "o-rp", Snapshot: &events.SnapshotPayload{Reason: events.SnapshotReasonInitial},
	}, []string{"T1", "", "T1", "T2"})
	if err != nil || len(cpDup.CompletedToolCallIDs) != 2 {
		t.Fatalf("expected deduplicated [T1 T2], got %+v err=%v", cpDup.CompletedToolCallIDs, err)
	}
	if _, err := cpMgr.MarkStatus(canceledCtx, "o", "r", "done"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled")
	}
	if _, err := cpMgr.MarkStatus(ctx, "o-missing", "r-missing", "done"); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("expected ErrNotFound")
	}
	if ShouldSkipCompletedTool(cpDup, "") {
		t.Fatalf("empty toolCallID should return false")
	}
	if pend := FilterPendingTools(cpDup, []string{"", "T1", "T3"}); len(pend) != 1 || pend[0] != "T3" {
		t.Fatalf("unexpected FilterPendingTools: %v", pend)
	}

	// 7. IdempotencyStore & Middleware edge cases (canceled ctx, Authorizer forbidden, store error, panic abort, nil resp).
	ms := NewMemIdempotencyStore(nil)
	sc := IdempotencyScope{OwnerID: "o", Method: "POST", RoutePattern: "/p", Key: "k"}
	if _, _, err := ms.Begin(canceledCtx, sc, "fp", 0); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled")
	}
	if err := ms.Complete(canceledCtx, sc, StoredHTTPResponse{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled")
	}
	if err := ms.Complete(ctx, sc, StoredHTTPResponse{}); err != nil {
		t.Fatalf("complete missing key should be nil")
	}
	if err := ms.Abort(canceledCtx, sc); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled")
	}
	mwForbidden := NewIdempotencyMiddleware(IdempotencyMiddlewareConfig{
		ResourceAuthorizer: func(_ *http.Request, _ string) error { return errors.New("denied") },
	})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	rrForb := httptest.NewRecorder()
	mwForbidden.ServeHTTP(rrForb, httptest.NewRequest(http.MethodPost, "/p", nil))
	if rrForb.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rrForb.Code)
	}
	mwStoreErr := NewIdempotencyMiddleware(IdempotencyMiddlewareConfig{
		Store: errIdemStore{err: errors.New("store down")},
	})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	reqSE := httptest.NewRequest(http.MethodPost, "/p", strings.NewReader("plain-text"))
	reqSE.Pattern = "POST /p"
	reqSE.Header.Set(IdempotencyKeyHeader, "k-se")
	rrSE := httptest.NewRecorder()
	mwStoreErr.ServeHTTP(rrSE, reqSE)
	if rrSE.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on store error, got %d", rrSE.Code)
	}
	// Panic inside downstream handler aborts lock cleanly!
	panicStore := NewMemIdempotencyStore(nil)
	mwPanic := NewIdempotencyMiddleware(IdempotencyMiddlewareConfig{Store: panicStore})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		panic("handler crash")
	}))
	func() {
		defer func() { _ = recover() }()
		reqP := httptest.NewRequest(http.MethodPost, "/panic", nil)
		reqP.Header.Set(IdempotencyKeyHeader, "k-panic")
		mwPanic.ServeHTTP(httptest.NewRecorder(), reqP)
	}()
	// After panic abort, the same key can begin fresh execution (not stuck in_progress)!
	act, _, _ := panicStore.Begin(ctx, IdempotencyScope{Method: "POST", RoutePattern: "/panic", Key: "k-panic"}, CanonicalizeAndHashBody("", nil), time.Minute)
	if act != IdempotencyActionExecute {
		t.Fatalf("expected Execute after panic abort, got %v", act)
	}

	// 8. ExternalEventDeduplicator cross-Pod polling wait + edge cases + PGExternalEventStore faults.
	sharedMemDedup := NewMemExternalEventStore(nil)
	podADedup := NewExternalEventDeduplicator(ExternalEventDeduplicatorConfig{Store: sharedMemDedup, PollInterval: 2 * time.Millisecond})
	podBDedup := NewExternalEventDeduplicator(ExternalEventDeduplicatorConfig{Store: sharedMemDedup, PollInterval: 2 * time.Millisecond})
	_ = NewExternalEventDeduplicator(ExternalEventDeduplicatorConfig{}) // default store & pollInterval

	// Cross-Pod wait: Pod A holds pending, Pod B (different ExternalEventDeduplicator instance -> no local flight!) polls until Pod A completes!
	crossKey := ExternalEventKey{Channel: "slack", ExternalEventID: "cross-pod-1"}
	entered := make(chan struct{})
	release := make(chan struct{})
	var pwg sync.WaitGroup
	pwg.Add(1)
	go func() {
		defer pwg.Done()
		_, _, _ = podADedup.Execute(ctx, crossKey, func(_ context.Context) (ExternalEventResult, error) {
			close(entered)
			<-release
			return ExternalEventResult{RunID: "run-xp", AnswerEntryID: "ans-xp"}, nil
		})
	}()
	<-entered
	// Context timeout while Pod B polls pending entry.
	shortCtx, shortCancel := context.WithTimeout(ctx, 8*time.Millisecond)
	defer shortCancel()
	if _, _, err := podBDedup.Execute(shortCtx, crossKey, func(_ context.Context) (ExternalEventResult, error) {
		return ExternalEventResult{}, nil
	}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded on cross-Pod poll timeout, got %v", err)
	}
	// Now release Pod A while Pod B polls -> Pod B receives ans-xp!
	go func() {
		time.Sleep(5 * time.Millisecond)
		close(release)
	}()
	xpRes, xpDedup, xpErr := podBDedup.Execute(ctx, crossKey, func(_ context.Context) (ExternalEventResult, error) {
		t.Errorf("Pod B must not execute fn")
		return ExternalEventResult{}, nil
	})
	pwg.Wait()
	if xpErr != nil || !xpDedup || xpRes.AnswerEntryID != "ans-xp" {
		t.Fatalf("cross-Pod poll failed: res=%+v dedup=%v err=%v", xpRes, xpDedup, xpErr)
	}

	// Cross-Pod wait when Pod A fails -> Pod B observes failure error!
	failXPKey := ExternalEventKey{Channel: "slack", ExternalEventID: "cross-pod-fail"}
	entered2 := make(chan struct{})
	pwg.Add(1)
	go func() {
		defer pwg.Done()
		_, _, _ = podADedup.Execute(ctx, failXPKey, func(_ context.Context) (ExternalEventResult, error) {
			close(entered2)
			time.Sleep(8 * time.Millisecond)
			return ExternalEventResult{}, errors.New("boom-xp")
		})
	}()
	<-entered2
	if _, _, err := podBDedup.Execute(ctx, failXPKey, func(_ context.Context) (ExternalEventResult, error) {
		return ExternalEventResult{}, nil
	}); err == nil {
		t.Fatalf("expected error propagated to cross-Pod waiter")
	}
	pwg.Wait()

	// Validation & canceled ctx on dedup & stores.
	if _, _, err := podADedup.Execute(canceledCtx, crossKey, func(_ context.Context) (ExternalEventResult, error) { return ExternalEventResult{}, nil }); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled")
	}
	if _, _, err := podADedup.Execute(nil, ExternalEventKey{}, nil); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("expected invalid arg")
	}
	if _, _, err := podADedup.Execute(ctx, ExternalEventKey{Channel: "c", ExternalEventID: "e"}, nil); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("expected invalid arg for nil fn")
	}
	if _, err := sharedMemDedup.Get(canceledCtx, crossKey); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled")
	}
	if _, err := sharedMemDedup.Get(ctx, ExternalEventKey{Channel: "c", ExternalEventID: "nope"}); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("expected ErrNotFound")
	}
	if _, _, err := sharedMemDedup.TryClaim(canceledCtx, crossKey); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled")
	}
	if _, _, err := sharedMemDedup.TryClaim(ctx, ExternalEventKey{}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("expected invalid arg")
	}
	if err := sharedMemDedup.Complete(canceledCtx, crossKey, ExternalEventResult{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled")
	}
	if err := sharedMemDedup.Fail(canceledCtx, crossKey, "e"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled")
	}

	// PGExternalEventStore edge & fault paths.
	pgPool := newFakePGPool()
	pgDedup, _ := NewPGExternalEventStore(pgPool, nil)
	if _, _, err := pgDedup.TryClaim(canceledCtx, crossKey); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled")
	}
	if _, _, err := pgDedup.TryClaim(ctx, ExternalEventKey{}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("expected invalid arg")
	}
	if err := pgDedup.Complete(canceledCtx, crossKey, ExternalEventResult{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled")
	}
	if err := pgDedup.Fail(canceledCtx, crossKey, "e"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled")
	}
	if _, err := pgDedup.Get(canceledCtx, crossKey); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled")
	}
	if _, err := pgDedup.Get(ctx, ExternalEventKey{Channel: "c", ExternalEventID: "missing"}); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("expected ErrNotFound")
	}
	pgErrDedup, _ := NewPGExternalEventStore(&failingPGPool{beginErr: errors.New("pg down")}, nil)
	_, _, _ = pgErrDedup.TryClaim(ctx, crossKey)
	_ = pgErrDedup.Complete(ctx, crossKey, ExternalEventResult{})
	_ = pgErrDedup.Fail(ctx, crossKey, "e")
	_, _ = pgErrDedup.Get(ctx, crossKey)

	// MemEventLogStore canceled ctx & overwrite existing seq & owner filter.
	if err := evStore.AppendEvent(canceledCtx, StoredEvent{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled")
	}
	if err := evStore.AppendEvent(ctx, StoredEvent{}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("expected invalid arg")
	}
	if _, err := evStore.GetEvent(canceledCtx, "s", 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled")
	}
	if _, err := evStore.ListEventsAfter(canceledCtx, "o", "s", 0); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled")
	}
	// Foreign owner filtered out in ListEventsAfter.
	if list, err := evStore.ListEventsAfter(ctx, "other-owner", "s-buf", 0); err != nil || len(list) != 0 {
		t.Fatalf("expected 0 events for foreign owner, got %d err=%v", len(list), err)
	}
}

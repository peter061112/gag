package ha

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/peter061112/gag/pkg/spi"
)

// PostgresSchemaDDL defines the relational HA tables used by PostgresCoordinator,
// PostgresNotifyTransport, and PGExternalEventStore.
const PostgresSchemaDDL = `
CREATE SEQUENCE IF NOT EXISTS gag_run_lease_fence_seq START 1;

CREATE TABLE IF NOT EXISTS gag_run_leases (
    owner_id         TEXT        NOT NULL,
    session_id       TEXT        NOT NULL,
    run_id           TEXT        NOT NULL,
    node_id          TEXT        NOT NULL,
    fence_token      BIGINT      NOT NULL,
    ttl_ms           BIGINT      NOT NULL,
    status           TEXT        NOT NULL,
    acquired_at      TIMESTAMPTZ NOT NULL,
    lease_expires_at TIMESTAMPTZ NOT NULL,
    updated_at       TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (owner_id, session_id)
);

CREATE INDEX IF NOT EXISTS idx_gag_run_leases_status_expires
    ON gag_run_leases (status, lease_expires_at);

CREATE INDEX IF NOT EXISTS idx_gag_run_leases_owner_status_expires
    ON gag_run_leases (owner_id, status, lease_expires_at);

CREATE TABLE IF NOT EXISTS gag_run_admission_history (
    id          BIGSERIAL   PRIMARY KEY,
    owner_id    TEXT        NOT NULL,
    session_id  TEXT        NOT NULL,
    run_id      TEXT        NOT NULL,
    admitted_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_gag_run_admission_history_owner_time
    ON gag_run_admission_history (owner_id, admitted_at DESC);

CREATE TABLE IF NOT EXISTS gag_external_event_dedup (
    channel           TEXT        NOT NULL,
    external_event_id TEXT        NOT NULL,
    session_id        TEXT        NOT NULL DEFAULT '',
    run_id            TEXT        NOT NULL DEFAULT '',
    answer_entry_id   TEXT        NOT NULL DEFAULT '',
    status            TEXT        NOT NULL,
    payload           BYTEA,
    created_at        TIMESTAMPTZ NOT NULL,
    completed_at      TIMESTAMPTZ,
    PRIMARY KEY (channel, external_event_id)
);
`

// PGPool is the minimal transaction-spawning interface satisfied natively by
// *pgxpool.Pool and *pgx.Conn as well as in-memory unit-test harnesses.
type PGPool interface {
	BeginTx(ctx context.Context, txOptions pgx.TxOptions) (pgx.Tx, error)
}

var (
	_ PGPool             = (*pgx.Conn)(nil)
	_ spi.RunCoordinator = (*PostgresCoordinator)(nil)
	_ LeaseReclaimer     = (*PostgresCoordinator)(nil)
)

const (
	pgSQLAdvisoryLock       = `SELECT pg_advisory_xact_lock(hashtext($1))`
	pgSQLSelectActiveSess   = `SELECT run_id, lease_expires_at FROM gag_run_leases WHERE owner_id = $1 AND session_id = $2 AND status = 'running' AND lease_expires_at > $3 FOR UPDATE`
	pgSQLCountOwnerActive   = `SELECT COUNT(*) FROM gag_run_leases WHERE owner_id = $1 AND status = 'running' AND lease_expires_at > $2`
	pgSQLPruneHistory       = `DELETE FROM gag_run_admission_history WHERE owner_id = $1 AND admitted_at <= $2`
	pgSQLCountRollingQuota  = `SELECT COUNT(*) FILTER (WHERE admitted_at > $2), COUNT(*) FROM gag_run_admission_history WHERE owner_id = $1 AND admitted_at > $3`
	pgSQLUpsertLease        = `INSERT INTO gag_run_leases (owner_id, session_id, run_id, node_id, fence_token, ttl_ms, status, acquired_at, lease_expires_at, updated_at) VALUES ($1, $2, $3, $4, nextval('gag_run_lease_fence_seq'), $5, 'running', $6, $7, $6) ON CONFLICT (owner_id, session_id) DO UPDATE SET run_id = EXCLUDED.run_id, node_id = EXCLUDED.node_id, fence_token = nextval('gag_run_lease_fence_seq'), ttl_ms = EXCLUDED.ttl_ms, status = 'running', acquired_at = EXCLUDED.acquired_at, lease_expires_at = EXCLUDED.lease_expires_at, updated_at = EXCLUDED.updated_at RETURNING fence_token`
	pgSQLInsertHistory      = `INSERT INTO gag_run_admission_history (owner_id, session_id, run_id, admitted_at) VALUES ($1, $2, $3, $4)`
	pgSQLRenewLease         = `UPDATE gag_run_leases SET lease_expires_at = $1 + (ttl_ms * interval '1 millisecond'), updated_at = $1 WHERE owner_id = $2 AND session_id = $3 AND run_id = $4 AND node_id = $5 AND fence_token = $6 AND status = 'running' AND lease_expires_at > $1`
	pgSQLVerifyLease        = `SELECT 1 FROM gag_run_leases WHERE owner_id = $1 AND session_id = $2 AND run_id = $3 AND node_id = $4 AND fence_token = $5 AND status = 'running' AND lease_expires_at > $6`
	pgSQLSelectForRelease   = `SELECT run_id, fence_token, status, lease_expires_at FROM gag_run_leases WHERE owner_id = $1 AND session_id = $2 FOR UPDATE`
	pgSQLDeleteLease        = `DELETE FROM gag_run_leases WHERE owner_id = $1 AND session_id = $2 AND fence_token = $3 AND run_id = $4`
	pgSQLSelectExpiredSkip  = `SELECT owner_id, session_id, run_id, node_id, fence_token, lease_expires_at FROM gag_run_leases WHERE status = 'running' AND lease_expires_at <= $1 ORDER BY lease_expires_at ASC LIMIT $2 FOR UPDATE SKIP LOCKED`
	pgSQLMarkInterrupted    = `UPDATE gag_run_leases SET status = 'interrupted_recoverable', updated_at = $1 WHERE owner_id = $2 AND session_id = $3 AND fence_token = $4`
	pgSQLTakeoverAutoResume = `UPDATE gag_run_leases SET node_id = $1, fence_token = nextval('gag_run_lease_fence_seq'), ttl_ms = $2, acquired_at = $3, lease_expires_at = $4, updated_at = $3, status = 'running' WHERE owner_id = $5 AND session_id = $6 AND fence_token = $7 RETURNING fence_token`
)

// PostgresCoordinatorOption configures a PostgresCoordinator.
type PostgresCoordinatorOption func(*PostgresCoordinator)

// WithPostgresClock sets an injectable UTC clock for PostgresCoordinator.
func WithPostgresClock(clock func() time.Time) PostgresCoordinatorOption {
	return func(c *PostgresCoordinator) {
		if clock != nil {
			c.clock = clock
		}
	}
}

// WithPostgresMetrics attaches FUN-140 metrics to PostgresCoordinator.
func WithPostgresMetrics(m *Metrics) PostgresCoordinatorOption {
	return func(c *PostgresCoordinator) {
		c.metrics = m
	}
}

// PostgresCoordinator implements spi.RunCoordinator and LeaseReclaimer using
// short-lived atomic PostgreSQL transactions. Every transaction is committed
// or rolled back before the method returns, guaranteeing 0 active DB transactions
// during LLM streaming inference and tool execution.
type PostgresCoordinator struct {
	pool     PGPool
	clock    func() time.Time
	metrics  *Metrics
	activeTx atomic.Int64
}

// NewPostgresCoordinator constructs a PostgresCoordinator backed by pool.
func NewPostgresCoordinator(pool PGPool, opts ...PostgresCoordinatorOption) (*PostgresCoordinator, error) {
	if pool == nil {
		return nil, fmt.Errorf("%w: postgres pool is required", spi.ErrInvalidArgument)
	}
	c := &PostgresCoordinator{
		pool:  pool,
		clock: func() time.Time { return time.Now().UTC() },
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	return c, nil
}

// ActiveTransactions returns the instantaneous count of open PostgreSQL transactions
// held by this coordinator. During LLM inference this must remain 0.
func (c *PostgresCoordinator) ActiveTransactions() int64 {
	return c.activeTx.Load()
}

func (c *PostgresCoordinator) beginShortTx(ctx context.Context) (pgx.Tx, func(*bool), error) {
	tx, err := c.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return nil, nil, err
	}
	c.activeTx.Add(1)
	cleanup := func(committed *bool) {
		if !*committed {
			rbCtx := context.Background()
			if ctx != nil {
				rbCtx = context.WithoutCancel(ctx)
			}
			_ = tx.Rollback(rbCtx)
		}
		c.activeTx.Add(-1)
	}
	return tx, cleanup, nil
}

// AcquireLease atomically checks all 4 admission guards and commits the lease row
// within a single short transaction (< 10ms), holding zero DB transaction afterward.
func (c *PostgresCoordinator) AcquireLease(ctx context.Context, req spi.LeaseRequest) (spi.LeaseToken, error) {
	if ctx != nil && ctx.Err() != nil {
		return spi.LeaseToken{}, ctx.Err()
	}
	ttl, err := validateLeaseRequest(req)
	if err != nil {
		c.metrics.IncLeaseAcquire(DriverPostgres, "invalid")
		return spi.LeaseToken{}, err
	}

	tx, cleanup, err := c.beginShortTx(ctx)
	if err != nil {
		c.metrics.IncLeaseAcquire(DriverPostgres, "error")
		return spi.LeaseToken{}, fmt.Errorf("ha: pg begin acquire tx: %w", err)
	}
	committed := false
	defer cleanup(&committed)

	now := c.clock().UTC()

	// Serialize per-owner concurrent checks without table-wide locking.
	if _, err := tx.Exec(ctx, pgSQLAdvisoryLock, req.OwnerID); err != nil {
		c.metrics.IncLeaseAcquire(DriverPostgres, "error")
		return spi.LeaseToken{}, fmt.Errorf("ha: pg advisory lock: %w", err)
	}

	// Guard 1: single active run per session_id.
	var activeRunID string
	var activeExpiresAt time.Time
	err = tx.QueryRow(ctx, pgSQLSelectActiveSess, req.OwnerID, req.SessionID, now).Scan(&activeRunID, &activeExpiresAt)
	if err == nil {
		c.metrics.IncLeaseAcquire(DriverPostgres, string(ReasonSessionActive))
		return spi.LeaseToken{}, newAdmissionRejectedError(
			ReasonSessionActive,
			req.OwnerID,
			req.SessionID,
			1,
			1,
			activeExpiresAt.Sub(now),
			fmt.Sprintf("session %s already has an active run %s", req.SessionID, activeRunID),
		)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		c.metrics.IncLeaseAcquire(DriverPostgres, "error")
		return spi.LeaseToken{}, fmt.Errorf("ha: pg check session lease: %w", err)
	}

	// Guard 2: per-user max concurrent runs.
	if req.Limits.MaxUserConcurrent > 0 {
		var activeCount int
		if err := tx.QueryRow(ctx, pgSQLCountOwnerActive, req.OwnerID, now).Scan(&activeCount); err != nil {
			c.metrics.IncLeaseAcquire(DriverPostgres, "error")
			return spi.LeaseToken{}, fmt.Errorf("ha: pg count owner active: %w", err)
		}
		if activeCount >= req.Limits.MaxUserConcurrent {
			c.metrics.IncLeaseAcquire(DriverPostgres, string(ReasonUserConcurrentLimit))
			return spi.LeaseToken{}, newAdmissionRejectedError(
				ReasonUserConcurrentLimit,
				req.OwnerID,
				req.SessionID,
				req.Limits.MaxUserConcurrent,
				activeCount,
				time.Second,
				fmt.Sprintf("owner %s reached max concurrent runs (%d/%d)", req.OwnerID, activeCount, req.Limits.MaxUserConcurrent),
			)
		}
	}

	// Guards 3 & 4: rolling 1h and 24h run quotas.
	dayCutoff := now.Add(-24 * time.Hour)
	hourCutoff := now.Add(-time.Hour)
	if req.Limits.HourlyRuns > 0 || req.Limits.DailyRuns > 0 {
		if _, err := tx.Exec(ctx, pgSQLPruneHistory, req.OwnerID, dayCutoff); err != nil {
			c.metrics.IncLeaseAcquire(DriverPostgres, "error")
			return spi.LeaseToken{}, fmt.Errorf("ha: pg prune history: %w", err)
		}
		var hourlyCount, dailyCount int
		if err := tx.QueryRow(ctx, pgSQLCountRollingQuota, req.OwnerID, hourCutoff, dayCutoff).Scan(&hourlyCount, &dailyCount); err != nil {
			c.metrics.IncLeaseAcquire(DriverPostgres, "error")
			return spi.LeaseToken{}, fmt.Errorf("ha: pg count rolling quota: %w", err)
		}
		if req.Limits.HourlyRuns > 0 && hourlyCount >= req.Limits.HourlyRuns {
			c.metrics.IncLeaseAcquire(DriverPostgres, string(ReasonHourlyQuotaExceeded))
			return spi.LeaseToken{}, newAdmissionRejectedError(
				ReasonHourlyQuotaExceeded,
				req.OwnerID,
				req.SessionID,
				req.Limits.HourlyRuns,
				hourlyCount,
				time.Minute,
				fmt.Sprintf("owner %s exceeded rolling 1h run quota (%d/%d)", req.OwnerID, hourlyCount, req.Limits.HourlyRuns),
			)
		}
		if req.Limits.DailyRuns > 0 && dailyCount >= req.Limits.DailyRuns {
			c.metrics.IncLeaseAcquire(DriverPostgres, string(ReasonDailyQuotaExceeded))
			return spi.LeaseToken{}, newAdmissionRejectedError(
				ReasonDailyQuotaExceeded,
				req.OwnerID,
				req.SessionID,
				req.Limits.DailyRuns,
				dailyCount,
				time.Hour,
				fmt.Sprintf("owner %s exceeded rolling 24h run quota (%d/%d)", req.OwnerID, dailyCount, req.Limits.DailyRuns),
			)
		}
	}

	expiresAt := now.Add(ttl)
	var fence int64
	if err := tx.QueryRow(ctx, pgSQLUpsertLease,
		req.OwnerID,
		req.SessionID,
		req.RunID,
		req.NodeID,
		ttl.Milliseconds(),
		now,
		expiresAt,
	).Scan(&fence); err != nil {
		c.metrics.IncLeaseAcquire(DriverPostgres, "error")
		return spi.LeaseToken{}, fmt.Errorf("ha: pg upsert lease: %w", err)
	}

	if _, err := tx.Exec(ctx, pgSQLInsertHistory, req.OwnerID, req.SessionID, req.RunID, now); err != nil {
		c.metrics.IncLeaseAcquire(DriverPostgres, "error")
		return spi.LeaseToken{}, fmt.Errorf("ha: pg insert history: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		c.metrics.IncLeaseAcquire(DriverPostgres, "error")
		return spi.LeaseToken{}, fmt.Errorf("ha: pg commit acquire tx: %w", err)
	}
	committed = true
	c.metrics.IncLeaseAcquire(DriverPostgres, "ok")

	return spi.LeaseToken{
		Key:        spi.RunKey{OwnerID: req.OwnerID, SessionID: req.SessionID},
		RunID:      req.RunID,
		NodeID:     req.NodeID,
		FenceToken: uint64(fence),
		AcquiredAt: now,
		ExpiresAt:  expiresAt,
	}, nil
}

// RenewLease extends lease_expires_at in a short atomic transaction if fence/run/node match.
func (c *PostgresCoordinator) RenewLease(ctx context.Context, token spi.LeaseToken) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	tx, cleanup, err := c.beginShortTx(ctx)
	if err != nil {
		return fmt.Errorf("ha: pg begin renew tx: %w", err)
	}
	committed := false
	defer cleanup(&committed)

	now := c.clock().UTC()
	tag, err := tx.Exec(ctx, pgSQLRenewLease,
		now,
		token.Key.OwnerID,
		token.Key.SessionID,
		token.RunID,
		token.NodeID,
		int64(token.FenceToken),
	)
	if err != nil {
		return fmt.Errorf("ha: pg renew lease: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return spi.ErrLeaseLost
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("ha: pg commit renew tx: %w", err)
	}
	committed = true
	return nil
}

// VerifyLease verifies that token owns an unexpired active lease row with matching fence token.
func (c *PostgresCoordinator) VerifyLease(ctx context.Context, token spi.LeaseToken) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	tx, cleanup, err := c.beginShortTx(ctx)
	if err != nil {
		return fmt.Errorf("ha: pg begin verify tx: %w", err)
	}
	committed := false
	defer cleanup(&committed)

	now := c.clock().UTC()
	var ok int
	err = tx.QueryRow(ctx, pgSQLVerifyLease,
		token.Key.OwnerID,
		token.Key.SessionID,
		token.RunID,
		token.NodeID,
		int64(token.FenceToken),
		now,
	).Scan(&ok)
	if errors.Is(err, pgx.ErrNoRows) {
		return spi.ErrLeaseLost
	}
	if err != nil {
		return fmt.Errorf("ha: pg verify lease: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("ha: pg commit verify tx: %w", err)
	}
	committed = true
	return nil
}

// ReleaseLease synchronously releases the lease row owned by token so rapid
// follow-up turns on another replica never encounter false 429 errors.
func (c *PostgresCoordinator) ReleaseLease(ctx context.Context, token spi.LeaseToken) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	tx, cleanup, err := c.beginShortTx(ctx)
	if err != nil {
		return fmt.Errorf("ha: pg begin release tx: %w", err)
	}
	committed := false
	defer cleanup(&committed)

	now := c.clock().UTC()
	var curRun string
	var curFence int64
	var curStatus string
	var curExpires time.Time
	err = tx.QueryRow(ctx, pgSQLSelectForRelease, token.Key.OwnerID, token.Key.SessionID).
		Scan(&curRun, &curFence, &curStatus, &curExpires)
	if errors.Is(err, pgx.ErrNoRows) {
		committed = tx.Commit(ctx) == nil
		return nil
	}
	if err != nil {
		return fmt.Errorf("ha: pg select lease for release: %w", err)
	}

	if LeaseStatus(curStatus) != LeaseStatusRunning {
		committed = tx.Commit(ctx) == nil
		return nil
	}
	if !now.Before(curExpires) {
		if uint64(curFence) == token.FenceToken && curRun == token.RunID {
			if _, err := tx.Exec(ctx, pgSQLDeleteLease, token.Key.OwnerID, token.Key.SessionID, curFence, curRun); err != nil {
				return fmt.Errorf("ha: pg delete expired lease: %w", err)
			}
		}
		if err := tx.Commit(ctx); err != nil {
			return fmt.Errorf("ha: pg commit release tx: %w", err)
		}
		committed = true
		return nil
	}
	if uint64(curFence) != token.FenceToken || curRun != token.RunID {
		return spi.ErrLeaseLost
	}

	if _, err := tx.Exec(ctx, pgSQLDeleteLease, token.Key.OwnerID, token.Key.SessionID, int64(token.FenceToken), token.RunID); err != nil {
		return fmt.Errorf("ha: pg delete lease: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("ha: pg commit release tx: %w", err)
	}
	committed = true
	return nil
}

// ClaimExpiredLeases atomically scans expired running leases using
// SELECT ... FOR UPDATE SKIP LOCKED and transitions them per recovery policy.
func (c *PostgresCoordinator) ClaimExpiredLeases(
	ctx context.Context,
	now time.Time,
	limit int,
	policy RecoveryPolicy,
	claimNodeID string,
	resumeTTL time.Duration,
) ([]ReclaimedLease, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if !policy.Valid() {
		return nil, fmt.Errorf("%w: invalid recovery policy %q", spi.ErrInvalidArgument, policy)
	}
	if policy == PolicyAutoResume && strings.TrimSpace(claimNodeID) == "" {
		return nil, fmt.Errorf("%w: claimNodeID required for auto_resume", spi.ErrInvalidArgument)
	}
	if limit <= 0 {
		limit = DefaultReaperBatch
	}
	if resumeTTL <= 0 {
		resumeTTL = DefaultLeaseTTL
	}
	if now.IsZero() {
		now = c.clock().UTC()
	} else {
		now = now.UTC()
	}

	tx, cleanup, err := c.beginShortTx(ctx)
	if err != nil {
		return nil, fmt.Errorf("ha: pg begin reclaim tx: %w", err)
	}
	committed := false
	defer cleanup(&committed)

	rows, err := tx.Query(ctx, pgSQLSelectExpiredSkip, now, limit)
	if err != nil {
		return nil, fmt.Errorf("ha: pg query expired leases: %w", err)
	}
	var candidates []ReclaimedLease
	for rows.Next() {
		var item ReclaimedLease
		var prevFence int64
		if err := rows.Scan(
			&item.OwnerID,
			&item.SessionID,
			&item.RunID,
			&item.PreviousNodeID,
			&prevFence,
			&item.ExpiredAt,
		); err != nil {
			rows.Close()
			return nil, fmt.Errorf("ha: pg scan expired lease: %w", err)
		}
		item.PreviousFence = uint64(prevFence)
		item.Policy = policy
		candidates = append(candidates, item)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("ha: pg rows expired leases: %w", err)
	}
	rows.Close()

	for i := range candidates {
		item := &candidates[i]
		switch policy {
		case PolicyMarkInterrupted:
			if _, err := tx.Exec(ctx, pgSQLMarkInterrupted, now, item.OwnerID, item.SessionID, int64(item.PreviousFence)); err != nil {
				return nil, fmt.Errorf("ha: pg mark interrupted: %w", err)
			}
		case PolicyAutoResume:
			newExp := now.Add(resumeTTL)
			var newFence int64
			if err := tx.QueryRow(ctx, pgSQLTakeoverAutoResume,
				claimNodeID,
				resumeTTL.Milliseconds(),
				now,
				newExp,
				item.OwnerID,
				item.SessionID,
				int64(item.PreviousFence),
			).Scan(&newFence); err != nil {
				return nil, fmt.Errorf("ha: pg takeover auto_resume: %w", err)
			}
			item.NewToken = spi.LeaseToken{
				Key:        spi.RunKey{OwnerID: item.OwnerID, SessionID: item.SessionID},
				RunID:      item.RunID,
				NodeID:     claimNodeID,
				FenceToken: uint64(newFence),
				AcquiredAt: now,
				ExpiresAt:  newExp,
			}
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("ha: pg commit reclaim tx: %w", err)
	}
	committed = true
	return candidates, nil
}

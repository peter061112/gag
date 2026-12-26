package postgres

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/store"
	"github.com/peter061112/gag/pkg/telemetry"
)

// OpenOptions configures a PostgreSQL HA store backed by pgx/v5.
type OpenOptions struct {
	MaxOpenConns    int
	MaxIdleConns    int
	ConnMaxLifetime time.Duration
	KeyRing         *store.KeyRing
	JSONLDir        string
	Clock           func() time.Time
	Metrics         *store.Metrics
	Registry        *telemetry.Registry
	SkipAutoMigrate bool
	BlobCleanup     store.BlobCleanupFunc
}

// ValidateDSN verifies that dsn is a syntactically valid PostgreSQL URL or
// keyword/value connection string using pgx.ParseConfig without echoing
// credentials in error messages.
func ValidateDSN(dsn string) error {
	trimmed := strings.TrimSpace(dsn)
	if trimmed == "" {
		return fmt.Errorf("%w: postgres dsn is required", spi.ErrInvalidArgument)
	}
	if strings.HasPrefix(trimmed, "postgres://") || strings.HasPrefix(trimmed, "postgresql://") {
		u, err := url.Parse(trimmed)
		if err != nil || u.Hostname() == "" {
			return fmt.Errorf("%w: invalid postgres connection URL", spi.ErrInvalidArgument)
		}
	} else if !strings.Contains(trimmed, "=") {
		return fmt.Errorf("%w: invalid postgres keyword/value dsn", spi.ErrInvalidArgument)
	}
	if _, err := pgx.ParseConfig(trimmed); err != nil {
		return fmt.Errorf("%w: invalid postgres dsn", spi.ErrInvalidArgument)
	}
	return nil
}

// OpenPostgres opens a PostgreSQL connection pool via pgx/v5, runs
// pg_advisory_lock-serialized forward schema_migrations, and returns a unified SQLStore.
func OpenPostgres(ctx context.Context, dsn string, opts OpenOptions) (*store.SQLStore, error) {
	return openPostgresWithDialer(ctx, dsn, opts, nil)
}

func openPostgresWithDialer(ctx context.Context, dsn string, opts OpenOptions, dial pgxDialFunc) (*store.SQLStore, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := ValidateDSN(dsn); err != nil {
		return nil, err
	}

	cfg, err := pgx.ParseConfig(strings.TrimSpace(dsn))
	if err != nil {
		return nil, fmt.Errorf("%w: invalid postgres dsn", spi.ErrInvalidArgument)
	}

	db := sql.OpenDB(newPGXConnector(cfg, dial))
	configurePool(db, opts)
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("postgres: ping failed: %w", err)
	}
	st, err := OpenWithDB(ctx, db, opts)
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return st, nil
}

// Open is a convenience alias for OpenPostgres.
func Open(ctx context.Context, dsn string, opts OpenOptions) (*store.SQLStore, error) {
	return OpenPostgres(ctx, dsn, opts)
}

// OpenWithDB wraps an existing *sql.DB as a DialectPostgres SQLStore.
func OpenWithDB(ctx context.Context, db *sql.DB, opts OpenOptions) (*store.SQLStore, error) {
	if db == nil {
		return nil, fmt.Errorf("%w: sql.DB is required", spi.ErrInvalidArgument)
	}
	configurePool(db, opts)
	return store.NewSQLStore(ctx, store.SQLStoreConfig{
		DB:              db,
		Dialect:         store.DialectPostgres,
		KeyRing:         opts.KeyRing,
		JSONLDir:        opts.JSONLDir,
		Clock:           opts.Clock,
		Metrics:         opts.Metrics,
		Registry:        opts.Registry,
		SkipAutoMigrate: opts.SkipAutoMigrate,
		BlobCleanup:     opts.BlobCleanup,
	})
}

func configurePool(db *sql.DB, opts OpenOptions) {
	if opts.MaxOpenConns > 0 {
		db.SetMaxOpenConns(opts.MaxOpenConns)
	}
	if opts.MaxIdleConns > 0 {
		db.SetMaxIdleConns(opts.MaxIdleConns)
	}
	if opts.ConnMaxLifetime > 0 {
		db.SetConnMaxLifetime(opts.ConnMaxLifetime)
	}
}

// ---------------------------------------------------------------------------
// Minimal database/sql/driver adapter over pgx/v5 *pgx.Conn
// ---------------------------------------------------------------------------

type pgxConn interface {
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	BeginTx(ctx context.Context, txOptions pgx.TxOptions) (pgx.Tx, error)
	Ping(ctx context.Context) error
	Close(ctx context.Context) error
}

type pgxDialFunc func(ctx context.Context, cfg *pgx.ConnConfig) (pgxConn, error)

type pgxConnector struct {
	cfg  *pgx.ConnConfig
	dial pgxDialFunc
}

func newPGXConnector(cfg *pgx.ConnConfig, dial pgxDialFunc) *pgxConnector {
	if dial == nil {
		dial = func(ctx context.Context, c *pgx.ConnConfig) (pgxConn, error) {
			return pgx.ConnectConfig(ctx, c)
		}
	}
	return &pgxConnector{cfg: cfg, dial: dial}
}

func (c *pgxConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.dial(ctx, c.cfg)
	if err != nil {
		return nil, err
	}
	return &pgxDriverConn{conn: conn}, nil
}

func (c *pgxConnector) Driver() driver.Driver { return pgxStaticDriver{} }

type pgxStaticDriver struct{}

func (pgxStaticDriver) Open(name string) (driver.Conn, error) {
	cfg, err := pgx.ParseConfig(name)
	if err != nil {
		return nil, err
	}
	return newPGXConnector(cfg, nil).Connect(context.Background())
}

type pgxDriverConn struct {
	conn pgxConn
	tx   pgx.Tx
}

func (c *pgxDriverConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("postgres: prepare unsupported; use ExecContext/QueryContext")
}

func (c *pgxDriverConn) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return c.conn.Close(ctx)
}

func (c *pgxDriverConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}

func (c *pgxDriverConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	var pgOpts pgx.TxOptions
	if opts.ReadOnly {
		pgOpts.AccessMode = pgx.ReadOnly
	}
	tx, err := c.conn.BeginTx(ctx, pgOpts)
	if err != nil {
		return nil, err
	}
	c.tx = tx
	return &pgxDriverTx{conn: c, tx: tx}, nil
}

func (c *pgxDriverConn) Ping(ctx context.Context) error {
	return c.conn.Ping(ctx)
}

func (c *pgxDriverConn) ExecContext(ctx context.Context, query string, named []driver.NamedValue) (driver.Result, error) {
	args := namedValuesToAny(named)
	var (
		tag pgconn.CommandTag
		err error
	)
	if c.tx != nil {
		tag, err = c.tx.Exec(ctx, query, args...)
	} else {
		tag, err = c.conn.Exec(ctx, query, args...)
	}
	if err != nil {
		return nil, err
	}
	return driver.RowsAffected(tag.RowsAffected()), nil
}

func (c *pgxDriverConn) QueryContext(ctx context.Context, query string, named []driver.NamedValue) (driver.Rows, error) {
	args := namedValuesToAny(named)
	var (
		rows pgx.Rows
		err  error
	)
	if c.tx != nil {
		rows, err = c.tx.Query(ctx, query, args...)
	} else {
		rows, err = c.conn.Query(ctx, query, args...)
	}
	if err != nil {
		return nil, err
	}
	return &pgxDriverRows{rows: rows}, nil
}

type pgxDriverTx struct {
	conn *pgxDriverConn
	tx   pgx.Tx
}

func (t *pgxDriverTx) Commit() error {
	t.conn.tx = nil
	return t.tx.Commit(context.Background())
}

func (t *pgxDriverTx) Rollback() error {
	t.conn.tx = nil
	return t.tx.Rollback(context.Background())
}

type pgxDriverRows struct {
	rows pgx.Rows
}

func (r *pgxDriverRows) Columns() []string {
	fds := r.rows.FieldDescriptions()
	cols := make([]string, len(fds))
	for i, fd := range fds {
		cols[i] = string(fd.Name)
	}
	return cols
}

func (r *pgxDriverRows) Close() error {
	r.rows.Close()
	return r.rows.Err()
}

func (r *pgxDriverRows) Next(dest []driver.Value) error {
	if !r.rows.Next() {
		if err := r.rows.Err(); err != nil {
			return err
		}
		return io.EOF
	}
	vals, err := r.rows.Values()
	if err != nil {
		return err
	}
	for i := range dest {
		if i >= len(vals) {
			dest[i] = nil
			continue
		}
		dest[i] = normalizeDriverValue(vals[i])
	}
	return nil
}

func namedValuesToAny(named []driver.NamedValue) []any {
	if len(named) == 0 {
		return nil
	}
	out := make([]any, len(named))
	for i, nv := range named {
		out[i] = nv.Value
	}
	return out
}

func normalizeDriverValue(v any) driver.Value {
	switch x := v.(type) {
	case nil, int64, float64, bool, []byte, string, time.Time:
		return x
	case int:
		return int64(x)
	case int32:
		return int64(x)
	case int16:
		return int64(x)
	case int8:
		return int64(x)
	case uint64:
		return int64(x)
	case uint32:
		return int64(x)
	case float32:
		return float64(x)
	default:
		return fmt.Sprint(x)
	}
}

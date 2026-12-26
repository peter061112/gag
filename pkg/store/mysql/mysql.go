package mysql

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	mysqldrv "github.com/go-sql-driver/mysql"

	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/store"
	"github.com/peter061112/gag/pkg/telemetry"
)

// OpenOptions configures a MySQL HA store backed by go-sql-driver/mysql.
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

// NormalizeDSN parses a MySQL DSN, rejects multiStatements=true for safety,
// enforces parseTime=true & UTC loc, and returns the normalized DSN string
// without echoing credentials in error messages.
func NormalizeDSN(dsn string) (string, error) {
	trimmed := strings.TrimSpace(dsn)
	if trimmed == "" {
		return "", fmt.Errorf("%w: mysql dsn is required", spi.ErrInvalidArgument)
	}
	cfg, err := mysqldrv.ParseDSN(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: invalid mysql dsn", spi.ErrInvalidArgument)
	}
	if cfg.MultiStatements {
		return "", fmt.Errorf("%w: mysql multiStatements must be disabled", spi.ErrInvalidArgument)
	}
	cfg.ParseTime = true
	cfg.Loc = time.UTC
	if cfg.Params == nil {
		cfg.Params = make(map[string]string)
	}
	if _, ok := cfg.Params["charset"]; !ok {
		cfg.Params["charset"] = "utf8mb4"
	}
	return cfg.FormatDSN(), nil
}

var openSQLDB = sql.Open

// OpenMySQL opens a MySQL connection pool via go-sql-driver/mysql, runs
// GET_LOCK-serialized forward schema_migrations, and returns a unified SQLStore.
func OpenMySQL(ctx context.Context, dsn string, opts OpenOptions) (*store.SQLStore, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	norm, err := NormalizeDSN(dsn)
	if err != nil {
		return nil, err
	}

	db, err := openSQLDB("mysql", norm)
	if err != nil {
		return nil, fmt.Errorf("mysql: open pool: %w", err)
	}
	configurePool(db, opts)
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("mysql: ping failed: %w", err)
	}
	st, err := OpenWithDB(ctx, db, opts)
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return st, nil
}

// Open is a convenience alias for OpenMySQL.
func Open(ctx context.Context, dsn string, opts OpenOptions) (*store.SQLStore, error) {
	return OpenMySQL(ctx, dsn, opts)
}

// OpenWithDB wraps an existing *sql.DB as a DialectMySQL SQLStore.
func OpenWithDB(ctx context.Context, db *sql.DB, opts OpenOptions) (*store.SQLStore, error) {
	if db == nil {
		return nil, fmt.Errorf("%w: sql.DB is required", spi.ErrInvalidArgument)
	}
	configurePool(db, opts)
	return store.NewSQLStore(ctx, store.SQLStoreConfig{
		DB:              db,
		Dialect:         store.DialectMySQL,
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

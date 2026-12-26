package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/store"
	"github.com/peter061112/gag/pkg/telemetry"
)

// DefaultBusyTimeoutMS is the mandatory SQLite busy_timeout default (5000 ms).
const DefaultBusyTimeoutMS = 5000

// OpenOptions configures an embedded CGO_ENABLED=0 SQLite WAL+FTS5 store.
type OpenOptions struct {
	BusyTimeoutMS   int
	StrictSync      bool // false -> PRAGMA synchronous=NORMAL; true -> FULL
	MaxOpenConns    int
	KeyRing         *store.KeyRing
	JSONLDir        string
	Clock           func() time.Time
	Metrics         *store.Metrics
	Registry        *telemetry.Registry
	SkipAutoMigrate bool
	BlobCleanup     store.BlobCleanupFunc
}

// PragmaState captures the live PRAGMA configuration read back from SQLite.
type PragmaState struct {
	JournalMode string
	BusyTimeout int
	ForeignKeys int
	Synchronous int // 1=NORMAL, 2=FULL
}

// OpenSQLite opens a pure-Go CGO_ENABLED=0 SQLite store enforcing WAL, busy_timeout,
// foreign_keys=ON, synchronous=NORMAL (or FULL), and FTS5 schema migrations.
func OpenSQLite(ctx context.Context, dbPath string, opts OpenOptions) (*store.SQLStore, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	p := strings.TrimSpace(dbPath)
	if p == "" {
		return nil, fmt.Errorf("%w: sqlite database path is required", spi.ErrInvalidArgument)
	}

	busyMS := opts.BusyTimeoutMS
	if busyMS <= 0 {
		busyMS = DefaultBusyTimeoutMS
	}
	syncMode := "NORMAL"
	if opts.StrictSync {
		syncMode = "FULL"
	}

	isMemory := p == ":memory:" || strings.Contains(p, "mode=memory")
	var dsn string
	if isMemory {
		dsn = fmt.Sprintf(
			"file:%s?_txlock=immediate&_pragma=busy_timeout(%d)&_pragma=foreign_keys(1)&_pragma=synchronous(%s)",
			p, busyMS, syncMode,
		)
	} else {
		absPath, err := filepath.Abs(p)
		if err != nil {
			return nil, fmt.Errorf("sqlite: resolve path %q: %w", p, err)
		}
		if err := os.MkdirAll(filepath.Dir(absPath), 0o700); err != nil {
			return nil, fmt.Errorf("sqlite: create parent dir: %w", err)
		}
		q := url.Values{}
		q.Add("_txlock", "immediate")
		q.Add("_pragma", "journal_mode(WAL)")
		q.Add("_pragma", fmt.Sprintf("busy_timeout(%d)", busyMS))
		q.Add("_pragma", "foreign_keys(1)")
		q.Add("_pragma", fmt.Sprintf("synchronous(%s)", syncMode))
		u := url.URL{
			Scheme:   "file",
			Path:     absPath,
			RawQuery: q.Encode(),
		}
		dsn = u.String()
		p = absPath
	}

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("sqlite: open %q: %w", p, err)
	}

	if isMemory {
		db.SetMaxOpenConns(1)
		db.SetMaxIdleConns(1)
	} else {
		maxOpen := opts.MaxOpenConns
		if maxOpen <= 0 {
			maxOpen = 8
		}
		db.SetMaxOpenConns(maxOpen)
		db.SetMaxIdleConns(maxOpen)
	}

	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("sqlite: ping %q: %w", p, err)
	}

	// Explicitly verify/enforce mandatory PRAGMAs on initial connection.
	pragmas := []string{
		fmt.Sprintf(`PRAGMA busy_timeout=%d`, busyMS),
		`PRAGMA foreign_keys=ON`,
		`PRAGMA synchronous=` + syncMode,
	}
	if !isMemory {
		pragmas = append([]string{`PRAGMA journal_mode=WAL`}, pragmas...)
		_ = os.Chmod(p, 0o600)
	}
	for _, stmt := range pragmas {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("sqlite: apply %s: %w", stmt, err)
		}
	}

	st, err := store.NewSQLStore(ctx, store.SQLStoreConfig{
		DB:              db,
		Dialect:         store.DialectSQLite,
		KeyRing:         opts.KeyRing,
		JSONLDir:        opts.JSONLDir,
		Clock:           opts.Clock,
		Metrics:         opts.Metrics,
		Registry:        opts.Registry,
		SkipAutoMigrate: opts.SkipAutoMigrate,
		BlobCleanup:     opts.BlobCleanup,
	})
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return st, nil
}

// Open is a convenience alias for OpenSQLite.
func Open(ctx context.Context, dbPath string, opts OpenOptions) (*store.SQLStore, error) {
	return OpenSQLite(ctx, dbPath, opts)
}

// ReadPragmas reads back the live SQLite PRAGMA values for verification and diagnostics.
func ReadPragmas(ctx context.Context, db *sql.DB) (PragmaState, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if db == nil {
		return PragmaState{}, fmt.Errorf("%w: sql.DB is nil", spi.ErrInvalidArgument)
	}
	var st PragmaState
	var bt string
	queries := []struct {
		stmt string
		dest any
	}{
		{`PRAGMA journal_mode`, &st.JournalMode},
		{`PRAGMA busy_timeout`, &bt},
		{`PRAGMA foreign_keys`, &st.ForeignKeys},
		{`PRAGMA synchronous`, &st.Synchronous},
	}
	for _, q := range queries {
		if err := db.QueryRowContext(ctx, q.stmt).Scan(q.dest); err != nil {
			return PragmaState{}, err
		}
	}
	st.JournalMode = strings.ToLower(strings.TrimSpace(st.JournalMode))
	st.BusyTimeout, _ = strconv.Atoi(strings.TrimSpace(bt))
	return st, nil
}

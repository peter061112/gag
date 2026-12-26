package store

import (
	"fmt"
	"strconv"
	"strings"
)

// Dialect identifies the target SQL database engine.
type Dialect string

const (
	DialectSQLite   Dialect = "sqlite"
	DialectPostgres Dialect = "postgres"
	DialectMySQL    Dialect = "mysql"
)

// Valid reports whether d is one of the supported storage dialects.
func (d Dialect) Valid() bool {
	return d == DialectSQLite || d == DialectPostgres || d == DialectMySQL
}

// Rebind converts '?' placeholders into dialect-native bind parameters
// ($1, $2, ... for PostgreSQL; unchanged for SQLite and MySQL) while
// preserving literal '?' inside single-quoted SQL strings.
func (d Dialect) Rebind(query string) string {
	if d != DialectPostgres || !strings.Contains(query, "?") {
		return query
	}
	var b strings.Builder
	b.Grow(len(query) + 16)
	inSingleQuote := false
	argNum := 1
	for i := 0; i < len(query); i++ {
		ch := query[i]
		if ch == '\'' {
			b.WriteByte(ch)
			if inSingleQuote && i+1 < len(query) && query[i+1] == '\'' {
				// Escaped single quote ''
				b.WriteByte(query[i+1])
				i++
				continue
			}
			inSingleQuote = !inSingleQuote
			continue
		}
		if ch == '?' && !inSingleQuote {
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(argNum))
			argNum++
			continue
		}
		b.WriteByte(ch)
	}
	return b.String()
}

// AdvisoryLockSQL returns dialect-specific distributed lock / unlock statements
// used to serialize forward schema_migrations across multi-replica startups.
// SQLite returns empty strings and relies on in-process mutex + busy_timeout.
func (d Dialect) AdvisoryLockSQL(lockID int64, lockName string) (lockQuery string, lockArgs []any, unlockQuery string, unlockArgs []any) {
	switch d {
	case DialectPostgres:
		return "SELECT pg_advisory_lock($1)", []any{lockID}, "SELECT pg_advisory_unlock($1)", []any{lockID}
	case DialectMySQL:
		return "SELECT GET_LOCK(?, 10)", []any{lockName}, "SELECT RELEASE_LOCK(?)", []any{lockName}
	default:
		return "", nil, "", nil
	}
}

// UpsertCheckpointSQL returns the dialect-specific SQL for upserting a run checkpoint.
func (d Dialect) UpsertCheckpointSQL() string {
	base := `INSERT INTO run_checkpoints (
		run_id, session_id, owner_id, checkpoint_seq, leaf_entry_id,
		completed_tool_call_ids, pending_approval_id, pending_ask_user_id,
		content_rev, status, snapshot, key_id, updated_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

	switch d {
	case DialectMySQL:
		return base + ` ON DUPLICATE KEY UPDATE
		session_id = VALUES(session_id),
		checkpoint_seq = VALUES(checkpoint_seq),
		leaf_entry_id = VALUES(leaf_entry_id),
		completed_tool_call_ids = VALUES(completed_tool_call_ids),
		pending_approval_id = VALUES(pending_approval_id),
		pending_ask_user_id = VALUES(pending_ask_user_id),
		content_rev = VALUES(content_rev),
		status = VALUES(status),
		snapshot = VALUES(snapshot),
		key_id = VALUES(key_id),
		updated_at = VALUES(updated_at)`
	default:
		return d.Rebind(base + ` ON CONFLICT(run_id) DO UPDATE SET
		session_id = excluded.session_id,
		checkpoint_seq = excluded.checkpoint_seq,
		leaf_entry_id = excluded.leaf_entry_id,
		completed_tool_call_ids = excluded.completed_tool_call_ids,
		pending_approval_id = excluded.pending_approval_id,
		pending_ask_user_id = excluded.pending_ask_user_id,
		content_rev = excluded.content_rev,
		status = excluded.status,
		snapshot = excluded.snapshot,
		key_id = excluded.key_id,
		updated_at = excluded.updated_at`)
	}
}

// UpsertSessionBlobSQL returns the dialect-specific SQL for idempotently linking a blob to a session.
func (d Dialect) UpsertSessionBlobSQL() string {
	base := `INSERT INTO session_blobs (session_id, owner_id, blob_id, turn_seq, created_at)
	VALUES (?, ?, ?, ?, ?)`
	switch d {
	case DialectMySQL:
		return base + ` ON DUPLICATE KEY UPDATE turn_seq = LEAST(turn_seq, VALUES(turn_seq))`
	default:
		return d.Rebind(base + ` ON CONFLICT(session_id, blob_id) DO NOTHING`)
	}
}

// IsUniqueViolation reports whether err represents a primary-key or unique-index violation.
func IsUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique constraint failed") ||
		strings.Contains(msg, "constraint failed: primary key") ||
		strings.Contains(msg, "duplicate key value violates unique constraint") ||
		strings.Contains(msg, "sqlstate 23505") ||
		strings.Contains(msg, "error 1062") ||
		strings.Contains(msg, "duplicate entry")
}

// IsRetryableBusy reports whether err represents a transient lock/busy/serialization conflict.
func IsRetryableBusy(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "sqlite_busy") ||
		strings.Contains(msg, "database is locked") ||
		strings.Contains(msg, "database table is locked") ||
		strings.Contains(msg, "sqlstate 40001") ||
		strings.Contains(msg, "sqlstate 40p01") ||
		strings.Contains(msg, "error 1213") ||
		strings.Contains(msg, "error 1205")
}

func (d Dialect) idType() string {
	if d == DialectMySQL {
		return "VARCHAR(191)"
	}
	return "TEXT"
}

func (d Dialect) tsType() string {
	if d == DialectMySQL {
		return "VARCHAR(40)"
	}
	return "TEXT"
}

func (d Dialect) blobType() string {
	switch d {
	case DialectPostgres:
		return "BYTEA"
	case DialectMySQL:
		return "LONGBLOB"
	default:
		return "BLOB"
	}
}

func (d Dialect) longTextType() string {
	if d == DialectMySQL {
		return "LONGTEXT"
	}
	return "TEXT"
}

func (d Dialect) createIndexSQL(name, table, cols string) string {
	if d == DialectMySQL {
		return fmt.Sprintf("CREATE INDEX %s ON %s (%s)", name, table, cols)
	}
	return fmt.Sprintf("CREATE INDEX IF NOT EXISTS %s ON %s (%s)", name, table, cols)
}

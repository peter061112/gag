package store

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/peter061112/gag/pkg/spi"
)

// JSONLRecordKind enumerates append-only SQLStore mirror record kinds.
type JSONLRecordKind string

const (
	JSONLKindSessionCreate JSONLRecordKind = "session_create"
	JSONLKindMetadataPatch JSONLRecordKind = "metadata_patch"
	JSONLKindMessageAppend JSONLRecordKind = "message_append"
	JSONLKindHeadSwitch    JSONLRecordKind = "head_switch"
	JSONLKindSoftDelete    JSONLRecordKind = "soft_delete"
	JSONLKindEventSeq      JSONLRecordKind = "event_seq"
)

// JSONLRecord represents one immutable line in a session's append-only JSONL DAG log.
// It is lossless for SQLStore reconstruction and backward-compatible with FUN-109 DAGEntry lines.
type JSONLRecord struct {
	// SQLStore mirror fields
	Kind        JSONLRecordKind    `json:"kind,omitempty"`
	SessionID   string             `json:"session_id,omitempty"`
	OwnerID     string             `json:"owner_id,omitempty"`
	ContentRev  int64              `json:"content_rev,omitempty"`
	EventSeq    uint64             `json:"event_seq,omitempty"`
	HeadEntryID string             `json:"head_entry_id,omitempty"`
	Session     *spi.SessionRecord `json:"session,omitempty"`
	Patch       *spi.MetadataPatch `json:"patch,omitempty"`
	Message     *spi.MessageRecord `json:"message,omitempty"`
	TS          string             `json:"ts,omitempty"`

	// FUN-109 react.DAGEntry compatibility fields (read during RebuildFromJSONL)
	ID        string          `json:"id,omitempty"`
	ParentID  string          `json:"parent_id,omitempty"`
	Type      string          `json:"type,omitempty"`
	SurfaceOp string          `json:"surface_op,omitempty"`
	TraceID   string          `json:"trace_id,omitempty"`
	Payload   json.RawMessage `json:"payload,omitempty"`
}

// RebuildReport summarizes a deterministic RebuildFromJSONL execution.
type RebuildReport struct {
	FilesProcessed   int
	SessionsRebuilt  int
	MessagesRebuilt  int
	TornLinesSkipped int
}

// JSONLFilePath returns the deterministic append-only JSONL file path for (ownerID, sessionID).
func JSONLFilePath(dir, ownerID, sessionID string) string {
	sum := sha256.Sum256([]byte(ownerID + "\x00" + sessionID))
	prefix := hex.EncodeToString(sum[:6])
	safe := sanitizeFilename(sessionID)
	return filepath.Join(dir, prefix+"-"+safe+".jsonl")
}

func sanitizeFilename(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	res := b.String()
	if res == "" {
		return "session"
	}
	if len(res) > 64 {
		return res[:64]
	}
	return res
}

func (s *SQLStore) appendJSONL(ownerID, sessionID string, rec JSONLRecord) error {
	if s.jsonlDir == "" {
		return nil
	}
	s.jsonlMu.Lock()
	defer s.jsonlMu.Unlock()

	if err := os.MkdirAll(s.jsonlDir, 0o700); err != nil {
		return fmt.Errorf("store: create jsonl dir: %w", err)
	}
	if rec.TS == "" {
		rec.TS = formatTS(s.clock())
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("store: marshal jsonl record: %w", err)
	}
	raw = append(raw, '\n')

	p := JSONLFilePath(s.jsonlDir, ownerID, sessionID)
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("store: open jsonl file: %w", err)
	}
	defer f.Close()
	if err := f.Chmod(0o600); err != nil {
		return fmt.Errorf("store: chmod jsonl file: %w", err)
	}
	if _, err := f.Write(raw); err != nil {
		return fmt.Errorf("store: write jsonl record: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("store: sync jsonl file: %w", err)
	}
	return nil
}

// RebuildFromJSONL deterministically rebuilds all sessions, messages, content_rev,
// event_seq, soft-delete markers, and SQLite FTS5 indexes from append-only JSONL DAG
// files stored in jsonlDir (defaulting to the store's configured JSONLDir when empty).
// Supports both SQLStore JSONL mirror logs and standalone FUN-109 react.DAGEntry files.
func (s *SQLStore) RebuildFromJSONL(ctx context.Context, jsonlDir string) (RebuildReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return RebuildReport{}, err
	}
	start := time.Now()
	defer s.metrics.ObserveQuery(string(s.dialect), "rebuild_from_jsonl", start)

	dir := strings.TrimSpace(jsonlDir)
	if dir == "" {
		dir = s.jsonlDir
	}
	if dir == "" {
		return RebuildReport{}, fmt.Errorf("%w: jsonlDir is required", spi.ErrInvalidArgument)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return RebuildReport{}, fmt.Errorf("store: read jsonl dir %q: %w", dir, err)
	}

	var files []string
	for _, de := range entries {
		if de.IsDir() || !strings.HasSuffix(de.Name(), ".jsonl") {
			continue
		}
		files = append(files, filepath.Join(dir, de.Name()))
	}
	slices.Sort(files)

	rebuilt := make(map[string]*rebuildSessionAcc)
	var sessionOrder []string
	var report RebuildReport

	for _, fpath := range files {
		report.FilesProcessed++
		if err := parseJSONLFile(fpath, rebuilt, &sessionOrder, &report); err != nil {
			return report, err
		}
	}

	if s.dialect == DialectSQLite {
		s.writeMu.Lock()
		defer s.writeMu.Unlock()
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return report, fmt.Errorf("store: begin rebuild tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	// Clear rebuildable tables cleanly in FK-safe order.
	clearStmts := []string{
		`DELETE FROM messages`,
		`DELETE FROM sessions`,
	}
	if s.dialect == DialectSQLite {
		clearStmts = append(clearStmts, `DELETE FROM sessions_fts`, `DELETE FROM messages_fts`)
	}
	for _, st := range clearStmts {
		if _, err := tx.ExecContext(ctx, st); err != nil {
			return report, fmt.Errorf("store: clear table during rebuild: %w", err)
		}
	}

	for _, sid := range sessionOrder {
		rs := rebuilt[sid]
		if rs == nil {
			continue
		}
		if err := s.insertSessionTx(ctx, tx, rs.rec); err != nil {
			return report, fmt.Errorf("store: rebuild session %q: %w", sid, err)
		}
		report.SessionsRebuilt++
		for idx, msg := range rs.messages {
			if err := s.insertMessageTx(ctx, tx, msg, int64(idx+1), rs.rec.DeletedAt == nil); err != nil {
				return report, fmt.Errorf("store: rebuild message %q: %w", msg.ID, err)
			}
			report.MessagesRebuilt++
		}
	}

	if err := tx.Commit(); err != nil {
		return report, fmt.Errorf("store: commit rebuild tx: %w", err)
	}
	return report, nil
}

type rebuildSessionAcc struct {
	rec      spi.SessionRecord
	messages []spi.MessageRecord
	msgByID  map[string]struct{}
}

func parseJSONLFile(
	fpath string,
	rebuilt map[string]*rebuildSessionAcc,
	sessionOrder *[]string,
	report *RebuildReport,
) error {
	f, err := os.Open(fpath)
	if err != nil {
		return fmt.Errorf("store: open jsonl %q: %w", fpath, err)
	}
	defer f.Close()

	baseSessionID := strings.TrimSuffix(filepath.Base(fpath), ".jsonl")
	defaultOwner := "local"

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)

	ensureSession := func(id, owner string, ts time.Time) *rebuildSessionAcc {
		if rs, ok := rebuilt[id]; ok {
			return rs
		}
		if owner == "" {
			owner = defaultOwner
		}
		if ts.IsZero() {
			ts = time.Now().UTC()
		}
		rs := &rebuildSessionAcc{
			rec: spi.SessionRecord{
				ID:           id,
				OwnerID:      owner,
				ContentRev:   1,
				Visibility:   spi.VisibilityDefault,
				CreatedAt:    ts,
				UpdatedAt:    ts,
				LastActiveAt: ts,
			},
			msgByID: make(map[string]struct{}),
		}
		rebuilt[id] = rs
		*sessionOrder = append(*sessionOrder, id)
		return rs
	}

	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var rec JSONLRecord
		if err := json.Unmarshal(line, &rec); err != nil {
			// Tolerate torn trailing line from abrupt power loss.
			report.TornLinesSkipped++
			continue
		}
		ts := parseTS(rec.TS)

		if rec.Kind != "" {
			switch rec.Kind {
			case JSONLKindSessionCreate:
				if rec.Session == nil {
					continue
				}
				sr := *rec.Session
				if sr.ContentRev <= 0 {
					sr.ContentRev = 1
				}
				if sr.Visibility == "" {
					sr.Visibility = spi.VisibilityDefault
				}
				rs := ensureSession(sr.ID, sr.OwnerID, sr.CreatedAt)
				rs.rec = sr
			case JSONLKindMetadataPatch:
				rs := ensureSession(rec.SessionID, rec.OwnerID, ts)
				if rec.Patch != nil {
					applyMetadataPatchToRecord(&rs.rec, *rec.Patch, ts)
				}
			case JSONLKindMessageAppend:
				if rec.Message == nil {
					continue
				}
				sid := rec.SessionID
				if sid == "" {
					sid = rec.Message.SessionID
				}
				oid := rec.OwnerID
				if oid == "" {
					oid = rec.Message.OwnerID
				}
				rs := ensureSession(sid, oid, rec.Message.CreatedAt)
				if _, dup := rs.msgByID[rec.Message.ID]; !dup {
					rs.msgByID[rec.Message.ID] = struct{}{}
					rs.messages = append(rs.messages, *rec.Message)
				}
				rs.rec.HeadEntryID = rec.Message.ID
				if rec.ContentRev > rs.rec.ContentRev {
					rs.rec.ContentRev = rec.ContentRev
				} else {
					rs.rec.ContentRev++
				}
				if rec.Message.Tainted {
					rs.rec.Tainted = true
				}
				if !ts.IsZero() {
					rs.rec.UpdatedAt = ts
					rs.rec.LastActiveAt = ts
				}
			case JSONLKindHeadSwitch:
				rs := ensureSession(rec.SessionID, rec.OwnerID, ts)
				rs.rec.HeadEntryID = rec.HeadEntryID
				if rec.ContentRev > rs.rec.ContentRev {
					rs.rec.ContentRev = rec.ContentRev
				} else {
					rs.rec.ContentRev++
				}
				if !ts.IsZero() {
					rs.rec.UpdatedAt = ts
					rs.rec.LastActiveAt = ts
				}
			case JSONLKindSoftDelete:
				rs := ensureSession(rec.SessionID, rec.OwnerID, ts)
				if ts.IsZero() {
					ts = time.Now().UTC()
				}
				del := ts
				rs.rec.DeletedAt = &del
				rs.rec.UpdatedAt = del
			case JSONLKindEventSeq:
				rs := ensureSession(rec.SessionID, rec.OwnerID, ts)
				if rec.EventSeq > rs.rec.EventSeq {
					rs.rec.EventSeq = rec.EventSeq
				}
			}
			continue
		}

		// Native FUN-109 react.DAGEntry compatibility mode.
		if rec.Type != "" {
			if rec.Type == "session_meta" {
				var meta struct {
					SessionID    string `json:"session_id"`
					OwnerID      string `json:"owner_id"`
					Title        string `json:"title"`
					WorkspaceDir string `json:"workspace_dir"`
				}
				_ = json.Unmarshal(rec.Payload, &meta)
				if meta.SessionID != "" {
					baseSessionID = meta.SessionID
				}
				if meta.OwnerID != "" {
					defaultOwner = meta.OwnerID
				}
				rs := ensureSession(baseSessionID, defaultOwner, ts)
				if meta.Title != "" {
					rs.rec.Title = meta.Title
				}
				if meta.WorkspaceDir != "" {
					rs.rec.WorkspaceDir = meta.WorkspaceDir
				}
				continue
			}

			rs := ensureSession(baseSessionID, defaultOwner, ts)
			content := extractFUN109Text(rec.Payload)
			msg := spi.MessageRecord{
				ID:        rec.ID,
				SessionID: rs.rec.ID,
				OwnerID:   rs.rec.OwnerID,
				ParentID:  rec.ParentID,
				Role:      rec.Type,
				SurfaceOp: rec.SurfaceOp,
				Content:   content,
				Payload:   rec.Payload,
				TraceID:   rec.TraceID,
				CreatedAt: ts,
			}
			if msg.ID != "" {
				if _, dup := rs.msgByID[msg.ID]; !dup {
					rs.msgByID[msg.ID] = struct{}{}
					rs.messages = append(rs.messages, msg)
				}
				rs.rec.HeadEntryID = msg.ID
				rs.rec.ContentRev++
				if !ts.IsZero() {
					rs.rec.UpdatedAt = ts
					rs.rec.LastActiveAt = ts
				}
			}
		}
	}
	return sc.Err()
}

func extractFUN109Text(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var payload struct {
		Text    string `json:"text"`
		Summary string `json:"summary"`
		Message *struct {
			Content []struct {
				Text              string `json:"text"`
				ToolResultContent string `json:"tool_result_content"`
			} `json:"content"`
		} `json:"message"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return ""
	}
	var parts []string
	if payload.Text != "" {
		parts = append(parts, payload.Text)
	}
	if payload.Summary != "" {
		parts = append(parts, payload.Summary)
	}
	if payload.Message != nil {
		for _, p := range payload.Message.Content {
			if p.Text != "" {
				parts = append(parts, p.Text)
			}
			if p.ToolResultContent != "" {
				parts = append(parts, p.ToolResultContent)
			}
		}
	}
	return strings.Join(parts, "\n")
}

func applyMetadataPatchToRecord(rec *spi.SessionRecord, patch spi.MetadataPatch, ts time.Time) {
	if patch.Title != nil {
		rec.Title = *patch.Title
	}
	if patch.Pinned != nil {
		rec.Pinned = *patch.Pinned
	}
	if patch.Archived != nil {
		rec.Archived = *patch.Archived
	}
	if patch.SortOrder != nil {
		rec.SortOrder = *patch.SortOrder
	}
	if patch.IsPublic != nil {
		rec.IsPublic = *patch.IsPublic
	}
	if patch.Taxonomy != nil {
		rec.Taxonomy = slices.Clone(*patch.Taxonomy)
	}
	if patch.Intent != nil {
		rec.Intent = *patch.Intent
	}
	if patch.Visibility != nil {
		rec.Visibility = *patch.Visibility
	}
	if !ts.IsZero() {
		rec.UpdatedAt = ts
	}
}

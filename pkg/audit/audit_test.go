package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/peter061112/gag/pkg/telemetry"
)

// TC-GAG-OBS-004: Allowlist schema, URL query/userinfo & auth header stripping,
// 0600 permissions, cross-file rotation anchor continuity, and VerifyFiles pass.
func TestTamperProofAuditHashChainRotationAndVerifyCLI(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "audit-logs")
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)

	sink, err := NewFileSink(FileSinkConfig{
		Dir:          dir,
		Prefix:       "gag-audit",
		MaxFileBytes: 900, // force multiple rotations across ~12 entries
		FailClosed:   true,
		Clock:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewFileSink failed: %v", err)
	}

	ctx := context.Background()
	for i := 0; i < 12; i++ {
		highRisk := i%3 == 0
		ev := Event{
			EventType:           "tool.exec",
			ActorID:             "acme:alice",
			TenantID:            "acme",
			SessionID:           "sess-1",
			RunID:               "run-1",
			TraceID:             "4bf92f3577b34da6a3ce929d0e0e4736",
			ToolName:            "http_fetch",
			RedactedArgsSummary: fmt.Sprintf(`fetch https://admin:supersecret@api.example.org/v1/items?api_key=leak123&p=%d#top -H "Authorization: Bearer tok-secret-%d" -H "X-API-Key: key-%d" -H "Cookie: sid=cookie-%d" {"Authorization":"Bearer json-leak"}`, i, i, i, i),
			ArgsSHA256:          "deadbeef",
			ApprovalID:          fmt.Sprintf("apr-%d", i),
			ApprovalDecision:    "allow_once",
			ApprovalActor:       "acme:approver",
			TaintLabels:         []string{"untrusted_web"},
			DurationMS:          int64(10 + i),
			ExitCode:            0,
			TokenUsage:          &TokenUsage{InputTokens: 100, OutputTokens: 50, CostUSD: 0.002},
		}
		if err := sink.Record(ctx, ev, highRisk); err != nil {
			t.Fatalf("Record %d failed: %v", i, err)
		}
	}
	if err := sink.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	// Idempotent Close.
	if err := sink.Close(); err != nil {
		t.Fatalf("second Close failed: %v", err)
	}

	files := sink.Files()
	if len(files) < 3 {
		t.Fatalf("expected at least 3 rotated audit files, got %d: %v", len(files), files)
	}

	// Verify 0600 permissions and complete stripping of URL userinfo/query and auth headers.
	for _, f := range files {
		fi, err := os.Lstat(f)
		if err != nil {
			t.Fatalf("Lstat(%q) failed: %v", f, err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("file %q mode = %04o, want 0600", f, fi.Mode().Perm())
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("ReadFile(%q) failed: %v", f, err)
		}
		content := string(raw)
		for _, forbidden := range []string{
			"admin:supersecret",
			"api_key=leak123",
			"#top",
			"tok-secret-",
			"json-leak",
			"sid=cookie-",
			"X-API-Key",
			"Authorization",
			"Cookie",
		} {
			if strings.Contains(content, forbidden) {
				t.Fatalf("secret/header %q leaked into audit file %q:\n%s", forbidden, f, content)
			}
		}
		if !strings.Contains(content, "https://api.example.org/v1/items") {
			t.Fatalf("expected sanitized URL path preserved in %q", f)
		}
	}

	// Offline chain verification across all rotated files must pass.
	report, err := VerifyFiles(files...)
	if err != nil {
		t.Fatalf("VerifyFiles failed: %v", err)
	}
	if !report.Valid || report.FilesChecked != len(files) || report.EntriesChecked != 12 || report.FirstSeq != 1 || report.LastSeq != 12 || report.FinalHash == "" {
		t.Fatalf("unexpected VerifyReport: %+v", report)
	}
}

// TC-GAG-OBS-005: Detect 1-byte tamper in file 2, deleted middle line in file 1,
// and broken cross-file prev_hash anchor in file 3 with exact file + line reporting.
func TestAuditVerifyDetectsTamperDeletionAndAnchorBreak(t *testing.T) {
	makeChain := func(t *testing.T) []string {
		t.Helper()
		dir := t.TempDir()
		sink, err := NewFileSink(FileSinkConfig{
			Dir:          dir,
			MaxFileBytes: 1200, // ~3 lines per file -> 3+ files for 10 events
			FailClosed:   true,
		})
		if err != nil {
			t.Fatalf("NewFileSink failed: %v", err)
		}
		for i := 0; i < 10; i++ {
			if err := sink.Record(context.Background(), Event{
				EventType:           "policy.decision",
				ActorID:             "u1",
				ToolName:            "write_file",
				RedactedArgsSummary: fmt.Sprintf("entry-%02d payload padding for rotation", i),
			}, true); err != nil {
				t.Fatalf("Record %d failed: %v", i, err)
			}
		}
		if err := sink.Close(); err != nil {
			t.Fatalf("Close failed: %v", err)
		}
		files := sink.Files()
		if len(files) < 3 {
			t.Fatalf("expected >= 3 rotated files, got %d", len(files))
		}
		if _, err := VerifyFiles(files...); err != nil {
			t.Fatalf("baseline VerifyFiles failed: %v", err)
		}
		return files
	}

	// Case 1: 1-byte tamper in file 2 line 1.
	t.Run("one_byte_tamper_file2", func(t *testing.T) {
		files := makeChain(t)
		raw, _ := os.ReadFile(files[1])
		tampered := strings.Replace(string(raw), "policy.decision", "policy.decisioX", 1)
		if tampered == string(raw) {
			t.Fatalf("failed to inject 1-byte tamper")
		}
		_ = os.WriteFile(files[1], []byte(tampered), 0o600)

		_, err := VerifyFiles(files...)
		var ve *VerifyError
		if !errors.As(err, &ve) {
			t.Fatalf("expected VerifyError, got %v", err)
		}
		if ve.File != files[1] || ve.Line != 1 || ve.Reason != "hash_mismatch" {
			t.Fatalf("unexpected VerifyError: %+v (%v)", ve, ve.Error())
		}
	})

	// Case 2: Delete middle line (line 2) in file 1.
	t.Run("delete_middle_line_file1", func(t *testing.T) {
		files := makeChain(t)
		raw, _ := os.ReadFile(files[0])
		lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
		if len(lines) < 3 {
			t.Fatalf("expected >= 3 lines in file 1, got %d", len(lines))
		}
		// Remove line index 1 (line 2).
		kept := append(lines[:1], lines[2:]...)
		_ = os.WriteFile(files[0], []byte(strings.Join(kept, "\n")+"\n"), 0o600)

		_, err := VerifyFiles(files...)
		var ve *VerifyError
		if !errors.As(err, &ve) {
			t.Fatalf("expected VerifyError, got %v", err)
		}
		if ve.File != files[0] || ve.Line != 2 || !strings.HasPrefix(ve.Reason, "seq_gap") {
			t.Fatalf("unexpected VerifyError for deleted line: %+v", ve)
		}
	})

	// Case 3: Corrupt cross-file prev_hash anchor on line 1 of file 3.
	t.Run("corrupt_cross_file_anchor_file3", func(t *testing.T) {
		files := makeChain(t)
		raw, _ := os.ReadFile(files[2])
		lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
		var ev Event
		if err := json.Unmarshal([]byte(lines[0]), &ev); err != nil {
			t.Fatalf("unmarshal line 0: %v", err)
		}
		ev.PrevHash = strings.Repeat("f", 64)
		// Even recompute entry_hash so only the cross-file anchor disagrees!
		ev.EntryHash, _ = ComputeEntryHash(ev)
		rewritten, _ := json.Marshal(ev)
		lines[0] = string(rewritten)
		_ = os.WriteFile(files[2], []byte(strings.Join(lines, "\n")+"\n"), 0o600)

		_, err := VerifyFiles(files...)
		var ve *VerifyError
		if !errors.As(err, &ve) {
			t.Fatalf("expected VerifyError, got %v", err)
		}
		if ve.File != files[2] || ve.Line != 1 || ve.Reason != "anchor_mismatch" {
			t.Fatalf("unexpected VerifyError for anchor break: %+v", ve)
		}
	})

	// Case 4: Unknown field injection caught by strict allowlist decoder.
	t.Run("unknown_field_rejected", func(t *testing.T) {
		files := makeChain(t)
		raw, _ := os.ReadFile(files[0])
		injected := strings.Replace(string(raw), `{"seq":1,`, `{"seq":1,"extra_bad":true,`, 1)
		_ = os.WriteFile(files[0], []byte(injected), 0o600)
		_, err := VerifyFiles(files...)
		var ve *VerifyError
		if !errors.As(err, &ve) || ve.Reason != "invalid_json" {
			t.Fatalf("expected invalid_json VerifyError for unknown field, got %v", err)
		}
	})
}

// TC-GAG-OBS-006: Fail-closed high-risk blocking on I/O failure + bounded async queue drop accounting.
func TestAuditFailClosedBlockingAndAsyncDropAccounting(t *testing.T) {
	reg := telemetry.NewRegistry()
	metrics, err := telemetry.NewStandardMetrics(reg)
	if err != nil {
		t.Fatalf("NewStandardMetrics failed: %v", err)
	}

	// Part 1: High-risk FailClosed blocks action when write fails (side-effect count == 0).
	var failWrites atomic.Bool
	failWrites.Store(true)
	sink, err := NewFileSink(FileSinkConfig{
		Dir:            t.TempDir(),
		FailClosed:     true,
		AsyncQueueSize: 8,
		DroppedMetric:  metrics.AuditEventsDroppedTotal,
		WriteHook: func(path string, line []byte) error {
			if failWrites.Load() {
				return errors.New("simulated ENOSPC disk full")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewFileSink failed: %v", err)
	}

	sideEffects := 0
	if err := sink.Record(context.Background(), Event{EventType: "approval.decision", ActorID: "u1"}, true); err == nil {
		sideEffects++
	}
	if sideEffects != 0 {
		t.Fatalf("high-risk fail-closed did not block side effect on disk failure")
	}

	// Verify chain remains clean when writes resume (seq starts at 1, not 2!).
	failWrites.Store(false)
	if err := sink.Record(context.Background(), Event{EventType: "approval.decision", ActorID: "u1"}, true); err != nil {
		t.Fatalf("Record after recovery failed: %v", err)
	}
	_ = sink.Close()
	rep, err := VerifyFiles(sink.Files()...)
	if err != nil || rep.EntriesChecked != 1 || rep.FirstSeq != 1 {
		t.Fatalf("chain after failed high-risk rollback invalid: rep=%+v err=%v", rep, err)
	}

	// Part 2: Blocked async writer + 3x queue flood -> non-blocking & exact gag_audit_events_dropped_total.
	blockRelease := make(chan struct{})
	firstEntered := make(chan struct{}, 1)
	queueCap := 8
	sink2, err := NewFileSink(FileSinkConfig{
		Dir:            t.TempDir(),
		FailClosed:     true,
		AsyncQueueSize: queueCap,
		DroppedMetric:  metrics.AuditEventsDroppedTotal,
		WriteHook: func(path string, line []byte) error {
			select {
			case firstEntered <- struct{}{}:
			default:
			}
			<-blockRelease
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewFileSink 2 failed: %v", err)
	}

	// Prime worker goroutine so it blocks inside WriteHook.
	if err := sink2.Record(context.Background(), Event{EventType: "normal.prime"}, false); err != nil {
		t.Fatalf("prime Record failed: %v", err)
	}
	<-firstEntered

	// Flood 3x queueCap normal events without blocking.
	burst := queueCap * 3
	droppedCalls := 0
	for i := 0; i < burst; i++ {
		err := sink2.Record(context.Background(), Event{EventType: "normal.burst"}, false)
		if errors.Is(err, ErrAuditQueueFull) {
			droppedCalls++
		} else if err != nil {
			t.Fatalf("unexpected error during burst: %v", err)
		}
	}
	close(blockRelease)
	if err := sink2.Close(); err != nil {
		t.Fatalf("Close sink2 failed: %v", err)
	}

	wantDropped := burst - queueCap
	if droppedCalls != wantDropped {
		t.Fatalf("droppedCalls = %d, want %d", droppedCalls, wantDropped)
	}
	if sink2.DroppedCount() != uint64(wantDropped) {
		t.Fatalf("sink2.DroppedCount() = %d, want %d", sink2.DroppedCount(), wantDropped)
	}
	if gotMetric := metrics.AuditEventsDroppedTotal.Value(); gotMetric != float64(wantDropped) {
		t.Fatalf("gag_audit_events_dropped_total = %v, want %d", gotMetric, wantDropped)
	}
}

// TC-GAG-OBS-007: 24-goroutine -race regression with concurrent metrics, tracing,
// sync+async audit writes, and multiple rotations verified end-to-end.
func TestObservabilityAndAuditHighConcurrencyRegression(t *testing.T) {
	reg := telemetry.NewRegistry()
	metrics, err := telemetry.NewStandardMetrics(reg)
	if err != nil {
		t.Fatalf("NewStandardMetrics failed: %v", err)
	}
	memExp := &telemetry.MemSpanExporter{}
	tracer := telemetry.NewTracer(telemetry.TracerConfig{Exporter: memExp})

	sink, err := NewFileSink(FileSinkConfig{
		Dir:            t.TempDir(),
		MaxFileBytes:   2048,
		AsyncQueueSize: 4096,
		FailClosed:     true,
		DroppedMetric:  metrics.AuditEventsDroppedTotal,
	})
	if err != nil {
		t.Fatalf("NewFileSink failed: %v", err)
	}

	const workers = 24
	const perWorker = 20
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				_, sp := tracer.Start(context.Background(), "concurrent.op", telemetry.IntAttr("worker", int64(id)))
				metrics.ToolCallsTotal.Inc("workspace_ro", "ok")
				metrics.ToolExecutionDurationSeconds.Observe(0.005, "workspace_ro")
				ev := Event{
					EventType:           "tool.exec",
					ActorID:             fmt.Sprintf("user-%d", id),
					TraceID:             sp.TraceContext().TraceID,
					ToolName:            "read_file",
					RedactedArgsSummary: fmt.Sprintf("worker=%d iter=%d", id, i),
				}
				highRisk := i%5 == 0
				if err := sink.Record(context.Background(), ev, highRisk); err != nil {
					t.Errorf("worker %d iter %d Record failed: %v", id, i, err)
				}
				sp.End()
			}
		}(w)
	}
	wg.Wait()

	if err := sink.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	files := sink.Files()
	if len(files) < 2 {
		t.Fatalf("expected multiple rotated files under concurrency, got %d", len(files))
	}
	report, err := VerifyFiles(files...)
	if err != nil {
		t.Fatalf("VerifyFiles failed after 24-goroutine regression: %v", err)
	}
	wantTotal := workers * perWorker
	if report.EntriesChecked != wantTotal || report.FirstSeq != 1 || report.LastSeq != uint64(wantTotal) {
		t.Fatalf("unexpected VerifyReport: %+v (want %d entries)", report, wantTotal)
	}
	if len(memExp.Spans()) != wantTotal {
		t.Fatalf("expected %d exported spans, got %d", wantTotal, len(memExp.Spans()))
	}
}

func TestMemSinkDailyRotationSymlinkAndEdgeErrors(t *testing.T) {
	// MemSink smoke + closed error.
	ms := NewMemSink()
	if err := ms.Record(context.Background(), Event{EventType: "test.ev", RedactedArgsSummary: "https://u:p@example.com/a?q=1"}, false); err != nil {
		t.Fatalf("MemSink.Record failed: %v", err)
	}
	evs := ms.Events()
	if len(evs) != 1 || evs[0].Seq != 1 || evs[0].PrevHash != GenesisHash || strings.Contains(evs[0].RedactedArgsSummary, "u:p") {
		t.Fatalf("unexpected MemSink event: %+v", evs)
	}
	_ = ms.Close()
	if err := ms.Record(context.Background(), Event{EventType: "after.close"}, false); !errors.Is(err, ErrSinkClosed) {
		t.Fatalf("expected ErrSinkClosed, got %v", err)
	}

	// Symlink directory rejected by NewFileSink & symlink file rejected by VerifyFiles.
	realDir := t.TempDir()
	linkDir := filepath.Join(t.TempDir(), "symlink-dir")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatalf("os.Symlink failed: %v", err)
	}
	if _, err := NewFileSink(FileSinkConfig{Dir: linkDir}); !errors.Is(err, ErrSymlinkNotAllowed) {
		t.Fatalf("expected ErrSymlinkNotAllowed for symlink dir, got %v", err)
	}

	realFile := filepath.Join(realDir, "real.jsonl")
	_ = os.WriteFile(realFile, []byte("{}\n"), 0o600)
	linkFile := filepath.Join(realDir, "link.jsonl")
	_ = os.Symlink(realFile, linkFile)
	if _, err := VerifyFiles(linkFile); !errors.Is(err, ErrSymlinkNotAllowed) {
		t.Fatalf("expected ErrSymlinkNotAllowed in VerifyFiles, got %v", err)
	}

	// UTC daily rotation test.
	day := time.Date(2026, 12, 25, 23, 59, 59, 0, time.UTC)
	var mu sync.Mutex
	sink, err := NewFileSink(FileSinkConfig{
		Dir:        t.TempDir(),
		FailClosed: true,
		Clock: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return day
		},
	})
	if err != nil {
		t.Fatalf("NewFileSink daily failed: %v", err)
	}
	_ = sink.Record(context.Background(), Event{EventType: "day1"}, true)
	mu.Lock()
	day = day.Add(5 * time.Second) // crosses midnight UTC into 2026-12-26
	mu.Unlock()
	_ = sink.Record(context.Background(), Event{EventType: "day2"}, true)
	_ = sink.Close()

	files := sink.Files()
	if len(files) != 2 || !strings.Contains(files[0], "2026-12-25") || !strings.Contains(files[1], "2026-12-26") {
		t.Fatalf("expected UTC daily rotation into 2 dated files, got %v", files)
	}
	if _, err := VerifyFiles(files...); err != nil {
		t.Fatalf("VerifyFiles across daily rotation failed: %v", err)
	}

	// VerifyFiles edge errors: empty paths, empty file, blank line, trailing garbage.
	if _, err := VerifyFiles(); err == nil {
		t.Fatalf("expected error for empty VerifyFiles call")
	}
	emptyFile := filepath.Join(realDir, "empty.jsonl")
	_ = os.WriteFile(emptyFile, nil, 0o600)
	if _, err := VerifyFiles(emptyFile); err == nil {
		t.Fatalf("expected error for empty audit file")
	}
	blankFile := filepath.Join(realDir, "blank.jsonl")
	_ = os.WriteFile(blankFile, []byte("\n"), 0o600)
	if _, err := VerifyFiles(blankFile); err == nil {
		t.Fatalf("expected error for blank line")
	}
	// UTF-8 rune truncation & trailing punctuation URL sanitization check.
	longCN := strings.Repeat("中", 20)
	if got := SanitizeText(longCN, 5); got != "中中中中中" {
		t.Fatalf("UTF-8 rune truncation failed: %q", got)
	}
	if got := SanitizeText("", 10); got != "" {
		t.Fatalf("empty SanitizeText should return empty")
	}
	if got := SanitizeText("see https://u:p@example.org/p?secret=1.", 0); got != "see https://example.org/p." {
		t.Fatalf("URL trailing punctuation strip mismatch: %q", got)
	}
	sanEv := SanitizeEvent(Event{RedactedArgsSummary: "ok"}, 0)
	if sanEv.RedactedArgsSummary != "ok" {
		t.Fatalf("SanitizeEvent default max runes failed")
	}

	// VerifyError Error() and Unwrap() + VerifyFiles error paths.
	veWithErr := &VerifyError{File: "a.jsonl", Line: 2, Seq: 3, Reason: "invalid_json", Err: errors.New("bad")}
	if !strings.Contains(veWithErr.Error(), "a.jsonl:2") || veWithErr.Unwrap() == nil {
		t.Fatalf("VerifyError formatting/unwrap failed: %q", veWithErr.Error())
	}
	vePlain := &VerifyError{File: "a.jsonl", Line: 2, Seq: 3, Reason: "hash_mismatch"}
	if !strings.Contains(vePlain.Error(), "hash_mismatch") {
		t.Fatalf("VerifyError plain formatting failed: %q", vePlain.Error())
	}
	if _, err := VerifyFiles(filepath.Join(realDir, "does-not-exist.jsonl")); err == nil {
		t.Fatalf("expected stat_failed error")
	}
	trailFile := filepath.Join(realDir, "trail.jsonl")
	_ = os.WriteFile(trailFile, []byte(`{"seq":1,"ts":"2026-01-01T00:00:00Z","event_type":"x","prev_hash":"`+GenesisHash+`","entry_hash":"abc"} {"extra":1}`+"\n"), 0o600)
	if _, err := VerifyFiles(trailFile); err == nil {
		t.Fatalf("expected trailing_garbage error")
	}
	missingHashFile := filepath.Join(realDir, "nohash.jsonl")
	_ = os.WriteFile(missingHashFile, []byte(`{"seq":1,"ts":"2026-01-01T00:00:00Z","event_type":"x","prev_hash":"`+GenesisHash+`"}`+"\n"), 0o600)
	if _, err := VerifyFiles(missingHashFile); err == nil {
		t.Fatalf("expected missing_entry_hash error")
	}

	// NewFileSink invalid Dir (empty or file instead of dir).
	if _, err := NewFileSink(FileSinkConfig{}); err == nil {
		t.Fatalf("expected error for empty Dir")
	}
	if _, err := NewFileSink(FileSinkConfig{Dir: realFile}); err == nil {
		t.Fatalf("expected error when Dir is a file")
	}

	// Cancelled context & Record after Close on FileSink & MemSink.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := ms.Record(cctx, Event{EventType: "c"}, false); !errors.Is(err, context.Canceled) {
		t.Fatalf("MemSink expected canceled")
	}
	if err := sink.Record(cctx, Event{EventType: "c"}, true); !errors.Is(err, context.Canceled) {
		t.Fatalf("FileSink expected canceled")
	}
	if err := sink.Record(context.Background(), Event{EventType: "after"}, true); !errors.Is(err, ErrSinkClosed) {
		t.Fatalf("FileSink highRisk after Close expected ErrSinkClosed, got %v", err)
	}
	if err := sink.Record(context.Background(), Event{EventType: "after"}, false); !errors.Is(err, ErrSinkClosed) {
		t.Fatalf("FileSink async after Close expected ErrSinkClosed, got %v", err)
	}

	// Async write failure increments DroppedCount and DroppedMetric.
	reg := telemetry.NewRegistry()
	sm, _ := telemetry.NewStandardMetrics(reg)
	failAsyncSink, err := NewFileSink(FileSinkConfig{
		Dir:           t.TempDir(),
		DroppedMetric: sm.AuditEventsDroppedTotal,
		WriteHook: func(path string, line []byte) error {
			return errors.New("async io fail")
		},
	})
	if err != nil {
		t.Fatalf("NewFileSink failed: %v", err)
	}
	_ = failAsyncSink.Record(context.Background(), Event{EventType: "async.fail"}, false)
	_ = failAsyncSink.Close()
	if failAsyncSink.DroppedCount() != 1 || sm.AuditEventsDroppedTotal.Value() != 1 {
		t.Fatalf("expected async write error to increment drop counter, got %d / %v", failAsyncSink.DroppedCount(), sm.AuditEventsDroppedTotal.Value())
	}

	// rotateLocked: skips existing regular file and rejects pre-existing symlink at target path.
	rotDir := t.TempDir()
	fixedDay := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	existingFile := filepath.Join(rotDir, "audit-2026-12-25-0001.jsonl")
	_ = os.WriteFile(existingFile, []byte("occupied\n"), 0o600)
	skipSink, err := NewFileSink(FileSinkConfig{
		Dir:        rotDir,
		FailClosed: true,
		Clock:      func() time.Time { return fixedDay },
	})
	if err != nil {
		t.Fatalf("NewFileSink skip test failed: %v", err)
	}
	if err := skipSink.Record(context.Background(), Event{EventType: "skip.test"}, true); err != nil {
		t.Fatalf("skip Record failed: %v", err)
	}
	_ = skipSink.Close()
	if got := skipSink.Files(); len(got) != 1 || !strings.HasSuffix(got[0], "0002.jsonl") {
		t.Fatalf("expected rotation to skip occupied 0001 to 0002, got %v", got)
	}

	symRotDir := t.TempDir()
	symTarget := filepath.Join(symRotDir, "audit-2026-12-25-0001.jsonl")
	_ = os.Symlink(existingFile, symTarget)
	symSink, err := NewFileSink(FileSinkConfig{
		Dir:        symRotDir,
		FailClosed: true,
		Clock:      func() time.Time { return fixedDay },
	})
	if err != nil {
		t.Fatalf("NewFileSink symRotDir failed: %v", err)
	}
	if err := symSink.Record(context.Background(), Event{EventType: "sym.fail"}, true); !errors.Is(err, ErrSymlinkNotAllowed) {
		t.Fatalf("expected ErrSymlinkNotAllowed on symlink rotation target, got %v", err)
	}
	_ = symSink.Close()

	// ensureSecureDir error when parent path is a regular file.
	if _, err := NewFileSink(FileSinkConfig{Dir: filepath.Join(realFile, "subdir")}); err == nil {
		t.Fatalf("expected error creating audit dir under a file")
	}

	// VerifyFiles handles valid file without trailing newline and rejects directory read error.
	noNLDir := t.TempDir()
	noNLSink, _ := NewFileSink(FileSinkConfig{Dir: noNLDir, FailClosed: true})
	_ = noNLSink.Record(context.Background(), Event{EventType: "no.nl"}, true)
	_ = noNLSink.Close()
	rawNoNL, _ := os.ReadFile(noNLSink.Files()[0])
	trimmedNoNL := filepath.Join(noNLDir, "no-trailing-nl.jsonl")
	_ = os.WriteFile(trimmedNoNL, []byte(strings.TrimRight(string(rawNoNL), "\n")), 0o600)
	if rep, err := VerifyFiles(trimmedNoNL); err != nil || rep.EntriesChecked != 1 {
		t.Fatalf("VerifyFiles without trailing newline failed: rep=%+v err=%v", rep, err)
	}
	if _, err := VerifyFiles(noNLDir); err == nil {
		t.Fatalf("expected read_error verifying directory path")
	}
}

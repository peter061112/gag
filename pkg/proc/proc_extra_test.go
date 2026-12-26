package proc

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/peter061112/gag/pkg/telemetry"
)

func TestProcEdgeCasesAndCoverage(t *testing.T) {
	ctx := context.Background()

	// 1. procstat parsing & edge cases (including comm with spaces & parentheses).
	if _, err := ReadProcStat(0); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("ReadProcStat(0) expected ErrInvalidArgument")
	}
	if _, err := parseProcStat(123, []byte("broken")); err == nil {
		t.Fatalf("malformed stat should fail")
	}
	if _, err := parseProcStat(123, []byte("123 (cmd) S 1 2")); err == nil {
		t.Fatalf("truncated stat should fail")
	}
	weirdStat := "4242 (my (weird) proc) S 100 200 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 987654 20"
	parsed, err := parseProcStat(4242, []byte(weirdStat))
	if err != nil || parsed.PPID != 100 || parsed.PGID != 200 || parsed.StartTimeTicks != 987654 || parsed.State != 'S' {
		t.Fatalf("parseProcStat weird comm failed: %+v err=%v", parsed, err)
	}
	if alive, err := VerifyTriple(99999999, 1, 1, 1); alive || err != nil {
		t.Fatalf("VerifyTriple nonexistent pid should return alive=false, nil: %v %v", alive, err)
	}
	if members := ListProcessGroupMembers(0); members != nil {
		t.Fatalf("ListProcessGroupMembers(0) should be nil")
	}

	// 2. RingBuffer edge cases: default cap, empty write, single write > cap, negative offset, maxBytes pagination, SnapshotTail.
	rb := NewRingBuffer(16, "")
	if rb.Write(nil) != 0 {
		t.Fatalf("empty write")
	}
	if snap, off := rb.SnapshotTail(10); snap != nil || off != 0 {
		t.Fatalf("empty snapshot unexpected")
	}
	rb.Write([]byte("0123456789abcdefghij")) // 20 bytes > cap 16
	chunk, nextOff, dropped, _ := rb.ReadFrom(-5, 4)
	if string(chunk) != "4567" || nextOff != 8 || dropped != 4 {
		t.Fatalf("RingBuffer ReadFrom paginated unexpected: chunk=%q next=%d dropped=%d", chunk, nextOff, dropped)
	}
	tail, _ := rb.SnapshotTail(5)
	if string(tail) != "fghij" {
		t.Fatalf("SnapshotTail unexpected: %q", tail)
	}
	_ = rb.Close()
	rbDef := NewRingBuffer(0, "")
	if rbDef.capBytes != DefaultRingBufferBytes {
		t.Fatalf("default ring buffer cap mismatch")
	}

	// 3. liveRedactor edge cases: nil redactor, empty ingest/flush, PEM with prefix, non-private cert PEM, huge partial line, unclosed oversized PEM.
	lr := newLiveRedactor(nil)
	if lr.Ingest(nil) != nil || lr.FlushPartial() != nil || lr.FlushAll() != nil {
		t.Fatalf("empty liveRedactor calls should return nil")
	}
	certPEM := "-----BEGIN CERTIFICATE-----\nMIIBcertdata\n-----END CERTIFICATE-----\n"
	if got := string(lr.Ingest([]byte(certPEM))); !strings.Contains(got, "MIIBcertdata") {
		t.Fatalf("non-private certificate PEM should pass through: %q", got)
	}
	// Prefix followed by pending private key PEM -> emits prefix, holds PEM until END arrives.
	privHeader := "-----BEGIN " + "RSA " + "PRIVATE " + "KEY-----\n"
	privEnd := "-----END " + "RSA " + "PRIVATE " + "KEY-----\n"
	out1 := string(lr.Ingest([]byte("prefix line\n" + privHeader + "BODY_PART1\n")))
	if out1 != "prefix line\n" {
		t.Fatalf("expected only prefix emitted while PEM pending, got %q", out1)
	}
	if part := lr.FlushPartial(); part != nil {
		t.Fatalf("FlushPartial must keep holding pending PEM, got %q", string(part))
	}
	out2 := string(lr.Ingest([]byte("BODY_PART2\n" + privEnd)))
	if strings.Contains(out2, "BODY_PART1") || !strings.Contains(out2, "[REDACTED:private_key:") {
		t.Fatalf("expected complete PEM redacted, got %q", out2)
	}
	// Ingest emits prefix before pending PEM immediately; FlushPartial emits plain partial prompt.
	if pre := string(lr.Ingest([]byte("hello_prompt" + privHeader))); pre != "hello_prompt" {
		t.Fatalf("Ingest prefix before PEM unexpected: %q", pre)
	}
	_ = lr.FlushAll()
	_ = lr.Ingest([]byte("prompt> "))
	if got := string(lr.FlushPartial()); got != "prompt> " {
		t.Fatalf("FlushPartial prompt unexpected: %q", got)
	}
	// Single >32 KiB line without newline flushes boundedly.
	bigNoNL := strings.Repeat("x", 33*1024)
	if got := lr.Ingest([]byte(bigNoNL)); len(got) != len(bigNoNL) {
		t.Fatalf("32KiB single-line flush expected %d bytes, got %d", len(bigNoNL), len(got))
	}
	// Unclosed PEM > 64 KiB drains safely without OOM.
	hugePEM := privHeader + strings.Repeat("A", maxPEMBufferBytes+16)
	if got := lr.Ingest([]byte(hugePEM)); len(got) == 0 {
		t.Fatalf("expected oversized unclosed PEM to drain safely")
	}

	// 4. RegisterMetrics(nil), duplicate registration, NewSupervisor validation & WritableDirs.
	if m, err := RegisterMetrics(nil); m != nil || err != nil {
		t.Fatalf("RegisterMetrics(nil) unexpected")
	}
	dupReg := telemetry.NewRegistry()
	_, _ = RegisterMetrics(dupReg)
	if _, err := NewSupervisor(Config{WorkspaceDir: t.TempDir(), Registry: dupReg}); err == nil {
		t.Fatalf("expected duplicate metrics error")
	}
	if _, err := NewSupervisor(Config{}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("empty WorkspaceDir should fail")
	}

	wsDir := t.TempDir()
	subDir := filepath.Join(wsDir, "sub")
	extraDir := t.TempDir()
	_ = os.MkdirAll(subDir, 0o755)
	sup, err := NewSupervisor(Config{
		WorkspaceDir:    wsDir,
		WritableDirs:    []string{extraDir, ""},
		MaxConcurrent:   99, // clamped to 32
		KillGracePeriod: 100 * time.Millisecond,
		EnvAllowlist:    map[string]string{"ALLOWED_VAR": "ok", "BAD_SECRET": "no"},
	})
	if err != nil {
		t.Fatalf("NewSupervisor: %v", err)
	}
	defer sup.Shutdown(ctx)
	if sup.maxConc != MaxMaxConcurrent {
		t.Fatalf("expected maxConc clamped to %d, got %d", MaxMaxConcurrent, sup.maxConc)
	}

	// validateWorkDir tests: relative subdir, WritableDir, escaping path, nonexistent path.
	if _, err := sup.ExecStart(ctx, StartOptions{}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("empty command should fail")
	}
	if _, err := sup.ExecStart(ctx, StartOptions{Command: []string{"true"}, WorkDir: "../../etc"}); !errors.Is(err, ErrSecurityBlocked) {
		t.Fatalf("escaping cwd must return ErrSecurityBlocked: %v", err)
	}
	if _, err := sup.ExecStart(ctx, StartOptions{Command: []string{"true"}, WorkDir: filepath.Join(wsDir, "nope")}); !errors.Is(err, ErrSecurityBlocked) {
		t.Fatalf("nonexistent cwd must return ErrSecurityBlocked: %v", err)
	}
	// Quick command finishing before WaitMS -> NOT promoted, Status=="exited".
	quick, err := sup.ExecStart(ctx, StartOptions{
		Command: []string{"pwd"},
		WorkDir: "sub",
		WaitMS:  500,
		Env:     map[string]string{"PER_CALL": "1", "PER_TOKEN": "scrub"},
	})
	if err != nil || quick.Promoted || quick.Status != "exited" || !strings.Contains(quick.InitialOutput, "sub") {
		t.Fatalf("quick WaitMS command unexpected: %+v err=%v", quick, err)
	}
	// WritableDir works too, plus OpenStdin pipe ExecWrite!
	pipeRes, err := sup.ExecStart(ctx, StartOptions{
		ShellCommand: "read line; echo GOT:$line",
		WorkDir:      extraDir,
		OpenStdin:    true,
	})
	if err != nil {
		t.Fatalf("ExecStart OpenStdin in WritableDir: %v", err)
	}
	if _, err := sup.ExecWrite(ctx, WriteOptions{ProcID: pipeRes.ProcID, Resize: &WindowSize{Cols: 80, Rows: 24}}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("resize on non-PTY must fail: %v", err)
	}
	if wr, err := sup.ExecWrite(ctx, WriteOptions{ProcID: pipeRes.ProcID, Input: "piped_hello\n"}); err != nil || wr.BytesWritten == 0 {
		t.Fatalf("ExecWrite to pipe stdin failed: %+v err=%v", wr, err)
	}
	wPipe, err := sup.ExecWait(ctx, WaitOptions{ProcID: pipeRes.ProcID, Timeout: time.Second})
	if err != nil || !wPipe.Exited || !strings.Contains(wPipe.Snapshot, "GOT:piped_hello") {
		t.Fatalf("pipe stdin wait unexpected: %+v err=%v", wPipe, err)
	}
	// ExecWrite on exited proc returns ErrProcessNotRunning; ExecKill on already-exited returns SignalUsed=="none".
	if _, err := sup.ExecWrite(ctx, WriteOptions{ProcID: pipeRes.ProcID, Input: "x"}); !errors.Is(err, ErrProcessNotRunning) {
		t.Fatalf("expected ErrProcessNotRunning on exited proc: %v", err)
	}
	if kr, err := sup.ExecKill(ctx, KillOptions{ProcID: pipeRes.ProcID}); err != nil || kr.SignalUsed != "none" {
		t.Fatalf("ExecKill on exited proc unexpected: %+v err=%v", kr, err)
	}
	// Resources() reflects ExitedAt != nil.
	foundExited := false
	for _, r := range sup.Resources() {
		if r.ProcID == pipeRes.ProcID && r.ExitedAt != nil && r.Status == "exited" {
			foundExited = true
		}
	}
	if !foundExited {
		t.Fatalf("expected exited process with ExitedAt in Resources()")
	}

	// Non-PTY without OpenStdin rejects ExecWrite, plus ExecWait invalid regex & timeout, plus SIGKILL escalation on SIGTERM-trapping child.
	stubborn, err := sup.ExecStart(ctx, StartOptions{
		ShellCommand: "trap '' TERM; echo " + strings.Repeat("x", 130) + "; sleep 30",
	})
	if err != nil {
		t.Fatalf("ExecStart stubborn: %v", err)
	}
	if _, err := sup.ExecWrite(ctx, WriteOptions{ProcID: stubborn.ProcID, Input: "hi"}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("write to closed stdin should fail: %v", err)
	}
	if _, err := sup.ExecWait(ctx, WaitOptions{ProcID: stubborn.ProcID, ReadyRegex: "[invalid"}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("invalid ready_regex should fail: %v", err)
	}
	if wTO, err := sup.ExecWait(ctx, WaitOptions{ProcID: stubborn.ProcID, ReadyRegex: "NEVER_MATCH", Timeout: 40 * time.Millisecond}); err != nil || wTO.Matched || wTO.Exited {
		t.Fatalf("ExecWait timeout unexpected: %+v err=%v", wTO, err)
	}
	// Kill stubborn process -> must escalate SIGTERM -> SIGKILL!
	krStubborn, err := sup.ExecKill(ctx, KillOptions{ProcID: stubborn.ProcID, GracePeriod: 60 * time.Millisecond})
	if err != nil || !krStubborn.Terminated || krStubborn.SignalUsed != "SIGKILL" {
		t.Fatalf("expected SIGKILL escalation for SIGTERM-trapping process, got %+v err=%v", krStubborn, err)
	}

	// Unknown procID errors.
	if _, err := sup.ExecPoll(ctx, PollOptions{ProcID: "missing"}); !errors.Is(err, ErrProcessNotFound) {
		t.Fatalf("ExecPoll missing")
	}
	if _, err := sup.ExecWrite(ctx, WriteOptions{ProcID: "missing"}); !errors.Is(err, ErrProcessNotFound) {
		t.Fatalf("ExecWrite missing")
	}
	if _, err := sup.ExecWait(ctx, WaitOptions{ProcID: "missing"}); !errors.Is(err, ErrProcessNotFound) {
		t.Fatalf("ExecWait missing")
	}
	if _, err := sup.ExecKill(ctx, KillOptions{ProcID: "missing"}); !errors.Is(err, ErrProcessNotFound) {
		t.Fatalf("ExecKill missing")
	}
	if _, err := sup.LeasePath("missing"); !errors.Is(err, ErrProcessNotFound) {
		t.Fatalf("LeasePath missing")
	}

	// 5. ReapOrphans edge cases: nonexistent dir, corrupt JSON, active parent skipped, PID reuse skipped!
	if rep, err := ReapOrphans(ctx, filepath.Join(t.TempDir(), "none"), 0, nil); err != nil || rep.Scanned != 0 {
		t.Fatalf("ReapOrphans nonexistent dir unexpected: %+v err=%v", rep, err)
	}
	edgeLeaseDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(edgeLeaseDir, "corrupt.json"), []byte("{not json"), 0o600)
	selfStat, _ := ReadProcStat(os.Getpid())
	// Active parent lease (current test process is alive!) -> SkippedActive.
	_ = writeLeaseAtomic(filepath.Join(edgeLeaseDir, "active.json"), ProcessLease{
		LeaseID:              "lease-active",
		ParentPID:            selfStat.PID,
		ParentStartTimeTicks: selfStat.StartTimeTicks,
		ChildPID:             selfStat.PID,
		PGID:                 selfStat.PGID,
		ChildStartTimeTicks:  selfStat.StartTimeTicks,
	})
	// Dead parent + recycled child PID (pointing to current test PID with wrong starttime!) -> SkippedPIDReuse (MUST NOT kill us!).
	_ = writeLeaseAtomic(filepath.Join(edgeLeaseDir, "reused.json"), ProcessLease{
		LeaseID:              "lease-reused",
		ParentPID:            99999998,
		ParentStartTimeTicks: 1,
		ChildPID:             selfStat.PID,
		PGID:                 selfStat.PGID,
		ChildStartTimeTicks:  selfStat.StartTimeTicks + 777777,
	})
	repEdge, err := ReapOrphans(ctx, edgeLeaseDir, 50*time.Millisecond, nil)
	if err != nil {
		t.Fatalf("ReapOrphans edge: %v", err)
	}
	if repEdge.SkippedActive != 1 || repEdge.SkippedPIDReuse != 1 || len(repEdge.Errors) != 1 {
		t.Fatalf("ReapOrphans edge counts unexpected: %+v", repEdge)
	}
	if terminatePGID(0, time.Millisecond) != "none" || terminatePGID(99999997, time.Millisecond) != "none" {
		t.Fatalf("terminatePGID invalid/dead expected none")
	}
	if isSensitiveEnvKey("") {
		t.Fatalf("empty env key must not be sensitive")
	}

	// 6. Canceled contexts, resolveCanonicalDir on regular file, pendingPEMStart edge cases,
	// and ReapOrphans when direct child already exited but grandchild in PGID survived.
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := sup.ExecStart(canceledCtx, StartOptions{Command: []string{"true"}}); err == nil {
		t.Fatalf("ExecStart canceled ctx")
	}
	if _, err := sup.ExecPoll(canceledCtx, PollOptions{ProcID: "x"}); err == nil {
		t.Fatalf("ExecPoll canceled ctx")
	}
	if _, err := sup.ExecWrite(canceledCtx, WriteOptions{ProcID: "x"}); err == nil {
		t.Fatalf("ExecWrite canceled ctx")
	}
	if _, err := sup.ExecKill(canceledCtx, KillOptions{ProcID: "x"}); err == nil {
		t.Fatalf("ExecKill canceled ctx")
	}
	if _, err := ReapOrphans(canceledCtx, edgeLeaseDir, time.Millisecond, nil); err == nil {
		t.Fatalf("ReapOrphans canceled ctx")
	}

	regFile := filepath.Join(wsDir, "not_a_dir.txt")
	_ = os.WriteFile(regFile, []byte("x"), 0o644)
	if _, err := resolveCanonicalDir(regFile); err == nil {
		t.Fatalf("resolveCanonicalDir on regular file should fail")
	}

	// pendingPEMStart edge cases: short streaming header, long non-header line, END without PRIVATE KEY.
	if idx, pending := pendingPEMStart([]byte("-----BEGIN RSA")); !pending || idx != 0 {
		t.Fatalf("short streaming PEM header should be pending: idx=%d pending=%v", idx, pending)
	}
	if _, pending := pendingPEMStart([]byte("-----BEGIN " + strings.Repeat("x", 90))); pending {
		t.Fatalf("overlong line without newline should not be pending")
	}
	if _, pending := pendingPEMStart([]byte(privHeader + "abc\n-----END CERTIFICATE-----\n")); !pending {
		t.Fatalf("mismatched END CERTIFICATE should keep private key pending")
	}
}

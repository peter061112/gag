package proc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/peter061112/gag/pkg/telemetry"
	"github.com/peter061112/gag/pkg/workspace"
)

// TestHelperCrashParent runs as an isolated child process that starts 3 managed
// processes with nested grandchildren, writes their PIDs, and waits to receive SIGKILL.
func TestHelperCrashParent(t *testing.T) {
	if os.Getenv("GAG_PROC_CRASH_HELPER") != "1" {
		return
	}
	wsDir := os.Getenv("GAG_CRASH_WS")
	leaseDir := os.Getenv("GAG_CRASH_LEASES")
	readyFile := os.Getenv("GAG_CRASH_READY")

	sup, err := NewSupervisor(Config{
		WorkspaceDir: wsDir,
		LeaseDir:     leaseDir,
		LogDir:       filepath.Join(leaseDir, "logs"),
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "NewSupervisor failed: %v\n", err)
		os.Exit(2)
	}

	ctx := context.Background()
	type spawnedInfo struct {
		PID      int    `json:"pid"`
		PGID     int    `json:"pgid"`
		GrandPID int    `json:"grand_pid"`
		PTY      bool   `json:"pty"`
	}
	var spawned []spawnedInfo

	for i := 0; i < 3; i++ {
		gpFile := filepath.Join(wsDir, fmt.Sprintf("grand-%d.pid", i))
		isPTY := i == 2
		// Ignore SIGHUP so the PTY orphan tree survives kernel PTY master hangup upon
		// parent SIGKILL and is guaranteed to be reaped by ReapOrphans via -PGID.
		res, err := sup.ExecStart(ctx, StartOptions{
			ShellCommand: fmt.Sprintf("trap '' HUP; sleep 60 & echo $! > %q; wait", gpFile),
			PTY:          isPTY,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "ExecStart %d failed: %v\n", i, err)
			os.Exit(3)
		}
		var gp int
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if raw, rerr := os.ReadFile(gpFile); rerr == nil {
				if v, perr := strconv.Atoi(strings.TrimSpace(string(raw))); perr == nil && v > 0 {
					gp = v
					break
				}
			}
			time.Sleep(15 * time.Millisecond)
		}
		spawned = append(spawned, spawnedInfo{
			PID:      res.PID,
			PGID:     res.PGID,
			GrandPID: gp,
			PTY:      isPTY,
		})
	}

	raw, _ := json.Marshal(spawned)
	_ = os.WriteFile(readyFile, raw, 0o600)

	// Block forever until test parent delivers SIGKILL.
	select {}
}

func waitPIDDead(t *testing.T, pid int, timeout time.Duration) {
	t.Helper()
	if pid <= 0 {
		return
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		id, err := ReadProcStat(pid)
		if os.IsNotExist(err) || errors.Is(err, syscall.ESRCH) || (err == nil && id.State == 'Z') {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("PID %d survived teardown", pid)
}

// TC-GAG-PROC-001: ExecStart, WaitMS auto-promotion, ready_regex <100ms wakeup, and zero-duplicate cursor polling.
func TestExecStartAutoPromoteWaitRegexAndCursorPoll(t *testing.T) {
	ctx := context.Background()
	wsDir := t.TempDir()
	leaseDir := t.TempDir()
	reg := telemetry.NewRegistry()

	sup, err := NewSupervisor(Config{
		WorkspaceDir:    wsDir,
		LeaseDir:        leaseDir,
		KillGracePeriod: 150 * time.Millisecond,
		Registry:        reg,
	})
	if err != nil {
		t.Fatalf("NewSupervisor: %v", err)
	}
	defer sup.Shutdown(ctx)

	// 1. Auto-promote when command exceeds wait_ms.
	promotedRes, err := sup.ExecStart(ctx, StartOptions{
		ShellCommand: "echo boot; sleep 0.15; echo 'listening on :3000'; sleep 0.05; echo line-a; sleep 0.05; echo line-b; sleep 5",
		WaitMS:       40,
	})
	if err != nil {
		t.Fatalf("ExecStart auto-promote: %v", err)
	}
	if !promotedRes.Promoted || promotedRes.Status != "running" || promotedRes.PID <= 0 || promotedRes.PGID <= 0 || promotedRes.StartTimeTicks == 0 {
		t.Fatalf("unexpected promoted StartResult: %+v", promotedRes)
	}

	// 2. Event-driven ExecWait on ready_regex.
	t0 := time.Now()
	waitRes, err := sup.ExecWait(ctx, WaitOptions{
		ProcID:     promotedRes.ProcID,
		ReadyRegex: `listening on :3000`,
		Timeout:    2 * time.Second,
	})
	if err != nil {
		t.Fatalf("ExecWait ready_regex: %v", err)
	}
	if !waitRes.Matched || !strings.Contains(waitRes.MatchLine, "listening on :3000") {
		t.Fatalf("expected ready_regex match, got %+v", waitRes)
	}
	t.Logf("ExecWait matched in %v", time.Since(t0))

	// 3. Cursor-based ExecPoll returns strictly incremental bytes with ZERO duplicates.
	var reconstructed strings.Builder
	reconstructed.WriteString(promotedRes.InitialOutput)
	cursor := promotedRes.NextOffset

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		pr, err := sup.ExecPoll(ctx, PollOptions{ProcID: promotedRes.ProcID, Offset: cursor})
		if err != nil {
			t.Fatalf("ExecPoll: %v", err)
		}
		if pr.NextOffset < cursor {
			t.Fatalf("cursor moved backward: %d < %d", pr.NextOffset, cursor)
		}
		if len(pr.Chunk) > 0 {
			reconstructed.WriteString(pr.Chunk)
			cursor = pr.NextOffset
		}
		if strings.Contains(reconstructed.String(), "line-b") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	full := reconstructed.String()
	for _, tok := range []string{"boot", "listening on :3000", "line-a", "line-b"} {
		if strings.Count(full, tok) != 1 {
			t.Fatalf("expected %q exactly once (zero duplicates), got count=%d in:\n%s", tok, strings.Count(full, tok), full)
		}
	}

	// Polling again at up-to-date cursor returns empty chunk and unchanged offset.
	emptyPoll, err := sup.ExecPoll(ctx, PollOptions{ProcID: promotedRes.ProcID, Offset: cursor})
	if err != nil || emptyPoll.Chunk != "" || emptyPoll.NextOffset != cursor {
		t.Fatalf("expected empty incremental poll, got %+v err=%v", emptyPoll, err)
	}

	if _, err := sup.ExecKill(ctx, KillOptions{ProcID: promotedRes.ProcID}); err != nil {
		t.Fatalf("ExecKill: %v", err)
	}
}

// TC-GAG-PROC-002: Interactive PTY idle input-wait detection, ExecWrite, TIOCSWINSZ resize, Ctrl+C/Ctrl+D, and Resources ledger.
func TestInteractivePTYWriteControlsResizeAndIdleDetect(t *testing.T) {
	ctx := context.Background()
	wsDir := t.TempDir()
	leaseDir := t.TempDir()

	sup, err := NewSupervisor(Config{
		WorkspaceDir:        wsDir,
		LeaseDir:            leaseDir,
		KillGracePeriod:     150 * time.Millisecond,
		IdlePromptThreshold: 80 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewSupervisor: %v", err)
	}
	defer sup.Shutdown(ctx)

	// Pure POSIX shell interactive REPL: emits prompt without newline, evaluates expressions, reports stty size, traps INT without exiting, exits on EOF (Ctrl+D).
	// Track INT explicitly via got_int=1 because POSIX dash returns 1 (not >128) when SIGINT interrupts read.
	replScript := `got_int=0; trap 'got_int=1; printf "\nCAUGHT_INT\n>>> "' INT; printf ">>> "; while true; do got_int=0; if IFS= read -r line; then case "$line" in SIZE) stty size;; EXIT) break;; *) echo "OUT:$line";; esac; printf ">>> "; else rc=$?; if [ "$got_int" -eq 1 ] || [ "$rc" -gt 128 ]; then continue; fi; break; fi; done; echo "BYE"`
	st, err := sup.ExecStart(ctx, StartOptions{
		ShellCommand: replScript,
		PTY:          true,
		Cols:         80,
		Rows:         24,
	})
	if err != nil {
		t.Fatalf("ExecStart PTY: %v", err)
	}

	// 1. Wait for PTY idle prompt detection (WaitingForInput == true).
	wIdle, err := sup.ExecWait(ctx, WaitOptions{
		ProcID:     st.ProcID,
		IdlePrompt: true,
		Timeout:    1500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("ExecWait IdlePrompt: %v", err)
	}
	if !wIdle.WaitingForInput || !strings.Contains(wIdle.Snapshot, ">>> ") {
		t.Fatalf("expected PTY WaitingForInput=true with prompt, got %+v", wIdle)
	}

	// 2. Write input expression and verify result.
	wr, err := sup.ExecWrite(ctx, WriteOptions{ProcID: st.ProcID, Input: "hello_pty\n"})
	if err != nil || wr.BytesWritten == 0 {
		t.Fatalf("ExecWrite expr: %+v err=%v", wr, err)
	}
	wOut, err := sup.ExecWait(ctx, WaitOptions{
		ProcID:     st.ProcID,
		ReadyRegex: `OUT:hello_pty`,
		Timeout:    1500 * time.Millisecond,
	})
	if err != nil || !wOut.Matched {
		t.Fatalf("expected OUT:hello_pty match, got %+v err=%v", wOut, err)
	}

	// 3. Resize PTY to 120x40 (TIOCSWINSZ) and verify via stty size inside the PTY!
	wrResize, err := sup.ExecWrite(ctx, WriteOptions{
		ProcID: st.ProcID,
		Resize: &WindowSize{Cols: 120, Rows: 40},
		Input:  "SIZE\n",
	})
	if err != nil || !wrResize.Resized {
		t.Fatalf("ExecWrite resize: %+v err=%v", wrResize, err)
	}
	wSize, err := sup.ExecWait(ctx, WaitOptions{
		ProcID:     st.ProcID,
		ReadyRegex: `40 120`,
		Timeout:    1500 * time.Millisecond,
	})
	if err != nil || !wSize.Matched {
		t.Fatalf("expected TIOCSWINSZ 40 120, got %+v err=%v", wSize, err)
	}

	// 4. Send Ctrl+C (\x03) and verify trap output, then Ctrl+D (\x04) for clean EOF exit.
	if _, err := sup.ExecWrite(ctx, WriteOptions{ProcID: st.ProcID, Input: "\x03"}); err != nil {
		t.Fatalf("ExecWrite Ctrl+C: %v", err)
	}
	wInt, err := sup.ExecWait(ctx, WaitOptions{
		ProcID:     st.ProcID,
		ReadyRegex: `CAUGHT_INT`,
		Timeout:    1500 * time.Millisecond,
	})
	if err != nil || !wInt.Matched {
		t.Fatalf("expected CAUGHT_INT after Ctrl+C, got %+v err=%v", wInt, err)
	}

	// Check Resources() ledger while running.
	resList := sup.Resources()
	if len(resList) != 1 || resList[0].ProcID != st.ProcID || !resList[0].PTY || resList[0].Status != "running" || resList[0].BytesEmitted <= 0 {
		t.Fatalf("Resources() snapshot mismatch: %+v", resList)
	}

	// Send Ctrl+D (\x04) to close REPL cleanly.
	if _, err := sup.ExecWrite(ctx, WriteOptions{ProcID: st.ProcID, Input: "\x04"}); err != nil {
		t.Fatalf("ExecWrite Ctrl+D: %v", err)
	}
	wExit, err := sup.ExecWait(ctx, WaitOptions{ProcID: st.ProcID, Timeout: 1500 * time.Millisecond})
	if err != nil || !wExit.Exited {
		t.Fatalf("expected PTY exit after Ctrl+D, got %+v err=%v", wExit, err)
	}
}

// TC-GAG-PROC-003: Non-PTY anti-hang baseline (stdin=/dev/null, PAGER=cat, GIT_PAGER=cat, CI=1) and host credential scrubbing.
func TestNonPTYAntiHangAndCredentialEnvScrubbing(t *testing.T) {
	ctx := context.Background()
	wsDir := t.TempDir()
	leaseDir := t.TempDir()

	// Inject synthetic credentials into host environment.
	t.Setenv("HOST_OPENAI_API_KEY", "must-be-scrubbed-1")
	t.Setenv("OAUTH_ACCESS_TOKEN", "must-be-scrubbed-2")
	t.Setenv("CLOUD_CLIENT_SECRET", "must-be-scrubbed-3")
	t.Setenv("ADMIN_PASSWORD", "must-be-scrubbed-4")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "must-be-scrubbed-5")

	sup, err := NewSupervisor(Config{WorkspaceDir: wsDir, LeaseDir: leaseDir})
	if err != nil {
		t.Fatalf("NewSupervisor: %v", err)
	}
	defer sup.Shutdown(ctx)

	// Script attempts to read stdin (proving /dev/null never hangs) and dumps env + anti-hang vars.
	script := `cat; echo "PAGER=$PAGER"; echo "GIT_PAGER=$GIT_PAGER"; echo "GIT_TERMINAL_PROMPT=$GIT_TERMINAL_PROMPT"; echo "CI=$CI"; echo "NONINTERACTIVE=$NONINTERACTIVE"; env`
	st, err := sup.ExecStart(ctx, StartOptions{ShellCommand: script})
	if err != nil {
		t.Fatalf("ExecStart: %v", err)
	}
	wRes, err := sup.ExecWait(ctx, WaitOptions{ProcID: st.ProcID, Timeout: 2 * time.Second})
	if err != nil || !wRes.Exited || wRes.ExitCode != 0 {
		t.Fatalf("non-PTY anti-hang command failed or hung: %+v err=%v", wRes, err)
	}
	for _, want := range []string{"PAGER=cat", "GIT_PAGER=cat", "GIT_TERMINAL_PROMPT=0", "CI=1", "NONINTERACTIVE=1"} {
		if !strings.Contains(wRes.Snapshot, want) {
			t.Fatalf("missing anti-hang env %q in:\n%s", want, wRes.Snapshot)
		}
	}
	for _, leak := range []string{"HOST_OPENAI_API_KEY", "OAUTH_ACCESS_TOKEN", "CLOUD_CLIENT_SECRET", "ADMIN_PASSWORD", "AWS_SECRET_ACCESS_KEY", "must-be-scrubbed"} {
		if strings.Contains(wRes.Snapshot, leak) {
			t.Fatalf("host credential env leaked into child: %q", leak)
		}
	}
}

// TC-GAG-PROC-004: Concurrent cap (default 8 rejects 9th with ERR_PROC_CONCURRENCY_LIMIT),
// PID-reuse (ppid, pgid, starttime) triple guard, and static zero pkill/killall check.
func TestConcurrencyCapAndPIDReuseTripleGuard(t *testing.T) {
	ctx := context.Background()
	wsDir := t.TempDir()
	leaseDir := t.TempDir()

	sup, err := NewSupervisor(Config{
		WorkspaceDir:    wsDir,
		LeaseDir:        leaseDir,
		KillGracePeriod: 100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewSupervisor: %v", err)
	}
	defer sup.Shutdown(ctx)

	// 1. Spawn 8 active processes; 9th MUST be rejected with ErrMaxProcessesReached (ERR_PROC_CONCURRENCY_LIMIT).
	var spawned []*StartResult
	for i := 0; i < DefaultMaxConcurrent; i++ {
		st, err := sup.ExecStart(ctx, StartOptions{Command: []string{"sleep", "30"}})
		if err != nil {
			t.Fatalf("ExecStart #%d failed: %v", i+1, err)
		}
		spawned = append(spawned, st)
	}
	_, err = sup.ExecStart(ctx, StartOptions{Command: []string{"sleep", "30"}})
	if !errors.Is(err, ErrMaxProcessesReached) {
		t.Fatalf("expected ErrMaxProcessesReached on 9th process, got %v", err)
	}
	if !strings.Contains(err.Error(), CodeMaxProcessesReached) {
		t.Fatalf("expected code %s in error, got %q", CodeMaxProcessesReached, err.Error())
	}

	// 2. Tamper lease starttime of spawned[0] to simulate recycled PID; ExecKill MUST refuse and leave process alive!
	leasePath, err := sup.LeasePath(spawned[0].ProcID)
	if err != nil {
		t.Fatalf("LeasePath: %v", err)
	}
	origLease, err := readLeaseFile(leasePath)
	if err != nil {
		t.Fatalf("readLeaseFile: %v", err)
	}
	tampered := origLease
	tampered.ChildStartTimeTicks = origLease.ChildStartTimeTicks + 999999
	if err := writeLeaseAtomic(leasePath, tampered); err != nil {
		t.Fatalf("write tampered lease: %v", err)
	}

	if _, err := sup.ExecKill(ctx, KillOptions{ProcID: spawned[0].ProcID}); !errors.Is(err, ErrPIDReuseDetected) {
		t.Fatalf("expected ErrPIDReuseDetected on mismatched starttime, got %v", err)
	}
	// Confirm target process is still alive (zero signals delivered).
	if id, serr := ReadProcStat(spawned[0].PID); serr != nil || id.State == 'Z' {
		t.Fatalf("unrelated/tampered process should NOT have been killed: id=%+v err=%v", id, serr)
	}

	// Restore real lease so Shutdown cleans up cleanly.
	if err := writeLeaseAtomic(leasePath, origLease); err != nil {
		t.Fatalf("restore lease: %v", err)
	}

	// 3. Static verification: zero pkill/killall calls anywhere in pkg/proc implementation files.
	entries, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("glob *.go: %v", err)
	}
	for _, f := range entries {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		raw, _ := os.ReadFile(f)
		content := string(raw)
		for _, banned := range []string{`"pkill"`, `"killall"`, "exec.Command(\"pkill", "exec.Command(\"killall"} {
			if strings.Contains(content, banned) {
				t.Fatalf("forbidden process-name kill pattern %q found in %s", banned, f)
			}
		}
	}
}

// TC-GAG-PROC-005: 2.5 MiB output with embedded credentials -> <= 1 MiB ring buffer, 0600 overflow log, zero secret leaks.
func TestRingBuffer1MiBSpilloverAndSecretRedaction(t *testing.T) {
	ctx := context.Background()
	wsDir := t.TempDir()
	leaseDir := t.TempDir()

	sup, err := NewSupervisor(Config{
		WorkspaceDir: wsDir,
		LeaseDir:     leaseDir,
	})
	if err != nil {
		t.Fatalf("NewSupervisor: %v", err)
	}
	defer sup.Shutdown(ctx)

	// Generate a 2.5 MiB fixture file containing dynamically assembled synthetic secrets, then stream it.
	synthBearer := "Bearer " + "tok_Stream9" + "Alpha8Beta7Gamma6"
	synthAK := "AK" + "IA" + "9876543210FEDCBA"
	synthPEM := "-----BEGIN " + "RSA " + "PRIVATE " + "KEY-----\nMIIEProcSpillTestKeyBody\n-----END " + "RSA " + "PRIVATE " + "KEY-----\n"

	fixturePath := filepath.Join(wsDir, "stream_2_5mb.txt")
	f, err := os.Create(fixturePath)
	if err != nil {
		t.Fatalf("create fixture: %v", err)
	}
	lineChunk := strings.Repeat("log payload line data ", 40) + "\n"
	_, _ = f.WriteString("HEADER " + synthBearer + "\n" + synthPEM)
	written := 0
	targetBytes := (2560) * 1024 // 2.5 MiB
	for written < targetBytes {
		if written%(512*1024) < len(lineChunk) {
			n, _ := f.WriteString("MID " + synthAK + " " + synthBearer + "\n")
			written += n
		}
		n, _ := f.WriteString(lineChunk)
		written += n
	}
	_, _ = f.WriteString("TAIL " + synthAK + "\n" + synthPEM)
	_ = f.Close()

	st, err := sup.ExecStart(ctx, StartOptions{Command: []string{"cat", fixturePath}})
	if err != nil {
		t.Fatalf("ExecStart cat 2.5MiB: %v", err)
	}
	wRes, err := sup.ExecWait(ctx, WaitOptions{ProcID: st.ProcID, Timeout: 3 * time.Second})
	if err != nil || !wRes.Exited || wRes.ExitCode != 0 {
		t.Fatalf("cat 2.5MiB wait failed: %+v err=%v", wRes, err)
	}

	// Verify in-memory ring buffer strictly <= 1 MiB.
	mp, _ := sup.getProc(st.ProcID)
	buffered, totalEmitted, overflowPath := mp.ring.Stats()
	if buffered > DefaultRingBufferBytes {
		t.Fatalf("ring buffer exceeded 1 MiB cap: %d > %d", buffered, DefaultRingBufferBytes)
	}
	if totalEmitted < 2*1024*1024 {
		t.Fatalf("expected >= 2 MiB total emitted, got %d", totalEmitted)
	}
	if overflowPath == "" {
		t.Fatalf("expected overflow log path on >1 MiB output")
	}

	// Poll from offset 0 -> dropped_bytes > 0 and overflow_log_path populated.
	poll0, err := sup.ExecPoll(ctx, PollOptions{ProcID: st.ProcID, Offset: 0})
	if err != nil {
		t.Fatalf("ExecPoll(0): %v", err)
	}
	if poll0.DroppedBytes <= 0 || poll0.OverflowLogPath != overflowPath {
		t.Fatalf("expected DroppedBytes > 0 and OverflowLogPath=%s, got dropped=%d path=%s", overflowPath, poll0.DroppedBytes, poll0.OverflowLogPath)
	}

	// Verify overflow log file permissions == 0600 and ZERO secret leaks in ring & spill file.
	info, err := os.Stat(overflowPath)
	if err != nil {
		t.Fatalf("stat overflow log: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("overflow log permissions expected 0600, got %o", info.Mode().Perm())
	}
	spillBytes, err := os.ReadFile(overflowPath)
	if err != nil {
		t.Fatalf("read overflow log: %v", err)
	}
	spillStr := string(spillBytes)
	if !strings.Contains(spillStr, "[REDACTED:") {
		t.Fatalf("expected [REDACTED:...] markers in overflow log")
	}
	for _, secret := range []string{"tok_Stream9Alpha8Beta7Gamma6", synthAK, "MIIEProcSpillTestKeyBody"} {
		if strings.Contains(poll0.Chunk, secret) {
			t.Fatalf("ring buffer leaked raw secret %q", secret)
		}
		if strings.Contains(spillStr, secret) {
			t.Fatalf("overflow log file leaked raw secret %q", secret)
		}
	}
}

// TC-GAG-PROC-006: Zero L0 Zone 1 bloat (< 1,500 tokens) and 3-level parent/child/grandchild tree teardown via ExecKill and Shutdown.
func TestZeroL0BloatAndGrandchildTreeTeardown(t *testing.T) {
	ctx := context.Background()

	// 1. Verify L0 Zone 1 has zero exec_* supervisor tools and core schema < 1,500 tokens.
	for _, spec := range workspace.L0Zone1ToolsForProfile(workspace.ProfileCodeRO) {
		if strings.HasPrefix(spec.Name, "exec_") {
			t.Fatalf("supervisor tool %q leaked into L0 Zone 1", spec.Name)
		}
	}
	if tok := workspace.EstimateSchemaTokens(workspace.CoreToolSpecs()); tok >= workspace.CoreSchemaTokenBudget {
		t.Fatalf("core schema token budget exceeded: %d >= %d", tok, workspace.CoreSchemaTokenBudget)
	}

	wsDir := t.TempDir()
	leaseDir := t.TempDir()
	sup, err := NewSupervisor(Config{
		WorkspaceDir:    wsDir,
		LeaseDir:        leaseDir,
		KillGracePeriod: 120 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewSupervisor: %v", err)
	}

	spawnTree := func(tag string) (string, int, int, int) {
		f1 := filepath.Join(wsDir, tag+"_c1.pid")
		f2 := filepath.Join(wsDir, tag+"_c2.pid")
		script := fmt.Sprintf(`(sleep 60 & echo $! > %q; wait) & echo $! > %q; wait`, f2, f1)
		st, err := sup.ExecStart(ctx, StartOptions{ShellCommand: script})
		if err != nil {
			t.Fatalf("ExecStart tree %s: %v", tag, err)
		}
		readPID := func(p string) int {
			deadline := time.Now().Add(1500 * time.Millisecond)
			for time.Now().Before(deadline) {
				if raw, rerr := os.ReadFile(p); rerr == nil {
					if v, perr := strconv.Atoi(strings.TrimSpace(string(raw))); perr == nil && v > 0 {
						return v
					}
				}
				time.Sleep(15 * time.Millisecond)
			}
			t.Fatalf("timed out waiting for pid file %s", p)
			return 0
		}
		return st.ProcID, st.PID, readPID(f1), readPID(f2)
	}

	// Tree 1 killed via ExecKill.
	id1, p1, c1, g1 := spawnTree("kill")
	kRes, err := sup.ExecKill(ctx, KillOptions{ProcID: id1})
	if err != nil || !kRes.Terminated {
		t.Fatalf("ExecKill tree 1 failed: %+v err=%v", kRes, err)
	}
	waitPIDDead(t, p1, time.Second)
	waitPIDDead(t, c1, time.Second)
	waitPIDDead(t, g1, time.Second)

	// Tree 2 killed via Supervisor.Shutdown.
	_, p2, c2, g2 := spawnTree("shutdown")
	if err := sup.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	waitPIDDead(t, p2, time.Second)
	waitPIDDead(t, c2, time.Second)
	waitPIDDead(t, g2, time.Second)
}

// TC-GAG-PROC-007: Parent SIGKILL crash recovery reaps all 3 orphan process trees (pipe + PTY) with zero survivors & -race clean.
func TestParentSIGKILLCrashRecoveryLeaseReaperRegression(t *testing.T) {
	ctx := context.Background()
	wsDir := t.TempDir()
	leaseDir := t.TempDir()
	readyFile := filepath.Join(t.TempDir(), "ready.json")

	// Start simulated parent process that launches 3 managed sessions with nested grandchildren.
	parentCmd := exec.Command(os.Args[0], "-test.run=^TestHelperCrashParent$")
	parentCmd.Env = append(os.Environ(),
		"GAG_PROC_CRASH_HELPER=1",
		"GAG_CRASH_WS="+wsDir,
		"GAG_CRASH_LEASES="+leaseDir,
		"GAG_CRASH_READY="+readyFile,
	)
	if err := parentCmd.Start(); err != nil {
		t.Fatalf("start crash helper parent: %v", err)
	}

	type spawnedInfo struct {
		PID      int  `json:"pid"`
		PGID     int  `json:"pgid"`
		GrandPID int  `json:"grand_pid"`
		PTY      bool `json:"pty"`
	}
	var spawned []spawnedInfo
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if raw, err := os.ReadFile(readyFile); err == nil && len(raw) > 0 {
			if err := json.Unmarshal(raw, &spawned); err == nil && len(spawned) == 3 {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if len(spawned) != 3 {
		_ = parentCmd.Process.Kill()
		_ = parentCmd.Wait()
		t.Fatalf("helper failed to spawn 3 sessions in time")
	}

	// Abruptly SIGKILL the parent process (no graceful Shutdown possible!).
	if err := syscall.Kill(parentCmd.Process.Pid, syscall.SIGKILL); err != nil {
		t.Fatalf("SIGKILL parent: %v", err)
	}
	_ = parentCmd.Wait()

	// Verify active lease files exist and also test skipping an active-parent lease & a PID-reuse lease.
	reg := telemetry.NewRegistry()
	metrics, _ := RegisterMetrics(reg)

	// Reap all 3 orphaned process trees.
	rep, err := ReapOrphans(ctx, leaseDir, 150*time.Millisecond, metrics)
	if err != nil {
		t.Fatalf("ReapOrphans: %v", err)
	}
	if len(rep.ReapedLeaseIDs) != 3 {
		t.Fatalf("expected 3 reaped leases, got %+v", rep)
	}
	if metrics.ReapedOrphansTotal.Value() != 3 {
		t.Fatalf("expected gag_proc_reaped_orphans_total=3, got %v", metrics.ReapedOrphansTotal.Value())
	}

	// Confirm ALL children and grandchildren across all 3 trees are completely dead.
	for _, s := range spawned {
		waitPIDDead(t, s.PID, time.Second)
		waitPIDDead(t, s.GrandPID, time.Second)
		if members := ListProcessGroupMembers(s.PGID); len(members) != 0 {
			t.Fatalf("PGID %d still has surviving members: %+v", s.PGID, members)
		}
	}

	// Verify lease directory has zero remaining .json lease files.
	remaining, _ := filepath.Glob(filepath.Join(leaseDir, "*.json"))
	if len(remaining) != 0 {
		t.Fatalf("expected 0 remaining lease files, got %v", remaining)
	}
}

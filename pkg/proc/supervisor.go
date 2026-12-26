package proc

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/creack/pty"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/telemetry"
)

const (
	DefaultMaxConcurrent       = 8
	MinMaxConcurrent           = 1
	MaxMaxConcurrent           = 32
	DefaultKillGracePeriod     = 2 * time.Second
	DefaultIdlePromptThreshold = 500 * time.Millisecond
)

// Metrics registers canonical process supervisor Prometheus metrics.
type Metrics struct {
	Active             *telemetry.GaugeVec
	SpawnsTotal        *telemetry.CounterVec
	KillsTotal         *telemetry.CounterVec
	ReapedOrphansTotal *telemetry.CounterVec
}

// RegisterMetrics registers all pkg/proc metrics onto reg.
func RegisterMetrics(reg *telemetry.Registry) (*Metrics, error) {
	if reg == nil {
		return nil, nil
	}
	m := &Metrics{}
	var err error
	m.Active, err = reg.RegisterGaugeVec(telemetry.MetricOpts{
		Name: "gag_proc_active",
		Help: "Current number of active managed background/PTY processes.",
	})
	if err != nil {
		return nil, err
	}
	m.SpawnsTotal, err = reg.RegisterCounterVec(telemetry.MetricOpts{
		Name:   "gag_proc_spawns_total",
		Help:   "Total managed process spawns by PTY mode.",
		Labels: []string{"pty"},
	})
	if err != nil {
		return nil, err
	}
	m.KillsTotal, err = reg.RegisterCounterVec(telemetry.MetricOpts{
		Name:   "gag_proc_kills_total",
		Help:   "Total managed process group kills by reason.",
		Labels: []string{"reason"},
	})
	if err != nil {
		return nil, err
	}
	m.ReapedOrphansTotal, err = reg.RegisterCounterVec(telemetry.MetricOpts{
		Name: "gag_proc_reaped_orphans_total",
		Help: "Total orphan process groups reaped during crash recovery.",
	})
	if err != nil {
		return nil, err
	}
	return m, nil
}

// Config configures a persistent background process & interactive PTY Supervisor.
type Config struct {
	WorkspaceDir        string
	WritableDirs        []string
	LeaseDir            string
	LogDir              string
	MaxConcurrent       int
	RingBufferBytes     int
	KillGracePeriod     time.Duration
	IdlePromptThreshold time.Duration
	Redactor            *redactor.Redactor
	EnvAllowlist        map[string]string
	Registry            *telemetry.Registry
	Metrics             *Metrics
}

// StartOptions configures exec_start (pipe or interactive PTY, optional wait_ms promotion).
type StartOptions struct {
	Command      []string          `json:"command,omitempty"`
	ShellCommand string            `json:"shell_command,omitempty"`
	WorkDir      string            `json:"cwd,omitempty"`
	PTY          bool              `json:"pty,omitempty"`
	Cols         uint16            `json:"cols,omitempty"`
	Rows         uint16            `json:"rows,omitempty"`
	Env          map[string]string `json:"env,omitempty"`
	OpenStdin    bool              `json:"open_stdin,omitempty"`
	WaitMS       int               `json:"wait_ms,omitempty"`
}

// StartResult is the canonical return contract of exec_start.
type StartResult struct {
	ProcID         string `json:"proc_id"`
	PID            int    `json:"pid"`
	PGID           int    `json:"pgid"`
	StartTimeTicks uint64 `json:"start_time_ticks"`
	PTY            bool   `json:"pty"`
	Status         string `json:"status"` // "running" | "exited"
	ExitCode       int    `json:"exit_code,omitempty"`
	Promoted       bool   `json:"promoted,omitempty"`
	InitialOutput  string `json:"initial_output,omitempty"`
	NextOffset     int64  `json:"next_offset"`
}

// PollOptions configures cursor-based incremental output reads (exec_poll).
type PollOptions struct {
	ProcID   string `json:"proc_id"`
	Offset   int64  `json:"offset"`
	MaxBytes int    `json:"max_bytes,omitempty"`
}

// PollResult is the canonical return contract of exec_poll.
type PollResult struct {
	Chunk           string `json:"chunk"`
	NextOffset      int64  `json:"next_offset"`
	DroppedBytes    int64  `json:"dropped_bytes"`
	Running         bool   `json:"running"`
	ExitCode        int    `json:"exit_code"`
	WaitingForInput bool   `json:"waiting_for_input"`
	OverflowLogPath string `json:"overflow_log_path,omitempty"`
}

// WindowSize specifies PTY terminal dimensions for TIOCSWINSZ.
type WindowSize struct {
	Cols uint16 `json:"cols"`
	Rows uint16 `json:"rows"`
}

// WriteOptions configures exec_write input delivery and/or PTY window resize.
type WriteOptions struct {
	ProcID string      `json:"proc_id"`
	Input  string      `json:"input,omitempty"`
	Resize *WindowSize `json:"resize,omitempty"`
}

// WriteResult is the canonical return contract of exec_write.
type WriteResult struct {
	BytesWritten int    `json:"bytes_written"`
	Resized      bool   `json:"resized"`
	Status       string `json:"status"`
}

// WaitOptions configures event-driven exec_wait (exit, ready_regex, or PTY idle prompt).
type WaitOptions struct {
	ProcID     string        `json:"proc_id"`
	Timeout    time.Duration `json:"timeout,omitempty"`
	ReadyRegex string        `json:"ready_regex,omitempty"`
	IdlePrompt bool          `json:"idle_prompt,omitempty"`
}

// WaitResult is the canonical return contract of exec_wait.
type WaitResult struct {
	Matched         bool   `json:"matched"`
	MatchLine       string `json:"match_line,omitempty"`
	Exited          bool   `json:"exited"`
	ExitCode        int    `json:"exit_code"`
	WaitingForInput bool   `json:"waiting_for_input"`
	NextOffset      int64  `json:"next_offset"`
	Snapshot        string `json:"snapshot,omitempty"`
}

// KillOptions configures exec_kill (-pgid teardown with triple identity check).
type KillOptions struct {
	ProcID      string        `json:"proc_id"`
	GracePeriod time.Duration `json:"grace_period,omitempty"`
	Reason      string        `json:"reason,omitempty"`
}

// KillResult is the canonical return contract of exec_kill.
type KillResult struct {
	Terminated bool   `json:"terminated"`
	ExitCode   int    `json:"exit_code"`
	SignalUsed string `json:"signal_used"`
	ElapsedMS  int64  `json:"elapsed_ms"`
}

// ProcessResource is the session resource ledger entry exposed via Supervisor.Resources().
type ProcessResource struct {
	ProcID          string     `json:"proc_id"`
	CommandSummary  string     `json:"command_summary"`
	PID             int        `json:"pid"`
	PGID            int        `json:"pgid"`
	PTY             bool       `json:"pty"`
	Status          string     `json:"status"`
	ExitCode        int        `json:"exit_code"`
	WaitingForInput bool       `json:"waiting_for_input"`
	StartedAt       time.Time  `json:"started_at"`
	ExitedAt        *time.Time `json:"exited_at,omitempty"`
	BytesEmitted    int64      `json:"bytes_emitted"`
	OverflowLogPath string     `json:"overflow_log_path,omitempty"`
}

type managedProc struct {
	id         string
	leaseID    string
	leasePath  string
	cmdSummary string
	isPTY      bool
	cmd        *exec.Cmd
	pid        int
	ppid       int
	pgid       int
	startTicks uint64
	startedAt  time.Time

	ptmx       *os.File
	stdinPipe  io.WriteCloser
	ring       *RingBuffer
	redactor   *liveRedactor

	mu              sync.Mutex
	running         bool
	exitCode        int
	exitedAt        *time.Time
	lastOutputAt    time.Time
	lastInputAt     time.Time
	outputSinceIn   bool
	waitingForInput bool
	notifyCh        chan struct{} // closed and replaced on every output/state change
	doneCh          chan struct{}
	stopIdle        chan struct{}
}

func (p *managedProc) broadcastLocked() {
	close(p.notifyCh)
	p.notifyCh = make(chan struct{})
}

func (p *managedProc) snapshotCh() <-chan struct{} {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.notifyCh
}

// Supervisor manages long-lived background processes and interactive PTY sessions.
type Supervisor struct {
	mu           sync.Mutex
	workspaceDir string
	allowedRoots []string
	leaseDir     string
	logDir       string
	maxConc      int
	ringBytes    int
	killGrace    time.Duration
	idleThresh   time.Duration
	redactor     *redactor.Redactor
	envAllow     map[string]string
	metrics      *Metrics
	procs        map[string]*managedProc
	parentPID    int
	parentStart  uint64
}

// NewSupervisor initializes a Supervisor with bounded memory, concurrency limits,
// and crash-safe lease tracking.
func NewSupervisor(cfg Config) (*Supervisor, error) {
	if strings.TrimSpace(cfg.WorkspaceDir) == "" {
		return nil, fmt.Errorf("%w: WorkspaceDir is required", ErrInvalidArgument)
	}
	wsAbs, err := resolveCanonicalDir(cfg.WorkspaceDir)
	if err != nil {
		return nil, err
	}
	roots := []string{wsAbs}
	for _, extra := range cfg.WritableDirs {
		if strings.TrimSpace(extra) == "" {
			continue
		}
		if r, err := resolveCanonicalDir(extra); err == nil {
			roots = append(roots, r)
		}
	}

	leaseDir := cfg.LeaseDir
	if leaseDir == "" {
		leaseDir = filepath.Join(os.TempDir(), "gag-proc-leases-"+strconv.Itoa(os.Getpid()))
	}
	logDir := cfg.LogDir
	if logDir == "" {
		logDir = filepath.Join(leaseDir, "logs")
	}
	if err := os.MkdirAll(leaseDir, 0o700); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(logDir, 0o700); err != nil {
		return nil, err
	}

	maxConc := cfg.MaxConcurrent
	if maxConc <= 0 {
		maxConc = DefaultMaxConcurrent
	}
	if maxConc < MinMaxConcurrent {
		maxConc = MinMaxConcurrent
	}
	if maxConc > MaxMaxConcurrent {
		maxConc = MaxMaxConcurrent
	}
	ringBytes := cfg.RingBufferBytes
	if ringBytes <= 0 {
		ringBytes = DefaultRingBufferBytes
	}
	killGrace := cfg.KillGracePeriod
	if killGrace <= 0 {
		killGrace = DefaultKillGracePeriod
	}
	idleThresh := cfg.IdlePromptThreshold
	if idleThresh <= 0 {
		idleThresh = DefaultIdlePromptThreshold
	}
	red := cfg.Redactor
	if red == nil {
		red = redactor.New()
	}
	metrics := cfg.Metrics
	if metrics == nil && cfg.Registry != nil {
		metrics, err = RegisterMetrics(cfg.Registry)
		if err != nil {
			return nil, err
		}
	}

	parentPID := os.Getpid()
	var parentStart uint64
	if pidInfo, err := ReadProcStat(parentPID); err == nil {
		parentStart = pidInfo.StartTimeTicks
	}

	return &Supervisor{
		workspaceDir: wsAbs,
		allowedRoots: roots,
		leaseDir:     leaseDir,
		logDir:       logDir,
		maxConc:      maxConc,
		ringBytes:    ringBytes,
		killGrace:    killGrace,
		idleThresh:   idleThresh,
		redactor:     red,
		envAllow:     cfg.EnvAllowlist,
		metrics:      metrics,
		procs:        make(map[string]*managedProc),
		parentPID:    parentPID,
		parentStart:  parentStart,
	}, nil
}

// ExecStart launches a managed pipe or PTY process within the workspace, enforcing
// concurrency limits, env credential scrubbing, anti-hang non-PTY defaults, and
// crash-safe lease recording.
func (s *Supervisor) ExecStart(ctx context.Context, opts StartOptions) (*StartResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(opts.Command) == 0 && strings.TrimSpace(opts.ShellCommand) == "" {
		return nil, fmt.Errorf("%w: command or shell_command is required", ErrInvalidArgument)
	}

	cwd, err := s.validateWorkDir(opts.WorkDir)
	if err != nil {
		return nil, err
	}

	// Enforce concurrent active process limit atomically.
	s.mu.Lock()
	var activeIDs []string
	for id, p := range s.procs {
		p.mu.Lock()
		isRunning := p.running
		p.mu.Unlock()
		if isRunning {
			activeIDs = append(activeIDs, id)
		}
	}
	if len(activeIDs) >= s.maxConc {
		slices.Sort(activeIDs)
		s.mu.Unlock()
		return nil, &ConcurrencyLimitError{Limit: s.maxConc, ActiveProcIDs: activeIDs}
	}
	procID := "proc-" + randHex(6)
	leaseID := "lease-" + procID
	s.mu.Unlock()

	var cmd *exec.Cmd
	var summary string
	if len(opts.Command) > 0 {
		cmd = exec.Command(opts.Command[0], opts.Command[1:]...)
		summary = strings.Join(opts.Command, " ")
	} else {
		cmd = exec.Command("/bin/sh", "-c", opts.ShellCommand)
		summary = opts.ShellCommand
	}
	if len(summary) > 120 {
		summary = summary[:120]
	}
	cmd.Dir = cwd
	cmd.Env = buildScrubbedEnv(os.Environ(), s.envAllow, opts.Env, opts.PTY)

	overflowPath := filepath.Join(s.logDir, procID+".log")
	ring := NewRingBuffer(s.ringBytes, overflowPath)
	lr := newLiveRedactor(s.redactor)

	var (
		ptmx      *os.File
		stdinPipe io.WriteCloser
		pipeOutR  *os.File
	)

	if opts.PTY {
		cols := opts.Cols
		if cols == 0 {
			cols = 80
		}
		rows := opts.Rows
		if rows == 0 {
			rows = 24
		}
		ws := &pty.Winsize{Cols: cols, Rows: rows}
		attrs := ptySysProcAttr()
		f, err := pty.StartWithAttrs(cmd, ws, attrs)
		if err != nil {
			_ = ring.Close()
			return nil, fmt.Errorf("proc: start pty: %w", err)
		}
		ptmx = f
	} else {
		setProcessGroup(cmd)
		if opts.OpenStdin {
			sp, err := cmd.StdinPipe()
			if err != nil {
				_ = ring.Close()
				return nil, err
			}
			stdinPipe = sp
		} else {
			// Bind stdin to /dev/null so interactive prompts never hang.
			cmd.Stdin = nil
		}
		pr, pw, err := os.Pipe()
		if err != nil {
			if stdinPipe != nil {
				_ = stdinPipe.Close()
			}
			_ = ring.Close()
			return nil, err
		}
		pipeOutR = pr
		cmd.Stdout = pw
		cmd.Stderr = pw
		if err := cmd.Start(); err != nil {
			_ = pr.Close()
			_ = pw.Close()
			if stdinPipe != nil {
				_ = stdinPipe.Close()
			}
			_ = ring.Close()
			return nil, fmt.Errorf("proc: start command: %w", err)
		}
		// Parent closes write end so reader observes EOF once child & grandchildren exit.
		_ = pw.Close()
	}

	pid := cmd.Process.Pid
	pgid := pid
	ppid := s.parentPID
	var startTicks uint64
	if info, serr := ReadProcStat(pid); serr == nil {
		pgid = info.PGID
		ppid = info.PPID
		startTicks = info.StartTimeTicks
	} else if g, gerr := getProcessGroupID(pid); gerr == nil && g > 0 {
		pgid = g
	}

	now := time.Now().UTC()
	leasePath := filepath.Join(s.leaseDir, leaseID+".json")
	lease := ProcessLease{
		LeaseID:              leaseID,
		ProcID:               procID,
		ParentPID:            s.parentPID,
		ParentStartTimeTicks: s.parentStart,
		ChildPID:             pid,
		PPID:                 ppid,
		PGID:                 pgid,
		ChildStartTimeTicks:  startTicks,
		OverflowLogPath:      overflowPath,
		CommandSummary:       summary,
		StartedAt:            now,
	}
	_ = writeLeaseAtomic(leasePath, lease)

	mp := &managedProc{
		id:           procID,
		leaseID:      leaseID,
		leasePath:    leasePath,
		cmdSummary:   summary,
		isPTY:        opts.PTY,
		cmd:          cmd,
		pid:          pid,
		ppid:         ppid,
		pgid:         pgid,
		startTicks:   startTicks,
		startedAt:    now,
		ptmx:         ptmx,
		stdinPipe:    stdinPipe,
		ring:         ring,
		redactor:     lr,
		running:      true,
		lastOutputAt: now,
		lastInputAt:  now,
		notifyCh:     make(chan struct{}),
		doneCh:       make(chan struct{}),
		stopIdle:     make(chan struct{}),
	}

	s.mu.Lock()
	s.procs[procID] = mp
	s.mu.Unlock()

	if s.metrics != nil {
		if s.metrics.Active != nil {
			s.metrics.Active.Inc()
		}
		if s.metrics.SpawnsTotal != nil {
			s.metrics.SpawnsTotal.Inc(strconv.FormatBool(opts.PTY))
		}
	}

	var reader io.ReadCloser
	if ptmx != nil {
		reader = ptmx
	} else {
		reader = pipeOutR
	}

	readDone := make(chan struct{})
	go s.streamOutputLoop(mp, reader, readDone)
	go s.waitProcessLoop(mp, readDone)
	if opts.PTY {
		go s.ptyIdleMonitorLoop(mp)
	}

	// Optional synchronous wait_ms auto-promotion window.
	promoted := false
	if opts.WaitMS > 0 {
		timer := time.NewTimer(time.Duration(opts.WaitMS) * time.Millisecond)
		select {
		case <-mp.doneCh:
			timer.Stop()
		case <-timer.C:
			promoted = true
		case <-ctx.Done():
			timer.Stop()
		}
	}

	chunk, nextOff, _, _ := mp.ring.ReadFrom(0, 64*1024)
	mp.mu.Lock()
	status := "running"
	exitCode := mp.exitCode
	if !mp.running {
		status = "exited"
	}
	mp.mu.Unlock()

	return &StartResult{
		ProcID:         procID,
		PID:            pid,
		PGID:           pgid,
		StartTimeTicks: startTicks,
		PTY:            opts.PTY,
		Status:         status,
		ExitCode:       exitCode,
		Promoted:       promoted,
		InitialOutput:  string(chunk),
		NextOffset:     nextOff,
	}, nil
}

func (s *Supervisor) streamOutputLoop(mp *managedProc, r io.ReadCloser, readDone chan struct{}) {
	defer close(readDone)

	type readRes struct {
		data []byte
		err  error
	}
	ch := make(chan readRes, 4)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := r.Read(buf)
			if n > 0 {
				cp := make([]byte, n)
				copy(cp, buf[:n])
				ch <- readRes{data: cp}
			}
			if err != nil {
				ch <- readRes{err: err}
				return
			}
		}
	}()

	flushTimer := time.NewTimer(time.Hour)
	flushTimer.Stop()
	defer flushTimer.Stop()
	hasPartial := false

	emit := func(out []byte) {
		if len(out) == 0 {
			return
		}
		mp.ring.Write(out)
		mp.mu.Lock()
		mp.lastOutputAt = time.Now()
		mp.outputSinceIn = true
		mp.waitingForInput = false
		mp.broadcastLocked()
		mp.mu.Unlock()
	}

	for {
		select {
		case res := <-ch:
			if len(res.data) > 0 {
				out := mp.redactor.Ingest(res.data)
				emit(out)
				hasPartial = true
				flushTimer.Reset(20 * time.Millisecond)
			}
			if res.err != nil {
				emit(mp.redactor.FlushAll())
				if !mp.isPTY {
					_ = r.Close()
				}
				return
			}
		case <-flushTimer.C:
			if hasPartial {
				emit(mp.redactor.FlushPartial())
				hasPartial = false
			}
		}
	}
}

func (s *Supervisor) waitProcessLoop(mp *managedProc, readDone chan struct{}) {
	err := mp.cmd.Wait()
	// Ensure PTY master is closed after child exits so readLoop receives EOF.
	if mp.ptmx != nil {
		// Brief drain window so trailing bytes in kernel PTY buffer are read first.
		select {
		case <-readDone:
		case <-time.After(150 * time.Millisecond):
			_ = mp.ptmx.Close()
			<-readDone
		}
	} else {
		<-readDone
	}

	close(mp.stopIdle)
	exitCode := 0
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			exitCode = ee.ExitCode()
		} else {
			exitCode = -1
		}
	}
	now := time.Now().UTC()
	mp.mu.Lock()
	mp.running = false
	mp.exitCode = exitCode
	mp.exitedAt = &now
	mp.waitingForInput = false
	mp.broadcastLocked()
	mp.mu.Unlock()

	if mp.stdinPipe != nil {
		_ = mp.stdinPipe.Close()
	}
	if mp.ptmx != nil {
		_ = mp.ptmx.Close()
	}
	_ = mp.ring.Close()
	_ = os.Remove(mp.leasePath)
	if s.metrics != nil && s.metrics.Active != nil {
		s.metrics.Active.Dec()
	}
	close(mp.doneCh)
}

func (s *Supervisor) ptyIdleMonitorLoop(mp *managedProc) {
	pollEvery := s.idleThresh / 4
	if pollEvery < 20*time.Millisecond {
		pollEvery = 20 * time.Millisecond
	}
	if pollEvery > 100*time.Millisecond {
		pollEvery = 100 * time.Millisecond
	}
	ticker := time.NewTicker(pollEvery)
	defer ticker.Stop()

	for {
		select {
		case <-mp.stopIdle:
			return
		case <-ticker.C:
			mp.mu.Lock()
			if !mp.running || mp.waitingForInput {
				mp.mu.Unlock()
				continue
			}
			quietFor := time.Since(mp.lastOutputAt)
			inputQuiet := time.Since(mp.lastInputAt)
			hasOut := mp.outputSinceIn
			mp.mu.Unlock()

			if !hasOut || quietFor < s.idleThresh || inputQuiet < s.idleThresh {
				continue
			}
			// Check process is sleeping/blocked (e.g. waiting on TTY read).
			id, err := ReadProcStat(mp.pid)
			if err != nil || id.State != 'S' {
				continue
			}
			mp.mu.Lock()
			if mp.running && time.Since(mp.lastOutputAt) >= s.idleThresh && time.Since(mp.lastInputAt) >= s.idleThresh {
				mp.waitingForInput = true
				mp.broadcastLocked()
			}
			mp.mu.Unlock()
		}
	}
}

// ExecPoll performs cursor-based incremental reading with zero duplicate bytes.
func (s *Supervisor) ExecPoll(ctx context.Context, opts PollOptions) (*PollResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	mp, err := s.getProc(opts.ProcID)
	if err != nil {
		return nil, err
	}
	chunk, nextOff, dropped, overflow := mp.ring.ReadFrom(opts.Offset, opts.MaxBytes)
	mp.mu.Lock()
	running := mp.running
	exitCode := mp.exitCode
	waiting := mp.waitingForInput
	mp.mu.Unlock()

	return &PollResult{
		Chunk:           string(chunk),
		NextOffset:      nextOff,
		DroppedBytes:    dropped,
		Running:         running,
		ExitCode:        exitCode,
		WaitingForInput: waiting,
		OverflowLogPath: overflow,
	}, nil
}

// ExecWrite delivers UTF-8 text or control characters to stdin/PTY and/or resizes the PTY.
func (s *Supervisor) ExecWrite(ctx context.Context, opts WriteOptions) (*WriteResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	mp, err := s.getProc(opts.ProcID)
	if err != nil {
		return nil, err
	}
	mp.mu.Lock()
	if !mp.running {
		mp.mu.Unlock()
		return nil, ErrProcessNotRunning
	}
	mp.mu.Unlock()

	resized := false
	if opts.Resize != nil {
		if !mp.isPTY || mp.ptmx == nil {
			return nil, fmt.Errorf("%w: resize requires PTY mode", ErrInvalidArgument)
		}
		if err := pty.Setsize(mp.ptmx, &pty.Winsize{Cols: opts.Resize.Cols, Rows: opts.Resize.Rows}); err != nil {
			return nil, fmt.Errorf("proc: pty resize: %w", err)
		}
		resized = true
	}

	written := 0
	if len(opts.Input) > 0 {
		var w io.Writer
		if mp.isPTY && mp.ptmx != nil {
			w = mp.ptmx
		} else if mp.stdinPipe != nil {
			w = mp.stdinPipe
		} else {
			return nil, fmt.Errorf("%w: process stdin is closed (non-PTY without open_stdin)", ErrInvalidArgument)
		}
		n, err := io.WriteString(w, opts.Input)
		if err != nil {
			return nil, err
		}
		written = n
		mp.mu.Lock()
		mp.lastInputAt = time.Now()
		mp.outputSinceIn = false
		mp.waitingForInput = false
		mp.mu.Unlock()
	}

	mp.mu.Lock()
	status := "running"
	if !mp.running {
		status = "exited"
	}
	mp.mu.Unlock()

	return &WriteResult{
		BytesWritten: written,
		Resized:      resized,
		Status:       status,
	}, nil
}

// ExecWait blocks event-driven (zero busy polling) until the process exits, emits a line
// matching ReadyRegex, reaches PTY WaitingForInput (when IdlePrompt is true), or times out.
func (s *Supervisor) ExecWait(ctx context.Context, opts WaitOptions) (*WaitResult, error) {
	mp, err := s.getProc(opts.ProcID)
	if err != nil {
		return nil, err
	}
	var readyRE *regexp.Regexp
	if opts.ReadyRegex != "" {
		readyRE, err = regexp.Compile(opts.ReadyRegex)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid ready_regex: %v", ErrInvalidArgument, err)
		}
	}

	waitCtx := ctx
	var cancel context.CancelFunc
	if opts.Timeout > 0 {
		waitCtx, cancel = context.WithTimeout(ctx, opts.Timeout)
		defer cancel()
	}

	for {
		ch := mp.snapshotCh()
		snap, nextOff := mp.ring.SnapshotTail(64 * 1024)
		snapStr := string(snap)

		if readyRE != nil {
			for _, line := range strings.Split(strings.ReplaceAll(snapStr, "\r\n", "\n"), "\n") {
				if readyRE.MatchString(line) {
					mp.mu.Lock()
					exited := !mp.running
					exitCode := mp.exitCode
					waiting := mp.waitingForInput
					mp.mu.Unlock()
					return &WaitResult{
						Matched:         true,
						MatchLine:       line,
						Exited:          exited,
						ExitCode:        exitCode,
						WaitingForInput: waiting,
						NextOffset:      nextOff,
						Snapshot:        snapStr,
					}, nil
				}
			}
		}

		mp.mu.Lock()
		running := mp.running
		exitCode := mp.exitCode
		waiting := mp.waitingForInput
		mp.mu.Unlock()

		if !running {
			return &WaitResult{
				Exited:     true,
				ExitCode:   exitCode,
				NextOffset: nextOff,
				Snapshot:   snapStr,
			}, nil
		}
		if opts.IdlePrompt && waiting {
			return &WaitResult{
				WaitingForInput: true,
				NextOffset:      nextOff,
				Snapshot:        snapStr,
			}, nil
		}

		select {
		case <-ch:
		case <-mp.doneCh:
		case <-waitCtx.Done():
			snap, nextOff := mp.ring.SnapshotTail(64 * 1024)
			mp.mu.Lock()
			exited := !mp.running
			exitCode := mp.exitCode
			waiting := mp.waitingForInput
			mp.mu.Unlock()
			return &WaitResult{
				Exited:          exited,
				ExitCode:        exitCode,
				WaitingForInput: waiting,
				NextOffset:      nextOff,
				Snapshot:        string(snap),
			}, nil
		}
	}
}

// ExecKill verifies the (ppid, pgid, starttime) identity triple against the persisted
// lease before sending SIGTERM -> grace -> SIGKILL to -pgid. Never uses pkill/killall.
func (s *Supervisor) ExecKill(ctx context.Context, opts KillOptions) (*KillResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	mp, err := s.getProc(opts.ProcID)
	if err != nil {
		return nil, err
	}
	start := time.Now()

	// Read persisted lease when present so tampering or PID reuse is caught before signaling.
	expPPID, expPGID, expStart := mp.ppid, mp.pgid, mp.startTicks
	if lease, lerr := readLeaseFile(mp.leasePath); lerr == nil {
		expPPID = lease.PPID
		expPGID = lease.PGID
		expStart = lease.ChildStartTimeTicks
	}

	alive, verr := VerifyTriple(mp.pid, expPPID, expPGID, expStart)
	if verr != nil {
		return nil, verr
	}

	grace := opts.GracePeriod
	if grace <= 0 {
		grace = s.killGrace
	}

	sigUsed := "none"
	if alive || len(ListProcessGroupMembers(expPGID)) > 0 {
		sigUsed = terminatePGID(expPGID, grace)
		reason := opts.Reason
		if reason == "" {
			reason = "exec_kill"
		}
		if s.metrics != nil && s.metrics.KillsTotal != nil {
			s.metrics.KillsTotal.Inc(reason)
		}
	}

	// Wait for waitProcessLoop to finish reaping child & cleaning lease.
	select {
	case <-mp.doneCh:
	case <-time.After(grace + time.Second):
	}

	mp.mu.Lock()
	exitCode := mp.exitCode
	terminated := !mp.running
	mp.mu.Unlock()

	return &KillResult{
		Terminated: terminated,
		ExitCode:   exitCode,
		SignalUsed: sigUsed,
		ElapsedMS:  time.Since(start).Milliseconds(),
	}, nil
}

// Resources returns a snapshot of all active and recently exited managed processes.
func (s *Supervisor) Resources() []ProcessResource {
	s.mu.Lock()
	procs := make([]*managedProc, 0, len(s.procs))
	for _, p := range s.procs {
		procs = append(procs, p)
	}
	s.mu.Unlock()

	out := make([]ProcessResource, 0, len(procs))
	for _, mp := range procs {
		_, emitted, overflow := mp.ring.Stats()
		mp.mu.Lock()
		status := "running"
		if !mp.running {
			status = "exited"
		}
		var exitedAt *time.Time
		if mp.exitedAt != nil {
			t := *mp.exitedAt
			exitedAt = &t
		}
		out = append(out, ProcessResource{
			ProcID:          mp.id,
			CommandSummary:  mp.cmdSummary,
			PID:             mp.pid,
			PGID:            mp.pgid,
			PTY:             mp.isPTY,
			Status:          status,
			ExitCode:        mp.exitCode,
			WaitingForInput: mp.waitingForInput,
			StartedAt:       mp.startedAt,
			ExitedAt:        exitedAt,
			BytesEmitted:    emitted,
			OverflowLogPath: overflow,
		})
		mp.mu.Unlock()
	}
	slices.SortFunc(out, func(a, b ProcessResource) int {
		return strings.Compare(a.ProcID, b.ProcID)
	})
	return out
}

// LeasePath returns the persisted lease JSON file path for procID.
func (s *Supervisor) LeasePath(procID string) (string, error) {
	mp, err := s.getProc(procID)
	if err != nil {
		return "", err
	}
	return mp.leasePath, nil
}

// Shutdown deterministically terminates all active managed process groups via -pgid.
func (s *Supervisor) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	ids := make([]string, 0, len(s.procs))
	for id, p := range s.procs {
		p.mu.Lock()
		running := p.running
		p.mu.Unlock()
		if running {
			ids = append(ids, id)
		}
	}
	s.mu.Unlock()

	var firstErr error
	for _, id := range ids {
		if _, err := s.ExecKill(ctx, KillOptions{ProcID: id, Reason: "shutdown"}); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (s *Supervisor) getProc(procID string) (*managedProc, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	mp, ok := s.procs[procID]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrProcessNotFound, procID)
	}
	return mp, nil
}

func (s *Supervisor) validateWorkDir(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return s.workspaceDir, nil
	}
	candidate := raw
	if !filepath.IsAbs(candidate) {
		candidate = filepath.Join(s.workspaceDir, candidate)
	}
	resolved, err := resolveCanonicalDir(candidate)
	if err != nil {
		return "", fmt.Errorf("%w: invalid cwd %q: %v", ErrSecurityBlocked, raw, err)
	}
	for _, root := range s.allowedRoots {
		rel, rerr := filepath.Rel(root, resolved)
		if rerr == nil && (rel == "." || (!strings.HasPrefix(rel, "..") && !filepath.IsAbs(rel))) {
			return resolved, nil
		}
	}
	return "", fmt.Errorf("%w: cwd %q escapes allowed workspace roots", ErrSecurityBlocked, raw)
}

func resolveCanonicalDir(dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", fmt.Errorf("%q is not a directory", dir)
	}
	return resolved, nil
}

func buildScrubbedEnv(hostEnv []string, allowlist, perCall map[string]string, isPTY bool) []string {
	safeBase := map[string]struct{}{
		"PATH": {}, "HOME": {}, "LANG": {}, "LC_ALL": {}, "LC_CTYPE": {},
		"TERM": {}, "TMPDIR": {}, "USER": {}, "TZ": {},
	}
	envMap := make(map[string]string)
	for _, kv := range hostEnv {
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			continue
		}
		k, v := kv[:eq], kv[eq+1:]
		if isSensitiveEnvKey(k) {
			continue
		}
		if _, ok := safeBase[strings.ToUpper(k)]; ok {
			envMap[k] = v
		}
	}
	if !isPTY {
		// Non-PTY anti-hang baseline preventing pagers and credential prompts from stalling.
		envMap["PAGER"] = "cat"
		envMap["GIT_PAGER"] = "cat"
		envMap["MANPAGER"] = "cat"
		envMap["GIT_TERMINAL_PROMPT"] = "0"
		envMap["CI"] = "1"
		envMap["NONINTERACTIVE"] = "1"
	} else if envMap["TERM"] == "" {
		envMap["TERM"] = "xterm-256color"
	}
	for k, v := range allowlist {
		if !isSensitiveEnvKey(k) {
			envMap[k] = v
		}
	}
	for k, v := range perCall {
		if !isSensitiveEnvKey(k) {
			envMap[k] = v
		}
	}
	out := make([]string, 0, len(envMap))
	for k, v := range envMap {
		out = append(out, k+"="+v)
	}
	slices.Sort(out)
	return out
}

func isSensitiveEnvKey(name string) bool {
	u := strings.ToUpper(strings.TrimSpace(name))
	if u == "" {
		return false
	}
	if strings.HasPrefix(u, "AWS_") || u == "KUBECONFIG" || u == "NETRC" || u == "DOCKER_CONFIG" {
		return true
	}
	for _, needle := range []string{"KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "CREDENTIAL", "AUTH"} {
		if strings.Contains(u, needle) {
			return true
		}
	}
	return false
}

func randHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

package cluster

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/subagent/isolated"
)

// WorkerTaskHandler executes a single subagent assignment inside a WorkerRuntime.
// emit streams progress updates; steerCh receives live steer instructions.
type WorkerTaskHandler func(
	ctx context.Context,
	assign Assignment,
	req RemoteSubagentRequest,
	steerCh <-chan string,
	emit func(ProgressReport),
) (CompletionReport, error)

// LeaseRenewFunc contacts the Coordinator to renew an assignment's lease deadline.
type LeaseRenewFunc func(ctx context.Context, workerID, assignmentID, attemptID string, epoch uint64) (time.Time, error)

// WorkerReportFunc delivers a progress or completion report back to the Coordinator.
type WorkerReportFunc func(ctx context.Context, rep CompletionReport) error

// WorkerProgressFunc delivers a progress report back to the Coordinator.
type WorkerProgressFunc func(ctx context.Context, rep ProgressReport) error

// LocalTaskRecord exposes execution & teardown provenance for one Worker-side assignment.
type LocalTaskRecord struct {
	AssignmentID       string
	AttemptID          string
	AssignmentEpoch    uint64
	CgroupPath         string
	ProcessGroupID     int
	WriteChannelClosed bool
	SelfKilled         bool
	KilledByCancel     bool
	UsedCgroupKill     bool
	Active             bool
	LastSeq            uint64
	Status             AssignmentStatus
}

// WorkerRuntimeConfig configures a WorkerRuntime node.
type WorkerRuntimeConfig struct {
	WorkerID        string
	CgroupRootDir   string // defaults to a temp subdir if empty
	Redactor        *redactor.Redactor
	Handler         WorkerTaskHandler
	RenewLease      LeaseRenewFunc
	ReportProgress  WorkerProgressFunc
	ReportComplete  WorkerReportFunc
	WatchdogTick    time.Duration // default 15ms
	Clock           func() time.Time
	DisableAutoKill bool
}

type runningWorkerTask struct {
	mu                 sync.Mutex
	assign             Assignment
	cgPath             string
	pgid               int
	cancel             context.CancelFunc
	steerCh            chan string
	done               chan struct{}
	writeChannelClosed bool
	selfKilled         bool
	killedByCancel     bool
	usedCgroupKill     bool
	active             bool
	lastSeq            uint64
	status             AssignmentStatus
	summary            string
	errMsg             string
}

// WorkerRuntime runs remote subagent assignments with cgroup v2 (`cgroup.kill`) / PGID
// process-tree isolation, worker-side redaction, and an independent anti-split-brain lease watchdog
// that autonomously self-kills local execution if heartbeat renewal fails past lease_deadline.
type WorkerRuntime struct {
	workerID       string
	cgMgr          *isolated.CgroupManager
	redactor       *redactor.Redactor
	handler        WorkerTaskHandler
	renewLease     LeaseRenewFunc
	reportProgress WorkerProgressFunc
	reportComplete WorkerReportFunc
	watchdogTick   time.Duration
	clock          func() time.Time
	disableAutoKill bool

	disconnected atomic.Bool
	partitioned  atomic.Bool

	mu    sync.RWMutex
	tasks map[string]*runningWorkerTask
}

// NewWorkerRuntime constructs a WorkerRuntime.
func NewWorkerRuntime(cfg WorkerRuntimeConfig) *WorkerRuntime {
	if cfg.Redactor == nil {
		cfg.Redactor = redactor.New()
	}
	if cfg.Clock == nil {
		cfg.Clock = func() time.Time { return time.Now().UTC() }
	}
	if cfg.WatchdogTick <= 0 {
		cfg.WatchdogTick = 15 * time.Millisecond
	}
	cgRoot := cfg.CgroupRootDir
	if cgRoot == "" {
		cgRoot = filepath.Join(os.TempDir(), "gag-worker-cg-"+cfg.WorkerID)
	}
	return &WorkerRuntime{
		workerID:        cfg.WorkerID,
		cgMgr:           isolated.NewCgroupManager(cgRoot, nil),
		redactor:        cfg.Redactor,
		handler:         cfg.Handler,
		renewLease:      cfg.RenewLease,
		reportProgress:  cfg.ReportProgress,
		reportComplete:  cfg.ReportComplete,
		watchdogTick:    cfg.WatchdogTick,
		clock:           cfg.Clock,
		disableAutoKill: cfg.DisableAutoKill,
		tasks:           make(map[string]*runningWorkerTask),
	}
}

// SetPartitioned simulates a network partition between this Worker and Coordinator.
// While partitioned, lease renewals and reports fail, triggering the local lease watchdog self-kill.
func (w *WorkerRuntime) SetPartitioned(p bool) {
	w.partitioned.Store(p)
}

// IsDisconnected reports whether Coordinator invoked Disconnect on this worker (e.g., on revoke).
func (w *WorkerRuntime) IsDisconnected() bool {
	return w.disconnected.Load()
}

// AttachProcessGroup registers a spawned OS child process group (pgid) and/or PID into the
// assignment's cgroup so cancellation or watchdog self-kill tears down the entire process tree.
func (w *WorkerRuntime) AttachProcessGroup(assignmentID string, pgid int) error {
	w.mu.RLock()
	rt, ok := w.tasks[assignmentID]
	w.mu.RUnlock()
	if !ok {
		return ErrAssignmentNotFound
	}
	rt.mu.Lock()
	rt.pgid = pgid
	cgPath := rt.cgPath
	rt.mu.Unlock()
	if cgPath != "" && pgid > 0 {
		_ = w.cgMgr.AttachPID(cgPath, pgid)
	}
	return nil
}

// Spawn starts executing assign locally under cgroup tracking and lease watchdog supervision.
func (w *WorkerRuntime) Spawn(ctx context.Context, _ WorkerSpec, assign Assignment, req RemoteSubagentRequest) error {
	if w.disconnected.Load() {
		return ErrWorkerRevoked
	}
	taskCtx, cancel := context.WithCancel(context.Background())

	cgPath, err := w.cgMgr.Create(assign.AttemptID, isolated.DefaultCgroupLimits())
	if err == nil {
		// Pre-create cgroup.kill file in local/mock cgroupfs so CgroupManager.Kill exercises cgroup.kill=1.
		_ = os.WriteFile(filepath.Join(cgPath, "cgroup.kill"), []byte("0\n"), 0o644)
	}

	rt := &runningWorkerTask{
		assign:  assign.Clone(),
		cgPath:  cgPath,
		cancel:  cancel,
		steerCh: make(chan string, 16),
		done:    make(chan struct{}),
		active:  true,
		status:  AssignmentStatusRunning,
	}

	w.mu.Lock()
	w.tasks[assign.ID] = rt
	w.mu.Unlock()

	// Independent lease watchdog goroutine (anti-split-brain self-kill).
	watchdogStop := make(chan struct{})
	watchdogDone := make(chan struct{})
	if !w.disableAutoKill && !assign.LeaseDeadline.IsZero() && w.renewLease != nil {
		go w.runLeaseWatchdog(rt, watchdogStop, watchdogDone)
	} else {
		close(watchdogDone)
	}

	go func() {
		defer close(rt.done)
		defer func() {
			close(watchdogStop)
			<-watchdogDone
			cancel()
		}()

		emit := func(pr ProgressReport) {
			rt.mu.Lock()
			closed := rt.writeChannelClosed
			if !closed {
				rt.lastSeq++
				pr.Seq = rt.lastSeq
			}
			rt.mu.Unlock()
			if closed {
				return
			}
			pr.WorkerID = w.workerID
			pr.AssignmentID = assign.ID
			pr.AttemptID = assign.AttemptID
			pr.AssignmentEpoch = assign.AssignmentEpoch
			pr.Activity, _ = w.redactor.RedactString(pr.Activity)
			pr.RawStdout, _ = w.redactor.RedactString(pr.RawStdout)
			if w.reportProgress != nil && !w.partitioned.Load() {
				_ = w.reportProgress(taskCtx, pr)
			}
		}

		var (
			rep CompletionReport
			err error
		)
		if w.handler != nil {
			rep, err = w.handler(taskCtx, assign, req, rt.steerCh, emit)
		} else {
			rep = CompletionReport{
				Status:  AssignmentStatusCompleted,
				Summary: "completed: " + req.Prompt,
			}
		}

		rt.mu.Lock()
		selfKilled := rt.selfKilled
		killedByCancel := rt.killedByCancel
		rt.active = false
		if selfKilled {
			rt.status = AssignmentStatusWorkerLost
			rt.errMsg = "watchdog_self_kill_lease_expired"
		} else if killedByCancel || taskCtx.Err() != nil {
			rt.status = AssignmentStatusCancelled
			rt.errMsg = "cancelled"
		} else if err != nil {
			rt.status = AssignmentStatusFailed
			rt.errMsg = err.Error()
		} else {
			if rep.Status == "" || !rep.Status.IsTerminal() {
				rep.Status = AssignmentStatusCompleted
			}
			rt.status = rep.Status
			rt.summary = rep.Summary
		}
		writeClosed := rt.writeChannelClosed
		cgToClean := rt.cgPath
		rt.mu.Unlock()

		// Always clean up cgroup directory once task ends.
		if cgToClean != "" && !selfKilled && !killedByCancel {
			_, _ = w.cgMgr.Destroy(cgToClean)
		}

		if writeClosed || selfKilled || killedByCancel {
			return
		}

		rep.WorkerID = w.workerID
		rep.AssignmentID = assign.ID
		rep.AttemptID = assign.AttemptID
		rep.AssignmentEpoch = assign.AssignmentEpoch
		if rep.Status == "" {
			rep.Status = rt.status
		}
		if err != nil && rep.Error == "" {
			rep.Error = err.Error()
		}
		// Worker-side first redaction pass (Coordinator enforces second pass!).
		rep.Summary, _ = w.redactor.RedactString(rep.Summary)
		rep.Error, _ = w.redactor.RedactString(rep.Error)
		rep.RawStdout, _ = w.redactor.RedactString(rep.RawStdout)

		if w.reportComplete != nil && !w.partitioned.Load() {
			_ = w.reportComplete(context.Background(), rep)
		}
	}()

	return nil
}

func (w *WorkerRuntime) runLeaseWatchdog(rt *runningWorkerTask, stop <-chan struct{}, done chan<- struct{}) {
	defer close(done)
	ticker := time.NewTicker(w.watchdogTick)
	defer ticker.Stop()

	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			rt.mu.Lock()
			if !rt.active {
				rt.mu.Unlock()
				return
			}
			deadline := rt.assign.LeaseDeadline
			aid := rt.assign.ID
			attID := rt.assign.AttemptID
			epoch := rt.assign.AssignmentEpoch
			rt.mu.Unlock()

			// Attempt renewal when not partitioned.
			if !w.partitioned.Load() {
				if nextDeadline, err := w.renewLease(context.Background(), w.workerID, aid, attID, epoch); err == nil && !nextDeadline.IsZero() {
					rt.mu.Lock()
					rt.assign.LeaseDeadline = nextDeadline
					rt.mu.Unlock()
					continue
				}
			}

			// If unable to renew before lease_deadline -> autonomous self-kill!
			if !w.clock().UTC().Before(deadline) {
				w.terminateTask(rt, true)
				return
			}
		}
	}
}

func (w *WorkerRuntime) terminateTask(rt *runningWorkerTask, isWatchdogSelfKill bool) {
	rt.mu.Lock()
	if rt.writeChannelClosed && (rt.selfKilled || rt.killedByCancel) {
		rt.mu.Unlock()
		return
	}
	rt.writeChannelClosed = true
	if isWatchdogSelfKill {
		rt.selfKilled = true
	} else {
		rt.killedByCancel = true
	}
	cancelFn := rt.cancel
	cgPath := rt.cgPath
	pgid := rt.pgid
	rt.mu.Unlock()

	// Execute atomic cgroup.kill=1 first, then fallback PGID SIGKILL, then cancel context
	// so WaitTaskDone always observes completed cgroup teardown and UsedCgroupKill state.
	usedCG := false
	if cgPath != "" {
		usedCG, _ = w.cgMgr.Destroy(cgPath)
	}
	rt.mu.Lock()
	rt.usedCgroupKill = usedCG
	rt.mu.Unlock()

	if pgid > 0 {
		killProcessGroup(pgid)
	}
	if cancelFn != nil {
		cancelFn()
	}
}

// Steer delivers a live steering message to a running assignment on this worker.
func (w *WorkerRuntime) Steer(_ context.Context, _ WorkerSpec, assign Assignment, message string) error {
	w.mu.RLock()
	rt, ok := w.tasks[assign.ID]
	w.mu.RUnlock()
	if !ok {
		return ErrAssignmentNotFound
	}
	select {
	case rt.steerCh <- message:
		return nil
	default:
		return fmt.Errorf("worker %s: steer channel full for %s", w.workerID, assign.ID)
	}
}

// Cancel immediately tears down the target assignment's cgroup/process-group and cancels its context.
func (w *WorkerRuntime) Cancel(_ context.Context, _ WorkerSpec, assign Assignment, _ string) error {
	w.mu.RLock()
	rt, ok := w.tasks[assign.ID]
	w.mu.RUnlock()
	if !ok {
		return nil
	}
	w.terminateTask(rt, false)
	return nil
}

// Disconnect immediately severs this worker's control plane and terminates all running tasks.
func (w *WorkerRuntime) Disconnect(_ context.Context, _ string, _ string) error {
	w.disconnected.Store(true)
	w.mu.RLock()
	tasks := make([]*runningWorkerTask, 0, len(w.tasks))
	for _, rt := range w.tasks {
		tasks = append(tasks, rt)
	}
	w.mu.RUnlock()
	for _, rt := range tasks {
		w.terminateTask(rt, false)
	}
	return nil
}

// Record returns a snapshot of the local execution record for assignmentID.
func (w *WorkerRuntime) Record(assignmentID string) (LocalTaskRecord, bool) {
	w.mu.RLock()
	rt, ok := w.tasks[assignmentID]
	w.mu.RUnlock()
	if !ok {
		return LocalTaskRecord{}, false
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return LocalTaskRecord{
		AssignmentID:       rt.assign.ID,
		AttemptID:          rt.assign.AttemptID,
		AssignmentEpoch:    rt.assign.AssignmentEpoch,
		CgroupPath:         rt.cgPath,
		ProcessGroupID:     rt.pgid,
		WriteChannelClosed: rt.writeChannelClosed,
		SelfKilled:         rt.selfKilled,
		KilledByCancel:     rt.killedByCancel,
		UsedCgroupKill:     rt.usedCgroupKill,
		Active:             rt.active,
		LastSeq:            rt.lastSeq,
		Status:             rt.status,
	}, true
}

// WaitTaskDone waits until the worker goroutine for assignmentID has fully exited.
func (w *WorkerRuntime) WaitTaskDone(ctx context.Context, assignmentID string) error {
	w.mu.RLock()
	rt, ok := w.tasks[assignmentID]
	w.mu.RUnlock()
	if !ok {
		return ErrAssignmentNotFound
	}
	select {
	case <-rt.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// ActiveAssignmentStates returns current WorkerAssignmentStates for ReconcileAssignments handshakes.
func (w *WorkerRuntime) ActiveAssignmentStates() []WorkerAssignmentState {
	w.mu.RLock()
	defer w.mu.RUnlock()
	out := make([]WorkerAssignmentState, 0, len(w.tasks))
	for _, rt := range w.tasks {
		rt.mu.Lock()
		out = append(out, WorkerAssignmentState{
			AssignmentID:    rt.assign.ID,
			AttemptID:       rt.assign.AttemptID,
			AssignmentEpoch: rt.assign.AssignmentEpoch,
			Status:          rt.status,
			LastSeq:         rt.lastSeq,
			Summary:         rt.summary,
			Error:           rt.errMsg,
		})
		rt.mu.Unlock()
	}
	return out
}

// RouterExecutor routes Coordinator WorkerExecutor calls to registered per-worker executors.
type RouterExecutor struct {
	mu      sync.RWMutex
	workers map[string]WorkerExecutor
}

// NewRouterExecutor constructs an empty RouterExecutor.
func NewRouterExecutor() *RouterExecutor {
	return &RouterExecutor{workers: make(map[string]WorkerExecutor)}
}

// Register attaches exec for workerID.
func (r *RouterExecutor) Register(workerID string, exec WorkerExecutor) {
	r.mu.Lock()
	r.workers[workerID] = exec
	r.mu.Unlock()
}

func (r *RouterExecutor) get(workerID string) (WorkerExecutor, error) {
	r.mu.RLock()
	exec, ok := r.workers[workerID]
	r.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("%w: no executor registered for worker %q", ErrWorkerNotFound, workerID)
	}
	return exec, nil
}

// Spawn forwards Spawn to the target worker's executor.
func (r *RouterExecutor) Spawn(ctx context.Context, worker WorkerSpec, assign Assignment, req RemoteSubagentRequest) error {
	exec, err := r.get(worker.ID)
	if err != nil {
		return err
	}
	return exec.Spawn(ctx, worker, assign, req)
}

// Steer forwards Steer to the target worker's executor.
func (r *RouterExecutor) Steer(ctx context.Context, worker WorkerSpec, assign Assignment, message string) error {
	exec, err := r.get(worker.ID)
	if err != nil {
		return err
	}
	return exec.Steer(ctx, worker, assign, message)
}

// Cancel forwards Cancel to the target worker's executor.
func (r *RouterExecutor) Cancel(ctx context.Context, worker WorkerSpec, assign Assignment, reason string) error {
	exec, err := r.get(worker.ID)
	if err != nil {
		return err
	}
	return exec.Cancel(ctx, worker, assign, reason)
}

// Disconnect forwards Disconnect to the target worker's executor.
func (r *RouterExecutor) Disconnect(ctx context.Context, workerID string, reason string) error {
	exec, err := r.get(workerID)
	if err != nil {
		if errors.Is(err, ErrWorkerNotFound) {
			return nil
		}
		return err
	}
	return exec.Disconnect(ctx, workerID, reason)
}

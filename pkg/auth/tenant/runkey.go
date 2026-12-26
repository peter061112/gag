package tenant

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/peter061112/gag/pkg/spi"
)

// NewRunKey constructs a validated dual-key spi.RunKey{OwnerID, SessionID}
// isolating concurrent same-session_id executions across distinct users/tenants.
func NewRunKey(p spi.Principal, sessionID string) (spi.RunKey, error) {
	norm := NormalizePrincipal(p)
	if err := ValidatePrincipal(norm); err != nil {
		return spi.RunKey{}, err
	}
	sid := strings.TrimSpace(sessionID)
	if sid == "" {
		return spi.RunKey{}, fmt.Errorf("%w: session_id is required", spi.ErrInvalidArgument)
	}
	rk := spi.RunKey{
		OwnerID:   norm.OwnerID(),
		SessionID: sid,
	}
	if !rk.Valid() {
		return spi.RunKey{}, fmt.Errorf("%w: invalid run key", spi.ErrInvalidArgument)
	}
	return rk, nil
}

// RunKeyFromContext builds a spi.RunKey using the Principal attached to ctx (Fail-Closed).
func RunKeyFromContext(ctx context.Context, sessionID string) (spi.RunKey, error) {
	p, err := RequirePrincipal(ctx)
	if err != nil {
		return spi.RunKey{}, err
	}
	return NewRunKey(p, sessionID)
}

// RunEntry pairs a composite RunKey with its stored value.
type RunEntry[T any] struct {
	Key   spi.RunKey
	Value T
}

// RunRegistry is a thread-safe dual-key map indexed strictly by
// spi.RunKey{OwnerID, SessionID}. Independent users or tenants choosing identical
// session_id values never collide, cross-read, or interfere with one another.
type RunRegistry[T any] struct {
	mu      sync.RWMutex
	entries map[spi.RunKey]T
}

// NewRunRegistry creates an empty dual-key RunRegistry.
func NewRunRegistry[T any]() *RunRegistry[T] {
	return &RunRegistry[T]{
		entries: make(map[spi.RunKey]T),
	}
}

// Register binds value to the caller's composite RunKey{OwnerID, SessionID}.
// Duplicate registrations for the SAME owner and sessionID fail with ErrRunAlreadyExists,
// while distinct owners using the same sessionID succeed with complete isolation.
func (r *RunRegistry[T]) Register(ctx context.Context, sessionID string, value T) (spi.RunKey, error) {
	key, err := RunKeyFromContext(ctx, sessionID)
	if err != nil {
		return spi.RunKey{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.entries[key]; exists {
		return spi.RunKey{}, fmt.Errorf("%w: %s", ErrRunAlreadyExists, key.String())
	}
	r.entries[key] = value
	return key, nil
}

// Get retrieves the entry bound to the caller's composite RunKey{OwnerID, SessionID}.
// Accessing a non-existent or foreign owner's sessionID returns spi.ErrNotFound
// (anti-enumeration).
func (r *RunRegistry[T]) Get(ctx context.Context, sessionID string) (T, error) {
	var zero T
	key, err := RunKeyFromContext(ctx, sessionID)
	if err != nil {
		return zero, err
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	val, ok := r.entries[key]
	if !ok {
		return zero, spi.ErrNotFound
	}
	return val, nil
}

// Delete removes ONLY the entry bound to the caller's composite RunKey{OwnerID, SessionID}.
// Foreign owners' entries sharing the same sessionID are untouched.
func (r *RunRegistry[T]) Delete(ctx context.Context, sessionID string) error {
	key, err := RunKeyFromContext(ctx, sessionID)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.entries[key]; !ok {
		return spi.ErrNotFound
	}
	delete(r.entries, key)
	return nil
}

// ListOwn returns all entries owned by the caller's Principal, sorted by SessionID.
func (r *RunRegistry[T]) ListOwn(ctx context.Context) ([]RunEntry[T], error) {
	p, err := RequirePrincipal(ctx)
	if err != nil {
		return nil, err
	}
	owner := p.OwnerID()
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]RunEntry[T], 0)
	for k, v := range r.entries {
		if k.OwnerID == owner {
			out = append(out, RunEntry[T]{Key: k, Value: v})
		}
	}
	slices.SortFunc(out, func(a, b RunEntry[T]) int {
		return strings.Compare(a.Key.SessionID, b.Key.SessionID)
	})
	return out, nil
}

// ActiveCount returns the total number of registered active RunKeys across all owners.
func (r *RunRegistry[T]) ActiveCount() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.entries)
}

// OwnerActiveCount returns the number of active RunKeys belonging to ownerID.
func (r *RunRegistry[T]) OwnerActiveCount(ownerID string) int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	count := 0
	for k := range r.entries {
		if k.OwnerID == ownerID {
			count++
		}
	}
	return count
}

// ActiveRun tracks one isolated active session run for steer, follow-up, and cancel control.
type ActiveRun struct {
	Key       spi.RunKey
	Principal spi.Principal
	Ctx       context.Context
	Cancel    context.CancelFunc

	mu        sync.Mutex
	steers    []string
	followUps []string
	steerCh   chan string
}

// Steers returns a defensive copy of steer messages delivered to this run.
func (a *ActiveRun) Steers() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.steers)
}

// FollowUps returns a defensive copy of follow-up messages delivered to this run.
func (a *ActiveRun) FollowUps() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.followUps)
}

// SteerChan exposes a buffered notification channel receiving steer messages for this run.
func (a *ActiveRun) SteerChan() <-chan string {
	return a.steerCh
}

// RunController coordinates active runs strictly partitioned by spi.RunKey{OwnerID, SessionID},
// guaranteeing that steer, follow-up, and cancel operations for one user never affect
// another user sharing the same external session_id.
type RunController struct {
	registry *RunRegistry[*ActiveRun]
}

// NewRunController constructs a dual-key RunController.
func NewRunController() *RunController {
	return &RunController{
		registry: NewRunRegistry[*ActiveRun](),
	}
}

// Start creates and registers an isolated ActiveRun for the caller Principal and sessionID.
// The returned release function MUST be called (e.g. via defer) when the run finishes.
func (c *RunController) Start(ctx context.Context, sessionID string) (*ActiveRun, func(), error) {
	p, err := RequirePrincipal(ctx)
	if err != nil {
		return nil, nil, err
	}
	if p.IsReadOnly() {
		return nil, nil, spi.ErrReadOnlyAccount
	}
	runCtx, cancel := context.WithCancel(spi.ContextWithPrincipal(ctx, p))
	key, err := NewRunKey(p, sessionID)
	if err != nil {
		cancel()
		return nil, nil, err
	}
	run := &ActiveRun{
		Key:       key,
		Principal: p,
		Ctx:       runCtx,
		Cancel:    cancel,
		steerCh:   make(chan string, 16),
	}
	if _, err := c.registry.Register(runCtx, sessionID, run); err != nil {
		cancel()
		return nil, nil, err
	}
	var releaseOnce sync.Once
	release := func() {
		releaseOnce.Do(func() {
			cancel()
			_ = c.registry.Delete(spi.ContextWithPrincipal(context.Background(), p), sessionID)
		})
	}
	return run, release, nil
}

// Steer delivers a steer instruction ONLY to the caller's active RunKey.
func (c *RunController) Steer(ctx context.Context, sessionID, instruction string) error {
	p, err := RequirePrincipal(ctx)
	if err != nil {
		return err
	}
	if p.IsReadOnly() {
		return spi.ErrReadOnlyAccount
	}
	run, err := c.registry.Get(ctx, sessionID)
	if err != nil {
		return err
	}
	run.mu.Lock()
	run.steers = append(run.steers, instruction)
	run.mu.Unlock()
	select {
	case run.steerCh <- instruction:
	default:
	}
	return nil
}

// FollowUp queues a follow-up prompt ONLY on the caller's active RunKey.
func (c *RunController) FollowUp(ctx context.Context, sessionID, prompt string) error {
	p, err := RequirePrincipal(ctx)
	if err != nil {
		return err
	}
	if p.IsReadOnly() {
		return spi.ErrReadOnlyAccount
	}
	run, err := c.registry.Get(ctx, sessionID)
	if err != nil {
		return err
	}
	run.mu.Lock()
	run.followUps = append(run.followUps, prompt)
	run.mu.Unlock()
	return nil
}

// Cancel cancels ONLY the caller's active RunKey, leaving other owners' runs
// with the same sessionID completely unaffected.
func (c *RunController) Cancel(ctx context.Context, sessionID string) error {
	p, err := RequirePrincipal(ctx)
	if err != nil {
		return err
	}
	if p.IsReadOnly() {
		return spi.ErrReadOnlyAccount
	}
	run, err := c.registry.Get(ctx, sessionID)
	if err != nil {
		return err
	}
	run.Cancel()
	return nil
}

// Get retrieves the caller's ActiveRun for sessionID (returns spi.ErrNotFound for foreign owners).
func (c *RunController) Get(ctx context.Context, sessionID string) (*ActiveRun, error) {
	return c.registry.Get(ctx, sessionID)
}

// ActiveCount returns the total number of live runs across all tenants.
func (c *RunController) ActiveCount() int {
	return c.registry.ActiveCount()
}

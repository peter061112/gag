package gagtest

import (
	"context"
	"runtime"
	"testing"
	"time"

	"github.com/peter061112/gag/pkg/gag"
	"github.com/peter061112/gag/pkg/spi"
)

type runtimeTestOptions struct {
	fakeLLM     *FakeLLM
	modeFake    *ModeFake
	gagOpts     []gag.Option
	skipLeakChk bool
}

// Option customizes gagtest.NewRuntime.
type Option func(*runtimeTestOptions)

// WithFakeLLM injects a pre-configured FakeLLM into the test runtime.
func WithFakeLLM(f *FakeLLM) Option {
	return func(o *runtimeTestOptions) { o.fakeLLM = f }
}

// WithModeFake enables the deterministic keyword-triggered ModeFake engine.
func WithModeFake(mf *ModeFake) Option {
	return func(o *runtimeTestOptions) { o.modeFake = mf }
}

// WithRuntimeOptions appends arbitrary gag.Option values when constructing the test Runtime.
func WithRuntimeOptions(opts ...gag.Option) Option {
	return func(o *runtimeTestOptions) { o.gagOpts = append(o.gagOpts, opts...) }
}

// WithoutGoroutineLeakCheck disables the automatic t.Cleanup goroutine baseline check.
func WithoutGoroutineLeakCheck() Option {
	return func(o *runtimeTestOptions) { o.skipLeakChk = true }
}

// NewRuntime builds an isolated, zero-network *gag.Runtime backed by an in-memory FakeLLM
// and t.TempDir(), automatically registering a t.Cleanup hook that gracefully shuts down
// the runtime and verifies zero active runs, zero active leases, and zero goroutine leaks (FUN-141 §2.3).
func NewRuntime(t testing.TB, opts ...Option) (*gag.Runtime, *FakeLLM) {
	t.Helper()
	baselineGoroutines := runtime.NumGoroutine()

	var o runtimeTestOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	fake := o.fakeLLM
	if fake == nil {
		fake = NewFakeLLM()
	}

	coord := spi.NewMemCoordinator()
	tmpDir := t.TempDir()

	gagOpts := []gag.Option{
		gag.WithConfig(gag.Config{
			Model:        "fake-model",
			WorkspaceDir: tmpDir,
			Surface:      "test",
		}),
		gag.WithProvider(fake),
		gag.WithCoordinator(coord),
	}
	if o.modeFake != nil {
		gagOpts = append(gagOpts, gag.WithModeFake(o.modeFake.Handle))
	}
	gagOpts = append(gagOpts, o.gagOpts...)

	rt, err := gag.NewRuntime(gagOpts...)
	if err != nil {
		t.Fatalf("gagtest.NewRuntime failed: %v", err)
	}

	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := rt.Shutdown(ctx); err != nil {
			t.Errorf("gagtest cleanup: runtime shutdown error: %v", err)
		}
		if active := rt.ActiveRunCount(); active != 0 {
			t.Errorf("gagtest cleanup: leaked active runs=%d", active)
		}
		if leases := coord.ActiveCount(""); leases != 0 {
			t.Errorf("gagtest cleanup: leaked coordinator leases=%d", leases)
		}
		if !o.skipLeakChk {
			deadline := time.Now().Add(500 * time.Millisecond)
			for time.Now().Before(deadline) {
				if runtime.NumGoroutine() <= baselineGoroutines+4 {
					return
				}
				runtime.Gosched()
				time.Sleep(10 * time.Millisecond)
			}
			if cur := runtime.NumGoroutine(); cur > baselineGoroutines+4 {
				t.Errorf("gagtest cleanup: potential goroutine leak (baseline=%d current=%d)", baselineGoroutines, cur)
			}
		}
	})

	return rt, fake
}

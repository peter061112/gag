package stream

import (
	"context"
	"sync"
)

type sfCall struct {
	wg  sync.WaitGroup
	val any
	err error
}

// singleflightGroup deduplicates concurrent in-flight computations sharing the same key.
type singleflightGroup struct {
	mu    sync.Mutex
	calls map[string]*sfCall
}

// Do executes fn at most once concurrently for a given key.
// Concurrent callers waiting on the same key receive the shared result and shared == true.
func (g *singleflightGroup) Do(ctx context.Context, key string, fn func(context.Context) (any, error)) (val any, shared bool, err error) {
	g.mu.Lock()
	if g.calls == nil {
		g.calls = make(map[string]*sfCall)
	}
	if c, ok := g.calls[key]; ok {
		g.mu.Unlock()
		c.wg.Wait()
		return c.val, true, c.err
	}
	c := &sfCall{}
	c.wg.Add(1)
	g.calls[key] = c
	g.mu.Unlock()

	defer func() {
		c.wg.Done()
		g.mu.Lock()
		delete(g.calls, key)
		g.mu.Unlock()
	}()

	c.val, c.err = fn(ctx)
	return c.val, false, c.err
}

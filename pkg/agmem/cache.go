package agmem

import (
	"container/list"
	"maps"
	"slices"
	"sync"
	"time"
)

type cacheEntry struct {
	key       string
	hits      []SearchHit
	expiresAt time.Time
}

// QueryCache is a thread-safe, bounded LRU+TTL cache that stores positive search
// results only. Errors, timeouts, and degraded empty fallbacks are never cached.
type QueryCache struct {
	mu       sync.Mutex
	capacity int
	ttl      time.Duration
	clock    func() time.Time
	ll       *list.List
	items    map[string]*list.Element
}

// NewQueryCache constructs a bounded LRU+TTL cache.
func NewQueryCache(capacity int, ttl time.Duration, clock func() time.Time) *QueryCache {
	if capacity <= 0 {
		capacity = DefaultCacheCapacity
	}
	if ttl <= 0 {
		ttl = DefaultCacheTTL
	}
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	return &QueryCache{
		capacity: capacity,
		ttl:      ttl,
		clock:    clock,
		ll:       list.New(),
		items:    make(map[string]*list.Element, capacity),
	}
}

// Get returns a defensive copy of cached hits if key exists and has not expired.
// Returns (hits, hit=true, expired=false) on hit, or (nil, false, expired) on miss.
func (c *QueryCache) Get(key string) ([]SearchHit, bool, bool) {
	if c == nil || key == "" {
		return nil, false, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	elem, ok := c.items[key]
	if !ok {
		return nil, false, false
	}
	entry := elem.Value.(*cacheEntry)
	if !c.clock().Before(entry.expiresAt) {
		c.ll.Remove(elem)
		delete(c.items, key)
		return nil, false, true
	}
	c.ll.MoveToFront(elem)
	return cloneSearchHits(entry.hits), true, false
}

// Set stores a positive search result under key, evicting the least recently used
// entry when capacity is reached. Returns true if an older entry was evicted.
func (c *QueryCache) Set(key string, hits []SearchHit) bool {
	if c == nil || key == "" {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	exp := c.clock().Add(c.ttl)
	copied := cloneSearchHits(hits)

	if elem, ok := c.items[key]; ok {
		entry := elem.Value.(*cacheEntry)
		entry.hits = copied
		entry.expiresAt = exp
		c.ll.MoveToFront(elem)
		return false
	}

	evicted := false
	for c.ll.Len() >= c.capacity {
		oldest := c.ll.Back()
		if oldest == nil {
			break
		}
		oldEntry := oldest.Value.(*cacheEntry)
		c.ll.Remove(oldest)
		delete(c.items, oldEntry.key)
		evicted = true
	}

	elem := c.ll.PushFront(&cacheEntry{
		key:       key,
		hits:      copied,
		expiresAt: exp,
	})
	c.items[key] = elem
	return evicted
}

// Len returns the number of entries currently held in the cache.
func (c *QueryCache) Len() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ll.Len()
}

// Clear removes all cached entries.
func (c *QueryCache) Clear() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ll.Init()
	clear(c.items)
}

func cloneSearchHits(in []SearchHit) []SearchHit {
	if len(in) == 0 {
		return nil
	}
	out := make([]SearchHit, len(in))
	for i, h := range in {
		cp := h
		if h.DocURLs != nil {
			cp.DocURLs = slices.Clone(h.DocURLs)
		}
		if h.Embedding != nil {
			cp.Embedding = slices.Clone(h.Embedding)
		}
		if h.Metadata != nil {
			cp.Metadata = maps.Clone(h.Metadata)
		}
		out[i] = cp
	}
	return out
}

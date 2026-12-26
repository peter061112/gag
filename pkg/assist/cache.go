package assist

import (
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"sync"
	"time"

	"github.com/peter061112/gag/pkg/spi"
)

type cacheEntry[V any] struct {
	key       string
	value     V
	expiresAt time.Time
}

// TTLCache is a concurrency-safe bounded LRU + TTL positive-only cache.
// Callers must only insert verified non-error, non-degraded results.
type TTLCache[V any] struct {
	maxEntries int
	defaultTTL time.Duration
	clock      func() time.Time

	mu    sync.Mutex
	items map[string]*list.Element
	order *list.List // front = most recently used
}

// NewTTLCache creates a bounded LRU + TTL cache.
func NewTTLCache[V any](maxEntries int, defaultTTL time.Duration, clock func() time.Time) *TTLCache[V] {
	if maxEntries <= 0 {
		maxEntries = 128
	}
	if defaultTTL <= 0 {
		defaultTTL = 60 * time.Second
	}
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	return &TTLCache[V]{
		maxEntries: maxEntries,
		defaultTTL: defaultTTL,
		clock:      clock,
		items:      make(map[string]*list.Element, maxEntries),
		order:      list.New(),
	}
}

// Get retrieves key if present and unexpired, updating LRU recency.
func (c *TTLCache[V]) Get(key string) (V, bool) {
	var zero V
	if c == nil || key == "" {
		return zero, false
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	elem, ok := c.items[key]
	if !ok {
		return zero, false
	}
	ent := elem.Value.(*cacheEntry[V])
	now := c.clock().UTC()
	if !now.Before(ent.expiresAt) {
		c.order.Remove(elem)
		delete(c.items, key)
		return zero, false
	}
	c.order.MoveToFront(elem)
	return ent.value, true
}

// Set stores value under key with ttl (or defaultTTL when ttl <= 0), evicting the LRU entry when full.
func (c *TTLCache[V]) Set(key string, value V, ttl time.Duration) {
	if c == nil || key == "" {
		return
	}
	if ttl <= 0 {
		ttl = c.defaultTTL
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.clock().UTC()
	exp := now.Add(ttl)

	if elem, ok := c.items[key]; ok {
		ent := elem.Value.(*cacheEntry[V])
		ent.value = value
		ent.expiresAt = exp
		c.order.MoveToFront(elem)
		return
	}

	for c.order.Len() >= c.maxEntries {
		oldest := c.order.Back()
		if oldest == nil {
			break
		}
		ent := oldest.Value.(*cacheEntry[V])
		c.order.Remove(oldest)
		delete(c.items, ent.key)
	}

	ent := &cacheEntry[V]{
		key:       key,
		value:     value,
		expiresAt: exp,
	}
	c.items[key] = c.order.PushFront(ent)
}

// Len returns the number of currently stored non-expired entries.
func (c *TTLCache[V]) Len() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.clock().UTC()
	for elem := c.order.Back(); elem != nil; {
		prev := elem.Prev()
		ent := elem.Value.(*cacheEntry[V])
		if !now.Before(ent.expiresAt) {
			c.order.Remove(elem)
			delete(c.items, ent.key)
		}
		elem = prev
	}
	return c.order.Len()
}

// TenantCacheScope computes an isolated cache scope from the spi.Principal on ctx.
// VisibilityRestricted sessions are isolated per-owner to prevent cross-tenant or cross-user leakage.
func TenantCacheScope(ctx context.Context) string {
	p, ok := spi.PrincipalFromContext(ctx)
	if !ok {
		return "anon:default"
	}
	tenant := strings.TrimSpace(p.TenantID)
	if tenant == "" {
		tenant = "default"
	}
	if p.IsRestricted() {
		owner := p.OwnerID()
		if owner == "" {
			owner = tenant + ":restricted"
		}
		return "restricted:" + owner
	}
	if subj := strings.TrimSpace(p.Subject); subj != "" {
		return "tenant:" + tenant + ":" + subj
	}
	return "tenant:" + tenant
}

// HashSHA256Hex returns the lowercase SHA-256 hex digest of parts joined by NUL bytes.
func HashSHA256Hex(parts ...string) string {
	h := sha256.New()
	for i, p := range parts {
		if i > 0 {
			h.Write([]byte{0})
		}
		h.Write([]byte(p))
	}
	return hex.EncodeToString(h.Sum(nil))
}

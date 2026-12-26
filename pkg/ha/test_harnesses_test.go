package ha

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/redis/go-redis/v9"
)

// ============================================================================
// Pure-Go Fake Redis Lua Scripter (executes all 5 FUN-140 Lua scripts atomically)
// ============================================================================

type fakeRedisLeaseHash struct {
	ownerID    string
	sessionID  string
	runID      string
	nodeID     string
	fence      uint64
	ttlMs      int64
	status     string
	acquiredMs int64
	expiresMs  int64
	updatedMs  int64
}

type fakeRedisHistoryEntry struct {
	member string
	score  int64
}

type fakeRedisScripter struct {
	mu            sync.Mutex
	loaded        map[string]string
	leases        map[string]*fakeRedisLeaseHash
	ownerActive   map[string]map[string]int64 // ownerActiveKey -> sessionID -> expiresMs
	ownerHistory  map[string][]fakeRedisHistoryEntry
	globalRunning map[string]int64 // leaseKey -> expiresMs
	fenceSeq      uint64
}

func newFakeRedisScripter() *fakeRedisScripter {
	return &fakeRedisScripter{
		loaded:        make(map[string]string),
		leases:        make(map[string]*fakeRedisLeaseHash),
		ownerActive:   make(map[string]map[string]int64),
		ownerHistory:  make(map[string][]fakeRedisHistoryEntry),
		globalRunning: make(map[string]int64),
	}
}

func (f *fakeRedisScripter) Eval(ctx context.Context, script string, keys []string, args ...any) *redis.Cmd {
	if ctx != nil && ctx.Err() != nil {
		return redis.NewCmdResult(nil, ctx.Err())
	}
	val, err := f.execScript(script, keys, args)
	return redis.NewCmdResult(val, err)
}

type fakeRedisError string

func (e fakeRedisError) Error() string { return string(e) }
func (e fakeRedisError) RedisError()   {}

func (f *fakeRedisScripter) EvalSha(ctx context.Context, sha1 string, keys []string, args ...any) *redis.Cmd {
	if ctx != nil && ctx.Err() != nil {
		return redis.NewCmdResult(nil, ctx.Err())
	}
	f.mu.Lock()
	src, ok := f.loaded[sha1]
	f.mu.Unlock()
	if !ok {
		return redis.NewCmdResult(nil, fakeRedisError("NOSCRIPT No matching script. Please use EVAL."))
	}
	val, err := f.execScript(src, keys, args)
	return redis.NewCmdResult(val, err)
}

func (f *fakeRedisScripter) EvalRO(ctx context.Context, script string, keys []string, args ...any) *redis.Cmd {
	return f.Eval(ctx, script, keys, args...)
}

func (f *fakeRedisScripter) EvalShaRO(ctx context.Context, sha1 string, keys []string, args ...any) *redis.Cmd {
	return f.EvalSha(ctx, sha1, keys, args...)
}

func (f *fakeRedisScripter) ScriptExists(_ context.Context, hashes ...string) *redis.BoolSliceCmd {
	f.mu.Lock()
	defer f.mu.Unlock()
	res := make([]bool, len(hashes))
	for i, h := range hashes {
		_, res[i] = f.loaded[h]
	}
	return redis.NewBoolSliceResult(res, nil)
}

func (f *fakeRedisScripter) ScriptLoad(_ context.Context, script string) *redis.StringCmd {
	sha := redis.NewScript(script).Hash()
	f.mu.Lock()
	f.loaded[sha] = script
	f.mu.Unlock()
	return redis.NewStringResult(sha, nil)
}

func (f *fakeRedisScripter) ForceExpire(leaseKey string, expiredAt time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	expMs := expiredAt.UTC().UnixMilli()
	if h, ok := f.leases[leaseKey]; ok {
		h.expiresMs = expMs
		if _, exists := f.globalRunning[leaseKey]; exists {
			f.globalRunning[leaseKey] = expMs
		}
		ownerActKey := strings.Split(leaseKey, ":lease:")[0] + ":owner_active:" + h.ownerID
		if m, exists := f.ownerActive[ownerActKey]; exists {
			m[h.sessionID] = expMs
		}
	}
}

func (f *fakeRedisScripter) ForceFence(leaseKey string, newFence uint64, newNode string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if h, ok := f.leases[leaseKey]; ok {
		h.fence = newFence
		if newNode != "" {
			h.nodeID = newNode
		}
	}
}

func (f *fakeRedisScripter) execScript(script string, keys []string, args []any) (any, error) {
	// Cache SHA just like real Redis EVAL does.
	sha := redis.NewScript(script).Hash()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.loaded[sha] = script

	switch script {
	case acquireLeaseLuaScript:
		return f.execAcquireLocked(keys, args)
	case renewLeaseLuaScript:
		return f.execRenewLocked(keys, args)
	case verifyLeaseLuaScript:
		return f.execVerifyLocked(keys, args)
	case releaseLeaseLuaScript:
		return f.execReleaseLocked(keys, args)
	case reclaimExpiredLuaScript:
		return f.execReclaimLocked(keys, args)
	default:
		return nil, fmt.Errorf("unknown lua script")
	}
}

func (f *fakeRedisScripter) execAcquireLocked(keys []string, args []any) (any, error) {
	leaseKey, ownerActiveKey, ownerHistoryKey := keys[0], keys[1], keys[2]
	nowMs, _ := asInt64(args[0])
	ttlMs, _ := asInt64(args[1])
	ownerID := fmt.Sprint(args[2])
	sessionID := fmt.Sprint(args[3])
	runID := fmt.Sprint(args[4])
	nodeID := fmt.Sprint(args[5])
	maxConcurrent, _ := asInt64(args[6])
	hourlyLimit, _ := asInt64(args[7])
	dailyLimit, _ := asInt64(args[8])

	act := f.ownerActive[ownerActiveKey]
	for sid, exp := range act {
		if exp <= nowMs {
			delete(act, sid)
		}
	}

	if existing, ok := f.leases[leaseKey]; ok && existing.status == "running" && existing.expiresMs > nowMs {
		return []any{"REJECT", "session_active", int64(1), int64(1), existing.expiresMs - nowMs}, nil
	}

	if maxConcurrent > 0 && int64(len(act)) >= maxConcurrent {
		return []any{"REJECT", "user_concurrent_limit", int64(len(act)), maxConcurrent, int64(1000)}, nil
	}

	dayCutoff := nowMs - 86400000
	hourCutoff := nowMs - 3600000
	hist := f.ownerHistory[ownerHistoryKey]
	kept := hist[:0]
	for _, e := range hist {
		if e.score > dayCutoff {
			kept = append(kept, e)
		}
	}
	f.ownerHistory[ownerHistoryKey] = kept

	if hourlyLimit > 0 {
		var hourlyCount int64
		var earliest int64
		for _, e := range kept {
			if e.score > hourCutoff {
				hourlyCount++
				if earliest == 0 || e.score < earliest {
					earliest = e.score
				}
			}
		}
		if hourlyCount >= hourlyLimit {
			retryMs := int64(1000)
			if earliest > 0 && (earliest+3600000)-nowMs > 0 {
				retryMs = (earliest + 3600000) - nowMs
			}
			return []any{"REJECT", "hourly_quota_exceeded", hourlyCount, hourlyLimit, retryMs}, nil
		}
	}

	if dailyLimit > 0 && int64(len(kept)) >= dailyLimit {
		retryMs := int64(1000)
		if len(kept) > 0 && (kept[0].score+86400000)-nowMs > 0 {
			retryMs = (kept[0].score + 86400000) - nowMs
		}
		return []any{"REJECT", "daily_quota_exceeded", int64(len(kept)), dailyLimit, retryMs}, nil
	}

	f.fenceSeq++
	fence := f.fenceSeq
	expMs := nowMs + ttlMs
	f.leases[leaseKey] = &fakeRedisLeaseHash{
		ownerID:    ownerID,
		sessionID:  sessionID,
		runID:      runID,
		nodeID:     nodeID,
		fence:      fence,
		ttlMs:      ttlMs,
		status:     "running",
		acquiredMs: nowMs,
		expiresMs:  expMs,
		updatedMs:  nowMs,
	}
	if f.ownerActive[ownerActiveKey] == nil {
		f.ownerActive[ownerActiveKey] = make(map[string]int64)
	}
	f.ownerActive[ownerActiveKey][sessionID] = expMs
	f.globalRunning[leaseKey] = expMs
	f.ownerHistory[ownerHistoryKey] = append(kept, fakeRedisHistoryEntry{
		member: fmt.Sprintf("%s:%d:%d", runID, nowMs, fence),
		score:  nowMs,
	})
	return []any{"OK", int64(fence), nowMs, expMs}, nil
}

func (f *fakeRedisScripter) execRenewLocked(keys []string, args []any) (any, error) {
	leaseKey, ownerActiveKey := keys[0], keys[1]
	nowMs, _ := asInt64(args[0])
	runID := fmt.Sprint(args[1])
	nodeID := fmt.Sprint(args[2])
	fence, _ := asUint64(args[3])
	sessionID := fmt.Sprint(args[4])

	h, ok := f.leases[leaseKey]
	if !ok || h.status != "running" || h.expiresMs <= nowMs {
		return int64(0), nil
	}
	if h.fence != fence || h.runID != runID || h.nodeID != nodeID {
		return int64(0), nil
	}
	newExp := nowMs + h.ttlMs
	h.expiresMs = newExp
	h.updatedMs = nowMs
	if f.ownerActive[ownerActiveKey] == nil {
		f.ownerActive[ownerActiveKey] = make(map[string]int64)
	}
	f.ownerActive[ownerActiveKey][sessionID] = newExp
	f.globalRunning[leaseKey] = newExp
	return int64(1), nil
}

func (f *fakeRedisScripter) execVerifyLocked(keys []string, args []any) (any, error) {
	leaseKey := keys[0]
	nowMs, _ := asInt64(args[0])
	runID := fmt.Sprint(args[1])
	nodeID := fmt.Sprint(args[2])
	fence, _ := asUint64(args[3])

	h, ok := f.leases[leaseKey]
	if !ok || h.status != "running" || h.expiresMs <= nowMs {
		return int64(0), nil
	}
	if h.fence != fence || h.runID != runID || h.nodeID != nodeID {
		return int64(0), nil
	}
	return int64(1), nil
}

func (f *fakeRedisScripter) execReleaseLocked(keys []string, args []any) (any, error) {
	leaseKey, ownerActiveKey := keys[0], keys[1]
	nowMs, _ := asInt64(args[0])
	runID := fmt.Sprint(args[1])
	fence, _ := asUint64(args[2])
	sessionID := fmt.Sprint(args[3])

	h, ok := f.leases[leaseKey]
	if !ok || h.status != "running" {
		return int64(1), nil
	}
	if h.expiresMs <= nowMs {
		if h.fence == fence && h.runID == runID {
			delete(f.leases, leaseKey)
			delete(f.ownerActive[ownerActiveKey], sessionID)
			delete(f.globalRunning, leaseKey)
		}
		return int64(1), nil
	}
	if h.fence != fence || h.runID != runID {
		return int64(-1), nil
	}
	delete(f.leases, leaseKey)
	delete(f.ownerActive[ownerActiveKey], sessionID)
	delete(f.globalRunning, leaseKey)
	return int64(1), nil
}

func (f *fakeRedisScripter) execReclaimLocked(_ []string, args []any) (any, error) {
	nowMs, _ := asInt64(args[0])
	limit, _ := asInt64(args[1])
	policy := fmt.Sprint(args[2])
	claimNodeID := fmt.Sprint(args[3])
	resumeTTLMs, _ := asInt64(args[4])
	prefix := fmt.Sprint(args[5])

	type cand struct {
		key string
		exp int64
	}
	var expired []cand
	for k, exp := range f.globalRunning {
		if exp <= nowMs {
			expired = append(expired, cand{key: k, exp: exp})
		}
	}
	slices.SortFunc(expired, func(a, b cand) int {
		if a.exp < b.exp {
			return -1
		}
		if a.exp > b.exp {
			return 1
		}
		return strings.Compare(a.key, b.key)
	})
	if int64(len(expired)) > limit {
		expired = expired[:limit]
	}

	var results []any
	for _, item := range expired {
		h, ok := f.leases[item.key]
		if !ok || h.status != "running" || h.expiresMs > nowMs {
			delete(f.globalRunning, item.key)
			continue
		}
		ownerActiveKey := prefix + ":owner_active:" + h.ownerID
		prevNode := h.nodeID
		prevFence := h.fence
		prevExp := h.expiresMs

		if policy == string(PolicyMarkInterrupted) {
			h.status = string(LeaseStatusInterruptedRecoverable)
			h.updatedMs = nowMs
			delete(f.ownerActive[ownerActiveKey], h.sessionID)
			delete(f.globalRunning, item.key)
			results = append(results, []any{
				h.ownerID, h.sessionID, h.runID, prevNode,
				strconv.FormatUint(prevFence, 10), strconv.FormatInt(prevExp, 10),
				"0", "0", "0",
			})
		} else if policy == string(PolicyAutoResume) {
			f.fenceSeq++
			newFence := f.fenceSeq
			newExp := nowMs + resumeTTLMs
			h.nodeID = claimNodeID
			h.fence = newFence
			h.ttlMs = resumeTTLMs
			h.status = "running"
			h.acquiredMs = nowMs
			h.expiresMs = newExp
			h.updatedMs = nowMs
			if f.ownerActive[ownerActiveKey] == nil {
				f.ownerActive[ownerActiveKey] = make(map[string]int64)
			}
			f.ownerActive[ownerActiveKey][h.sessionID] = newExp
			f.globalRunning[item.key] = newExp
			results = append(results, []any{
				h.ownerID, h.sessionID, h.runID, prevNode,
				strconv.FormatUint(prevFence, 10), strconv.FormatInt(prevExp, 10),
				strconv.FormatUint(newFence, 10), strconv.FormatInt(nowMs, 10), strconv.FormatInt(newExp, 10),
			})
		}
	}
	return results, nil
}

// ============================================================================
// Pure-Go Fake Redis Streams + Pub/Sub Hub (for RedisStreamTransport tests)
// ============================================================================

type fakeRedisStreamHub struct {
	mu      sync.Mutex
	seq     uint64
	streams map[string][]redis.XMessage
	pubsub  map[string]map[*fakeRedisPubSub]struct{}
	waiters []chan struct{}
}

func newFakeRedisStreamHub() *fakeRedisStreamHub {
	return &fakeRedisStreamHub{
		streams: make(map[string][]redis.XMessage),
		pubsub:  make(map[string]map[*fakeRedisPubSub]struct{}),
	}
}

func (h *fakeRedisStreamHub) newClient() *fakeRedisStreamClient {
	return &fakeRedisStreamClient{hub: h}
}

func (h *fakeRedisStreamHub) notifyStreamWaitersLocked() {
	for _, ch := range h.waiters {
		close(ch)
	}
	h.waiters = nil
}

type fakeRedisStreamClient struct {
	hub          *fakeRedisStreamHub
	mu           sync.Mutex
	disconnected bool
	subs         []*fakeRedisPubSub
}

func (c *fakeRedisStreamClient) Disconnect() {
	c.mu.Lock()
	c.disconnected = true
	subs := slices.Clone(c.subs)
	c.mu.Unlock()
	for _, ps := range subs {
		ps.injectError(errors.New("redis connection reset"))
	}
}

func (c *fakeRedisStreamClient) Reconnect() {
	c.mu.Lock()
	c.disconnected = false
	c.mu.Unlock()
}

func (c *fakeRedisStreamClient) isDisconnected() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.disconnected
}

func (c *fakeRedisStreamClient) XAdd(ctx context.Context, a *redis.XAddArgs) *redis.StringCmd {
	if ctx != nil && ctx.Err() != nil {
		return redis.NewStringResult("", ctx.Err())
	}
	if c.isDisconnected() {
		return redis.NewStringResult("", ErrTransportDisconnected)
	}
	vals := make(map[string]any)
	if m, ok := a.Values.(map[string]any); ok {
		for k, v := range m {
			vals[k] = v
		}
	}

	c.hub.mu.Lock()
	c.hub.seq++
	id := fmt.Sprintf("%d-0", c.hub.seq)
	list := append(c.hub.streams[a.Stream], redis.XMessage{ID: id, Values: vals})
	if a.MaxLen > 0 && int64(len(list)) > a.MaxLen {
		list = list[len(list)-int(a.MaxLen):]
	}
	c.hub.streams[a.Stream] = list
	c.hub.notifyStreamWaitersLocked()
	c.hub.mu.Unlock()
	return redis.NewStringResult(id, nil)
}

func (c *fakeRedisStreamClient) XRead(ctx context.Context, a *redis.XReadArgs) *redis.XStreamSliceCmd {
	if ctx != nil && ctx.Err() != nil {
		return redis.NewXStreamSliceCmdResult(nil, ctx.Err())
	}
	if c.isDisconnected() {
		return redis.NewXStreamSliceCmdResult(nil, ErrTransportDisconnected)
	}
	streamKey := a.Streams[0]
	afterID := a.Streams[1]
	afterNum := parseStreamSeq(afterID)

	deadline := time.Now().Add(a.Block)
	for {
		if c.isDisconnected() {
			return redis.NewXStreamSliceCmdResult(nil, ErrTransportDisconnected)
		}
		c.hub.mu.Lock()
		var matched []redis.XMessage
		for _, msg := range c.hub.streams[streamKey] {
			if parseStreamSeq(msg.ID) > afterNum {
				matched = append(matched, msg)
				if a.Count > 0 && int64(len(matched)) >= a.Count {
					break
				}
			}
		}
		if len(matched) > 0 {
			c.hub.mu.Unlock()
			return redis.NewXStreamSliceCmdResult([]redis.XStream{{Stream: streamKey, Messages: matched}}, nil)
		}
		waitCh := make(chan struct{})
		c.hub.waiters = append(c.hub.waiters, waitCh)
		c.hub.mu.Unlock()

		rem := time.Until(deadline)
		if rem <= 0 {
			return redis.NewXStreamSliceCmdResult(nil, redis.Nil)
		}
		timer := time.NewTimer(rem)
		select {
		case <-ctx.Done():
			timer.Stop()
			return redis.NewXStreamSliceCmdResult(nil, ctx.Err())
		case <-waitCh:
			timer.Stop()
		case <-timer.C:
			return redis.NewXStreamSliceCmdResult(nil, redis.Nil)
		}
	}
}

func (c *fakeRedisStreamClient) Publish(ctx context.Context, channel string, message any) *redis.IntCmd {
	if ctx != nil && ctx.Err() != nil {
		return redis.NewIntResult(0, ctx.Err())
	}
	if c.isDisconnected() {
		return redis.NewIntResult(0, ErrTransportDisconnected)
	}
	payload := valueAsString(message)
	c.hub.mu.Lock()
	var targets []*fakeRedisPubSub
	for ps := range c.hub.pubsub[channel] {
		targets = append(targets, ps)
	}
	c.hub.mu.Unlock()

	var count int64
	for _, ps := range targets {
		if ps.deliver(&redis.Message{Channel: channel, Payload: payload}) {
			count++
		}
	}
	return redis.NewIntResult(count, nil)
}

func (c *fakeRedisStreamClient) SubscribePubSub(_ context.Context, channels ...string) RedisPubSub {
	if c.isDisconnected() {
		return nil
	}
	ps := &fakeRedisPubSub{
		hub:      c.hub,
		channels: slices.Clone(channels),
		msgCh:    make(chan *redis.Message, 256),
		errCh:    make(chan error, 4),
		doneCh:   make(chan struct{}),
	}
	c.hub.mu.Lock()
	for _, ch := range channels {
		if c.hub.pubsub[ch] == nil {
			c.hub.pubsub[ch] = make(map[*fakeRedisPubSub]struct{})
		}
		c.hub.pubsub[ch][ps] = struct{}{}
	}
	c.hub.mu.Unlock()

	c.mu.Lock()
	c.subs = append(c.subs, ps)
	c.mu.Unlock()
	return ps
}

type fakeRedisPubSub struct {
	hub      *fakeRedisStreamHub
	channels []string
	msgCh    chan *redis.Message
	errCh    chan error
	doneCh   chan struct{}
	once     sync.Once
}

func (p *fakeRedisPubSub) deliver(m *redis.Message) bool {
	select {
	case <-p.doneCh:
		return false
	case p.msgCh <- m:
		return true
	default:
		return false
	}
}

func (p *fakeRedisPubSub) injectError(err error) {
	select {
	case p.errCh <- err:
	default:
	}
}

func (p *fakeRedisPubSub) ReceiveMessage(ctx context.Context) (*redis.Message, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-p.doneCh:
		return nil, errors.New("pubsub closed")
	case err := <-p.errCh:
		return nil, err
	case msg := <-p.msgCh:
		return msg, nil
	}
}

func (p *fakeRedisPubSub) Close() error {
	p.once.Do(func() {
		close(p.doneCh)
		p.hub.mu.Lock()
		for _, ch := range p.channels {
			delete(p.hub.pubsub[ch], p)
		}
		p.hub.mu.Unlock()
	})
	return nil
}

func parseStreamSeq(id string) uint64 {
	parts := strings.SplitN(id, "-", 2)
	v, _ := strconv.ParseUint(parts[0], 10, 64)
	return v
}

// ============================================================================
// Pure-Go Fake PostgreSQL Pool/Tx/Rows (for PostgresCoordinator & PGExternalEventStore)
// ============================================================================

type fakePGLeaseRow struct {
	ownerID        string
	sessionID      string
	runID          string
	nodeID         string
	fenceToken     int64
	ttlMs          int64
	status         string
	acquiredAt     time.Time
	leaseExpiresAt time.Time
	updatedAt      time.Time
}

type fakePGHistoryRow struct {
	ownerID    string
	sessionID  string
	runID      string
	admittedAt time.Time
}

type fakePGPool struct {
	mu          sync.Mutex
	fenceSeq    int64
	leases      map[string]*fakePGLeaseRow // owner|session
	history     []fakePGHistoryRow
	dedup       map[string]*ExternalEventResult
	lockedRows  map[string]uint64 // rowKey -> txID for SKIP LOCKED simulation
	nextTxID    atomic.Uint64
	openTxCount atomic.Int64
}

func newFakePGPool() *fakePGPool {
	return &fakePGPool{
		leases:     make(map[string]*fakePGLeaseRow),
		dedup:      make(map[string]*ExternalEventResult),
		lockedRows: make(map[string]uint64),
	}
}

func (p *fakePGPool) leaseKey(ownerID, sessionID string) string {
	return ownerID + "\x00" + sessionID
}

func (p *fakePGPool) BeginTx(ctx context.Context, _ pgx.TxOptions) (pgx.Tx, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	id := p.nextTxID.Add(1)
	p.openTxCount.Add(1)
	return &fakePGTx{
		pool:       p,
		id:         id,
		lockedKeys: make(map[string]struct{}),
	}, nil
}

func (p *fakePGPool) ForceExpire(ownerID, sessionID string, expiredAt time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if r, ok := p.leases[p.leaseKey(ownerID, sessionID)]; ok {
		r.leaseExpiresAt = expiredAt.UTC()
	}
}

func (p *fakePGPool) ForceFence(ownerID, sessionID string, newFence uint64, newNode string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if r, ok := p.leases[p.leaseKey(ownerID, sessionID)]; ok {
		r.fenceToken = int64(newFence)
		if newNode != "" {
			r.nodeID = newNode
		}
	}
}

type fakePGTx struct {
	pool       *fakePGPool
	id         uint64
	closed     bool
	lockedKeys map[string]struct{}
	// Stage mutations and commit atomically on Commit.
	leaseMutations   map[string]*fakePGLeaseRow // nil value means delete
	historyDeletions []struct {
		ownerID string
		cutoff  time.Time
	}
	historyInserts []fakePGHistoryRow
	dedupMutations map[string]*ExternalEventResult // nil value means delete
}

func (tx *fakePGTx) releaseLocksLocked() {
	for k := range tx.lockedKeys {
		if tx.pool.lockedRows[k] == tx.id {
			delete(tx.pool.lockedRows, k)
		}
	}
	tx.lockedKeys = make(map[string]struct{})
}

func (tx *fakePGTx) Begin(_ context.Context) (pgx.Tx, error) { return tx, nil }

func (tx *fakePGTx) Commit(_ context.Context) error {
	tx.pool.mu.Lock()
	defer tx.pool.mu.Unlock()
	if tx.closed {
		return pgx.ErrTxClosed
	}
	tx.closed = true
	for _, del := range tx.historyDeletions {
		kept := tx.pool.history[:0]
		for _, h := range tx.pool.history {
			if h.ownerID == del.ownerID && !h.admittedAt.After(del.cutoff) {
				continue
			}
			kept = append(kept, h)
		}
		tx.pool.history = kept
	}
	tx.pool.history = append(tx.pool.history, tx.historyInserts...)
	for k, row := range tx.leaseMutations {
		if row == nil {
			delete(tx.pool.leases, k)
		} else {
			cp := *row
			tx.pool.leases[k] = &cp
		}
	}
	for k, row := range tx.dedupMutations {
		if row == nil {
			delete(tx.pool.dedup, k)
		} else {
			cp := row.Clone()
			tx.pool.dedup[k] = &cp
		}
	}
	tx.releaseLocksLocked()
	tx.pool.openTxCount.Add(-1)
	return nil
}

func (tx *fakePGTx) Rollback(_ context.Context) error {
	tx.pool.mu.Lock()
	defer tx.pool.mu.Unlock()
	if tx.closed {
		return pgx.ErrTxClosed
	}
	tx.closed = true
	tx.releaseLocksLocked()
	tx.pool.openTxCount.Add(-1)
	return nil
}

func (tx *fakePGTx) getLeaseLocked(k string) (*fakePGLeaseRow, bool) {
	if tx.leaseMutations != nil {
		if row, overridden := tx.leaseMutations[k]; overridden {
			if row == nil {
				return nil, false
			}
			return row, true
		}
	}
	row, ok := tx.pool.leases[k]
	return row, ok
}

func (tx *fakePGTx) stageLeaseLocked(k string, row *fakePGLeaseRow) {
	if tx.leaseMutations == nil {
		tx.leaseMutations = make(map[string]*fakePGLeaseRow)
	}
	if row == nil {
		tx.leaseMutations[k] = nil
		return
	}
	cp := *row
	tx.leaseMutations[k] = &cp
}

func (tx *fakePGTx) stageDedupLocked(k string, row *ExternalEventResult) {
	if tx.dedupMutations == nil {
		tx.dedupMutations = make(map[string]*ExternalEventResult)
	}
	if row == nil {
		tx.dedupMutations[k] = nil
		return
	}
	cp := row.Clone()
	tx.dedupMutations[k] = &cp
}

func (tx *fakePGTx) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	tx.pool.mu.Lock()
	defer tx.pool.mu.Unlock()
	if tx.closed {
		return pgconn.CommandTag{}, pgx.ErrTxClosed
	}

	switch sql {
	case pgSQLAdvisoryLock:
		// Serialize owner-level advisory lock by locking an owner sentinel key.
		ownerLockKey := "advisory:" + fmt.Sprint(args[0])
		for {
			if holder, locked := tx.pool.lockedRows[ownerLockKey]; !locked || holder == tx.id {
				tx.pool.lockedRows[ownerLockKey] = tx.id
				tx.lockedKeys[ownerLockKey] = struct{}{}
				return pgconn.NewCommandTag("SELECT 1"), nil
			}
			tx.pool.mu.Unlock()
			time.Sleep(time.Millisecond)
			tx.pool.mu.Lock()
		}

	case pgSQLPruneHistory:
		tx.historyDeletions = append(tx.historyDeletions, struct {
			ownerID string
			cutoff  time.Time
		}{ownerID: fmt.Sprint(args[0]), cutoff: args[1].(time.Time)})
		return pgconn.NewCommandTag("DELETE 0"), nil

	case pgSQLInsertHistory:
		tx.historyInserts = append(tx.historyInserts, fakePGHistoryRow{
			ownerID:    fmt.Sprint(args[0]),
			sessionID:  fmt.Sprint(args[1]),
			runID:      fmt.Sprint(args[2]),
			admittedAt: args[3].(time.Time),
		})
		return pgconn.NewCommandTag("INSERT 0 1"), nil

	case pgSQLRenewLease:
		now := args[0].(time.Time)
		ownerID := fmt.Sprint(args[1])
		sessionID := fmt.Sprint(args[2])
		runID := fmt.Sprint(args[3])
		nodeID := fmt.Sprint(args[4])
		fence := args[5].(int64)
		k := tx.pool.leaseKey(ownerID, sessionID)
		row, ok := tx.getLeaseLocked(k)
		if !ok || row.status != "running" || !row.leaseExpiresAt.After(now) ||
			row.runID != runID || row.nodeID != nodeID || row.fenceToken != fence {
			return pgconn.NewCommandTag("UPDATE 0"), nil
		}
		updated := *row
		updated.leaseExpiresAt = now.Add(time.Duration(row.ttlMs) * time.Millisecond)
		updated.updatedAt = now
		tx.stageLeaseLocked(k, &updated)
		return pgconn.NewCommandTag("UPDATE 1"), nil

	case pgSQLDeleteLease:
		ownerID := fmt.Sprint(args[0])
		sessionID := fmt.Sprint(args[1])
		fence := args[2].(int64)
		runID := fmt.Sprint(args[3])
		k := tx.pool.leaseKey(ownerID, sessionID)
		row, ok := tx.getLeaseLocked(k)
		if !ok || row.fenceToken != fence || row.runID != runID {
			return pgconn.NewCommandTag("DELETE 0"), nil
		}
		tx.stageLeaseLocked(k, nil)
		return pgconn.NewCommandTag("DELETE 1"), nil

	case pgSQLMarkInterrupted:
		now := args[0].(time.Time)
		ownerID := fmt.Sprint(args[1])
		sessionID := fmt.Sprint(args[2])
		fence := args[3].(int64)
		k := tx.pool.leaseKey(ownerID, sessionID)
		row, ok := tx.getLeaseLocked(k)
		if !ok || row.fenceToken != fence {
			return pgconn.NewCommandTag("UPDATE 0"), nil
		}
		updated := *row
		updated.status = string(LeaseStatusInterruptedRecoverable)
		updated.updatedAt = now
		tx.stageLeaseLocked(k, &updated)
		return pgconn.NewCommandTag("UPDATE 1"), nil

	case pgSQLDedupTryInsert:
		ch := fmt.Sprint(args[0])
		eid := fmt.Sprint(args[1])
		now := args[2].(time.Time)
		dk := ch + "\x00" + eid
		if _, exists := tx.pool.dedup[dk]; exists {
			return pgconn.NewCommandTag("INSERT 0 0"), nil
		}
		// Immediately claim unique row under pool lock to mirror PG unique constraint.
		rec := &ExternalEventResult{
			Channel:         ch,
			ExternalEventID: eid,
			Status:          ExternalEventStatusPending,
			CreatedAt:       now,
		}
		tx.pool.dedup[dk] = rec
		return pgconn.NewCommandTag("INSERT 0 1"), nil

	case pgSQLDedupComplete:
		sessID := fmt.Sprint(args[0])
		runID := fmt.Sprint(args[1])
		ansID := fmt.Sprint(args[2])
		payload, _ := args[3].([]byte)
		now := args[4].(time.Time)
		ch := fmt.Sprint(args[5])
		eid := fmt.Sprint(args[6])
		dk := ch + "\x00" + eid
		prev := tx.pool.dedup[dk]
		createdAt := now
		if prev != nil {
			createdAt = prev.CreatedAt
		}
		tx.stageDedupLocked(dk, &ExternalEventResult{
			Channel:         ch,
			ExternalEventID: eid,
			SessionID:       sessID,
			RunID:           runID,
			AnswerEntryID:   ansID,
			Status:          ExternalEventStatusCompleted,
			Payload:         bytes.Clone(payload),
			CreatedAt:       createdAt,
			CompletedAt:     now,
		})
		return pgconn.NewCommandTag("UPDATE 1"), nil

	case pgSQLDedupDelete:
		ch := fmt.Sprint(args[0])
		eid := fmt.Sprint(args[1])
		dk := ch + "\x00" + eid
		if prev, ok := tx.pool.dedup[dk]; ok && prev.Status == ExternalEventStatusPending {
			tx.stageDedupLocked(dk, nil)
			return pgconn.NewCommandTag("DELETE 1"), nil
		}
		return pgconn.NewCommandTag("DELETE 0"), nil
	}

	return pgconn.CommandTag{}, fmt.Errorf("unsupported fakePG Exec SQL: %s", sql)
}

func (tx *fakePGTx) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	tx.pool.mu.Lock()
	defer tx.pool.mu.Unlock()
	if tx.closed {
		return &fakePGRow{err: pgx.ErrTxClosed}
	}

	switch sql {
	case pgSQLSelectActiveSess:
		ownerID := fmt.Sprint(args[0])
		sessionID := fmt.Sprint(args[1])
		now := args[2].(time.Time)
		row, ok := tx.getLeaseLocked(tx.pool.leaseKey(ownerID, sessionID))
		if !ok || row.status != "running" || !row.leaseExpiresAt.After(now) {
			return &fakePGRow{err: pgx.ErrNoRows}
		}
		return &fakePGRow{vals: []any{row.runID, row.leaseExpiresAt}}

	case pgSQLCountOwnerActive:
		ownerID := fmt.Sprint(args[0])
		now := args[1].(time.Time)
		count := 0
		for _, r := range tx.pool.leases {
			if r.ownerID == ownerID && r.status == "running" && r.leaseExpiresAt.After(now) {
				count++
			}
		}
		return &fakePGRow{vals: []any{count}}

	case pgSQLCountRollingQuota:
		ownerID := fmt.Sprint(args[0])
		hourCutoff := args[1].(time.Time)
		dayCutoff := args[2].(time.Time)
		hourly, daily := 0, 0
		for _, h := range tx.pool.history {
			if h.ownerID != ownerID {
				continue
			}
			if h.admittedAt.After(dayCutoff) {
				daily++
				if h.admittedAt.After(hourCutoff) {
					hourly++
				}
			}
		}
		return &fakePGRow{vals: []any{hourly, daily}}

	case pgSQLUpsertLease:
		ownerID := fmt.Sprint(args[0])
		sessionID := fmt.Sprint(args[1])
		runID := fmt.Sprint(args[2])
		nodeID := fmt.Sprint(args[3])
		ttlMs := args[4].(int64)
		now := args[5].(time.Time)
		expiresAt := args[6].(time.Time)
		tx.pool.fenceSeq++
		fence := tx.pool.fenceSeq
		tx.stageLeaseLocked(tx.pool.leaseKey(ownerID, sessionID), &fakePGLeaseRow{
			ownerID:        ownerID,
			sessionID:      sessionID,
			runID:          runID,
			nodeID:         nodeID,
			fenceToken:     fence,
			ttlMs:          ttlMs,
			status:         "running",
			acquiredAt:     now,
			leaseExpiresAt: expiresAt,
			updatedAt:      now,
		})
		return &fakePGRow{vals: []any{fence}}

	case pgSQLVerifyLease:
		ownerID := fmt.Sprint(args[0])
		sessionID := fmt.Sprint(args[1])
		runID := fmt.Sprint(args[2])
		nodeID := fmt.Sprint(args[3])
		fence := args[4].(int64)
		now := args[5].(time.Time)
		row, ok := tx.getLeaseLocked(tx.pool.leaseKey(ownerID, sessionID))
		if !ok || row.status != "running" || !row.leaseExpiresAt.After(now) ||
			row.runID != runID || row.nodeID != nodeID || row.fenceToken != fence {
			return &fakePGRow{err: pgx.ErrNoRows}
		}
		return &fakePGRow{vals: []any{1}}

	case pgSQLSelectForRelease:
		ownerID := fmt.Sprint(args[0])
		sessionID := fmt.Sprint(args[1])
		row, ok := tx.getLeaseLocked(tx.pool.leaseKey(ownerID, sessionID))
		if !ok {
			return &fakePGRow{err: pgx.ErrNoRows}
		}
		return &fakePGRow{vals: []any{row.runID, row.fenceToken, row.status, row.leaseExpiresAt}}

	case pgSQLTakeoverAutoResume:
		claimNode := fmt.Sprint(args[0])
		ttlMs := args[1].(int64)
		now := args[2].(time.Time)
		newExp := args[3].(time.Time)
		ownerID := fmt.Sprint(args[4])
		sessionID := fmt.Sprint(args[5])
		prevFence := args[6].(int64)
		k := tx.pool.leaseKey(ownerID, sessionID)
		row, ok := tx.getLeaseLocked(k)
		if !ok || row.fenceToken != prevFence {
			return &fakePGRow{err: pgx.ErrNoRows}
		}
		tx.pool.fenceSeq++
		newFence := tx.pool.fenceSeq
		updated := *row
		updated.nodeID = claimNode
		updated.fenceToken = newFence
		updated.ttlMs = ttlMs
		updated.acquiredAt = now
		updated.leaseExpiresAt = newExp
		updated.updatedAt = now
		updated.status = "running"
		tx.stageLeaseLocked(k, &updated)
		return &fakePGRow{vals: []any{newFence}}

	case pgSQLDedupSelect:
		ch := fmt.Sprint(args[0])
		eid := fmt.Sprint(args[1])
		dk := ch + "\x00" + eid
		rec, ok := tx.pool.dedup[dk]
		if !ok {
			return &fakePGRow{err: pgx.ErrNoRows}
		}
		var comp *time.Time
		if !rec.CompletedAt.IsZero() {
			t := rec.CompletedAt
			comp = &t
		}
		return &fakePGRow{vals: []any{
			rec.SessionID,
			rec.RunID,
			rec.AnswerEntryID,
			string(rec.Status),
			bytes.Clone(rec.Payload),
			rec.CreatedAt,
			comp,
		}}
	}

	return &fakePGRow{err: fmt.Errorf("unsupported fakePG QueryRow SQL: %s", sql)}
}

func (tx *fakePGTx) Query(_ context.Context, sql string, args ...any) (pgx.Rows, error) {
	tx.pool.mu.Lock()
	defer tx.pool.mu.Unlock()
	if tx.closed {
		return nil, pgx.ErrTxClosed
	}
	if sql != pgSQLSelectExpiredSkip {
		return nil, fmt.Errorf("unsupported fakePG Query SQL: %s", sql)
	}

	now := args[0].(time.Time)
	limit := args[1].(int)

	var cands []*fakePGLeaseRow
	for k, r := range tx.pool.leases {
		if r.status != "running" || r.leaseExpiresAt.After(now) {
			continue
		}
		// FOR UPDATE SKIP LOCKED: skip rows locked by another open transaction!
		if holder, locked := tx.pool.lockedRows[k]; locked && holder != tx.id {
			continue
		}
		cands = append(cands, r)
	}
	slices.SortFunc(cands, func(a, b *fakePGLeaseRow) int {
		if a.leaseExpiresAt.Before(b.leaseExpiresAt) {
			return -1
		}
		if a.leaseExpiresAt.After(b.leaseExpiresAt) {
			return 1
		}
		return strings.Compare(a.ownerID+a.sessionID, b.ownerID+b.sessionID)
	})
	if len(cands) > limit {
		cands = cands[:limit]
	}

	var rows [][]any
	for _, r := range cands {
		k := tx.pool.leaseKey(r.ownerID, r.sessionID)
		tx.pool.lockedRows[k] = tx.id
		tx.lockedKeys[k] = struct{}{}
		rows = append(rows, []any{r.ownerID, r.sessionID, r.runID, r.nodeID, r.fenceToken, r.leaseExpiresAt})
	}
	return &fakePGRows{rows: rows}, nil
}

func (tx *fakePGTx) CopyFrom(_ context.Context, _ pgx.Identifier, _ []string, _ pgx.CopyFromSource) (int64, error) {
	return 0, errors.New("not implemented")
}
func (tx *fakePGTx) SendBatch(_ context.Context, _ *pgx.Batch) pgx.BatchResults { return nil }
func (tx *fakePGTx) LargeObjects() pgx.LargeObjects                             { return pgx.LargeObjects{} }
func (tx *fakePGTx) Prepare(_ context.Context, _, _ string) (*pgconn.StatementDescription, error) {
	return nil, errors.New("not implemented")
}
func (tx *fakePGTx) Conn() *pgx.Conn { return nil }

type fakePGRow struct {
	vals []any
	err  error
}

func (r *fakePGRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	return scanRowValues(r.vals, dest)
}

type fakePGRows struct {
	rows   [][]any
	idx    int
	closed bool
}

func (r *fakePGRows) Close()                                       { r.closed = true }
func (r *fakePGRows) Err() error                                   { return nil }
func (r *fakePGRows) CommandTag() pgconn.CommandTag                { return pgconn.NewCommandTag("SELECT") }
func (r *fakePGRows) FieldDescriptions() []pgconn.FieldDescription { return nil }
func (r *fakePGRows) Next() bool {
	if r.closed || r.idx >= len(r.rows) {
		r.closed = true
		return false
	}
	r.idx++
	return true
}
func (r *fakePGRows) Scan(dest ...any) error {
	if r.idx == 0 || r.idx > len(r.rows) {
		return errors.New("no current row")
	}
	return scanRowValues(r.rows[r.idx-1], dest)
}
func (r *fakePGRows) Values() ([]any, error) { return r.rows[r.idx-1], nil }
func (r *fakePGRows) RawValues() [][]byte    { return nil }
func (r *fakePGRows) Conn() *pgx.Conn        { return nil }
func (r *fakePGRows) TypeMap() *pgtype.Map   { return nil }

func scanRowValues(vals []any, dest []any) error {
	if len(vals) != len(dest) {
		return fmt.Errorf("scan column mismatch: got %d values for %d dests", len(vals), len(dest))
	}
	for i, d := range dest {
		v := vals[i]
		switch ptr := d.(type) {
		case *string:
			*ptr = v.(string)
		case *int:
			*ptr = v.(int)
		case *int64:
			*ptr = v.(int64)
		case *time.Time:
			*ptr = v.(time.Time)
		case **time.Time:
			if v == nil {
				*ptr = nil
			} else {
				*ptr = v.(*time.Time)
			}
		case *[]byte:
			if v == nil {
				*ptr = nil
			} else {
				*ptr = v.([]byte)
			}
		default:
			return fmt.Errorf("unsupported scan dest %T", d)
		}
	}
	return nil
}

// ============================================================================
// Pure-Go Fake PostgreSQL LISTEN/NOTIFY Bus (enforces 8000-byte PG NOTIFY cap)
// ============================================================================

type fakePGNotifyBus struct {
	mu          sync.Mutex
	listeners   map[string]map[*fakePGNotifyConn]struct{}
	notifyCount atomic.Int64
	maxPayload  atomic.Int64
}

func newFakePGNotifyBus() *fakePGNotifyBus {
	return &fakePGNotifyBus{
		listeners: make(map[string]map[*fakePGNotifyConn]struct{}),
	}
}

func (b *fakePGNotifyBus) newDialer() *fakePGNotifyDialer {
	return &fakePGNotifyDialer{bus: b}
}

type fakePGNotifyDialer struct {
	bus          *fakePGNotifyBus
	mu           sync.Mutex
	disconnected bool
	conns        []*fakePGNotifyConn
}

func (d *fakePGNotifyDialer) Disconnect() {
	d.mu.Lock()
	d.disconnected = true
	conns := slices.Clone(d.conns)
	d.mu.Unlock()
	for _, c := range conns {
		c.injectError(errors.New("pg listen connection dropped"))
	}
}

func (d *fakePGNotifyDialer) Reconnect() {
	d.mu.Lock()
	d.disconnected = false
	d.mu.Unlock()
}

func (d *fakePGNotifyDialer) Connect(ctx context.Context) (PGNotifyConn, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.disconnected {
		return nil, ErrTransportDisconnected
	}
	c := &fakePGNotifyConn{
		bus:     d.bus,
		notifCh: make(chan *pgconn.Notification, 256),
		errCh:   make(chan error, 4),
		doneCh:  make(chan struct{}),
	}
	d.conns = append(d.conns, c)
	return c, nil
}

type fakePGNotifyConn struct {
	bus      *fakePGNotifyBus
	mu       sync.Mutex
	channels []string
	notifCh  chan *pgconn.Notification
	errCh    chan error
	doneCh   chan struct{}
	once     sync.Once
}

func (c *fakePGNotifyConn) injectError(err error) {
	select {
	case c.errCh <- err:
	default:
	}
}

func (c *fakePGNotifyConn) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	if ctx != nil && ctx.Err() != nil {
		return pgconn.CommandTag{}, ctx.Err()
	}
	trimmed := strings.TrimSpace(sql)
	if strings.HasPrefix(trimmed, "LISTEN ") {
		ch := strings.TrimSpace(strings.TrimPrefix(trimmed, "LISTEN "))
		c.bus.mu.Lock()
		if c.bus.listeners[ch] == nil {
			c.bus.listeners[ch] = make(map[*fakePGNotifyConn]struct{})
		}
		c.bus.listeners[ch][c] = struct{}{}
		c.bus.mu.Unlock()
		c.mu.Lock()
		c.channels = append(c.channels, ch)
		c.mu.Unlock()
		return pgconn.NewCommandTag("LISTEN"), nil
	}
	if strings.HasPrefix(trimmed, "SELECT pg_notify(") {
		ch := fmt.Sprint(args[0])
		payload := fmt.Sprint(args[1])
		// Enforce real PostgreSQL 8000-byte NOTIFY payload limit!
		if len(payload) > 8000 {
			return pgconn.CommandTag{}, fmt.Errorf("ERROR: payload string too long (%d > 8000)", len(payload))
		}
		c.bus.notifyCount.Add(1)
		for {
			cur := c.bus.maxPayload.Load()
			if int64(len(payload)) <= cur || c.bus.maxPayload.CompareAndSwap(cur, int64(len(payload))) {
				break
			}
		}
		c.bus.mu.Lock()
		var targets []*fakePGNotifyConn
		for l := range c.bus.listeners[ch] {
			targets = append(targets, l)
		}
		c.bus.mu.Unlock()

		for _, l := range targets {
			select {
			case <-l.doneCh:
			case l.notifCh <- &pgconn.Notification{Channel: ch, Payload: payload}:
			default:
			}
		}
		return pgconn.NewCommandTag("SELECT 1"), nil
	}
	return pgconn.CommandTag{}, fmt.Errorf("unsupported fakePGNotify SQL: %s", sql)
}

func (c *fakePGNotifyConn) WaitForNotification(ctx context.Context) (*pgconn.Notification, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.doneCh:
		return nil, errors.New("pg conn closed")
	case err := <-c.errCh:
		return nil, err
	case n := <-c.notifCh:
		return n, nil
	}
}

func (c *fakePGNotifyConn) Close(_ context.Context) error {
	c.once.Do(func() {
		close(c.doneCh)
		c.mu.Lock()
		chs := slices.Clone(c.channels)
		c.mu.Unlock()
		c.bus.mu.Lock()
		for _, ch := range chs {
			delete(c.bus.listeners[ch], c)
		}
		c.bus.mu.Unlock()
	})
	return nil
}

package ha

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/peter061112/gag/pkg/spi"
)

// Compile-time assertions confirming go-redis clients satisfy redis.Scripter.
var (
	_ redis.Scripter     = (*redis.Client)(nil)
	_ redis.Scripter     = (*redis.ClusterClient)(nil)
	_ spi.RunCoordinator = (*RedisCoordinator)(nil)
	_ LeaseReclaimer     = (*RedisCoordinator)(nil)
)

const defaultRedisKeyPrefix = "gag:ha"

// acquireLeaseLuaScript atomically enforces all 4 admission guards in a single Redis round-trip:
// (1) single active run per session_id
// (2) per-user max concurrent runs
// (3) rolling 1h run quota
// (4) rolling 24h run quota
//
// KEYS:
//
//	[1] leaseKey         (hash)
//	[2] ownerActiveZSet  (zset: session_id -> expires_ms)
//	[3] ownerHistoryZSet (zset: run_id:now_ms:nonce -> now_ms)
//	[4] fenceSeqKey      (string counter)
//	[5] globalRunningZSet(zset: leaseKey -> expires_ms)
//
// ARGV:
//
//	[1] now_ms
//	[2] ttl_ms
//	[3] owner_id
//	[4] session_id
//	[5] run_id
//	[6] node_id
//	[7] max_user_concurrent
//	[8] hourly_runs
//	[9] daily_runs
const acquireLeaseLuaScript = `
local leaseKey      = KEYS[1]
local ownerActive   = KEYS[2]
local ownerHistory  = KEYS[3]
local fenceSeqKey   = KEYS[4]
local globalRunning = KEYS[5]

local nowMs         = tonumber(ARGV[1])
local ttlMs         = tonumber(ARGV[2])
local ownerID       = ARGV[3]
local sessionID     = ARGV[4]
local runID         = ARGV[5]
local nodeID        = ARGV[6]
local maxConcurrent = tonumber(ARGV[7])
local hourlyLimit   = tonumber(ARGV[8])
local dailyLimit    = tonumber(ARGV[9])

redis.call('ZREMRANGEBYSCORE', ownerActive, '-inf', nowMs)

local existingStatus = redis.call('HGET', leaseKey, 'status')
local existingExp    = tonumber(redis.call('HGET', leaseKey, 'expires_ms') or '0')
if existingStatus == 'running' and existingExp > nowMs then
  return {'REJECT', 'session_active', 1, 1, existingExp - nowMs}
end

if maxConcurrent > 0 then
  local activeCount = redis.call('ZCARD', ownerActive)
  if activeCount >= maxConcurrent then
    return {'REJECT', 'user_concurrent_limit', activeCount, maxConcurrent, 1000}
  end
end

local dayCutoff  = nowMs - 86400000
local hourCutoff = nowMs - 3600000
redis.call('ZREMRANGEBYSCORE', ownerHistory, '-inf', dayCutoff)

if hourlyLimit > 0 then
  local hourlyCount = redis.call('ZCOUNT', ownerHistory, '(' .. tostring(hourCutoff), '+inf')
  if hourlyCount >= hourlyLimit then
    local earliest = redis.call('ZRANGEBYSCORE', ownerHistory, '(' .. tostring(hourCutoff), '+inf', 'WITHSCORES', 'LIMIT', 0, 1)
    local retryMs = 1000
    if #earliest >= 2 then
      local diff = (tonumber(earliest[2]) + 3600000) - nowMs
      if diff > 0 then retryMs = diff end
    end
    return {'REJECT', 'hourly_quota_exceeded', hourlyCount, hourlyLimit, retryMs}
  end
end

if dailyLimit > 0 then
  local dailyCount = redis.call('ZCARD', ownerHistory)
  if dailyCount >= dailyLimit then
    local earliest = redis.call('ZRANGE', ownerHistory, 0, 0, 'WITHSCORES')
    local retryMs = 1000
    if #earliest >= 2 then
      local diff = (tonumber(earliest[2]) + 86400000) - nowMs
      if diff > 0 then retryMs = diff end
    end
    return {'REJECT', 'daily_quota_exceeded', dailyCount, dailyLimit, retryMs}
  end
end

local fence = redis.call('INCR', fenceSeqKey)
local expiresMs = nowMs + ttlMs

redis.call('HSET', leaseKey,
  'owner_id', ownerID,
  'session_id', sessionID,
  'run_id', runID,
  'node_id', nodeID,
  'fence_token', tostring(fence),
  'ttl_ms', tostring(ttlMs),
  'status', 'running',
  'acquired_ms', tostring(nowMs),
  'expires_ms', tostring(expiresMs),
  'updated_ms', tostring(nowMs)
)
redis.call('ZADD', ownerActive, expiresMs, sessionID)
redis.call('ZADD', globalRunning, expiresMs, leaseKey)
redis.call('ZADD', ownerHistory, nowMs, runID .. ':' .. tostring(nowMs) .. ':' .. tostring(fence))
redis.call('PEXPIRE', ownerHistory, 86400000 + 60000)

return {'OK', fence, nowMs, expiresMs}
`

// renewLeaseLuaScript extends lease_expires_at only if status=='running', unexpired, and fence/run/node match.
const renewLeaseLuaScript = `
local leaseKey      = KEYS[1]
local ownerActive   = KEYS[2]
local globalRunning = KEYS[3]

local nowMs     = tonumber(ARGV[1])
local runID     = ARGV[2]
local nodeID    = ARGV[3]
local fence     = ARGV[4]
local sessionID = ARGV[5]

local status = redis.call('HGET', leaseKey, 'status')
local expMs  = tonumber(redis.call('HGET', leaseKey, 'expires_ms') or '0')
if status ~= 'running' or expMs <= nowMs then
  return 0
end
if redis.call('HGET', leaseKey, 'fence_token') ~= fence or
   redis.call('HGET', leaseKey, 'run_id') ~= runID or
   redis.call('HGET', leaseKey, 'node_id') ~= nodeID then
  return 0
end

local ttlMs = tonumber(redis.call('HGET', leaseKey, 'ttl_ms') or '30000')
local newExp = nowMs + ttlMs
redis.call('HSET', leaseKey, 'expires_ms', tostring(newExp), 'updated_ms', tostring(nowMs))
redis.call('ZADD', ownerActive, newExp, sessionID)
redis.call('ZADD', globalRunning, newExp, leaseKey)
return 1
`

// verifyLeaseLuaScript checks status=='running', unexpired, and exact fence/run/node ownership.
const verifyLeaseLuaScript = `
local leaseKey = KEYS[1]
local nowMs    = tonumber(ARGV[1])
local runID    = ARGV[2]
local nodeID   = ARGV[3]
local fence    = ARGV[4]

local status = redis.call('HGET', leaseKey, 'status')
local expMs  = tonumber(redis.call('HGET', leaseKey, 'expires_ms') or '0')
if status ~= 'running' or expMs <= nowMs then
  return 0
end
if redis.call('HGET', leaseKey, 'fence_token') ~= fence or
   redis.call('HGET', leaseKey, 'run_id') ~= runID or
   redis.call('HGET', leaseKey, 'node_id') ~= nodeID then
  return 0
end
return 1
`

// releaseLeaseLuaScript synchronously frees the lease and active owner slot.
// Returns 1 on success/idempotent no-op, -1 on active fence/run mismatch.
const releaseLeaseLuaScript = `
local leaseKey      = KEYS[1]
local ownerActive   = KEYS[2]
local globalRunning = KEYS[3]

local nowMs     = tonumber(ARGV[1])
local runID     = ARGV[2]
local fence     = ARGV[3]
local sessionID = ARGV[4]

local status = redis.call('HGET', leaseKey, 'status')
if not status or status ~= 'running' then
  return 1
end

local curFence = redis.call('HGET', leaseKey, 'fence_token')
local curRun   = redis.call('HGET', leaseKey, 'run_id')
local expMs    = tonumber(redis.call('HGET', leaseKey, 'expires_ms') or '0')

if expMs <= nowMs then
  if curFence == fence and curRun == runID then
    redis.call('DEL', leaseKey)
    redis.call('ZREM', ownerActive, sessionID)
    redis.call('ZREM', globalRunning, leaseKey)
  end
  return 1
end

if curFence ~= fence or curRun ~= runID then
  return -1
end

redis.call('DEL', leaseKey)
redis.call('ZREM', ownerActive, sessionID)
redis.call('ZREM', globalRunning, leaseKey)
return 1
`

// reclaimExpiredLuaScript atomically scans globalRunningZSet for expired running leases
// and CAS-transitions them per recovery policy.
const reclaimExpiredLuaScript = `
local globalRunning = KEYS[1]
local fenceSeqKey   = KEYS[2]

local nowMs       = tonumber(ARGV[1])
local limit       = tonumber(ARGV[2])
local policy      = ARGV[3]
local claimNodeID = ARGV[4]
local resumeTTLMs = tonumber(ARGV[5])
local prefix      = ARGV[6]

local expiredKeys = redis.call('ZRANGEBYSCORE', globalRunning, '-inf', nowMs, 'LIMIT', 0, limit)
local results = {}

for _, leaseKey in ipairs(expiredKeys) do
  local status = redis.call('HGET', leaseKey, 'status')
  local expMs  = tonumber(redis.call('HGET', leaseKey, 'expires_ms') or '0')
  if status == 'running' and expMs <= nowMs then
    local ownerID   = redis.call('HGET', leaseKey, 'owner_id') or ''
    local sessionID = redis.call('HGET', leaseKey, 'session_id') or ''
    local runID     = redis.call('HGET', leaseKey, 'run_id') or ''
    local prevNode  = redis.call('HGET', leaseKey, 'node_id') or ''
    local prevFence = redis.call('HGET', leaseKey, 'fence_token') or '0'
    local ownerActive = prefix .. ':owner_active:' .. ownerID

    if policy == 'mark_interrupted' then
      redis.call('HSET', leaseKey, 'status', 'interrupted_recoverable', 'updated_ms', tostring(nowMs))
      redis.call('ZREM', ownerActive, sessionID)
      redis.call('ZREM', globalRunning, leaseKey)
      table.insert(results, {ownerID, sessionID, runID, prevNode, prevFence, tostring(expMs), '0', '0', '0'})
    elseif policy == 'auto_resume' then
      local newFence = redis.call('INCR', fenceSeqKey)
      local newExp   = nowMs + resumeTTLMs
      redis.call('HSET', leaseKey,
        'node_id', claimNodeID,
        'fence_token', tostring(newFence),
        'ttl_ms', tostring(resumeTTLMs),
        'status', 'running',
        'acquired_ms', tostring(nowMs),
        'expires_ms', tostring(newExp),
        'updated_ms', tostring(nowMs)
      )
      redis.call('ZADD', ownerActive, newExp, sessionID)
      redis.call('ZADD', globalRunning, newExp, leaseKey)
      table.insert(results, {ownerID, sessionID, runID, prevNode, prevFence, tostring(expMs), tostring(newFence), tostring(nowMs), tostring(newExp)})
    end
  else
    redis.call('ZREM', globalRunning, leaseKey)
  end
end

return results
`

var (
	scriptAcquireLease   = redis.NewScript(acquireLeaseLuaScript)
	scriptRenewLease     = redis.NewScript(renewLeaseLuaScript)
	scriptVerifyLease    = redis.NewScript(verifyLeaseLuaScript)
	scriptReleaseLease   = redis.NewScript(releaseLeaseLuaScript)
	scriptReclaimExpired = redis.NewScript(reclaimExpiredLuaScript)
)

// RedisCoordinatorOption configures a RedisCoordinator.
type RedisCoordinatorOption func(*RedisCoordinator)

// WithRedisKeyPrefix sets the Redis key namespace prefix (default "gag:ha").
func WithRedisKeyPrefix(prefix string) RedisCoordinatorOption {
	return func(c *RedisCoordinator) {
		if p := strings.TrimSpace(prefix); p != "" {
			c.prefix = p
		}
	}
}

// WithRedisClock sets an injectable UTC clock for RedisCoordinator.
func WithRedisClock(clock func() time.Time) RedisCoordinatorOption {
	return func(c *RedisCoordinator) {
		if clock != nil {
			c.clock = clock
		}
	}
}

// WithRedisMetrics attaches FUN-140 metrics to RedisCoordinator.
func WithRedisMetrics(m *Metrics) RedisCoordinatorOption {
	return func(c *RedisCoordinator) {
		c.metrics = m
	}
}

// RedisCoordinator implements spi.RunCoordinator and LeaseReclaimer using
// single-round-trip atomic Redis Lua scripts via go-redis/v9.
type RedisCoordinator struct {
	client  redis.Scripter
	prefix  string
	clock   func() time.Time
	metrics *Metrics
}

// NewRedisCoordinator creates a RedisCoordinator backed by client (e.g. *redis.Client).
func NewRedisCoordinator(client redis.Scripter, opts ...RedisCoordinatorOption) (*RedisCoordinator, error) {
	if client == nil {
		return nil, fmt.Errorf("%w: redis client is required", spi.ErrInvalidArgument)
	}
	c := &RedisCoordinator{
		client: client,
		prefix: defaultRedisKeyPrefix,
		clock:  func() time.Time { return time.Now().UTC() },
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	return c, nil
}

func (c *RedisCoordinator) leaseKey(ownerID, sessionID string) string {
	return c.prefix + ":lease:" + ownerID + ":" + sessionID
}

func (c *RedisCoordinator) ownerActiveKey(ownerID string) string {
	return c.prefix + ":owner_active:" + ownerID
}

func (c *RedisCoordinator) ownerHistoryKey(ownerID string) string {
	return c.prefix + ":owner_history:" + ownerID
}

func (c *RedisCoordinator) fenceSeqKey() string {
	return c.prefix + ":fence_seq"
}

func (c *RedisCoordinator) globalRunningKey() string {
	return c.prefix + ":running_leases"
}

// AcquireLease executes acquireLeaseLuaScript atomically against Redis.
func (c *RedisCoordinator) AcquireLease(ctx context.Context, req spi.LeaseRequest) (spi.LeaseToken, error) {
	if ctx != nil && ctx.Err() != nil {
		return spi.LeaseToken{}, ctx.Err()
	}
	ttl, err := validateLeaseRequest(req)
	if err != nil {
		c.metrics.IncLeaseAcquire(DriverRedis, "invalid")
		return spi.LeaseToken{}, err
	}

	nowMs := c.clock().UTC().UnixMilli()
	keys := []string{
		c.leaseKey(req.OwnerID, req.SessionID),
		c.ownerActiveKey(req.OwnerID),
		c.ownerHistoryKey(req.OwnerID),
		c.fenceSeqKey(),
		c.globalRunningKey(),
	}
	raw, err := scriptAcquireLease.Run(ctx, c.client, keys,
		nowMs,
		ttl.Milliseconds(),
		req.OwnerID,
		req.SessionID,
		req.RunID,
		req.NodeID,
		req.Limits.MaxUserConcurrent,
		req.Limits.HourlyRuns,
		req.Limits.DailyRuns,
	).Result()
	if err != nil {
		c.metrics.IncLeaseAcquire(DriverRedis, "error")
		return spi.LeaseToken{}, fmt.Errorf("ha: redis acquire lease: %w", err)
	}

	reply, ok := raw.([]any)
	if !ok || len(reply) < 2 {
		c.metrics.IncLeaseAcquire(DriverRedis, "error")
		return spi.LeaseToken{}, fmt.Errorf("ha: unexpected redis acquire reply %T", raw)
	}
	status := fmt.Sprint(reply[0])
	switch status {
	case "OK":
		if len(reply) < 4 {
			return spi.LeaseToken{}, fmt.Errorf("ha: malformed redis OK reply")
		}
		fence, err := asUint64(reply[1])
		if err != nil {
			return spi.LeaseToken{}, err
		}
		acqMs, err := asInt64(reply[2])
		if err != nil {
			return spi.LeaseToken{}, err
		}
		expMs, err := asInt64(reply[3])
		if err != nil {
			return spi.LeaseToken{}, err
		}
		c.metrics.IncLeaseAcquire(DriverRedis, "ok")
		return spi.LeaseToken{
			Key:        spi.RunKey{OwnerID: req.OwnerID, SessionID: req.SessionID},
			RunID:      req.RunID,
			NodeID:     req.NodeID,
			FenceToken: fence,
			AcquiredAt: time.UnixMilli(acqMs).UTC(),
			ExpiresAt:  time.UnixMilli(expMs).UTC(),
		}, nil
	case "REJECT":
		reason := RejectionReason(fmt.Sprint(reply[1]))
		var current, limit int
		var retryMs int64
		if len(reply) >= 5 {
			if v, e := asInt64(reply[2]); e == nil {
				current = int(v)
			}
			if v, e := asInt64(reply[3]); e == nil {
				limit = int(v)
			}
			if v, e := asInt64(reply[4]); e == nil {
				retryMs = v
			}
		}
		c.metrics.IncLeaseAcquire(DriverRedis, string(reason))
		return spi.LeaseToken{}, newAdmissionRejectedError(
			reason,
			req.OwnerID,
			req.SessionID,
			limit,
			current,
			time.Duration(retryMs)*time.Millisecond,
			fmt.Sprintf("redis admission rejected (%s: %d/%d)", reason, current, limit),
		)
	default:
		c.metrics.IncLeaseAcquire(DriverRedis, "error")
		return spi.LeaseToken{}, fmt.Errorf("ha: unexpected redis acquire status %q", status)
	}
}

// RenewLease atomically extends an active lease in Redis if fence/run/node match.
func (c *RedisCoordinator) RenewLease(ctx context.Context, token spi.LeaseToken) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	nowMs := c.clock().UTC().UnixMilli()
	keys := []string{
		c.leaseKey(token.Key.OwnerID, token.Key.SessionID),
		c.ownerActiveKey(token.Key.OwnerID),
		c.globalRunningKey(),
	}
	res, err := scriptRenewLease.Run(ctx, c.client, keys,
		nowMs,
		token.RunID,
		token.NodeID,
		strconv.FormatUint(token.FenceToken, 10),
		token.Key.SessionID,
	).Int64()
	if err != nil {
		return fmt.Errorf("ha: redis renew lease: %w", err)
	}
	if res != 1 {
		return spi.ErrLeaseLost
	}
	return nil
}

// VerifyLease checks that token still holds an unexpired active lease with matching fence token.
func (c *RedisCoordinator) VerifyLease(ctx context.Context, token spi.LeaseToken) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	nowMs := c.clock().UTC().UnixMilli()
	keys := []string{
		c.leaseKey(token.Key.OwnerID, token.Key.SessionID),
	}
	res, err := scriptVerifyLease.Run(ctx, c.client, keys,
		nowMs,
		token.RunID,
		token.NodeID,
		strconv.FormatUint(token.FenceToken, 10),
	).Int64()
	if err != nil {
		return fmt.Errorf("ha: redis verify lease: %w", err)
	}
	if res != 1 {
		return spi.ErrLeaseLost
	}
	return nil
}

// ReleaseLease synchronously releases the active lease slot in Redis.
func (c *RedisCoordinator) ReleaseLease(ctx context.Context, token spi.LeaseToken) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	nowMs := c.clock().UTC().UnixMilli()
	keys := []string{
		c.leaseKey(token.Key.OwnerID, token.Key.SessionID),
		c.ownerActiveKey(token.Key.OwnerID),
		c.globalRunningKey(),
	}
	res, err := scriptReleaseLease.Run(ctx, c.client, keys,
		nowMs,
		token.RunID,
		strconv.FormatUint(token.FenceToken, 10),
		token.Key.SessionID,
	).Int64()
	if err != nil {
		return fmt.Errorf("ha: redis release lease: %w", err)
	}
	if res < 0 {
		return spi.ErrLeaseLost
	}
	return nil
}

// ClaimExpiredLeases atomically scans and CAS-reclaims expired running leases in Redis.
func (c *RedisCoordinator) ClaimExpiredLeases(
	ctx context.Context,
	now time.Time,
	limit int,
	policy RecoveryPolicy,
	claimNodeID string,
	resumeTTL time.Duration,
) ([]ReclaimedLease, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if !policy.Valid() {
		return nil, fmt.Errorf("%w: invalid recovery policy %q", spi.ErrInvalidArgument, policy)
	}
	if policy == PolicyAutoResume && strings.TrimSpace(claimNodeID) == "" {
		return nil, fmt.Errorf("%w: claimNodeID required for auto_resume", spi.ErrInvalidArgument)
	}
	if limit <= 0 {
		limit = DefaultReaperBatch
	}
	if resumeTTL <= 0 {
		resumeTTL = DefaultLeaseTTL
	}
	if now.IsZero() {
		now = c.clock().UTC()
	} else {
		now = now.UTC()
	}

	keys := []string{c.globalRunningKey(), c.fenceSeqKey()}
	raw, err := scriptReclaimExpired.Run(ctx, c.client, keys,
		now.UnixMilli(),
		limit,
		string(policy),
		claimNodeID,
		resumeTTL.Milliseconds(),
		c.prefix,
	).Result()
	if err != nil {
		return nil, fmt.Errorf("ha: redis claim expired leases: %w", err)
	}
	rows, ok := raw.([]any)
	if !ok {
		return nil, nil
	}

	out := make([]ReclaimedLease, 0, len(rows))
	for _, entry := range rows {
		tuple, ok := entry.([]any)
		if !ok || len(tuple) < 9 {
			continue
		}
		prevFence, _ := asUint64(tuple[4])
		expMs, _ := asInt64(tuple[5])
		item := ReclaimedLease{
			OwnerID:        fmt.Sprint(tuple[0]),
			SessionID:      fmt.Sprint(tuple[1]),
			RunID:          fmt.Sprint(tuple[2]),
			PreviousNodeID: fmt.Sprint(tuple[3]),
			PreviousFence:  prevFence,
			ExpiredAt:      time.UnixMilli(expMs).UTC(),
			Policy:         policy,
		}
		if policy == PolicyAutoResume {
			newFence, _ := asUint64(tuple[6])
			acqMs, _ := asInt64(tuple[7])
			newExpMs, _ := asInt64(tuple[8])
			item.NewToken = spi.LeaseToken{
				Key:        spi.RunKey{OwnerID: item.OwnerID, SessionID: item.SessionID},
				RunID:      item.RunID,
				NodeID:     claimNodeID,
				FenceToken: newFence,
				AcquiredAt: time.UnixMilli(acqMs).UTC(),
				ExpiresAt:  time.UnixMilli(newExpMs).UTC(),
			}
		}
		out = append(out, item)
	}
	return out, nil
}

func asInt64(v any) (int64, error) {
	switch x := v.(type) {
	case int64:
		return x, nil
	case int:
		return int64(x), nil
	case uint64:
		return int64(x), nil
	case string:
		return strconv.ParseInt(x, 10, 64)
	default:
		return strconv.ParseInt(fmt.Sprint(v), 10, 64)
	}
}

func asUint64(v any) (uint64, error) {
	switch x := v.(type) {
	case uint64:
		return x, nil
	case int64:
		if x < 0 {
			return 0, fmt.Errorf("ha: negative uint64 value %d", x)
		}
		return uint64(x), nil
	case int:
		if x < 0 {
			return 0, fmt.Errorf("ha: negative uint64 value %d", x)
		}
		return uint64(x), nil
	case string:
		return strconv.ParseUint(x, 10, 64)
	default:
		return strconv.ParseUint(fmt.Sprint(v), 10, 64)
	}
}

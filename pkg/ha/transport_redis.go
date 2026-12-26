package ha

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/spi"
)

// RedisPubSub is the minimal Pub/Sub receiver interface satisfied by *redis.PubSub.
type RedisPubSub interface {
	ReceiveMessage(ctx context.Context) (*redis.Message, error)
	Close() error
}

var _ RedisPubSub = (*redis.PubSub)(nil)

// RedisStreamClient abstracts Redis Streams + Pub/Sub commands for RedisStreamTransport.
type RedisStreamClient interface {
	XAdd(ctx context.Context, a *redis.XAddArgs) *redis.StringCmd
	XRead(ctx context.Context, a *redis.XReadArgs) *redis.XStreamSliceCmd
	Publish(ctx context.Context, channel string, message any) *redis.IntCmd
	SubscribePubSub(ctx context.Context, channels ...string) RedisPubSub
}

type goRedisStreamClientAdapter struct {
	client *redis.Client
}

// AdaptRedisStreamClient wraps a *redis.Client as a RedisStreamClient.
func AdaptRedisStreamClient(c *redis.Client) RedisStreamClient {
	if c == nil {
		return nil
	}
	return &goRedisStreamClientAdapter{client: c}
}

func (a *goRedisStreamClientAdapter) XAdd(ctx context.Context, args *redis.XAddArgs) *redis.StringCmd {
	return a.client.XAdd(ctx, args)
}

func (a *goRedisStreamClientAdapter) XRead(ctx context.Context, args *redis.XReadArgs) *redis.XStreamSliceCmd {
	return a.client.XRead(ctx, args)
}

func (a *goRedisStreamClientAdapter) Publish(ctx context.Context, channel string, message any) *redis.IntCmd {
	return a.client.Publish(ctx, channel, message)
}

func (a *goRedisStreamClientAdapter) SubscribePubSub(ctx context.Context, channels ...string) RedisPubSub {
	return a.client.Subscribe(ctx, channels...)
}

// RedisStreamTransportConfig configures RedisStreamTransport.
type RedisStreamTransportConfig struct {
	Client            RedisStreamClient
	StreamKey         string        // default "gag:ha:stream:frames"
	WakeupChannel     string        // default "gag:ha:pubsub:wakeup"
	ControlChannel    string        // default "gag:ha:pubsub:control"
	MaxStreamLen      int64         // default 10000
	ReadBatchCount    int64         // default 128
	ReadBlockDuration time.Duration // default 100ms
	ReconnectBackoff  time.Duration // default 20ms
}

// RedisStreamTransport implements StreamTransport using bounded Redis Streams
// (XADD / XREAD with flat fields so RawJSON is never JSON-unmarshaled) combined
// with Redis Pub/Sub for sub-millisecond frame wakeup and steer/cancel signaling.
type RedisStreamTransport struct {
	cfg RedisStreamTransportConfig

	mu       sync.Mutex
	started  bool
	closed   bool
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	handlers StreamTransportHandlers
	lastID   string
	wakeupCh chan struct{}
}

var _ StreamTransport = (*RedisStreamTransport)(nil)

// NewRedisStreamTransport constructs a RedisStreamTransport.
func NewRedisStreamTransport(cfg RedisStreamTransportConfig) (*RedisStreamTransport, error) {
	if cfg.Client == nil {
		return nil, fmt.Errorf("%w: redis stream client is required", spi.ErrInvalidArgument)
	}
	if strings.TrimSpace(cfg.StreamKey) == "" {
		cfg.StreamKey = "gag:ha:stream:frames"
	}
	if strings.TrimSpace(cfg.WakeupChannel) == "" {
		cfg.WakeupChannel = "gag:ha:pubsub:wakeup"
	}
	if strings.TrimSpace(cfg.ControlChannel) == "" {
		cfg.ControlChannel = "gag:ha:pubsub:control"
	}
	if cfg.MaxStreamLen <= 0 {
		cfg.MaxStreamLen = 10000
	}
	if cfg.ReadBatchCount <= 0 {
		cfg.ReadBatchCount = 128
	}
	if cfg.ReadBlockDuration <= 0 {
		cfg.ReadBlockDuration = 100 * time.Millisecond
	}
	if cfg.ReconnectBackoff <= 0 {
		cfg.ReconnectBackoff = 20 * time.Millisecond
	}
	return &RedisStreamTransport{
		cfg:      cfg,
		lastID:   "0-0",
		wakeupCh: make(chan struct{}, 1),
	}, nil
}

// Name returns "redis".
func (t *RedisStreamTransport) Name() string { return TransportRedis }

// Start spawns the Redis Streams reader and Pub/Sub wakeup/control subscriber loops.
func (t *RedisStreamTransport) Start(ctx context.Context, handlers StreamTransportHandlers) error {
	if ctx == nil {
		ctx = context.Background()
	}
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return ErrBridgeClosed
	}
	if t.started {
		t.mu.Unlock()
		return nil
	}
	runCtx, cancel := context.WithCancel(ctx)
	t.cancel = cancel
	t.handlers = handlers
	t.started = true
	t.mu.Unlock()

	t.wg.Add(2)
	go t.pubsubLoop(runCtx)
	go t.streamLoop(runCtx)
	return nil
}

// PublishFrame writes env directly as flat Redis Stream fields (zero JSON envelope wrapping)
// and emits a lightweight Pub/Sub wakeup ping.
func (t *RedisStreamTransport) PublishFrame(ctx context.Context, env BridgeEnvelope) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	t.mu.Lock()
	closed := t.closed
	t.mu.Unlock()
	if closed {
		return ErrBridgeClosed
	}

	err := t.cfg.Client.XAdd(ctx, &redis.XAddArgs{
		Stream: t.cfg.StreamKey,
		MaxLen: t.cfg.MaxStreamLen,
		Approx: true,
		Values: map[string]any{
			"origin":  env.OriginNodeID,
			"owner":   env.OwnerID,
			"session": env.SessionID,
			"run":     env.RunID,
			"seq":     strconv.FormatUint(env.Seq, 10),
			"type":    string(env.Type),
			"trace":   env.TraceID,
			"ts":      strconv.FormatInt(env.PublishedAtUnixNano, 10),
			"raw":     string(env.RawJSON),
		},
	}).Err()
	if err != nil {
		return fmt.Errorf("ha: redis XAdd frame: %w", err)
	}
	// Best-effort instant wakeup notification for low-latency peer XRead.
	_ = t.cfg.Client.Publish(ctx, t.cfg.WakeupChannel, env.SessionID).Err()
	return nil
}

// PublishControl broadcasts a steer/cancel control signal over Redis Pub/Sub.
func (t *RedisStreamTransport) PublishControl(ctx context.Context, sig ControlSignal) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	t.mu.Lock()
	closed := t.closed
	t.mu.Unlock()
	if closed {
		return ErrBridgeClosed
	}
	raw, err := json.Marshal(sig)
	if err != nil {
		return fmt.Errorf("ha: marshal control signal: %w", err)
	}
	if err := t.cfg.Client.Publish(ctx, t.cfg.ControlChannel, string(raw)).Err(); err != nil {
		return fmt.Errorf("ha: redis publish control: %w", err)
	}
	return nil
}

// Close terminates background loops cleanly without leaking goroutines.
func (t *RedisStreamTransport) Close() error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	cancel := t.cancel
	t.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	t.wg.Wait()
	return nil
}

func (t *RedisStreamTransport) signalWakeup() {
	select {
	case t.wakeupCh <- struct{}{}:
	default:
	}
}

func (t *RedisStreamTransport) pubsubLoop(ctx context.Context) {
	defer t.wg.Done()

	var hadDisconnect bool
	for {
		if ctx.Err() != nil {
			return
		}
		ps := t.cfg.Client.SubscribePubSub(ctx, t.cfg.WakeupChannel, t.cfg.ControlChannel)
		if ps == nil {
			hadDisconnect = true
			if !sleepCtx(ctx, t.cfg.ReconnectBackoff) {
				return
			}
			continue
		}

		if hadDisconnect {
			hadDisconnect = false
			if t.handlers.OnReconnect != nil {
				t.handlers.OnReconnect()
			}
			t.signalWakeup()
		}

		for {
			msg, err := ps.ReceiveMessage(ctx)
			if err != nil {
				_ = ps.Close()
				if ctx.Err() != nil {
					return
				}
				hadDisconnect = true
				if !sleepCtx(ctx, t.cfg.ReconnectBackoff) {
					return
				}
				break
			}
			switch msg.Channel {
			case t.cfg.WakeupChannel:
				t.signalWakeup()
			case t.cfg.ControlChannel:
				var sig ControlSignal
				if err := json.Unmarshal([]byte(msg.Payload), &sig); err == nil && t.handlers.OnControl != nil {
					t.handlers.OnControl(sig)
				}
			}
		}
	}
}

func (t *RedisStreamTransport) streamLoop(ctx context.Context) {
	defer t.wg.Done()

	var hadDisconnect bool
	for {
		if ctx.Err() != nil {
			return
		}

		streams, err := t.cfg.Client.XRead(ctx, &redis.XReadArgs{
			Streams: []string{t.cfg.StreamKey, t.lastID},
			Count:   t.cfg.ReadBatchCount,
			Block:   t.cfg.ReadBlockDuration,
		}).Result()
		if err != nil {
			if errors.Is(err, redis.Nil) {
				if hadDisconnect {
					hadDisconnect = false
					if t.handlers.OnReconnect != nil {
						t.handlers.OnReconnect()
					}
				}
				select {
				case <-ctx.Done():
					return
				case <-t.wakeupCh:
				case <-time.After(5 * time.Millisecond):
				}
				continue
			}
			if ctx.Err() != nil {
				return
			}
			hadDisconnect = true
			if !sleepCtx(ctx, t.cfg.ReconnectBackoff) {
				return
			}
			continue
		}

		if hadDisconnect {
			hadDisconnect = false
			if t.handlers.OnReconnect != nil {
				t.handlers.OnReconnect()
			}
		}

		for _, st := range streams {
			for _, msg := range st.Messages {
				t.lastID = msg.ID
				env, ok := decodeRedisStreamValues(msg.Values)
				if ok && t.handlers.OnFrame != nil {
					t.handlers.OnFrame(env)
				}
			}
		}
	}
}

// decodeRedisStreamValues extracts BridgeEnvelope directly from flat Redis Stream
// fields without performing json.Unmarshal on RawJSON.
func decodeRedisStreamValues(vals map[string]any) (BridgeEnvelope, bool) {
	if len(vals) == 0 {
		return BridgeEnvelope{}, false
	}
	rawStr := valueAsString(vals["raw"])
	if rawStr == "" {
		return BridgeEnvelope{}, false
	}
	seq, err := strconv.ParseUint(valueAsString(vals["seq"]), 10, 64)
	if err != nil {
		return BridgeEnvelope{}, false
	}
	ts, _ := strconv.ParseInt(valueAsString(vals["ts"]), 10, 64)
	return BridgeEnvelope{
		OriginNodeID:        valueAsString(vals["origin"]),
		OwnerID:             valueAsString(vals["owner"]),
		SessionID:           valueAsString(vals["session"]),
		RunID:               valueAsString(vals["run"]),
		Seq:                 seq,
		Type:                events.EventType(valueAsString(vals["type"])),
		TraceID:             valueAsString(vals["trace"]),
		RawJSON:             []byte(rawStr),
		PublishedAtUnixNano: ts,
	}, true
}

func valueAsString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []byte:
		return string(x)
	case nil:
		return ""
	default:
		return fmt.Sprint(v)
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

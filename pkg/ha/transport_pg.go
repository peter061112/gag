package ha

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/spi"
)

// PostgresMaxNotifyBytes is the conservative byte ceiling below PostgreSQL's
// 8000-byte NOTIFY payload limit; frames exceeding this size are offloaded to
// EventLogStore and retrieved by (session_id, event_seq) on receiving Pods.
const PostgresMaxNotifyBytes = 7900

// PGNotifyConn is the minimal PostgreSQL connection interface for LISTEN/NOTIFY
// operations, satisfied natively by *pgx.Conn and test harnesses.
type PGNotifyConn interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	WaitForNotification(ctx context.Context) (*pgconn.Notification, error)
	Close(ctx context.Context) error
}

var _ PGNotifyConn = (*pgx.Conn)(nil)

// PGNotifyDialer opens a dedicated connection for PostgreSQL LISTEN/NOTIFY.
type PGNotifyDialer interface {
	Connect(ctx context.Context) (PGNotifyConn, error)
}

// PGNotifyDialerFunc adapts a dial function to PGNotifyDialer.
type PGNotifyDialerFunc func(ctx context.Context) (PGNotifyConn, error)

// Connect implements PGNotifyDialer.
func (f PGNotifyDialerFunc) Connect(ctx context.Context) (PGNotifyConn, error) {
	if f == nil {
		return nil, fmt.Errorf("%w: pg notify dial function is required", spi.ErrInvalidArgument)
	}
	return f(ctx)
}

// PostgresNotifyTransportConfig configures PostgresNotifyTransport.
type PostgresNotifyTransportConfig struct {
	Dialer           PGNotifyDialer
	EventStore       EventLogStore // required for > 8 KiB offload catch-up
	FrameChannel     string        // default "gag_ha_frames"
	ControlChannel   string        // default "gag_ha_control"
	MaxInlineBytes   int           // default PostgresMaxNotifyBytes (7900)
	ReconnectBackoff time.Duration // default 20ms
}

// PostgresNotifyTransport implements StreamTransport over PostgreSQL LISTEN/NOTIFY:
//   - Small frames (<= MaxInlineBytes) are sent inline using a delimited header + RawJSON
//     wire format parsed with ZERO json.Unmarshal.
//   - Oversized frames (> MaxInlineBytes, e.g. > 8 KiB) persist RawJSON to EventLogStore
//     and send a compact reference notification; receiving Pods fetch RawJSON by
//     (session_id, event_seq) and deliver zero-unmarshal frames.
//   - Control signals (steer/cancel) travel on a dedicated NOTIFY channel.
type PostgresNotifyTransport struct {
	cfg PostgresNotifyTransportConfig

	mu       sync.Mutex
	started  bool
	closed   bool
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	handlers StreamTransportHandlers
}

var _ StreamTransport = (*PostgresNotifyTransport)(nil)

// NewPostgresNotifyTransport constructs a PostgresNotifyTransport.
func NewPostgresNotifyTransport(cfg PostgresNotifyTransportConfig) (*PostgresNotifyTransport, error) {
	if cfg.Dialer == nil {
		return nil, fmt.Errorf("%w: postgres notify dialer is required", spi.ErrInvalidArgument)
	}
	if strings.TrimSpace(cfg.FrameChannel) == "" {
		cfg.FrameChannel = "gag_ha_frames"
	}
	if strings.TrimSpace(cfg.ControlChannel) == "" {
		cfg.ControlChannel = "gag_ha_control"
	}
	if cfg.MaxInlineBytes <= 0 || cfg.MaxInlineBytes > PostgresMaxNotifyBytes {
		cfg.MaxInlineBytes = PostgresMaxNotifyBytes
	}
	if cfg.ReconnectBackoff <= 0 {
		cfg.ReconnectBackoff = 20 * time.Millisecond
	}
	return &PostgresNotifyTransport{cfg: cfg}, nil
}

// Name returns "postgres".
func (t *PostgresNotifyTransport) Name() string { return TransportPostgres }

// Start spawns the PostgreSQL LISTEN loop with automatic reconnect detection.
func (t *PostgresNotifyTransport) Start(ctx context.Context, handlers StreamTransportHandlers) error {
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

	t.wg.Add(1)
	go t.listenLoop(runCtx)
	return nil
}

// PublishFrame emits a NOTIFY on FrameChannel; frames exceeding MaxInlineBytes
// are persisted to EventStore and signaled by (session_id, seq) reference.
func (t *PostgresNotifyTransport) PublishFrame(ctx context.Context, env BridgeEnvelope) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	t.mu.Lock()
	closed := t.closed
	t.mu.Unlock()
	if closed {
		return ErrBridgeClosed
	}

	payload, offloaded := encodePGFrameNotify(env, t.cfg.MaxInlineBytes)
	if offloaded {
		if t.cfg.EventStore == nil {
			return fmt.Errorf("ha: postgres notify frame %d bytes exceeds limit %d and EventStore is nil", len(env.RawJSON), t.cfg.MaxInlineBytes)
		}
		if err := t.cfg.EventStore.AppendEvent(ctx, StoredEvent{
			OwnerID:   env.OwnerID,
			SessionID: env.SessionID,
			RunID:     env.RunID,
			Seq:       env.Seq,
			Type:      env.Type,
			TraceID:   env.TraceID,
			RawJSON:   env.RawJSON,
			CreatedAt: time.Unix(0, env.PublishedAtUnixNano).UTC(),
		}); err != nil {
			return fmt.Errorf("ha: persist oversized pg notify event: %w", err)
		}
	}

	conn, err := t.cfg.Dialer.Connect(ctx)
	if err != nil {
		return fmt.Errorf("ha: pg notify connect: %w", err)
	}
	defer func() { _ = conn.Close(context.Background()) }()

	if _, err := conn.Exec(ctx, "SELECT pg_notify($1, $2)", t.cfg.FrameChannel, payload); err != nil {
		return fmt.Errorf("ha: pg_notify frame: %w", err)
	}
	return nil
}

// PublishControl emits a low-latency steer/cancel NOTIFY on ControlChannel.
func (t *PostgresNotifyTransport) PublishControl(ctx context.Context, sig ControlSignal) error {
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
		return fmt.Errorf("ha: marshal pg control signal: %w", err)
	}
	conn, err := t.cfg.Dialer.Connect(ctx)
	if err != nil {
		return fmt.Errorf("ha: pg notify connect control: %w", err)
	}
	defer func() { _ = conn.Close(context.Background()) }()

	if _, err := conn.Exec(ctx, "SELECT pg_notify($1, $2)", t.cfg.ControlChannel, string(raw)); err != nil {
		return fmt.Errorf("ha: pg_notify control: %w", err)
	}
	return nil
}

// Close stops the LISTEN loop cleanly.
func (t *PostgresNotifyTransport) Close() error {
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

func (t *PostgresNotifyTransport) listenLoop(ctx context.Context) {
	defer t.wg.Done()

	var hadDisconnect bool
	for {
		if ctx.Err() != nil {
			return
		}
		conn, err := t.cfg.Dialer.Connect(ctx)
		if err != nil {
			hadDisconnect = true
			if !sleepCtx(ctx, t.cfg.ReconnectBackoff) {
				return
			}
			continue
		}

		listenOK := true
		if _, err := conn.Exec(ctx, "LISTEN "+t.cfg.FrameChannel); err != nil {
			listenOK = false
		}
		if listenOK {
			if _, err := conn.Exec(ctx, "LISTEN "+t.cfg.ControlChannel); err != nil {
				listenOK = false
			}
		}
		if !listenOK {
			_ = conn.Close(context.Background())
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

		for {
			notif, err := conn.WaitForNotification(ctx)
			if err != nil {
				_ = conn.Close(context.Background())
				if ctx.Err() != nil {
					return
				}
				hadDisconnect = true
				if !sleepCtx(ctx, t.cfg.ReconnectBackoff) {
					return
				}
				break
			}
			if notif == nil {
				continue
			}
			switch notif.Channel {
			case t.cfg.FrameChannel:
				env, isRef, ok := decodePGFrameNotify(notif.Payload)
				if !ok {
					continue
				}
				if isRef {
					if t.cfg.EventStore == nil {
						continue
					}
					ev, gErr := t.cfg.EventStore.GetEvent(ctx, env.SessionID, env.Seq)
					if gErr != nil {
						continue
					}
					env.RawJSON = ev.RawJSON
				}
				if t.handlers.OnFrame != nil {
					t.handlers.OnFrame(env)
				}
			case t.cfg.ControlChannel:
				var sig ControlSignal
				if err := json.Unmarshal([]byte(notif.Payload), &sig); err == nil && t.handlers.OnControl != nil {
					t.handlers.OnControl(sig)
				}
			}
		}
	}
}

// encodePGFrameNotify encodes BridgeEnvelope using a compact header line plus optional raw JSON body.
// If the inline representation exceeds maxBytes, mode is set to "ref" and raw JSON is omitted.
func encodePGFrameNotify(env BridgeEnvelope, maxBytes int) (payload string, offloaded bool) {
	headerPrefix := strings.Join([]string{
		"v1",
		url.QueryEscape(env.OriginNodeID),
		url.QueryEscape(env.OwnerID),
		url.QueryEscape(env.SessionID),
		url.QueryEscape(env.RunID),
		strconv.FormatUint(env.Seq, 10),
		url.QueryEscape(string(env.Type)),
		url.QueryEscape(env.TraceID),
		strconv.FormatInt(env.PublishedAtUnixNano, 10),
	}, "|")

	inlineHeader := headerPrefix + "|inline\n"
	if len(inlineHeader)+len(env.RawJSON) <= maxBytes {
		var b strings.Builder
		b.Grow(len(inlineHeader) + len(env.RawJSON))
		b.WriteString(inlineHeader)
		b.Write(env.RawJSON)
		return b.String(), false
	}
	return headerPrefix + "|ref\n", true
}

// decodePGFrameNotify parses a delimited NOTIFY frame without calling json.Unmarshal.
func decodePGFrameNotify(payload string) (env BridgeEnvelope, isRef bool, ok bool) {
	idx := strings.IndexByte(payload, '\n')
	if idx <= 0 {
		return BridgeEnvelope{}, false, false
	}
	header := payload[:idx]
	body := payload[idx+1:]
	parts := strings.Split(header, "|")
	if len(parts) != 10 || parts[0] != "v1" {
		return BridgeEnvelope{}, false, false
	}
	origin, err := url.QueryUnescape(parts[1])
	if err != nil {
		return BridgeEnvelope{}, false, false
	}
	owner, err := url.QueryUnescape(parts[2])
	if err != nil {
		return BridgeEnvelope{}, false, false
	}
	session, err := url.QueryUnescape(parts[3])
	if err != nil {
		return BridgeEnvelope{}, false, false
	}
	runID, err := url.QueryUnescape(parts[4])
	if err != nil {
		return BridgeEnvelope{}, false, false
	}
	seq, err := strconv.ParseUint(parts[5], 10, 64)
	if err != nil {
		return BridgeEnvelope{}, false, false
	}
	typ, err := url.QueryUnescape(parts[6])
	if err != nil {
		return BridgeEnvelope{}, false, false
	}
	traceID, err := url.QueryUnescape(parts[7])
	if err != nil {
		return BridgeEnvelope{}, false, false
	}
	ts, err := strconv.ParseInt(parts[8], 10, 64)
	if err != nil {
		return BridgeEnvelope{}, false, false
	}
	mode := parts[9]
	switch mode {
	case "inline":
		if len(body) == 0 {
			return BridgeEnvelope{}, false, false
		}
		return BridgeEnvelope{
			OriginNodeID:        origin,
			OwnerID:             owner,
			SessionID:           session,
			RunID:               runID,
			Seq:                 seq,
			Type:                events.EventType(typ),
			TraceID:             traceID,
			RawJSON:             bytes.Clone([]byte(body)),
			PublishedAtUnixNano: ts,
		}, false, true
	case "ref":
		return BridgeEnvelope{
			OriginNodeID:        origin,
			OwnerID:             owner,
			SessionID:           session,
			RunID:               runID,
			Seq:                 seq,
			Type:                events.EventType(typ),
			TraceID:             traceID,
			PublishedAtUnixNano: ts,
		}, true, true
	default:
		return BridgeEnvelope{}, false, false
	}
}

package tunnel

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/peter061112/gag/internal/cluster"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/llm"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
)

// Canonical brokered inference error code and sentinel errors (FUN-138).
const (
	ErrCodeBrokerUnauthorizedSession = "ERR_BROKER_UNAUTHORIZED_SESSION"
	FrameHeaderSize                  = 18
	MaxMuxFramePayloadBytes          = 16 * 1024 * 1024 // 16 MiB
)

var (
	ErrBrokerUnauthorizedSession = errors.New(ErrCodeBrokerUnauthorizedSession + ": unauthorized inference session or assignment")
	ErrTunnelClosed              = errors.New("tunnel: session closed")
	ErrStreamClosed              = errors.New("tunnel: logical stream closed")
	ErrWorkerNotConnected        = errors.New("tunnel: worker is not connected")
	ErrReconnectGraceExceeded    = errors.New("tunnel: reconnect grace window exceeded")
	ErrBlobHashMismatch          = errors.New("tunnel: cas blob sha256 mismatch")
	ErrQuotaExceeded             = errors.New("tunnel: cas sync quota exceeded")
	ErrPathEscape                = errors.New("tunnel: unsafe workspace path or symlink escape")
	ErrBlobNotFound              = errors.New("tunnel: cas blob not found")
	ErrUnsupportedSyncMode       = errors.New("tunnel: unsupported workspace sync mode")
	ErrWorkerLocalDenied         = errors.New("tunnel: worker_local llm_mode is not authorized for this assignment")
	ErrInvalidFrame              = errors.New("tunnel: malformed binary mux frame")
	ErrInvalidArgument           = errors.New("tunnel: invalid argument")
)

// TransportMode selects the outbound reverse tunnel transport protocol.
type TransportMode string

const (
	TransportWebSocket TransportMode = "ws"
	TransportGRPC      TransportMode = "grpc"
)

// FrameType identifies the multiplexed logical channel carried over a single reverse tunnel.
type FrameType uint8

const (
	FrameControl       FrameType = 1
	FrameHeartbeat     FrameType = 2
	FrameCAS           FrameType = 3
	FrameLLMBroker     FrameType = 4
	FrameSubagentEvent FrameType = 5
	FrameStreamClose   FrameType = 6
	FrameStreamReset   FrameType = 7
)

// FrameFlags controls stream lifecycle bits in MuxFrame.Flags.
const (
	FlagEndStream uint8 = 1 << 0
	FlagAck       uint8 = 1 << 1
)

// MuxFrame is the binary multiplexed wire frame carried identically over Reverse WebSocket
// and HTTP/2 gRPC bidirectional streams.
// Wire layout (18-byte big-endian header + payload):
//   [0:4]   StreamID   uint32
//   [4]     Type       uint8
//   [5]     Flags      uint8
//   [6:14]  Seq        uint64
//   [14:18] PayloadLen uint32
//   [18:]   Payload    []byte
type MuxFrame struct {
	StreamID uint32
	Type     FrameType
	Flags    uint8
	Seq      uint64
	Payload  []byte
}

// EncodeMuxFrame serializes f into a compact binary frame.
func EncodeMuxFrame(f MuxFrame) ([]byte, error) {
	if len(f.Payload) > MaxMuxFramePayloadBytes {
		return nil, fmt.Errorf("%w: payload %d exceeds limit %d", ErrInvalidFrame, len(f.Payload), MaxMuxFramePayloadBytes)
	}
	buf := make([]byte, FrameHeaderSize+len(f.Payload))
	binary.BigEndian.PutUint32(buf[0:4], f.StreamID)
	buf[4] = uint8(f.Type)
	buf[5] = f.Flags
	binary.BigEndian.PutUint64(buf[6:14], f.Seq)
	binary.BigEndian.PutUint32(buf[14:18], uint32(len(f.Payload)))
	copy(buf[18:], f.Payload)
	return buf, nil
}

// DecodeMuxFrame parses a compact binary frame.
func DecodeMuxFrame(raw []byte) (MuxFrame, error) {
	if len(raw) < FrameHeaderSize {
		return MuxFrame{}, fmt.Errorf("%w: short frame (%d bytes)", ErrInvalidFrame, len(raw))
	}
	plen := binary.BigEndian.Uint32(raw[14:18])
	if int(plen) > MaxMuxFramePayloadBytes || len(raw) != FrameHeaderSize+int(plen) {
		return MuxFrame{}, fmt.Errorf("%w: length mismatch header=%d actual=%d", ErrInvalidFrame, plen, len(raw)-FrameHeaderSize)
	}
	payload := make([]byte, plen)
	copy(payload, raw[FrameHeaderSize:])
	return MuxFrame{
		StreamID: binary.BigEndian.Uint32(raw[0:4]),
		Type:     FrameType(raw[4]),
		Flags:    raw[5],
		Seq:      binary.BigEndian.Uint64(raw[6:14]),
		Payload:  payload,
	}, nil
}

// WriteMuxFrame writes one length-prefixed binary MuxFrame to w (used by HTTP/2 stream transport).
func WriteMuxFrame(w io.Writer, f MuxFrame) error {
	encoded, err := EncodeMuxFrame(f)
	if err != nil {
		return err
	}
	_, err = w.Write(encoded)
	return err
}

// ReadMuxFrame reads one binary MuxFrame from r.
func ReadMuxFrame(r io.Reader) (MuxFrame, error) {
	var hdr [FrameHeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return MuxFrame{}, err
	}
	plen := binary.BigEndian.Uint32(hdr[14:18])
	if int(plen) > MaxMuxFramePayloadBytes {
		return MuxFrame{}, fmt.Errorf("%w: frame payload %d exceeds limit", ErrInvalidFrame, plen)
	}
	payload := make([]byte, plen)
	if plen > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return MuxFrame{}, err
		}
	}
	return MuxFrame{
		StreamID: binary.BigEndian.Uint32(hdr[0:4]),
		Type:     FrameType(hdr[4]),
		Flags:    hdr[5],
		Seq:      binary.BigEndian.Uint64(hdr[6:14]),
		Payload:  payload,
	}, nil
}

// ControlOp enumerates control-plane operations carried over FrameControl streams.
type ControlOp string

const (
	ControlOpHello        ControlOp = "hello"
	ControlOpHelloAck     ControlOp = "hello_ack"
	ControlOpSpawn        ControlOp = "spawn"
	ControlOpSteer        ControlOp = "steer"
	ControlOpCancel       ControlOp = "cancel"
	ControlOpReconcile    ControlOp = "reconcile"
	ControlOpReconcileAck ControlOp = "reconcile_ack"
	ControlOpComplete     ControlOp = "complete"
	ControlOpAck          ControlOp = "ack"
)

// ControlMessage is the JSON payload carried inside FrameControl frames.
type ControlMessage struct {
	Op              ControlOp                             `json:"op"`
	WorkerID        string                                `json:"worker_id,omitempty"`
	TenantID        string                                `json:"tenant_id,omitempty"`
	Labels          map[string]string                     `json:"labels,omitempty"`
	Tools           []string                              `json:"tools,omitempty"`
	SlotsCapacity   int                                   `json:"slots_capacity,omitempty"`
	Assignment      *cluster.Assignment                   `json:"assignment,omitempty"`
	SpawnReq        *cluster.RemoteSubagentRequest        `json:"spawn_req,omitempty"`
	AssignmentID    string                                `json:"assignment_id,omitempty"`
	Message         string                                `json:"message,omitempty"`
	Reason          string                                `json:"reason,omitempty"`
	ReconcileReq    *cluster.ReconcileAssignmentsRequest  `json:"reconcile_req,omitempty"`
	ReconcileResp   *cluster.ReconcileAssignmentsResponse `json:"reconcile_resp,omitempty"`
	Completion      *cluster.CompletionReport             `json:"completion,omitempty"`
	ReconnectGraceS int64                                 `json:"reconnect_grace_s,omitempty"`
	OK              bool                                  `json:"ok,omitempty"`
	Error           string                                `json:"error,omitempty"`
}

// HeartbeatPayload carries bidirectional RTT heartbeat timing over FrameHeartbeat.
type HeartbeatPayload struct {
	SentAtUnixNano int64  `json:"sent_at_unix_nano"`
	WorkerID       string `json:"worker_id,omitempty"`
	ActiveSlots    int    `json:"active_slots,omitempty"`
	IsPong         bool   `json:"is_pong,omitempty"`
}

// SubagentEventEnvelope wraps a canonical FUN-118 wire event (17 canonical types or custom.<ns>.<name>)
// streamed over FrameSubagentEvent with per-assignment monotonic seq for zero-loss reconnect replay.
type SubagentEventEnvelope struct {
	AssignmentID    string           `json:"assignment_id"`
	AttemptID       string           `json:"attempt_id,omitempty"`
	AssignmentEpoch uint64           `json:"assignment_epoch"`
	Seq             uint64           `json:"seq"`
	Type            events.EventType `json:"type"`
	RunID           string           `json:"run_id,omitempty"`
	TraceID         string           `json:"trace_id,omitempty"`
	Payload         json.RawMessage  `json:"payload"`
}

// CASMessage carries content-addressed blob operations over FrameCAS inside the reverse tunnel.
type CASMessage struct {
	Op         string `json:"op"` // "head" | "put" | "get" | "resp"
	TenantID   string `json:"tenant_id,omitempty"`
	SHA256     string `json:"sha256,omitempty"`
	Gzipped    bool   `json:"gzipped,omitempty"`
	Data       []byte `json:"data,omitempty"`
	Exists     bool   `json:"exists,omitempty"`
	StatusCode int    `json:"status_code,omitempty"`
	Error      string `json:"error,omitempty"`
}

// LLMMode governs whether remote inference is brokered on Coordinator (default) or worker-local.
type LLMMode string

const (
	LLMModeBrokered    LLMMode = "brokered"
	LLMModeWorkerLocal LLMMode = "worker_local"
)

// BrokeredLLMRequest is sent by a zero-credential Worker back over the reverse tunnel.
type BrokeredLLMRequest struct {
	AssignmentID    string      `json:"assignment_id"`
	SessionID       string      `json:"session_id"`
	RunID           string      `json:"run_id,omitempty"`
	AssignmentEpoch uint64      `json:"assignment_epoch"`
	LLMMode         LLMMode     `json:"llm_mode,omitempty"`
	Request         llm.Request `json:"request"`
}

// BrokeredLLMStreamFrame is one streaming response frame sent from Coordinator LLM Broker to Worker.
type BrokeredLLMStreamFrame struct {
	Event       *llm.StreamEvent           `json:"event,omitempty"`
	UsageUpdate *events.UsageUpdatePayload `json:"usage_update,omitempty"`
	ErrorCode   string                     `json:"error_code,omitempty"`
	Error       string                     `json:"error,omitempty"`
	Done        bool                       `json:"done,omitempty"`
}

// TunnelMetrics registers the 6 canonical FUN-138 Prometheus metrics onto pkg/telemetry.Registry.
type TunnelMetrics struct {
	Registry                       *telemetry.Registry
	ConnectionsActive              *telemetry.GaugeVec
	ReconnectsTotal                *telemetry.CounterVec
	ReconcileAssignmentsTotal      *telemetry.CounterVec
	CASSyncBytesTotal              *telemetry.CounterVec
	BrokerLLMRequestsTotal         *telemetry.CounterVec
	BrokerUnauthorizedSessionTotal *telemetry.CounterVec
}

// NewTunnelMetrics registers all FUN-138 observability metric families onto reg.
func NewTunnelMetrics(reg *telemetry.Registry) (*TunnelMetrics, error) {
	if reg == nil {
		reg = telemetry.NewRegistry()
	}
	connActive, err := reg.RegisterGaugeVec(telemetry.MetricOpts{
		Name:   "gag_tunnel_connections_active",
		Help:   "Current number of active outbound worker reverse tunnel connections.",
		Labels: []string{"transport"},
	})
	if err != nil {
		return nil, err
	}
	reconnects, err := reg.RegisterCounterVec(telemetry.MetricOpts{
		Name:   "gag_tunnel_reconnects_total",
		Help:   "Total worker reverse tunnel reconnect attempts by result.",
		Labels: []string{"result"},
	})
	if err != nil {
		return nil, err
	}
	reconcileTotal, err := reg.RegisterCounterVec(telemetry.MetricOpts{
		Name:   "gag_tunnel_reconcile_assignments_total",
		Help:   "Total ReconcileAssignments outcomes across worker reconnects.",
		Labels: []string{"outcome"},
	})
	if err != nil {
		return nil, err
	}
	casBytes, err := reg.RegisterCounterVec(telemetry.MetricOpts{
		Name:   "gag_cas_sync_bytes_total",
		Help:   "Total workspace CAS sync bytes categorized by mode and dedup status.",
		Labels: []string{"mode", "dedup"},
	})
	if err != nil {
		return nil, err
	}
	brokerReqs, err := reg.RegisterCounterVec(telemetry.MetricOpts{
		Name:   "gag_broker_llm_requests_total",
		Help:   "Total brokered and worker-local LLM inference requests by mode and decision.",
		Labels: []string{"mode", "decision"},
	})
	if err != nil {
		return nil, err
	}
	brokerUnauth, err := reg.RegisterCounterVec(telemetry.MetricOpts{
		Name: "gag_broker_unauthorized_session_total",
		Help: "Total blocked cross-session or impersonated brokered LLM inference attempts.",
	})
	if err != nil {
		return nil, err
	}
	return &TunnelMetrics{
		Registry:                       reg,
		ConnectionsActive:              connActive,
		ReconnectsTotal:                reconnects,
		ReconcileAssignmentsTotal:      reconcileTotal,
		CASSyncBytesTotal:              casBytes,
		BrokerLLMRequestsTotal:         brokerReqs,
		BrokerUnauthorizedSessionTotal: brokerUnauth,
	}, nil
}

// DiffBackBundle carries the structured WorkspaceDiff plus CAS blob references produced on a remote Worker.
type DiffBackBundle struct {
	Diff          *spi.WorkspaceDiff `json:"diff"`
	BlobRefs      map[string]string  `json:"blob_refs,omitempty"` // relPath -> content sha256
	UploadedBytes int64              `json:"uploaded_bytes"`
	DedupBytes    int64              `json:"dedup_bytes"`
	CreatedAt     time.Time          `json:"created_at"`
}

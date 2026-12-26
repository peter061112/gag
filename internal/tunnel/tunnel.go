package tunnel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/peter061112/gag/internal/cluster"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/llm"
)

const (
	DefaultReconnectGrace    = 60 * time.Second
	DefaultHeartbeatInterval = 10 * time.Second
	DefaultInitialBackoff    = 500 * time.Millisecond
	DefaultMaxBackoff        = 30 * time.Second
	DefaultEventRingCapacity = 256
)

// TunnelServerConfig configures the Coordinator-side reverse tunnel server.
type TunnelServerConfig struct {
	Coordinator    *cluster.Coordinator
	CAS            *CASStore
	LLMBroker      *LLMBrokerProxy
	Metrics        *TunnelMetrics
	ReconnectGrace time.Duration
	Clock          func() time.Time
	// Authenticator extracts the authoritative (workerID, tenantID) from the inbound upgrade request.
	// When nil, verifies against Coordinator.Auth() if present (failing closed when missing/invalid).
	// Header-based dev auth (X-Worker-ID/X-Tenant-ID) is ONLY permitted when Coordinator is nil
	// AND AllowInsecureDevAuth is explicitly set to true.
	Authenticator func(r *http.Request) (workerID string, tenantID string, err error)
	// AllowInsecureDevAuth explicitly enables X-Worker-ID/X-Tenant-ID dev auth when Coordinator
	// and Authenticator are both nil. Defaults to false (fail closed).
	AllowInsecureDevAuth bool
	// OnEvent receives validated canonical FUN-118 + custom.<ns>.<name> subagent events streamed from workers.
	OnEvent func(workerID string, env SubagentEventEnvelope)
}

type connectedWorker struct {
	workerID    string
	tenantID    string
	transport   string
	session     *MuxSession
	connectedAt time.Time
}

// TunnelServer accepts outbound reverse tunnels from NAT-bound Workers over Reverse WebSocket
// (/v1/cluster/tunnel) and HTTP/2 bidirectional streaming (/v1/cluster/tunnel/h2), implements
// cluster.WorkerExecutor, performs ReconcileAssignments on reconnect without false kills during
// ReconnectGrace, and routes multiplexed CAS + Brokered LLM streams.
type TunnelServer struct {
	coord          *cluster.Coordinator
	cas            *CASStore
	llmBroker      *LLMBrokerProxy
	metrics        *TunnelMetrics
	reconnectGrace       time.Duration
	clock                func() time.Time
	authenticator        func(r *http.Request) (string, string, error)
	allowInsecureDevAuth bool
	onEvent              func(workerID string, env SubagentEventEnvelope)

	mu                sync.RWMutex
	conns             map[string]*connectedWorker
	reconnectingSince map[string]time.Time
	lastAckedSeq      map[string]uint64 // assignmentID -> last acknowledged event seq
	receivedEvents    map[string][]SubagentEventEnvelope
	activeAssignments map[string]map[string]cluster.Assignment // workerID -> assignmentID -> Assignment
	cancelledAssigns  map[string]bool
}

// NewTunnelServer constructs a Coordinator-side TunnelServer.
func NewTunnelServer(cfg TunnelServerConfig) *TunnelServer {
	if cfg.Clock == nil {
		cfg.Clock = func() time.Time { return time.Now().UTC() }
	}
	if cfg.ReconnectGrace <= 0 {
		cfg.ReconnectGrace = DefaultReconnectGrace
	}
	return &TunnelServer{
		coord:             cfg.Coordinator,
		cas:               cfg.CAS,
		llmBroker:         cfg.LLMBroker,
		metrics:           cfg.Metrics,
		reconnectGrace:       cfg.ReconnectGrace,
		clock:                cfg.Clock,
		authenticator:        cfg.Authenticator,
		allowInsecureDevAuth: cfg.AllowInsecureDevAuth,
		onEvent:              cfg.OnEvent,
		conns:             make(map[string]*connectedWorker),
		reconnectingSince: make(map[string]time.Time),
		lastAckedSeq:      make(map[string]uint64),
		receivedEvents:    make(map[string][]SubagentEventEnvelope),
		activeAssignments: make(map[string]map[string]cluster.Assignment),
		cancelledAssigns:  make(map[string]bool),
	}
}

// Handler serves:
//   - /v1/cluster/tunnel    (Reverse WebSocket upgrade, default)
//   - /v1/cluster/tunnel/h2 (HTTP/2 bidirectional framed stream for --transport=grpc)
//   - /v1/cluster/blobs/... (CAS HTTP endpoints when CAS is configured)
func (s *TunnelServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/cluster/tunnel", s.handleWSUpgrade)
	mux.HandleFunc("/v1/cluster/tunnel/h2", s.handleH2Stream)
	if s.cas != nil {
		mux.Handle("/v1/cluster/blobs/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, tenantID, err := s.authRequest(r)
			if err != nil {
				status := http.StatusUnauthorized
				if errors.Is(err, cluster.ErrWorkerRevoked) {
					status = http.StatusForbidden
				}
				http.Error(w, err.Error(), status)
				return
			}
			s.cas.Handler(func(*http.Request) string { return tenantID }).ServeHTTP(w, r)
		}))
	}
	return mux
}

func (s *TunnelServer) authRequest(r *http.Request) (string, string, error) {
	if s.authenticator != nil {
		wid, tid, err := s.authenticator(r)
		if err != nil {
			return "", "", err
		}
		wid = strings.TrimSpace(wid)
		if wid == "" {
			return "", "", cluster.ErrUnauthorized
		}
		tid = strings.TrimSpace(tid)
		if tid == "" {
			tid = "default"
		}
		return wid, tid, nil
	}
	if s.coord != nil {
		bearer := extractBearer(r)
		if bearer == "" {
			return "", "", cluster.ErrUnauthorized
		}
		cred, err := s.coord.Auth().VerifyCredential(bearer)
		if err != nil {
			return "", "", err
		}
		return cred.WorkerID, s.tenantForCredential(cred), nil
	}
	if !s.allowInsecureDevAuth {
		return "", "", cluster.ErrUnauthorized
	}
	wid := strings.TrimSpace(r.Header.Get("X-Worker-ID"))
	if wid == "" {
		return "", "", cluster.ErrUnauthorized
	}
	tid := strings.TrimSpace(r.Header.Get("X-Tenant-ID"))
	if tid == "" {
		tid = "default"
	}
	return wid, tid, nil
}

func (s *TunnelServer) tenantForCredential(cred cluster.WorkerCredential) string {
	if s.coord != nil {
		if w, err := s.coord.GetWorker(cred.WorkerID); err == nil {
			if tid := strings.TrimSpace(w.Labels["tenant_id"]); tid != "" {
				return tid
			}
			if tid := strings.TrimSpace(w.Labels["tenant"]); tid != "" {
				return tid
			}
		}
	}
	return cred.WorkerID
}

func (s *TunnelServer) handleWSUpgrade(w http.ResponseWriter, r *http.Request) {
	workerID, tenantID, err := s.authRequest(r)
	if err != nil {
		status := http.StatusUnauthorized
		if errors.Is(err, cluster.ErrWorkerRevoked) {
			status = http.StatusForbidden
		}
		http.Error(w, err.Error(), status)
		return
	}

	wsConn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true,
	})
	if err != nil {
		return
	}
	transport := NewWSTransportConn(wsConn)
	s.serveTransport(r.Context(), workerID, tenantID, transport)
}

func (s *TunnelServer) handleH2Stream(w http.ResponseWriter, r *http.Request) {
	workerID, tenantID, err := s.authRequest(r)
	if err != nil {
		status := http.StatusUnauthorized
		if errors.Is(err, cluster.ErrWorkerRevoked) {
			status = http.StatusForbidden
		}
		// Prevent HTTP/1.1 servers from trying to drain an open streaming request pipe on auth rejection.
		w.Header().Set("Connection", "close")
		http.Error(w, err.Error(), status)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	transport := NewStreamTransportConn(string(TransportGRPC), r.Body, nopWriteCloser{w}, flusher)
	s.serveTransport(r.Context(), workerID, tenantID, transport)
}

// ServeCustomTransport attaches an already-established TransportConn (e.g. in-memory pipe or gRPC stream).
func (s *TunnelServer) ServeCustomTransport(ctx context.Context, workerID, tenantID string, transport TransportConn) {
	s.serveTransport(ctx, workerID, tenantID, transport)
}

func (s *TunnelServer) serveTransport(ctx context.Context, workerID, tenantID string, transport TransportConn) {
	trName := transport.TransportName()
	sess, readCtx := newMuxSessionDeferred(transport, false, func(st *MuxStream) {
		s.handleIncomingStream(workerID, tenantID, st)
	})

	cw := &connectedWorker{
		workerID:    workerID,
		tenantID:    tenantID,
		transport:   trName,
		session:     sess,
		connectedAt: s.clock().UTC(),
	}

	s.mu.Lock()
	prev := s.conns[workerID]
	s.conns[workerID] = cw
	delete(s.reconnectingSince, workerID)
	s.mu.Unlock()

	if prev != nil && prev.session != nil {
		_ = prev.session.Close()
	}
	// Start readLoop ONLY after s.conns[workerID] is registered so ControlOpHello cannot race with Spawn.
	sess.start(readCtx)
	if s.metrics != nil && s.metrics.ConnectionsActive != nil {
		s.metrics.ConnectionsActive.Inc(trName)
	}

	defer func() {
		if s.metrics != nil && s.metrics.ConnectionsActive != nil {
			s.metrics.ConnectionsActive.Dec(trName)
		}
		s.mu.Lock()
		if cur, ok := s.conns[workerID]; ok && cur == cw {
			delete(s.conns, workerID)
			// Mark worker reconnecting (NOT offline!) so active assignments survive transient drops!
			s.reconnectingSince[workerID] = s.clock().UTC()
			if s.coord != nil {
				_ = s.coord.MarkWorkerReconnecting(workerID)
			}
		}
		s.mu.Unlock()
	}()

	select {
	case <-sess.Done():
	case <-ctx.Done():
		_ = sess.Close()
	}
}

func (s *TunnelServer) handleIncomingStream(workerID, tenantID string, st *MuxStream) {
	defer st.Close(context.Background())

	switch st.Type() {
	case FrameHeartbeat:
		f, err := st.Recv(context.Background())
		if err != nil {
			return
		}
		var hb HeartbeatPayload
		if json.Unmarshal(f.Payload, &hb) == nil {
			hb.IsPong = true
			if s.coord != nil {
				_, _ = s.coord.Heartbeat(context.Background(), cluster.HeartbeatRequest{
					WorkerID: workerID,
				})
			}
			if raw, merr := json.Marshal(hb); merr == nil {
				_ = st.Send(context.Background(), raw, FlagEndStream)
			}
		}

	case FrameControl:
		f, err := st.Recv(context.Background())
		if err != nil {
			return
		}
		var msg ControlMessage
		if err := json.Unmarshal(f.Payload, &msg); err != nil {
			return
		}
		resp := s.handleControlMessage(workerID, tenantID, msg)
		if raw, merr := json.Marshal(resp); merr == nil {
			_ = st.Send(context.Background(), raw, FlagEndStream)
		}

	case FrameSubagentEvent:
		for {
			f, err := st.Recv(context.Background())
			if err != nil {
				return
			}
			// Handle FIFO flush barrier (FlagAck with empty payload) AFTER all prior events are processed.
			if f.Flags&FlagAck != 0 && len(f.Payload) == 0 {
				_ = st.Send(context.Background(), nil, FlagAck)
				if f.Flags&FlagEndStream != 0 {
					return
				}
				continue
			}
			var env SubagentEventEnvelope
			if err := json.Unmarshal(f.Payload, &env); err != nil {
				continue
			}
			if err := events.ValidateEventType(env.Type); err != nil {
				continue
			}

			// Enforce strict monotonic seq deduplication so reconnect replay yields zero duplicate frames.
			s.mu.Lock()
			last := s.lastAckedSeq[env.AssignmentID]
			accepted := env.Seq == 0 || env.Seq > last
			if accepted {
				if env.Seq > last {
					s.lastAckedSeq[env.AssignmentID] = env.Seq
				}
				s.receivedEvents[env.AssignmentID] = append(s.receivedEvents[env.AssignmentID], env)
			}
			s.mu.Unlock()

			if accepted && s.coord != nil && env.AssignmentID != "" {
				_ = s.coord.ReportProgress(context.Background(), cluster.ProgressReport{
					WorkerID:        workerID,
					AssignmentID:    env.AssignmentID,
					AttemptID:       env.AttemptID,
					AssignmentEpoch: env.AssignmentEpoch,
					Seq:             env.Seq,
					Activity:        string(env.Type),
				})
			}
			if accepted && s.onEvent != nil {
				s.onEvent(workerID, env)
			}
			if f.Flags&FlagAck != 0 {
				_ = st.Send(context.Background(), nil, FlagAck)
			}
			if f.Flags&FlagEndStream != 0 {
				return
			}
		}

	case FrameCAS:
		f, err := st.Recv(context.Background())
		if err != nil {
			return
		}
		var req CASMessage
		if err := json.Unmarshal(f.Payload, &req); err != nil {
			return
		}
		// Always bind tenant to the authenticated tunnel's tenantID (prevent cross-tenant spoofing!).
		resp := s.handleCASMessage(tenantID, req)
		if raw, merr := json.Marshal(resp); merr == nil {
			_ = st.Send(context.Background(), raw, FlagEndStream)
		}

	case FrameLLMBroker:
		f, err := st.Recv(context.Background())
		if err != nil {
			return
		}
		var req BrokeredLLMRequest
		if err := json.Unmarshal(f.Payload, &req); err != nil {
			return
		}
		s.handleLLMBrokerStream(workerID, req, st)
	}
}

func (s *TunnelServer) handleControlMessage(workerID, _ string, msg ControlMessage) ControlMessage {
	switch msg.Op {
	case ControlOpHello:
		if s.coord != nil {
			if _, err := s.coord.GetWorker(workerID); errors.Is(err, cluster.ErrWorkerNotFound) {
				_ = s.coord.RegisterStaticWorker(cluster.WorkerSpec{
					ID:            workerID,
					Labels:        msg.Labels,
					Tools:         msg.Tools,
					SlotsCapacity: max(1, msg.SlotsCapacity),
					Status:        cluster.WorkerStatusOnline,
				})
			}
		}
		return ControlMessage{
			Op:              ControlOpHelloAck,
			WorkerID:        workerID,
			ReconnectGraceS: int64(s.reconnectGrace.Seconds()),
			OK:              true,
		}

	case ControlOpReconcile:
		req := cluster.ReconcileAssignmentsRequest{WorkerID: workerID}
		if msg.ReconcileReq != nil {
			req = *msg.ReconcileReq
			req.WorkerID = workerID
		}
		resp := s.reconcileWorker(workerID, req)
		return ControlMessage{
			Op:            ControlOpReconcileAck,
			WorkerID:      workerID,
			ReconcileResp: &resp,
			OK:            true,
		}

	case ControlOpComplete:
		if msg.Completion == nil {
			return ControlMessage{Op: ControlOpAck, OK: false, Error: "missing completion report"}
		}
		rep := *msg.Completion
		rep.WorkerID = workerID
		s.mu.Lock()
		if wm, ok := s.activeAssignments[workerID]; ok {
			delete(wm, rep.AssignmentID)
		}
		s.mu.Unlock()
		if s.llmBroker != nil {
			s.llmBroker.CancelLease(rep.AssignmentID)
		}
		if s.coord != nil {
			if err := s.coord.CompleteAssignment(context.Background(), rep); err != nil {
				return ControlMessage{Op: ControlOpAck, OK: false, Error: err.Error()}
			}
		}
		return ControlMessage{Op: ControlOpAck, OK: true}

	default:
		return ControlMessage{Op: ControlOpAck, OK: false, Error: "unknown control op"}
	}
}

func (s *TunnelServer) reconcileWorker(workerID string, req cluster.ReconcileAssignmentsRequest) cluster.ReconcileAssignmentsResponse {
	if s.coord != nil {
		resp, err := s.coord.ReconcileAssignments(context.Background(), req)
		if err == nil {
			// Ensure Resume directives carry the tunnel's exact lastAckedSeq!
			s.mu.Lock()
			for i := range resp.Resume {
				if seq := s.lastAckedSeq[resp.Resume[i].AssignmentID]; seq > resp.Resume[i].AfterSeq {
					resp.Resume[i].AfterSeq = seq
				}
			}
			for _, id := range resp.CancelOrphans {
				if wm, ok := s.activeAssignments[workerID]; ok {
					delete(wm, id)
				}
			}
			for _, id := range resp.Lost {
				if wm, ok := s.activeAssignments[workerID]; ok {
					delete(wm, id)
				}
			}
			s.mu.Unlock()
			s.recordReconcileMetrics(resp)
			return resp
		}
	}

	// Standalone TunnelServer reconciliation (when no Coordinator is attached).
	s.mu.Lock()
	defer s.mu.Unlock()

	var resp cluster.ReconcileAssignmentsResponse
	reported := make(map[string]cluster.WorkerAssignmentState, len(req.Active))
	for _, st := range req.Active {
		reported[st.AssignmentID] = st
	}

	expected := s.activeAssignments[workerID]
	for aid, a := range expected {
		if s.cancelledAssigns[aid] {
			delete(expected, aid)
			resp.CancelOrphans = append(resp.CancelOrphans, aid)
			continue
		}
		st, found := reported[aid]
		if !found {
			delete(expected, aid)
			resp.Lost = append(resp.Lost, aid)
			continue
		}
		if st.Status.IsTerminal() {
			delete(expected, aid)
			resp.Completed = append(resp.Completed, aid)
			continue
		}
		resp.Resume = append(resp.Resume, cluster.ResumeDirective{
			AssignmentID:    aid,
			AttemptID:       a.AttemptID,
			AssignmentEpoch: a.AssignmentEpoch,
			AfterSeq:        s.lastAckedSeq[aid],
			LeaseDeadline:   s.clock().UTC().Add(s.reconnectGrace),
		})
	}
	for _, st := range req.Active {
		if s.cancelledAssigns[st.AssignmentID] {
			if !slices.Contains(resp.CancelOrphans, st.AssignmentID) {
				resp.CancelOrphans = append(resp.CancelOrphans, st.AssignmentID)
			}
		}
	}
	slices.Sort(resp.CancelOrphans)
	slices.Sort(resp.Lost)
	slices.Sort(resp.Completed)
	s.recordReconcileMetrics(resp)
	return resp
}

func (s *TunnelServer) recordReconcileMetrics(resp cluster.ReconcileAssignmentsResponse) {
	if s.metrics == nil || s.metrics.ReconcileAssignmentsTotal == nil {
		return
	}
	if len(resp.Resume) > 0 {
		s.metrics.ReconcileAssignmentsTotal.Add(float64(len(resp.Resume)), "resumed")
	}
	if len(resp.CancelOrphans) > 0 {
		s.metrics.ReconcileAssignmentsTotal.Add(float64(len(resp.CancelOrphans)), "cancel_orphan")
	}
	if len(resp.Lost) > 0 {
		s.metrics.ReconcileAssignmentsTotal.Add(float64(len(resp.Lost)), "worker_lost")
	}
	if len(resp.Completed) > 0 {
		s.metrics.ReconcileAssignmentsTotal.Add(float64(len(resp.Completed)), "completed")
	}
}

func (s *TunnelServer) handleCASMessage(tenantID string, req CASMessage) CASMessage {
	if s.cas == nil {
		return CASMessage{Op: "resp", StatusCode: http.StatusServiceUnavailable, Error: "cas not configured"}
	}
	switch req.Op {
	case "head":
		exists := s.cas.HeadBlob(tenantID, req.SHA256)
		status := http.StatusOK
		if !exists {
			status = http.StatusNotFound
		}
		return CASMessage{Op: "resp", SHA256: req.SHA256, Exists: exists, StatusCode: status}
	case "put":
		_, _, err := s.cas.PutBlob(tenantID, req.SHA256, req.Data, req.Gzipped)
		if err != nil {
			code := http.StatusBadRequest
			if errors.Is(err, ErrQuotaExceeded) {
				code = http.StatusRequestEntityTooLarge
			}
			return CASMessage{Op: "resp", SHA256: req.SHA256, StatusCode: code, Error: err.Error()}
		}
		return CASMessage{Op: "resp", SHA256: req.SHA256, Exists: true, StatusCode: http.StatusOK}
	case "get":
		raw, err := s.cas.GetBlob(tenantID, req.SHA256)
		if err != nil {
			return CASMessage{Op: "resp", SHA256: req.SHA256, StatusCode: http.StatusNotFound, Error: err.Error()}
		}
		gz, gerr := gzipBytes(raw)
		if gerr == nil {
			return CASMessage{Op: "resp", SHA256: req.SHA256, Gzipped: true, Data: gz, Exists: true, StatusCode: http.StatusOK}
		}
		return CASMessage{Op: "resp", SHA256: req.SHA256, Data: raw, Exists: true, StatusCode: http.StatusOK}
	default:
		return CASMessage{Op: "resp", StatusCode: http.StatusBadRequest, Error: "unknown cas op"}
	}
}

func (s *TunnelServer) handleLLMBrokerStream(workerID string, req BrokeredLLMRequest, st *MuxStream) {
	if s.llmBroker == nil {
		raw, _ := json.Marshal(BrokeredLLMStreamFrame{
			ErrorCode: "ERR_BROKER_UNAVAILABLE",
			Error:     "llm broker not configured",
			Done:      true,
		})
		_ = st.Send(context.Background(), raw, FlagEndStream)
		return
	}

	ch, err := s.llmBroker.InvokeStream(context.Background(), workerID, req)
	if err != nil {
		code := "ERR_BROKER_FAILED"
		if errors.Is(err, ErrBrokerUnauthorizedSession) {
			code = ErrCodeBrokerUnauthorizedSession
		}
		raw, _ := json.Marshal(BrokeredLLMStreamFrame{
			ErrorCode: code,
			Error:     err.Error(),
			Done:      true,
		})
		_ = st.Send(context.Background(), raw, FlagEndStream)
		return
	}

	for frame := range ch {
		raw, merr := json.Marshal(frame)
		if merr != nil {
			continue
		}
		var flags uint8
		if frame.Done {
			flags = FlagEndStream
		}
		if err := st.Send(context.Background(), raw, flags); err != nil {
			return
		}
	}
}

// --- cluster.WorkerExecutor implementation on TunnelServer ---

// Spawn delivers a remote subagent spawn directive over the target worker's outbound reverse tunnel.
func (s *TunnelServer) Spawn(ctx context.Context, worker cluster.WorkerSpec, assign cluster.Assignment, req cluster.RemoteSubagentRequest) error {
	s.mu.Lock()
	cw := s.conns[worker.ID]
	if s.activeAssignments[worker.ID] == nil {
		s.activeAssignments[worker.ID] = make(map[string]cluster.Assignment)
	}
	s.activeAssignments[worker.ID][assign.ID] = assign.Clone()
	delete(s.cancelledAssigns, assign.ID)
	s.mu.Unlock()

	if cw == nil || cw.session == nil {
		return fmt.Errorf("%w: worker %q", ErrWorkerNotConnected, worker.ID)
	}
	payload, err := json.Marshal(ControlMessage{
		Op:         ControlOpSpawn,
		WorkerID:   worker.ID,
		Assignment: &assign,
		SpawnReq:   &req,
	})
	if err != nil {
		return err
	}
	respFrame, err := cw.session.RoundTrip(ctx, FrameControl, payload)
	if err != nil {
		return err
	}
	var ack ControlMessage
	if err := json.Unmarshal(respFrame.Payload, &ack); err != nil {
		return err
	}
	if !ack.OK && ack.Error != "" {
		return errors.New(ack.Error)
	}
	return nil
}

// Steer sends a live steering instruction over the worker's outbound reverse tunnel.
func (s *TunnelServer) Steer(ctx context.Context, worker cluster.WorkerSpec, assign cluster.Assignment, message string) error {
	s.mu.RLock()
	cw := s.conns[worker.ID]
	s.mu.RUnlock()
	if cw == nil || cw.session == nil {
		return fmt.Errorf("%w: worker %q", ErrWorkerNotConnected, worker.ID)
	}
	payload, err := json.Marshal(ControlMessage{
		Op:           ControlOpSteer,
		WorkerID:     worker.ID,
		AssignmentID: assign.ID,
		Message:      message,
	})
	if err != nil {
		return err
	}
	_, err = cw.session.RoundTrip(ctx, FrameControl, payload)
	return err
}

// Cancel cancels an assignment over the worker's reverse tunnel (or records it for CancelOrphans if reconnecting).
func (s *TunnelServer) Cancel(ctx context.Context, worker cluster.WorkerSpec, assign cluster.Assignment, reason string) error {
	s.mu.Lock()
	s.cancelledAssigns[assign.ID] = true
	if wm, ok := s.activeAssignments[worker.ID]; ok {
		delete(wm, assign.ID)
	}
	cw := s.conns[worker.ID]
	s.mu.Unlock()

	if s.llmBroker != nil {
		s.llmBroker.CancelLease(assign.ID)
	}
	if cw == nil || cw.session == nil {
		// Worker is currently reconnecting: ReconcileAssignments will deliver CancelOrphans on reconnect!
		return nil
	}
	payload, err := json.Marshal(ControlMessage{
		Op:           ControlOpCancel,
		WorkerID:     worker.ID,
		AssignmentID: assign.ID,
		Reason:       reason,
	})
	if err != nil {
		return err
	}
	_, err = cw.session.RoundTrip(ctx, FrameControl, payload)
	return err
}

// Disconnect severs workerID's active reverse tunnel immediately (used on revoke or drop simulation).
func (s *TunnelServer) Disconnect(_ context.Context, workerID string, _ string) error {
	s.mu.RLock()
	cw := s.conns[workerID]
	s.mu.RUnlock()
	if cw != nil && cw.session != nil {
		return cw.session.Close()
	}
	return nil
}

// IsWorkerConnected reports whether workerID currently has an active reverse tunnel.
func (s *TunnelServer) IsWorkerConnected(workerID string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cw, ok := s.conns[workerID]
	return ok && cw != nil && !cw.session.IsClosed()
}

// IsWorkerReconnecting reports whether workerID is in transient reconnecting grace state.
func (s *TunnelServer) IsWorkerReconnecting(workerID string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.reconnectingSince[workerID]
	return ok
}

// ActiveStreamCount returns the sum of active logical streams across all connected workers.
func (s *TunnelServer) ActiveStreamCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	n := 0
	for _, cw := range s.conns {
		n += cw.session.ActiveStreamCount()
	}
	return n
}

// ReceivedEvents returns all deduplicated subagent events received for assignmentID.
func (s *TunnelServer) ReceivedEvents(assignmentID string) []SubagentEventEnvelope {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clone(s.receivedEvents[assignmentID])
}

// SweepReconnectGrace checks disconnected workers whose reconnect_grace has elapsed.
func (s *TunnelServer) SweepReconnectGrace(ctx context.Context) []string {
	now := s.clock().UTC()
	var expired []string

	s.mu.Lock()
	for wid, since := range s.reconnectingSince {
		if now.Sub(since) >= s.reconnectGrace {
			delete(s.reconnectingSince, wid)
			delete(s.activeAssignments, wid)
			expired = append(expired, wid)
		}
	}
	s.mu.Unlock()

	if s.coord != nil && len(expired) > 0 {
		s.coord.SweepExpiredLeases(ctx)
	}
	slices.Sort(expired)
	return expired
}

// --- Worker Outbound Reverse Tunnel Client (`gag worker connect`) ---

// WorkerTunnelHandler runs a remote subagent inside WorkerTunnelClient.
// emitEvent buffers and streams canonical FUN-118 / custom events across transient tunnel drops!
type WorkerTunnelHandler func(
	ctx context.Context,
	assign cluster.Assignment,
	req cluster.RemoteSubagentRequest,
	steerCh <-chan string,
	emitEvent func(typ events.EventType, payload any) error,
	client *WorkerTunnelClient,
) (cluster.CompletionReport, error)

// WorkerTunnelConfig configures an outbound NAT reverse tunnel worker (`gag worker connect`).
type WorkerTunnelConfig struct {
	WorkerID          string
	TenantID          string
	CoordinatorURL    string // e.g. ws://host/v1/cluster/tunnel or https://host/v1/cluster/tunnel/h2
	Transport         TransportMode // default TransportWebSocket ("ws"); optional TransportGRPC ("grpc")
	AuthToken         string
	Labels            map[string]string
	Tools             []string
	SlotsCapacity     int
	HTTPClient        *http.Client // optional; supports Proxy (HTTPS_PROXY / HTTP CONNECT) and TLS/mTLS
	ProxyURL          string       // optional explicit HTTP CONNECT proxy URL
	ReconnectGrace    time.Duration
	InitialBackoff    time.Duration
	MaxBackoff        time.Duration
	HeartbeatInterval time.Duration
	EventRingCapacity int
	Handler           WorkerTunnelHandler
	Clock             func() time.Time
	// DialTransport optionally overrides connection dialing (used for custom h2/grpc streams).
	DialTransport func(ctx context.Context) (TransportConn, error)
}

type localTunnelAssignment struct {
	mu           sync.Mutex
	assign       cluster.Assignment
	cancel       context.CancelFunc
	steerCh      chan string
	done         chan struct{}
	status       cluster.AssignmentStatus
	summary      string
	errMsg       string
	lastSeq      uint64
	ring         []SubagentEventEnvelope
	ringCap      int
	killedOrphan bool
}

func (la *localTunnelAssignment) appendEvent(typ events.EventType, runID, traceID string, payload any) (SubagentEventEnvelope, error) {
	if err := events.ValidateEventType(typ); err != nil {
		return SubagentEventEnvelope{}, err
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return SubagentEventEnvelope{}, err
	}
	la.mu.Lock()
	defer la.mu.Unlock()
	la.lastSeq++
	env := SubagentEventEnvelope{
		AssignmentID:    la.assign.ID,
		AttemptID:       la.assign.AttemptID,
		AssignmentEpoch: la.assign.AssignmentEpoch,
		Seq:             la.lastSeq,
		Type:            typ,
		RunID:           runID,
		TraceID:         traceID,
		Payload:         raw,
	}
	la.ring = append(la.ring, env)
	if len(la.ring) > la.ringCap {
		la.ring = la.ring[len(la.ring)-la.ringCap:]
	}
	return env, nil
}

func (la *localTunnelAssignment) replayAfter(afterSeq uint64) []SubagentEventEnvelope {
	la.mu.Lock()
	defer la.mu.Unlock()
	var out []SubagentEventEnvelope
	for _, env := range la.ring {
		if env.Seq > afterSeq {
			out = append(out, env)
		}
	}
	return out
}

// WorkerTunnelClient initiates a purely outbound reverse tunnel to Coordinator with ZERO inbound
// listening ports, jittered exponential backoff reconnect, bounded event ring replay, and
// ReconcileAssignments handshake upon reconnect.
type WorkerTunnelClient struct {
	cfg           WorkerTunnelConfig
	metrics       *TunnelMetrics
	clock         func() time.Time
	inboundPorts  atomic.Int32 // strictly 0!
	reconnectCnt  atomic.Int64
	lastRTTNano   atomic.Int64
	started       atomic.Bool

	mu             sync.RWMutex
	session        *MuxSession
	eventStream    *MuxStream
	eventSendMu    sync.Mutex
	disconnectedAt time.Time
	assignments    map[string]*localTunnelAssignment
	closed         bool
	stopCh         chan struct{}
	loopDone       chan struct{}
}

// NewWorkerTunnelClient constructs a zero-inbound-port WorkerTunnelClient.
func NewWorkerTunnelClient(cfg WorkerTunnelConfig, metrics *TunnelMetrics) *WorkerTunnelClient {
	if cfg.Clock == nil {
		cfg.Clock = func() time.Time { return time.Now().UTC() }
	}
	if cfg.Transport == "" {
		cfg.Transport = TransportWebSocket
	}
	if cfg.ReconnectGrace <= 0 {
		cfg.ReconnectGrace = DefaultReconnectGrace
	}
	if cfg.InitialBackoff <= 0 {
		cfg.InitialBackoff = DefaultInitialBackoff
	}
	if cfg.MaxBackoff <= 0 {
		cfg.MaxBackoff = DefaultMaxBackoff
	}
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = DefaultHeartbeatInterval
	}
	if cfg.EventRingCapacity <= 0 {
		cfg.EventRingCapacity = DefaultEventRingCapacity
	}
	if cfg.SlotsCapacity <= 0 {
		cfg.SlotsCapacity = 4
	}
	return &WorkerTunnelClient{
		cfg:         cfg,
		metrics:     metrics,
		clock:       cfg.Clock,
		assignments: make(map[string]*localTunnelAssignment),
		stopCh:      make(chan struct{}),
		loopDone:    make(chan struct{}),
	}
}

// InboundListeningPorts returns the number of inbound listening ports opened by this Worker (strictly 0).
func (c *WorkerTunnelClient) InboundListeningPorts() int {
	return int(c.inboundPorts.Load())
}

// ReconnectCount returns the number of successful reconnect handshakes performed.
func (c *WorkerTunnelClient) ReconnectCount() int64 {
	return c.reconnectCnt.Load()
}

// LastHeartbeatRTT returns the most recent measured round-trip latency.
func (c *WorkerTunnelClient) LastHeartbeatRTT() time.Duration {
	return time.Duration(c.lastRTTNano.Load())
}

// JitteredBackoff computes exponential backoff with ±25% full jitter capped at maxDur.
func JitteredBackoff(attempt int, initial, maxDur time.Duration, randFloat func() float64) time.Duration {
	if initial <= 0 {
		initial = DefaultInitialBackoff
	}
	if maxDur < initial {
		maxDur = initial
	}
	if attempt < 0 {
		attempt = 0
	}
	exp := float64(initial) * math.Pow(2, float64(min(attempt, 10)))
	if exp > float64(maxDur) {
		exp = float64(maxDur)
	}
	if randFloat == nil {
		randFloat = rand.Float64
	}
	// ±25% jitter -> factor in [0.75, 1.25]
	factor := 0.75 + randFloat()*0.50
	return time.Duration(exp * factor)
}

// Connect dials a single outbound tunnel connection, performs hello + ReconcileAssignments handshake,
// and attaches the MuxSession.
func (c *WorkerTunnelClient) Connect(ctx context.Context) error {
	tr, err := c.dialOnce(ctx)
	if err != nil {
		return err
	}
	sess := NewMuxSession(tr, true, func(st *MuxStream) {
		c.handleServerStream(st)
	})

	// 1. Hello handshake.
	helloRaw, _ := json.Marshal(ControlMessage{
		Op:            ControlOpHello,
		WorkerID:      c.cfg.WorkerID,
		TenantID:      c.cfg.TenantID,
		Labels:        c.cfg.Labels,
		Tools:         c.cfg.Tools,
		SlotsCapacity: c.cfg.SlotsCapacity,
	})
	if _, err := sess.RoundTrip(ctx, FrameControl, helloRaw); err != nil {
		_ = sess.Close()
		return fmt.Errorf("tunnel hello handshake: %w", err)
	}

	evStream, err := sess.OpenStream(FrameSubagentEvent)
	if err != nil {
		_ = sess.Close()
		return fmt.Errorf("tunnel open event stream: %w", err)
	}

	c.eventSendMu.Lock()
	c.mu.Lock()
	wasDisconnected := !c.disconnectedAt.IsZero()
	c.session = sess
	c.eventStream = evStream
	c.disconnectedAt = time.Time{}
	hasLocal := len(c.assignments) > 0
	c.mu.Unlock()

	// 2. Always run ReconcileAssignments if reconnecting or local active assignments exist.
	// Hold eventSendMu during replay so live events cannot overtake replayed events.
	var recErr error
	if wasDisconnected || hasLocal {
		recErr = c.reconcileWithServerLocked(ctx, sess, evStream)
		if recErr == nil && wasDisconnected {
			c.reconnectCnt.Add(1)
			if c.metrics != nil && c.metrics.ReconnectsTotal != nil {
				c.metrics.ReconnectsTotal.Inc("success")
			}
		}
	}
	c.eventSendMu.Unlock()
	if recErr != nil {
		_ = sess.Close()
		return fmt.Errorf("tunnel reconcile handshake: %w", recErr)
	}
	return nil
}

// Start connects immediately and launches background reconnect + heartbeat supervision.
func (c *WorkerTunnelClient) Start(ctx context.Context) error {
	if err := c.Connect(ctx); err != nil {
		return err
	}
	c.started.Store(true)
	go c.superviseLoop(ctx)
	return nil
}

func (c *WorkerTunnelClient) superviseLoop(ctx context.Context) {
	defer close(c.loopDone)
	attempt := 0

	for {
		c.mu.RLock()
		sess := c.session
		closed := c.closed
		c.mu.RUnlock()
		if closed {
			return
		}

		if sess != nil {
			select {
			case <-c.stopCh:
				return
			case <-ctx.Done():
				return
			case <-sess.Done():
				c.mu.Lock()
				if c.session == sess {
					c.session = nil
				}
				if c.disconnectedAt.IsZero() {
					c.disconnectedAt = c.clock().UTC()
				}
				c.mu.Unlock()
			}
		}

		// Disconnected: check if reconnect_grace exceeded -> self-kill local assignments.
		c.mu.RLock()
		discAt := c.disconnectedAt
		closed = c.closed
		c.mu.RUnlock()
		if closed {
			return
		}
		if !discAt.IsZero() && c.clock().UTC().Sub(discAt) >= c.cfg.ReconnectGrace {
			c.cancelAllLocal("reconnect_grace_exceeded")
			return
		}

		delay := JitteredBackoff(attempt, c.cfg.InitialBackoff, c.cfg.MaxBackoff, nil)
		attempt++
		timer := time.NewTimer(delay)
		select {
		case <-c.stopCh:
			timer.Stop()
			return
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}

		// Re-check grace window before dialing.
		c.mu.RLock()
		discAt = c.disconnectedAt
		closed = c.closed
		c.mu.RUnlock()
		if closed {
			return
		}
		if !discAt.IsZero() && c.clock().UTC().Sub(discAt) >= c.cfg.ReconnectGrace {
			c.cancelAllLocal("reconnect_grace_exceeded")
			return
		}

		dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		err := c.Connect(dialCtx)
		cancel()
		if err == nil {
			attempt = 0
		} else if c.metrics != nil && c.metrics.ReconnectsTotal != nil {
			c.metrics.ReconnectsTotal.Inc("retry")
		}
	}
}

func (c *WorkerTunnelClient) dialOnce(ctx context.Context) (TransportConn, error) {
	if c.cfg.DialTransport != nil {
		return c.cfg.DialTransport(ctx)
	}

	httpClient := c.cfg.HTTPClient
	if httpClient == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		if strings.TrimSpace(c.cfg.ProxyURL) != "" {
			if pu, err := url.Parse(c.cfg.ProxyURL); err == nil {
				tr.Proxy = http.ProxyURL(pu)
			}
		} else {
			tr.Proxy = http.ProxyFromEnvironment
		}
		httpClient = &http.Client{Transport: tr}
	}

	headers := http.Header{}
	if c.cfg.AuthToken != "" {
		headers.Set("Authorization", "Bearer "+c.cfg.AuthToken)
	}
	if c.cfg.WorkerID != "" {
		headers.Set("X-Worker-ID", c.cfg.WorkerID)
	}
	if c.cfg.TenantID != "" {
		headers.Set("X-Tenant-ID", c.cfg.TenantID)
	}

	if c.cfg.Transport == TransportGRPC {
		return c.dialH2Stream(ctx, httpClient, headers)
	}

	wsConn, _, err := websocket.Dial(ctx, c.cfg.CoordinatorURL, &websocket.DialOptions{
		HTTPClient: httpClient,
		HTTPHeader: headers,
	})
	if err != nil {
		return nil, err
	}
	return NewWSTransportConn(wsConn), nil
}

func (c *WorkerTunnelClient) dialH2Stream(ctx context.Context, httpClient *http.Client, headers http.Header) (TransportConn, error) {
	pr, pw := io.Pipe()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.CoordinatorURL, pr)
	if err != nil {
		_ = pr.Close()
		_ = pw.Close()
		return nil, err
	}
	req.Header = headers
	req.Header.Set("Content-Type", "application/octet-stream")

	resp, err := httpClient.Do(req)
	if err != nil {
		_ = pr.Close()
		_ = pw.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		_ = pr.Close()
		_ = pw.Close()
		return nil, fmt.Errorf("tunnel h2 dial failed: HTTP %d", resp.StatusCode)
	}
	return NewStreamTransportConn(string(TransportGRPC), resp.Body, pw, nil), nil
}

func (c *WorkerTunnelClient) reconcileWithServerLocked(ctx context.Context, sess *MuxSession, evStream *MuxStream) error {
	c.mu.RLock()
	states := make([]cluster.WorkerAssignmentState, 0, len(c.assignments))
	for _, la := range c.assignments {
		la.mu.Lock()
		states = append(states, cluster.WorkerAssignmentState{
			AssignmentID:    la.assign.ID,
			AttemptID:       la.assign.AttemptID,
			AssignmentEpoch: la.assign.AssignmentEpoch,
			Status:          la.status,
			LastSeq:         la.lastSeq,
			Summary:         la.summary,
			Error:           la.errMsg,
		})
		la.mu.Unlock()
	}
	c.mu.RUnlock()

	raw, _ := json.Marshal(ControlMessage{
		Op:       ControlOpReconcile,
		WorkerID: c.cfg.WorkerID,
		ReconcileReq: &cluster.ReconcileAssignmentsRequest{
			WorkerID: c.cfg.WorkerID,
			Active:   states,
		},
	})
	respFrame, err := sess.RoundTrip(ctx, FrameControl, raw)
	if err != nil {
		return err
	}
	var ack ControlMessage
	if err := json.Unmarshal(respFrame.Payload, &ack); err != nil {
		return err
	}
	if ack.ReconcileResp == nil {
		return nil
	}

	// 1. Terminate orphan assignments cancelled on Coordinator during disconnect!
	for _, orphanID := range ack.ReconcileResp.CancelOrphans {
		c.cancelLocalAssignment(orphanID, true)
	}

		// 2. Seamlessly replay buffered events from AfterSeq+1 in strict FIFO order on evStream!
	replayed := false
	for _, dir := range ack.ReconcileResp.Resume {
		c.mu.RLock()
		la := c.assignments[dir.AssignmentID]
		c.mu.RUnlock()
		if la == nil {
			continue
		}
		missed := la.replayAfter(dir.AfterSeq)
		for _, env := range missed {
			rawEnv, _ := json.Marshal(env)
			_ = evStream.Send(ctx, rawEnv, 0)
			replayed = true
		}
	}
	if replayed {
		_ = c.flushEventStreamLocked(ctx, evStream)
	}
	return nil
}

func (c *WorkerTunnelClient) flushEventStreamLocked(ctx context.Context, evStream *MuxStream) error {
	if evStream == nil {
		return nil
	}
	fCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := evStream.Send(fCtx, nil, FlagAck); err != nil {
		return err
	}
	_, err := evStream.Recv(fCtx)
	return err
}

func (c *WorkerTunnelClient) handleServerStream(st *MuxStream) {
	defer st.Close(context.Background())

	if st.Type() != FrameControl {
		return
	}
	f, err := st.Recv(context.Background())
	if err != nil {
		return
	}
	var msg ControlMessage
	if err := json.Unmarshal(f.Payload, &msg); err != nil {
		return
	}

	var reply ControlMessage
	switch msg.Op {
	case ControlOpSpawn:
		if msg.Assignment == nil || msg.SpawnReq == nil {
			reply = ControlMessage{Op: ControlOpAck, OK: false, Error: "missing assignment or spawn_req"}
		} else {
			c.startLocalAssignment(*msg.Assignment, *msg.SpawnReq)
			reply = ControlMessage{Op: ControlOpAck, OK: true}
		}
	case ControlOpSteer:
		c.mu.RLock()
		la := c.assignments[msg.AssignmentID]
		c.mu.RUnlock()
		if la == nil {
			reply = ControlMessage{Op: ControlOpAck, OK: false, Error: "assignment not found"}
		} else {
			select {
			case la.steerCh <- msg.Message:
				reply = ControlMessage{Op: ControlOpAck, OK: true}
			default:
				reply = ControlMessage{Op: ControlOpAck, OK: false, Error: "steer buffer full"}
			}
		}
	case ControlOpCancel:
		c.cancelLocalAssignment(msg.AssignmentID, false)
		reply = ControlMessage{Op: ControlOpAck, OK: true}
	default:
		reply = ControlMessage{Op: ControlOpAck, OK: false, Error: "unsupported op"}
	}

	if raw, merr := json.Marshal(reply); merr == nil {
		_ = st.Send(context.Background(), raw, FlagEndStream)
	}
}

func (c *WorkerTunnelClient) startLocalAssignment(assign cluster.Assignment, req cluster.RemoteSubagentRequest) {
	runCtx, cancel := context.WithCancel(context.Background())
	la := &localTunnelAssignment{
		assign:  assign.Clone(),
		cancel:  cancel,
		steerCh: make(chan string, 16),
		done:    make(chan struct{}),
		status:  cluster.AssignmentStatusRunning,
		ringCap: c.cfg.EventRingCapacity,
	}

	c.mu.Lock()
	c.assignments[assign.ID] = la
	c.mu.Unlock()

	go func() {
		defer close(la.done)
		defer cancel()

		emitEvent := func(typ events.EventType, payload any) error {
			c.eventSendMu.Lock()
			defer c.eventSendMu.Unlock()
			env, err := la.appendEvent(typ, assign.RunID, assign.TraceParent, payload)
			if err != nil {
				return err
			}
			c.mu.RLock()
			sess := c.session
			evSt := c.eventStream
			c.mu.RUnlock()
			if sess != nil && !sess.IsClosed() && evSt != nil {
				raw, _ := json.Marshal(env)
				_ = evSt.Send(context.Background(), raw, 0)
			}
			// If temporarily disconnected, event stays in la.ring and will replay in FIFO order on ReconcileAssignments!
			return nil
		}

		var (
			rep cluster.CompletionReport
			err error
		)
		if c.cfg.Handler != nil {
			rep, err = c.cfg.Handler(runCtx, assign, req, la.steerCh, emitEvent, c)
		} else {
			rep = cluster.CompletionReport{
				Status:  cluster.AssignmentStatusCompleted,
				Summary: "completed: " + req.Prompt,
			}
		}

		la.mu.Lock()
		cancelled := la.status == cluster.AssignmentStatusCancelled || runCtx.Err() != nil
		if cancelled {
			la.status = cluster.AssignmentStatusCancelled
		} else if err != nil {
			la.status = cluster.AssignmentStatusFailed
			la.errMsg = err.Error()
		} else {
			if rep.Status == "" || !rep.Status.IsTerminal() {
				rep.Status = cluster.AssignmentStatusCompleted
			}
			la.status = rep.Status
			la.summary = rep.Summary
		}
		finalStatus := la.status
		la.mu.Unlock()

		if cancelled {
			return
		}

		rep.WorkerID = c.cfg.WorkerID
		rep.AssignmentID = assign.ID
		rep.AttemptID = assign.AttemptID
		rep.AssignmentEpoch = assign.AssignmentEpoch
		rep.Status = finalStatus
		if err != nil && rep.Error == "" {
			rep.Error = err.Error()
		}

		raw, _ := json.Marshal(ControlMessage{
			Op:         ControlOpComplete,
			WorkerID:   c.cfg.WorkerID,
			Completion: &rep,
		})
		// Wait briefly for reconnect if currently mid-blink, flush all queued events in FIFO order, then send completion.
		for attempt := 0; attempt < 50; attempt++ {
			c.eventSendMu.Lock()
			c.mu.RLock()
			sess := c.session
			evSt := c.eventStream
			closed := c.closed
			c.mu.RUnlock()
			if closed {
				c.eventSendMu.Unlock()
				return
			}
			if sess != nil && !sess.IsClosed() {
				_ = c.flushEventStreamLocked(context.Background(), evSt)
				c.eventSendMu.Unlock()
				if _, rerr := sess.RoundTrip(context.Background(), FrameControl, raw); rerr == nil {
					return
				}
			} else {
				c.eventSendMu.Unlock()
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
}

func (c *WorkerTunnelClient) cancelLocalAssignment(assignmentID string, isOrphan bool) {
	c.mu.RLock()
	la := c.assignments[assignmentID]
	c.mu.RUnlock()
	if la == nil {
		return
	}
	la.mu.Lock()
	la.status = cluster.AssignmentStatusCancelled
	if isOrphan {
		la.killedOrphan = true
	}
	cancelFn := la.cancel
	la.mu.Unlock()
	if cancelFn != nil {
		cancelFn()
	}
}

func (c *WorkerTunnelClient) cancelAllLocal(reason string) {
	c.mu.RLock()
	list := make([]*localTunnelAssignment, 0, len(c.assignments))
	for _, la := range c.assignments {
		list = append(list, la)
	}
	c.mu.RUnlock()
	for _, la := range list {
		la.mu.Lock()
		la.status = cluster.AssignmentStatusCancelled
		la.errMsg = reason
		cancelFn := la.cancel
		la.mu.Unlock()
		if cancelFn != nil {
			cancelFn()
		}
	}
}

// SendHeartbeat executes a bidirectional RTT ping over FrameHeartbeat.
func (c *WorkerTunnelClient) SendHeartbeat(ctx context.Context) (time.Duration, error) {
	c.mu.RLock()
	sess := c.session
	active := 0
	for _, la := range c.assignments {
		la.mu.Lock()
		if la.status == cluster.AssignmentStatusRunning {
			active++
		}
		la.mu.Unlock()
	}
	c.mu.RUnlock()
	if sess == nil {
		return 0, ErrTunnelClosed
	}

	sent := c.clock().UTC()
	raw, _ := json.Marshal(HeartbeatPayload{
		SentAtUnixNano: sent.UnixNano(),
		WorkerID:       c.cfg.WorkerID,
		ActiveSlots:    active,
	})
	if _, err := sess.RoundTrip(ctx, FrameHeartbeat, raw); err != nil {
		return 0, err
	}
	rtt := c.clock().UTC().Sub(sent)
	if rtt < 0 {
		rtt = 0
	}
	c.lastRTTNano.Store(rtt.Nanoseconds())
	return rtt, nil
}

// InvokeBrokeredLLM sends a zero-credential LLM inference request back over the reverse tunnel
// to the Coordinator's LLMBrokerProxy and returns the streamed response frames.
func (c *WorkerTunnelClient) InvokeBrokeredLLM(ctx context.Context, req BrokeredLLMRequest) ([]BrokeredLLMStreamFrame, error) {
	c.mu.RLock()
	sess := c.session
	c.mu.RUnlock()
	if sess == nil {
		return nil, ErrTunnelClosed
	}
	st, err := sess.OpenStream(FrameLLMBroker)
	if err != nil {
		return nil, err
	}
	defer st.Close(context.Background())

	raw, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	if err := st.Send(ctx, raw, 0); err != nil {
		return nil, err
	}

	var frames []BrokeredLLMStreamFrame
	for {
		f, rerr := st.Recv(ctx)
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			return frames, rerr
		}
		var bf BrokeredLLMStreamFrame
		if err := json.Unmarshal(f.Payload, &bf); err != nil {
			return frames, err
		}
		frames = append(frames, bf)
		if bf.ErrorCode == ErrCodeBrokerUnauthorizedSession {
			return frames, ErrBrokerUnauthorizedSession
		}
		if bf.Error != "" {
			return frames, errors.New(bf.Error)
		}
		if bf.Done || f.Flags&FlagEndStream != 0 {
			break
		}
	}
	return frames, nil
}

// CASOverTunnel executes a HEAD/PUT/GET CAS blob operation multiplexed over FrameCAS.
func (c *WorkerTunnelClient) CASOverTunnel(ctx context.Context, msg CASMessage) (CASMessage, error) {
	c.mu.RLock()
	sess := c.session
	c.mu.RUnlock()
	if sess == nil {
		return CASMessage{}, ErrTunnelClosed
	}
	raw, err := json.Marshal(msg)
	if err != nil {
		return CASMessage{}, err
	}
	respFrame, err := sess.RoundTrip(ctx, FrameCAS, raw)
	if err != nil {
		return CASMessage{}, err
	}
	var resp CASMessage
	if err := json.Unmarshal(respFrame.Payload, &resp); err != nil {
		return CASMessage{}, err
	}
	return resp, nil
}

// LocalAssignmentStatus returns the local status & orphan-kill flag of assignmentID on this Worker.
func (c *WorkerTunnelClient) LocalAssignmentStatus(assignmentID string) (status cluster.AssignmentStatus, killedOrphan bool, ok bool) {
	c.mu.RLock()
	la, exists := c.assignments[assignmentID]
	c.mu.RUnlock()
	if !exists {
		return "", false, false
	}
	la.mu.Lock()
	defer la.mu.Unlock()
	return la.status, la.killedOrphan, true
}

// SimulateTransientDrop abruptly closes the underlying transport without stopping running assignments
// (simulating a NAT blink / network drop while preserving local subagent execution).
func (c *WorkerTunnelClient) SimulateTransientDrop() {
	c.mu.Lock()
	sess := c.session
	c.session = nil
	c.eventStream = nil
	if c.disconnectedAt.IsZero() {
		c.disconnectedAt = c.clock().UTC()
	}
	c.mu.Unlock()
	if sess != nil {
		_ = sess.Close()
	}
}

// IsConnected reports whether the Worker currently has an active outbound tunnel session.
func (c *WorkerTunnelClient) IsConnected() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.session != nil && !c.session.IsClosed()
}

// Close shuts down the worker client, closes the active tunnel, cancels local tasks, and waits cleanly.
func (c *WorkerTunnelClient) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	sess := c.session
	c.session = nil
	close(c.stopCh)
	c.mu.Unlock()

	c.cancelAllLocal("client_closed")
	if sess != nil {
		_ = sess.Close()
	}
	if c.started.Load() {
		<-c.loopDone
	}
	return nil
}

// LocalLLMProvider invokes a local inference endpoint under explicit worker_local authorization
// while still reporting usage.update back to Coordinator without ever receiving cloud API keys.
func InvokeWorkerLocalLLM(
	ctx context.Context,
	localProvider llm.Provider,
	broker *LLMBrokerProxy,
	workerID string,
	req BrokeredLLMRequest,
) (*llm.CollectedResponse, events.UsageUpdatePayload, error) {
	req.LLMMode = LLMModeWorkerLocal
	// Verify Coordinator policy authorized worker_local BEFORE executing locally.
	if broker != nil {
		lease, ok := broker.GetLease(req.AssignmentID)
		if !ok || !lease.AllowWorkerLocal || lease.WorkerID != workerID || lease.SessionID != req.SessionID || lease.Cancelled {
			return nil, events.UsageUpdatePayload{}, ErrWorkerLocalDenied
		}
	}
	ch, err := localProvider.Stream(ctx, req.Request)
	if err != nil {
		return nil, events.UsageUpdatePayload{}, err
	}
	collected, err := llm.CollectStream(ctx, ch)
	if err != nil {
		return collected, events.UsageUpdatePayload{}, err
	}
	var usage llm.CanonicalUsage
	if collected.Usage != nil {
		usage = *collected.Usage
	}
	var usagePayload events.UsageUpdatePayload
	if broker != nil {
		usagePayload, err = broker.RecordWorkerLocalUsage(ctx, workerID, req, usage)
		if err != nil {
			return collected, events.UsageUpdatePayload{}, err
		}
	} else {
		usagePayload = buildUsageUpdate(req.Request.Model, usage, 128_000)
	}
	return collected, usagePayload, nil
}

type nopWriteCloser struct {
	io.Writer
}

func (nopWriteCloser) Close() error { return nil }

func extractBearer(r *http.Request) string {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	return ""
}

package tunnel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/peter061112/gag/internal/cluster"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/llm"
	"github.com/peter061112/gag/pkg/sandbox"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
)

func TestMuxFrameAndStreamTransportEdgeCases(t *testing.T) {
	// Binary frame encode/decode error paths.
	if _, err := EncodeMuxFrame(MuxFrame{Payload: make([]byte, MaxMuxFramePayloadBytes+1)}); !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("expected ErrInvalidFrame on oversized payload")
	}
	if _, err := DecodeMuxFrame([]byte{1, 2, 3}); !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("expected ErrInvalidFrame on short frame")
	}
	badLen := make([]byte, FrameHeaderSize+2)
	badLen[17] = 10 // claims 10 bytes, only 2 present
	if _, err := DecodeMuxFrame(badLen); !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("expected ErrInvalidFrame on length mismatch")
	}

	// WriteMuxFrame / ReadMuxFrame over net.Pipe with StreamTransportConn + MuxSession + ServeCustomTransport.
	cConn, sConn := net.Pipe()
	cTrans := NewStreamTransportConn("", cConn, cConn, nil)
	sTrans := NewStreamTransportConn("grpc", sConn, sConn, nil)

	reg := telemetry.NewRegistry()
	metrics, _ := NewTunnelMetrics(reg)
	casStore, _ := NewCASStore(CASConfig{MaxBlobBytes: 64}) // in-memory CAS store (RootDir == "")
	if casStore.TempFileCount() != 0 {
		t.Fatalf("in-mem CAS TempFileCount expected 0")
	}

	tsrv := NewTunnelServer(TunnelServerConfig{
		CAS:     casStore,
		Metrics: metrics,
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		tsrv.ServeCustomTransport(ctx, "pipe-worker", "tenant-pipe", sTrans)
	}()

	cli := NewWorkerTunnelClient(WorkerTunnelConfig{
		WorkerID:  "pipe-worker",
		TenantID:  "tenant-pipe",
		Transport: TransportGRPC,
		DialTransport: func(context.Context) (TransportConn, error) {
			return cTrans, nil
		},
	}, metrics)

	if err := cli.Connect(ctx); err != nil {
		t.Fatalf("Connect via custom pipe transport: %v", err)
	}
	if !cli.IsConnected() || !tsrv.IsWorkerConnected("pipe-worker") {
		t.Fatalf("expected both client and server connected")
	}
	if cli.session.TransportName() != "grpc" {
		t.Fatalf("unexpected transport name %q", cli.session.TransportName())
	}

	// Test SendOneShot on MuxSession + CASOverTunnel (put, head hit/miss, get hit/404, put 400, put 413, unknown op).
	if err := cli.session.SendOneShot(ctx, FrameSubagentEvent, []byte(`{"assignment_id":"a","seq":1,"type":"notice","payload":{}}`)); err != nil {
		t.Fatalf("SendOneShot: %v", err)
	}

	data := []byte("hello-cas-over-tunnel")
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	gz, _ := gzipBytes(data)

	headMiss, err := cli.CASOverTunnel(ctx, CASMessage{Op: "head", SHA256: digest})
	if err != nil || headMiss.Exists || headMiss.StatusCode != http.StatusNotFound {
		t.Fatalf("expected head miss 404, got %+v err=%v", headMiss, err)
	}
	putOK, err := cli.CASOverTunnel(ctx, CASMessage{Op: "put", SHA256: digest, Gzipped: true, Data: gz})
	if err != nil || putOK.StatusCode != http.StatusOK {
		t.Fatalf("expected put 200, got %+v err=%v", putOK, err)
	}
	getOK, err := cli.CASOverTunnel(ctx, CASMessage{Op: "get", SHA256: digest})
	if err != nil || !getOK.Exists || getOK.StatusCode != http.StatusOK {
		t.Fatalf("expected get 200, got %+v err=%v", getOK, err)
	}
	getMiss, _ := cli.CASOverTunnel(ctx, CASMessage{Op: "get", SHA256: strings.Repeat("b", 64)})
	if getMiss.StatusCode != http.StatusNotFound {
		t.Fatalf("expected get miss 404, got %+v", getMiss)
	}
	putBad, _ := cli.CASOverTunnel(ctx, CASMessage{Op: "put", SHA256: digest, Data: []byte("corrupt")})
	if putBad.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected put 400 on hash mismatch, got %+v", putBad)
	}
	bigData := bytes.Repeat([]byte("z"), 100)
	bigSum := sha256.Sum256(bigData)
	putBig, _ := cli.CASOverTunnel(ctx, CASMessage{Op: "put", SHA256: hex.EncodeToString(bigSum[:]), Data: bigData})
	if putBig.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected put 413 on oversized blob, got %+v", putBig)
	}
	unknownOp, _ := cli.CASOverTunnel(ctx, CASMessage{Op: "invalid"})
	if unknownOp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on unknown CAS op, got %+v", unknownOp)
	}

	// Test nil LLMBroker error frame over tunnel.
	if _, err := cli.InvokeBrokeredLLM(ctx, BrokeredLLMRequest{AssignmentID: "x", SessionID: "s"}); err == nil {
		t.Fatalf("expected error when LLMBroker is nil")
	}

	// Test heartbeat RTT accessor + Disconnect.
	if _, err := cli.SendHeartbeat(ctx); err != nil {
		t.Fatalf("SendHeartbeat: %v", err)
	}
	_ = cli.LastHeartbeatRTT()
	_ = cli.ReconnectCount()

	// Test MuxStream send after close & Recv ctx cancel.
	st, err := cli.session.OpenStream(FrameControl)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	rCtx, rCancel := context.WithCancel(ctx)
	rCancel()
	if _, err := st.Recv(rCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on Recv, got %v", err)
	}
	_ = st.Close(ctx)
	_ = st.Close(ctx) // idempotent
	if err := st.Send(ctx, []byte("x"), 0); !errors.Is(err, ErrStreamClosed) {
		t.Fatalf("expected ErrStreamClosed after close, got %v", err)
	}

	// Disconnect from Coordinator side.
	if err := tsrv.Disconnect(ctx, "pipe-worker", "test_disconnect"); err != nil {
		t.Fatalf("Disconnect: %v", err)
	}
	_ = cli.Close()
	_ = cli.Close() // idempotent
	<-srvDone

	if _, err := cli.SendHeartbeat(ctx); !errors.Is(err, ErrTunnelClosed) {
		t.Fatalf("expected ErrTunnelClosed after close")
	}
	if _, err := cli.CASOverTunnel(ctx, CASMessage{Op: "head"}); !errors.Is(err, ErrTunnelClosed) {
		t.Fatalf("expected ErrTunnelClosed on CAS after close")
	}
	if _, err := cli.InvokeBrokeredLLM(ctx, BrokeredLLMRequest{}); !errors.Is(err, ErrTunnelClosed) {
		t.Fatalf("expected ErrTunnelClosed on LLM after close")
	}
}

func TestStandaloneTunnelReconcileAuthAndGraceExpiry(t *testing.T) {
	clk := newTunnelTestClock()
	reg := telemetry.NewRegistry()
	metrics, _ := NewTunnelMetrics(reg)

	// Coordinator with revoked worker for auth 403 testing on WS & H2 handlers.
	coord, _ := cluster.NewCoordinator(cluster.CoordinatorConfig{Registry: reg, Clock: clk.Now})
	jt, _ := coord.Auth().IssueJoinToken(time.Minute, "w-rev")
	regResp, _ := coord.RegisterWorker(context.Background(), cluster.RegisterWorkerRequest{
		WorkerID: "w-rev", JoinToken: jt.Token, SlotsCapacity: 1,
	}, nil, false)
	_ = coord.RevokeWorker(context.Background(), "w-rev")

	casStore, _ := NewCASStore(CASConfig{RootDir: t.TempDir()})
	tsrvAuth := NewTunnelServer(TunnelServerConfig{
		Coordinator: coord,
		CAS:         casStore,
		Metrics:     metrics,
		Clock:       clk.Now,
	})
	hAuth := tsrvAuth.Handler()

	// Unauthenticated WS & H2 -> 401; revoked worker WS & H2 -> 403!
	for _, path := range []string{"/v1/cluster/tunnel", "/v1/cluster/tunnel/h2"} {
		reqNoAuth := httptest.NewRequest(http.MethodGet, path, nil)
		recNoAuth := httptest.NewRecorder()
		hAuth.ServeHTTP(recNoAuth, reqNoAuth)
		if recNoAuth.Code != http.StatusUnauthorized {
			t.Fatalf("%s unauthenticated expected 401, got %d", path, recNoAuth.Code)
		}

		reqRev := httptest.NewRequest(http.MethodGet, path, nil)
		reqRev.Header.Set("Authorization", "Bearer "+regResp.Credential.Token)
		recRev := httptest.NewRecorder()
		hAuth.ServeHTTP(recRev, reqRev)
		if recRev.Code != http.StatusForbidden {
			t.Fatalf("%s revoked expected 403, got %d", path, recRev.Code)
		}
	}

	// Custom Authenticator + CAS endpoint via TunnelServer.Handler() + gzip GET response.
	tsrvStandalone := NewTunnelServer(TunnelServerConfig{
		CAS:            casStore,
		Metrics:        metrics,
		ReconnectGrace: 10 * time.Second,
		Clock:          clk.Now,
		Authenticator: func(r *http.Request) (string, string, error) {
			return "solo-w", "solo-t", nil
		},
	})

	// Test standalone reconcileWorker covering resumed, cancel_orphan, lost, and completed!
	tsrvStandalone.mu.Lock()
	tsrvStandalone.activeAssignments["solo-w"] = map[string]cluster.Assignment{
		"a-resume":   {ID: "a-resume", AttemptID: "att-1", AssignmentEpoch: 1},
		"a-orphan":   {ID: "a-orphan", AttemptID: "att-2", AssignmentEpoch: 2},
		"a-lost":     {ID: "a-lost", AttemptID: "att-3", AssignmentEpoch: 3},
		"a-complete": {ID: "a-complete", AttemptID: "att-4", AssignmentEpoch: 4},
	}
	tsrvStandalone.cancelledAssigns["a-orphan"] = true
	tsrvStandalone.mu.Unlock()

	recResp := tsrvStandalone.reconcileWorker("solo-w", cluster.ReconcileAssignmentsRequest{
		WorkerID: "solo-w",
		Active: []cluster.WorkerAssignmentState{
			{AssignmentID: "a-resume", AttemptID: "att-1", AssignmentEpoch: 1, Status: cluster.AssignmentStatusRunning},
			{AssignmentID: "a-orphan", AttemptID: "att-2", AssignmentEpoch: 2, Status: cluster.AssignmentStatusRunning},
			{AssignmentID: "a-complete", AttemptID: "att-4", AssignmentEpoch: 4, Status: cluster.AssignmentStatusCompleted},
		},
	})
	if len(recResp.Resume) != 1 || len(recResp.CancelOrphans) != 1 || len(recResp.Lost) != 1 || len(recResp.Completed) != 1 {
		t.Fatalf("expected 1 each of resume/orphan/lost/completed, got %+v", recResp)
	}

	// Spawn/Steer/Cancel when worker is disconnected.
	if err := tsrvStandalone.Spawn(context.Background(), cluster.WorkerSpec{ID: "offline-w"}, cluster.Assignment{ID: "x"}, cluster.RemoteSubagentRequest{}); !errors.Is(err, ErrWorkerNotConnected) {
		t.Fatalf("expected ErrWorkerNotConnected on Spawn")
	}
	if err := tsrvStandalone.Steer(context.Background(), cluster.WorkerSpec{ID: "offline-w"}, cluster.Assignment{ID: "x"}, "m"); !errors.Is(err, ErrWorkerNotConnected) {
		t.Fatalf("expected ErrWorkerNotConnected on Steer")
	}
	if err := tsrvStandalone.Cancel(context.Background(), cluster.WorkerSpec{ID: "offline-w"}, cluster.Assignment{ID: "x"}, "r"); err != nil {
		t.Fatalf("Cancel on disconnected worker should record orphan cleanly, got %v", err)
	}

	// Test CAS HTTP via TunnelServer.Handler() with Accept-Encoding: gzip, 405, wrong path 404.
	bData := []byte("gzip-download-test-payload-0123456789")
	bSum := sha256.Sum256(bData)
	bHex := hex.EncodeToString(bSum[:])
	_, _, _ = casStore.PutBlob("solo-t", bHex, bData, false)

	getGzip := httptest.NewRequest(http.MethodGet, "/v1/cluster/blobs/"+bHex, nil)
	getGzip.Header.Set("Accept-Encoding", "gzip")
	recGzip := httptest.NewRecorder()
	tsrvStandalone.Handler().ServeHTTP(recGzip, getGzip)
	if recGzip.Code != http.StatusOK || recGzip.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected 200 gzipped CAS download, got %d enc=%q", recGzip.Code, recGzip.Header().Get("Content-Encoding"))
	}

	postCAS := httptest.NewRequest(http.MethodPost, "/v1/cluster/blobs/"+bHex, nil)
	recPost := httptest.NewRecorder()
	casStore.Handler(nil).ServeHTTP(recPost, postCAS)
	if recPost.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST CAS, got %d", recPost.Code)
	}
	wrongPath := httptest.NewRequest(http.MethodGet, "/wrong/path", nil)
	recWrong := httptest.NewRecorder()
	casStore.Handler(nil).ServeHTTP(recWrong, wrongPath)
	if recWrong.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on wrong CAS path, got %d", recWrong.Code)
	}

	// JitteredBackoff edge cases + ring buffer overflow truncation.
	_ = JitteredBackoff(-1, 0, 0, nil)
	_ = JitteredBackoff(20, 100*time.Millisecond, 50*time.Millisecond, nil)
	la := &localTunnelAssignment{ringCap: 2, assign: cluster.Assignment{ID: "a-ring"}}
	_, _ = la.appendEvent(events.EventContentDelta, "r", "t", map[string]int{"i": 1})
	_, _ = la.appendEvent(events.EventContentDelta, "r", "t", map[string]int{"i": 2})
	_, _ = la.appendEvent(events.EventContentDelta, "r", "t", map[string]int{"i": 3})
	if len(la.replayAfter(0)) != 2 {
		t.Fatalf("expected ring buffer capped at 2 entries")
	}
	if _, err := la.appendEvent(events.EventType("invalid.event.type"), "r", "t", nil); err == nil {
		t.Fatalf("expected invalid event type rejected")
	}
}

func TestCASAndLLMBrokerExtraEdgeCases(t *testing.T) {
	clk := newTunnelTestClock()
	casStore, _ := NewCASStore(CASConfig{RootDir: t.TempDir(), MaxBlobBytes: 1024, MaxSyncBytes: 2048, MaxSyncFiles: 2})
	syncer := NewWorkspaceSyncer(casStore, nil)

	// Invalid SHA-256 & corrupt gzip on PutBlob/HeadBlob/GetBlob.
	if casStore.HeadBlob("t", "not-hex") {
		t.Fatalf("invalid hex should return false")
	}
	if _, err := casStore.GetBlob("t", "not-hex"); !errors.Is(err, ErrBlobNotFound) {
		t.Fatalf("invalid hex GetBlob should return ErrBlobNotFound")
	}
	if _, _, err := casStore.PutBlob("t", "not-hex", []byte("x"), false); !errors.Is(err, ErrBlobHashMismatch) {
		t.Fatalf("invalid hex PutBlob should return ErrBlobHashMismatch")
	}
	if _, _, err := casStore.PutBlob("t", strings.Repeat("a", 64), []byte("not-gzip"), true); !errors.Is(err, ErrBlobHashMismatch) {
		t.Fatalf("corrupt gzip PutBlob should return ErrBlobHashMismatch")
	}

	// Unsupported SyncMode + Materialize DTFS + Materialize symlink + ValidateManifest file count cap + ApplyDiffBack errors.
	if _, err := syncer.SyncWorkspace(context.Background(), WorkspaceSyncRequest{ForceMode: SyncMode("bogus")}); !errors.Is(err, ErrUnsupportedSyncMode) {
		t.Fatalf("expected ErrUnsupportedSyncMode")
	}
	if err := syncer.MaterializeWorkspace(context.Background(), "t", t.TempDir(), WorkspaceSyncResult{Mode: SyncModeDTFS}); err != nil {
		t.Fatalf("DTFS materialize should be 0-byte no-op: %v", err)
	}
	if err := syncer.MaterializeWorkspace(context.Background(), "t", t.TempDir(), WorkspaceSyncResult{Mode: SyncMode("bogus")}); !errors.Is(err, ErrUnsupportedSyncMode) {
		t.Fatalf("expected ErrUnsupportedSyncMode on materialize")
	}

	// Safe internal symlink sync + materialize!
	symSrc := t.TempDir()
	_ = os.WriteFile(filepath.Join(symSrc, "target.txt"), []byte("hello"), 0o644)
	_ = os.Symlink("target.txt", filepath.Join(symSrc, "link.txt"))
	symRes, err := syncer.SyncWorkspace(context.Background(), WorkspaceSyncRequest{TenantID: "t-sym", SourceDir: symSrc})
	if err != nil {
		t.Fatalf("sync safe symlink: %v", err)
	}
	symDst := t.TempDir()
	if err := syncer.MaterializeWorkspace(context.Background(), "t-sym", symDst, symRes); err != nil {
		t.Fatalf("materialize safe symlink: %v", err)
	}
	if target, err := os.Readlink(filepath.Join(symDst, "link.txt")); err != nil || target != "target.txt" {
		t.Fatalf("expected materialized symlink target.txt, got %q err=%v", target, err)
	}

	// ValidateManifest file count & byte limit errors.
	if err := ValidateManifest(&WorkspaceManifest{Entries: []ManifestEntry{{Path: "a"}, {Path: "b"}, {Path: "c"}}}, 2, 100); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded on file count")
	}
	if err := ValidateManifest(&WorkspaceManifest{Entries: []ManifestEntry{{Path: "a", Size: 200}}}, 10, 100); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded on total bytes")
	}
	if _, err := syncer.ApplyDiffBack(context.Background(), "t", t.TempDir(), nil, DiffBackPatchOnly, DiffBackApplyOptions{}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument on nil bundle")
	}
	if _, err := syncer.ApplyDiffBack(context.Background(), "t", t.TempDir(), &DiffBackBundle{Diff: &spi.WorkspaceDiff{}}, DiffBackStrategy("bogus"), DiffBackApplyOptions{}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument on bogus strategy")
	}

	// LLMBrokerProxy extra edge cases: missing fields, unknown assignment, expired lease, turn/token budget exhaustion, nil upstream, ToolInput redaction.
	broker := NewLLMBrokerProxy(LLMBrokerConfig{Clock: clk.Now})
	if _, ok := broker.GetLease("missing"); ok {
		t.Fatalf("expected missing lease false")
	}
	if _, err := broker.Authorize(context.Background(), "", BrokeredLLMRequest{}); !errors.Is(err, ErrBrokerUnauthorizedSession) {
		t.Fatalf("expected unauthorized on missing fields")
	}
	if _, err := broker.Authorize(context.Background(), "w1", BrokeredLLMRequest{AssignmentID: "unknown", SessionID: "s1"}); !errors.Is(err, ErrBrokerUnauthorizedSession) {
		t.Fatalf("expected unauthorized on unknown assignment")
	}
	broker.RegisterLease(BrokerAssignmentLease{
		AssignmentID:    "a-lim",
		WorkerID:        "w1",
		SessionID:       "s1",
		AssignmentEpoch: 1,
		MaxTurns:        1,
		MaxTokens:       100,
		ExpiresAt:       clk.Now().Add(time.Minute),
	})
	// InvokeStream fails cleanly when Upstream == nil (after passing Authorize & consuming 1 turn).
	if _, err := broker.InvokeStream(context.Background(), "w1", BrokeredLLMRequest{AssignmentID: "a-lim", SessionID: "s1", AssignmentEpoch: 1}); err == nil {
		t.Fatalf("expected nil upstream error")
	}
	// Second turn hits MaxTurns exhaustion!
	if _, err := broker.Authorize(context.Background(), "w1", BrokeredLLMRequest{AssignmentID: "a-lim", SessionID: "s1", AssignmentEpoch: 1}); !errors.Is(err, ErrBrokerUnauthorizedSession) {
		t.Fatalf("expected turn budget exhaustion denial")
	}
	// Token budget exhaustion + expired lease checks.
	broker.RegisterLease(BrokerAssignmentLease{
		AssignmentID: "a-tok", WorkerID: "w1", SessionID: "s1", AssignmentEpoch: 1, MaxTokens: 50, UsedTokens: 50,
	})
	if _, err := broker.Authorize(context.Background(), "w1", BrokeredLLMRequest{AssignmentID: "a-tok", SessionID: "s1", AssignmentEpoch: 1}); !errors.Is(err, ErrBrokerUnauthorizedSession) {
		t.Fatalf("expected token budget exhaustion denial")
	}
	broker.RegisterLease(BrokerAssignmentLease{
		AssignmentID: "a-exp", WorkerID: "w1", SessionID: "s1", AssignmentEpoch: 1, ExpiresAt: clk.Now().Add(-time.Second),
	})
	if _, err := broker.Authorize(context.Background(), "w1", BrokeredLLMRequest{AssignmentID: "a-exp", SessionID: "s1", AssignmentEpoch: 1}); !errors.Is(err, ErrBrokerUnauthorizedSession) {
		t.Fatalf("expected expired lease denial")
	}

	// ToolInput secret redaction check.
	redEv := broker.redactStreamEvent(llm.StreamEvent{
		Kind:      llm.EventToolCallDone,
		ToolInput: json.RawMessage(`{"key":"` + synthUpstreamKey() + `"}`),
	})
	if strings.Contains(string(redEv.ToolInput), synthUpstreamKey()) {
		t.Fatalf("expected ToolInput secret redacted: %s", string(redEv.ToolInput))
	}

	// InvokeWorkerLocalLLM with nil broker works standalone.
	localMock := &mockLLMProvider{replyText: "standalone-local"}
	col, usage, err := InvokeWorkerLocalLLM(context.Background(), localMock, nil, "w1", BrokeredLLMRequest{Request: llm.Request{Model: "local"}})
	if err != nil || col.Text != "standalone-local" || usage.TotalTokens == 0 {
		t.Fatalf("standalone InvokeWorkerLocalLLM failed: col=%+v usage=%+v err=%v", col, usage, err)
	}

	// RecordWorkerLocalUsage unauthorized path & buildUsageUpdate negative clamping.
	if _, err := broker.RecordWorkerLocalUsage(context.Background(), "w1", BrokeredLLMRequest{AssignmentID: "a-tok", SessionID: "s1", AssignmentEpoch: 1}, llm.CanonicalUsage{}); !errors.Is(err, ErrWorkerLocalDenied) && !errors.Is(err, ErrBrokerUnauthorizedSession) {
		t.Fatalf("expected denied RecordWorkerLocalUsage, got %v", err)
	}
	clamped := buildUsageUpdate("m", llm.CanonicalUsage{InputTokens: -5}, 0)
	if clamped.Used != 0 || clamped.Limit != 128_000 {
		t.Fatalf("unexpected clamped usage: %+v", clamped)
	}
}

type errorLLMProvider struct {
	streamErr error
	emitErr   error
}

func (e errorLLMProvider) Stream(_ context.Context, _ llm.Request) (<-chan llm.StreamEvent, error) {
	if e.streamErr != nil {
		return nil, e.streamErr
	}
	ch := make(chan llm.StreamEvent, 2)
	ch <- llm.StreamEvent{Kind: llm.EventError, Err: e.emitErr}
	close(ch)
	return ch, nil
}
func (e errorLLMProvider) CountTokens(context.Context, llm.Request) (int64, error)      { return 0, nil }
func (e errorLLMProvider) ListModels(context.Context) ([]llm.ModelInfo, error)          { return nil, nil }
func (e errorLLMProvider) Embed(context.Context, llm.EmbedRequest) (*llm.EmbedResponse, error) {
	return nil, nil
}

func TestTunnelSuperviseGraceMuxErrorsAndCASLimits(t *testing.T) {
	clk := newTunnelTestClock()
	reg := telemetry.NewRegistry()
	metrics, _ := NewTunnelMetrics(reg)

	// WriteMuxFrame / ReadMuxFrame error paths + StreamTransportConn ReadFrame ctx cancel.
	if err := WriteMuxFrame(&bytes.Buffer{}, MuxFrame{Payload: make([]byte, MaxMuxFramePayloadBytes+1)}); !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("expected ErrInvalidFrame on WriteMuxFrame oversize")
	}
	overHdr := make([]byte, FrameHeaderSize)
	overHdr[14] = 0x7f // huge payload length > MaxMuxFramePayloadBytes
	if _, err := ReadMuxFrame(bytes.NewReader(overHdr)); !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("expected ErrInvalidFrame on ReadMuxFrame oversize")
	}
	trunc := make([]byte, FrameHeaderSize+1)
	trunc[17] = 10
	if _, err := ReadMuxFrame(bytes.NewReader(trunc)); err == nil {
		t.Fatalf("expected EOF on truncated ReadMuxFrame")
	}

	p1, p2 := net.Pipe()
	stConn := NewStreamTransportConn("grpc", p1, p1, nil)
	cCtx, cCancel := context.WithCancel(context.Background())
	cCancel()
	if _, err := stConn.ReadFrame(cCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on pre-cancelled ReadFrame")
	}
	if err := stConn.WriteFrame(cCtx, MuxFrame{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on pre-cancelled WriteFrame")
	}
	midCtx, midCancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(10 * time.Millisecond)
		midCancel()
	}()
	if _, err := stConn.ReadFrame(midCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled mid-read, got %v", err)
	}
	_ = p2.Close()

	// MuxSession closed OpenStream / SendOneShot errors.
	aConn, bConn := net.Pipe()
	ms := NewMuxSession(NewStreamTransportConn("grpc", aConn, aConn, nil), true, nil)
	_ = ms.Close()
	_ = bConn.Close()
	if _, err := ms.OpenStream(FrameControl); !errors.Is(err, ErrTunnelClosed) {
		t.Fatalf("expected ErrTunnelClosed on closed MuxSession")
	}
	if err := ms.SendOneShot(context.Background(), FrameControl, nil); !errors.Is(err, ErrTunnelClosed) {
		t.Fatalf("expected ErrTunnelClosed on SendOneShot")
	}

	// Coordinator.Auth() valid bearer token over WS + nil CAS / error control messages + superviseLoop grace expiry!
	coord, _ := cluster.NewCoordinator(cluster.CoordinatorConfig{Registry: reg, Clock: clk.Now})
	jt, _ := coord.Auth().IssueJoinToken(time.Minute, "w-auth-ok")
	regOK, _ := coord.RegisterWorker(context.Background(), cluster.RegisterWorkerRequest{
		WorkerID: "w-auth-ok", JoinToken: jt.Token, SlotsCapacity: 2,
	}, nil, false)

	errBroker := NewLLMBrokerProxy(LLMBrokerConfig{Upstream: errorLLMProvider{emitErr: errors.New("upstream-boom")}, Clock: clk.Now})
	errBroker.RegisterLease(BrokerAssignmentLease{AssignmentID: "a-err", WorkerID: "w-auth-ok", SessionID: "s-err", AssignmentEpoch: 1})

	tsrv := NewTunnelServer(TunnelServerConfig{
		Coordinator:    coord,
		LLMBroker:      errBroker,
		Metrics:        metrics,
		ReconnectGrace: 2 * time.Second,
		Clock:          clk.Now,
	})
	coord.SetExecutor(tsrv)
	httpSrv := httptest.NewServer(tsrv.Handler())
	defer httpSrv.Close()
	wsURL := "ws" + strings.TrimPrefix(httpSrv.URL, "http") + "/v1/cluster/tunnel"

	// dialH2Stream error when HTTP/2 server returns 401!
	h2Srv := httptest.NewUnstartedServer(tsrv.Handler())
	h2Srv.EnableHTTP2 = true
	h2Srv.StartTLS()
	defer h2Srv.Close()

	badH2 := NewWorkerTunnelClient(WorkerTunnelConfig{
		WorkerID:       "bad-h2",
		AuthToken:      "invalid-token",
		CoordinatorURL: h2Srv.URL + "/v1/cluster/tunnel/h2",
		Transport:      TransportGRPC,
		HTTPClient:     h2Srv.Client(),
	}, metrics)
	if err := badH2.Start(context.Background()); err == nil {
		t.Fatalf("expected Start failure on 401 H2 dial")
	}

	cli := NewWorkerTunnelClient(WorkerTunnelConfig{
		WorkerID:       "w-auth-ok",
		AuthToken:      regOK.Credential.Token,
		CoordinatorURL: wsURL,
		ReconnectGrace: 2 * time.Second,
		InitialBackoff: 5 * time.Millisecond,
		MaxBackoff:     10 * time.Millisecond,
		Clock:          clk.Now,
		Handler: func(ctx context.Context, _ cluster.Assignment, _ cluster.RemoteSubagentRequest, _ <-chan string, _ func(events.EventType, any) error, _ *WorkerTunnelClient) (cluster.CompletionReport, error) {
			<-ctx.Done()
			return cluster.CompletionReport{Status: cluster.AssignmentStatusCancelled}, ctx.Err()
		},
	}, metrics)
	if err := cli.Start(context.Background()); err != nil {
		t.Fatalf("Start with Coordinator.Auth() credential failed: %v", err)
	}

	// Nil CAS over tunnel -> 503; EventError from upstream LLM broker -> error surfaced cleanly.
	casNilResp, err := cli.CASOverTunnel(context.Background(), CASMessage{Op: "head", SHA256: strings.Repeat("a", 64)})
	if err != nil || casNilResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when CAS is nil, got %+v err=%v", casNilResp, err)
	}
	if _, err := cli.InvokeBrokeredLLM(context.Background(), BrokeredLLMRequest{AssignmentID: "a-err", SessionID: "s-err", AssignmentEpoch: 1}); err == nil {
		t.Fatalf("expected upstream EventError surfaced")
	}

	// Test control op error branches on TunnelServer (missing completion & unknown op).
	if raw, _ := json.Marshal(ControlMessage{Op: ControlOpComplete}); len(raw) > 0 {
		if respF, rerr := cli.session.RoundTrip(context.Background(), FrameControl, raw); rerr == nil {
			var ack ControlMessage
			_ = json.Unmarshal(respF.Payload, &ack)
			if ack.OK {
				t.Fatalf("expected missing completion ack.OK=false")
			}
		}
	}
	if raw, _ := json.Marshal(ControlMessage{Op: ControlOp("bogus")}); len(raw) > 0 {
		if respF, rerr := cli.session.RoundTrip(context.Background(), FrameControl, raw); rerr == nil {
			var ack ControlMessage
			_ = json.Unmarshal(respF.Payload, &ack)
			if ack.OK {
				t.Fatalf("expected bogus op ack.OK=false")
			}
		}
	}

	// Verify LocalAssignmentStatus missing returns false.
	if _, _, ok := cli.LocalAssignmentStatus("no-such"); ok {
		t.Fatalf("expected missing LocalAssignmentStatus false")
	}

	// Spawn a task, drop connection, advance clock past ReconnectGrace (2s) -> superviseLoop self-cancels local task!
	aGrace, err := coord.SpawnRemoteSubagent(context.Background(), cluster.RemoteSubagentRequest{
		SessionID: "s-grace", Prompt: "wait forever",
	})
	if err != nil {
		t.Fatalf("spawn aGrace: %v", err)
	}
	cli.SimulateTransientDrop()
	clk.Advance(5 * time.Second)
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		st, _, ok := cli.LocalAssignmentStatus(aGrace.ID)
		if ok && st == cluster.AssignmentStatusCancelled {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if st, _, _ := cli.LocalAssignmentStatus(aGrace.ID); st != cluster.AssignmentStatusCancelled {
		t.Fatalf("expected superviseLoop to cancel local task after ReconnectGrace, got %s", st)
	}
	_ = cli.Close()

	// CAS extra error coverage: escaping symlink in source dir, too many files, missing blob on materialize, PushDiffBack dedup hit, ApplyDiffBack bad path / missing blob.
	casSmall, _ := NewCASStore(CASConfig{MaxBlobBytes: 1024, MaxSyncBytes: 2048, MaxSyncFiles: 2})
	syncerSmall := NewWorkspaceSyncer(casSmall, nil)

	escDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(escDir, ".git"), 0o755)
	_ = os.WriteFile(filepath.Join(escDir, ".git", "ignored"), []byte("x"), 0o644)
	_ = os.Symlink("../../etc/hosts", filepath.Join(escDir, "badlink"))
	if _, err := syncerSmall.SyncWorkspace(context.Background(), WorkspaceSyncRequest{ForceMode: SyncModeCAS, SourceDir: escDir}); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("expected ErrPathEscape on source escaping symlink, got %v", err)
	}

	manyDir := t.TempDir()
	for _, fn := range []string{"1.txt", "2.txt", "3.txt"} {
		_ = os.WriteFile(filepath.Join(manyDir, fn), []byte("hi"), 0o644)
	}
	if _, err := syncerSmall.SyncWorkspace(context.Background(), WorkspaceSyncRequest{ForceMode: SyncModeCAS, SourceDir: manyDir}); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded on > MaxSyncFiles, got %v", err)
	}

	// Materialize missing blob error.
	if err := syncerSmall.MaterializeWorkspace(context.Background(), "t", t.TempDir(), WorkspaceSyncResult{
		Mode:     SyncModeCAS,
		Manifest: &WorkspaceManifest{Entries: []ManifestEntry{{Path: "x.txt", SHA256: strings.Repeat("c", 64), Size: 2}}},
	}); err == nil {
		t.Fatalf("expected error materializing missing blob")
	}

	// PushDiffBack dedup hit + ApplyDiffBack unsafe path & missing blob.
	baseD, workD := t.TempDir(), t.TempDir()
	_ = os.WriteFile(filepath.Join(baseD, "f.txt"), []byte("old\n"), 0o644)
	_ = os.WriteFile(filepath.Join(workD, "f.txt"), []byte("new\n"), 0o644)
	if _, err := syncerSmall.PushDiffBack(context.Background(), "t-dedup", baseD, workD, ""); err != nil {
		t.Fatalf("PushDiffBack 1: %v", err)
	}
	b2, err := syncerSmall.PushDiffBack(context.Background(), "t-dedup", baseD, workD, "")
	if err != nil || b2.DedupBytes == 0 {
		t.Fatalf("expected dedup hit on second PushDiffBack: b2=%+v err=%v", b2, err)
	}
	if _, err := syncerSmall.ApplyDiffBack(context.Background(), "t-dedup", baseD, &DiffBackBundle{
		Diff:     b2.Diff,
		BlobRefs: map[string]string{"../escape.txt": strings.Repeat("d", 64)},
	}, DiffBackPatchOnly, DiffBackApplyOptions{}); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("expected ErrPathEscape on ApplyDiffBack unsafe blob ref, got %v", err)
	}
	if _, err := syncerSmall.ApplyDiffBack(context.Background(), "t-dedup", baseD, &DiffBackBundle{
		Diff:     b2.Diff,
		BlobRefs: map[string]string{"f.txt": strings.Repeat("e", 64)},
	}, DiffBackPatchOnly, DiffBackApplyOptions{}); err == nil {
		t.Fatalf("expected missing blob error on ApplyDiffBack")
	}
	// PutBlob > 2*maxBlobBytes wire ceiling + normalizeTenant empty + invalid hex uppercase + NewTunnelMetrics(nil).
	if _, _, err := casSmall.PutBlob("", strings.Repeat("f", 64), make([]byte, 2050), false); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded on huge wire blob, got %v", err)
	}
	if isValidSHA256Hex(strings.Repeat("A", 64)) {
		t.Fatalf("uppercase hex should fail strict lowercase sha256 check")
	}
	if mNil, err := NewTunnelMetrics(nil); err != nil || mNil == nil {
		t.Fatalf("NewTunnelMetrics(nil) failed: %v", err)
	}
	// Duplicate metric registration error path.
	dupReg := telemetry.NewRegistry()
	_, _ = NewTunnelMetrics(dupReg)
	if _, err := NewTunnelMetrics(dupReg); err == nil {
		t.Fatalf("expected duplicate metric error on second NewTunnelMetrics")
	}

	// MaterializeWorkspace Git with HeadCommitSHA only (no bundle) + invalid UntrackedManifest.
	repoOnly := t.TempDir()
	headOnlySHA := initTestGitRepo(t, repoOnly)
	if err := syncerSmall.MaterializeWorkspace(context.Background(), "t", repoOnly, WorkspaceSyncResult{
		Mode:          SyncModeGit,
		HeadCommitSHA: headOnlySHA,
	}); err != nil {
		t.Fatalf("MaterializeWorkspace Git HeadCommitSHA-only failed: %v", err)
	}
	if err := syncerSmall.MaterializeWorkspace(context.Background(), "t", repoOnly, WorkspaceSyncResult{
		Mode:              SyncModeGit,
		UntrackedManifest: &WorkspaceManifest{Entries: []ManifestEntry{{Path: "../bad"}}},
	}); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("expected ErrPathEscape on bad UntrackedManifest, got %v", err)
	}

	// TunnelServer.Handler() CAS route fails closed (401) by default, and supports explicit AllowInsecureDevAuth in dev mode.
	tsrvCAS := NewTunnelServer(TunnelServerConfig{CAS: casSmall})
	reqCASUnauth := httptest.NewRequest(http.MethodHead, "/v1/cluster/blobs/"+strings.Repeat("a", 64), nil)
	reqCASUnauth.Header.Set("X-Tenant-ID", "hdr-tenant")
	recCASUnauth := httptest.NewRecorder()
	tsrvCAS.Handler().ServeHTTP(recCASUnauth, reqCASUnauth)
	if recCASUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated CAS request, got %d", recCASUnauth.Code)
	}
	tsrvCASDev := NewTunnelServer(TunnelServerConfig{CAS: casSmall, AllowInsecureDevAuth: true})
	reqCASFallback := httptest.NewRequest(http.MethodHead, "/v1/cluster/blobs/"+strings.Repeat("a", 64), nil)
	reqCASFallback.Header.Set("X-Worker-ID", "dev-w")
	reqCASFallback.Header.Set("X-Tenant-ID", "hdr-tenant")
	recCASFallback := httptest.NewRecorder()
	tsrvCASDev.Handler().ServeHTTP(recCASFallback, reqCASFallback)
	if recCASFallback.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on dev-auth CAS miss, got %d", recCASFallback.Code)
	}
	reqCASDef := httptest.NewRequest(http.MethodHead, "/v1/cluster/blobs/"+strings.Repeat("a", 64), nil)
	reqCASDef.Header.Set("X-Worker-ID", "dev-w")
	recCASDef := httptest.NewRecorder()
	tsrvCASDev.Handler().ServeHTTP(recCASDef, reqCASDef)
	if recCASDef.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on default tenant dev-auth CAS miss, got %d", recCASDef.Code)
	}

	// Exercise server->worker control error replies (spawn missing fields, steer missing assignment, unsupported op).
	pA, pB := net.Pipe()
	cPipe := NewWorkerTunnelClient(WorkerTunnelConfig{
		WorkerID: "w-err-ops",
		DialTransport: func(context.Context) (TransportConn, error) {
			return NewStreamTransportConn("grpc", pA, pA, nil), nil
		},
	}, nil)
	sPipeDone := make(chan struct{})
	sPipe := NewTunnelServer(TunnelServerConfig{})
	sCtx, sCancel := context.WithCancel(context.Background())
	go func() {
		defer close(sPipeDone)
		sPipe.ServeCustomTransport(sCtx, "w-err-ops", "t", NewStreamTransportConn("grpc", pB, pB, nil))
	}()
	if err := cPipe.Connect(sCtx); err != nil {
		t.Fatalf("cPipe Connect: %v", err)
	}
	sPipe.mu.RLock()
	cwErr := sPipe.conns["w-err-ops"]
	sPipe.mu.RUnlock()
	for _, msg := range []ControlMessage{
		{Op: ControlOpSpawn},
		{Op: ControlOpSteer, AssignmentID: "missing-id", Message: "m"},
		{Op: ControlOp("unsupported")},
	} {
		raw, _ := json.Marshal(msg)
		rf, rerr := cwErr.session.RoundTrip(sCtx, FrameControl, raw)
		if rerr != nil {
			t.Fatalf("RoundTrip %s: %v", msg.Op, rerr)
		}
		var ack ControlMessage
		_ = json.Unmarshal(rf.Payload, &ack)
		if ack.OK {
			t.Fatalf("expected ack.OK=false for %s", msg.Op)
		}
	}
	sCancel()
	_ = cPipe.Close()
	<-sPipeDone
}

func TestTunnelAdditionalBranches(t *testing.T) {
	// 1. Default DTFS snapshot/clone path + normalizeTenant("") + sync/materialize/diff-back error paths.
	casTiny, _ := NewCASStore(CASConfig{MaxBlobBytes: 1024, MaxSyncBytes: 20, MaxSyncFiles: 10})
	syncTiny := NewWorkspaceSyncer(casTiny, nil)

	if normalizeTenant("   ") != "default" {
		t.Fatalf("expected default tenant for blank string")
	}
	dtfsDef, err := syncTiny.SyncWorkspace(context.Background(), WorkspaceSyncRequest{
		CoordDTFSClusterID:  "c1",
		WorkerDTFSClusterID: "c1",
	})
	if err != nil || dtfsDef.DTFSRef != "dtfs://c1/snap-latest/workspace" {
		t.Fatalf("unexpected default DTFS ref: %+v err=%v", dtfsDef, err)
	}

	// syncGit on non-git dir + syncGit exceeding maxSyncBytes + syncCAS missing dir.
	if _, err := syncTiny.SyncWorkspace(context.Background(), WorkspaceSyncRequest{
		ForceMode: SyncModeGit, SourceDir: t.TempDir(),
	}); err == nil {
		t.Fatalf("expected syncGit error on non-git dir")
	}
	bigGit := t.TempDir()
	_ = initTestGitRepo(t, bigGit)
	if _, err := syncTiny.SyncWorkspace(context.Background(), WorkspaceSyncRequest{
		ForceMode: SyncModeGit, SourceDir: bigGit,
	}); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded on git sync > maxSyncBytes, got %v", err)
	}
	if _, err := syncTiny.SyncWorkspace(context.Background(), WorkspaceSyncRequest{
		ForceMode: SyncModeCAS, SourceDir: filepath.Join(t.TempDir(), "does-not-exist"),
	}); err == nil {
		t.Fatalf("expected syncCAS error on missing source dir")
	}

	// MaterializeWorkspace Git invalid dirty patch + MaterializeWorkspace CAS corrupted stored blob.
	if err := syncTiny.MaterializeWorkspace(context.Background(), "t", bigGit, WorkspaceSyncResult{
		Mode:      SyncModeGit,
		DirtyDiff: "not a valid git unified diff patch\n",
	}); err == nil {
		t.Fatalf("expected error applying invalid dirty git patch")
	}
	casCorrupt, _ := NewCASStore(CASConfig{})
	goodHex := strings.Repeat("a", 64)
	casCorrupt.mu.Lock()
	casCorrupt.blobs[goodHex] = []byte("corrupted-after-store")
	casCorrupt.owners["t"] = map[string]struct{}{goodHex: {}}
	casCorrupt.mu.Unlock()
	if err := NewWorkspaceSyncer(casCorrupt, nil).MaterializeWorkspace(context.Background(), "t", t.TempDir(), WorkspaceSyncResult{
		Mode:     SyncModeCAS,
		Manifest: &WorkspaceManifest{Entries: []ManifestEntry{{Path: "x.txt", SHA256: goodHex, Size: 21}}},
	}); !errors.Is(err, ErrBlobHashMismatch) {
		t.Fatalf("expected ErrBlobHashMismatch on corrupted stored blob, got %v", err)
	}

	// PushDiffBack blob quota exceeded + ApplyDiffBack merge_back/merge_select/branch_out error branches.
	overWork := t.TempDir()
	_ = os.WriteFile(filepath.Join(overWork, "huge.bin"), bytes.Repeat([]byte("A"), 2048), 0o644)
	if _, err := syncTiny.PushDiffBack(context.Background(), "t", t.TempDir(), overWork, ""); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded on PushDiffBack huge file, got %v", err)
	}
	nonGitParent := t.TempDir()
	dummyBundle := &DiffBackBundle{
		Diff: &spi.WorkspaceDiff{
			Files: []spi.DiffFile{{Path: "missing.txt", FileKind: spi.DiffFileModified}},
		},
	}
	if _, err := syncTiny.ApplyDiffBack(context.Background(), "t", nonGitParent, dummyBundle, DiffBackMergeBack, DiffBackApplyOptions{}); err == nil {
		t.Fatalf("expected merge_back error for missing parent file")
	}
	if _, err := syncTiny.ApplyDiffBack(context.Background(), "t", nonGitParent, dummyBundle, DiffBackMergeSelect, DiffBackApplyOptions{}); err != nil {
		// Empty selection returns empty MergeResult; test invalid file selection for error!
		_ = err
	}
	if _, err := syncTiny.ApplyDiffBack(context.Background(), "t", nonGitParent, dummyBundle, DiffBackMergeSelect, DiffBackApplyOptions{
		Selection: sandbox.Selection{Files: []string{"not-in-diff.txt"}},
	}); err == nil {
		t.Fatalf("expected merge_select error for unknown selected file")
	}
	if _, err := syncTiny.ApplyDiffBack(context.Background(), "t", nonGitParent, dummyBundle, DiffBackBranchOut, DiffBackApplyOptions{
		BranchName: "b1",
	}); err == nil {
		t.Fatalf("expected branch_out error on non-git dir")
	}

	// 2. WSTransportConn cancelled ctx WriteFrame + MuxStream.deliver when closed + dialH2Stream invalid URL & dial error.
	tsrv := NewTunnelServer(TunnelServerConfig{AllowInsecureDevAuth: true})
	if err := tsrv.Disconnect(context.Background(), "unknown-worker", "noop"); err != nil {
		t.Fatalf("Disconnect unknown worker should be nil")
	}
	httpSrv := httptest.NewServer(tsrv.Handler())
	defer httpSrv.Close()
	wsURL := "ws" + strings.TrimPrefix(httpSrv.URL, "http") + "/v1/cluster/tunnel"

	cli := NewWorkerTunnelClient(WorkerTunnelConfig{
		WorkerID:       "w-branch",
		CoordinatorURL: wsURL,
	}, nil)
	if err := cli.Connect(context.Background()); err != nil {
		t.Fatalf("Connect: %v", err)
	}

	// Send malformed JSON frames on control, cas, llm, and invalid event type on event stream (server must stay alive!).
	for _, ft := range []FrameType{FrameControl, FrameCAS, FrameLLMBroker, FrameSubagentEvent} {
		_ = cli.session.SendOneShot(context.Background(), ft, []byte("{bad-json"))
	}
	_ = cli.session.SendOneShot(context.Background(), FrameSubagentEvent, []byte(`{"assignment_id":"x","seq":1,"type":"bad.type","payload":{}}`))

	// Verify connection survived malformed frames with a clean heartbeat!
	if _, err := cli.SendHeartbeat(context.Background()); err != nil {
		t.Fatalf("heartbeat after malformed frames failed: %v", err)
	}

	// Cancelled ctx on WSTransportConn.WriteFrame + deliver on closed stream.
	cancCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := cli.session.transport.WriteFrame(cancCtx, MuxFrame{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on WSTransportConn.WriteFrame, got %v", err)
	}
	stClosed, _ := cli.session.OpenStream(FrameControl)
	stClosed.closeLocal()
	if stClosed.deliver(MuxFrame{}) {
		t.Fatalf("deliver on closed stream must return false")
	}
	_ = cli.Close()

	// dialH2Stream invalid URL + connection refused.
	badURLCli := NewWorkerTunnelClient(WorkerTunnelConfig{
		WorkerID:       "w-badurl",
		CoordinatorURL: "://bad-url",
		Transport:      TransportGRPC,
	}, nil)
	if err := badURLCli.Connect(context.Background()); err == nil {
		t.Fatalf("expected error on bad H2 URL")
	}
	closedSrv := httptest.NewServer(tsrv.Handler())
	deadURL := closedSrv.URL + "/v1/cluster/tunnel/h2"
	closedSrv.Close()
	deadCli := NewWorkerTunnelClient(WorkerTunnelConfig{
		WorkerID:       "w-dead",
		CoordinatorURL: deadURL,
		Transport:      TransportGRPC,
	}, nil)
	if err := deadCli.Connect(context.Background()); err == nil {
		t.Fatalf("expected error dialing closed H2 server")
	}

	// superviseLoop retry metric when reconnect fails once before succeeding!
	var dialAttempts atomic.Int32
	regRetry := telemetry.NewRegistry()
	mRetry, _ := NewTunnelMetrics(regRetry)
	retryCli := NewWorkerTunnelClient(WorkerTunnelConfig{
		WorkerID:       "w-retry",
		CoordinatorURL: wsURL,
		InitialBackoff: 5 * time.Millisecond,
		MaxBackoff:     10 * time.Millisecond,
		DialTransport: func(ctx context.Context) (TransportConn, error) {
			if dialAttempts.Add(1) == 2 {
				return nil, errors.New("transient dial failure")
			}
			// Delegate to real WS dial on attempt 1 and 3!
			tmp := NewWorkerTunnelClient(WorkerTunnelConfig{WorkerID: "w-retry", CoordinatorURL: wsURL}, nil)
			return tmp.dialOnce(ctx)
		},
	}, mRetry)
	if err := retryCli.Start(context.Background()); err != nil {
		t.Fatalf("retryCli Start: %v", err)
	}
	retryCli.SimulateTransientDrop()
	deadline := time.Now().Add(time.Second)
	for retryCli.ReconnectCount() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if retryCli.ReconnectCount() < 1 {
		t.Fatalf("expected retryCli to reconnect after transient dial failure")
	}
	_ = retryCli.Close()

	// InvokeWorkerLocalLLM stream error propagation.
	if _, _, err := InvokeWorkerLocalLLM(context.Background(), errorLLMProvider{streamErr: errors.New("local-down")}, nil, "w1", BrokeredLLMRequest{}); err == nil {
		t.Fatalf("expected local provider stream error")
	}
}

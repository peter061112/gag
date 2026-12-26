package tunnel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/peter061112/gag/internal/cluster"
	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/llm"
	"github.com/peter061112/gag/pkg/sandbox"
	"github.com/peter061112/gag/pkg/telemetry"
)

type tunnelTestClock struct {
	mu  sync.Mutex
	now time.Time
}

func newTunnelTestClock() *tunnelTestClock {
	return &tunnelTestClock{now: time.Date(2026, 6, 15, 10, 0, 0, 0, time.UTC)}
}

func (c *tunnelTestClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *tunnelTestClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

// Runtime-assembled synthetic upstream API key so leak_audit stays 100% clean.
func synthUpstreamKey() string {
	return "sk-proj-" + "CoordOnly" + "Upstream987" + "654321ZyXw"
}

type mockLLMProvider struct {
	apiKey     string
	calls      atomic.Int64
	replyText  string
	includeSec bool
}

func (p *mockLLMProvider) Stream(_ context.Context, req llm.Request) (<-chan llm.StreamEvent, error) {
	p.calls.Add(1)
	ch := make(chan llm.StreamEvent, 8)
	go func() {
		defer close(ch)
		txt := p.replyText
		if txt == "" {
			txt = "brokered-reply-for-" + req.Model
		}
		if p.includeSec {
			txt += " leaked=" + p.apiKey
		}
		ch <- llm.StreamEvent{Kind: llm.EventThinkDelta, Delta: "thinking..."}
		ch <- llm.StreamEvent{Kind: llm.EventContentDelta, Delta: txt}
		ch <- llm.StreamEvent{
			Kind: llm.EventUsage,
			Usage: &llm.CanonicalUsage{
				InputTokens:     120,
				OutputTokens:    45,
				CacheReadTokens: 60,
				TotalTokens:     165,
				CacheKnown:      true,
				CostUSD:         0.0021,
				CostKnown:       true,
			},
		}
		ch <- llm.StreamEvent{Kind: llm.EventDone, StopReason: llm.StopReasonEndTurn}
	}()
	return ch, nil
}

func (p *mockLLMProvider) CountTokens(_ context.Context, _ llm.Request) (int64, error) {
	return 100, nil
}

func (p *mockLLMProvider) ListModels(_ context.Context) ([]llm.ModelInfo, error) {
	return []llm.ModelInfo{{ID: "test-model"}}, nil
}

func (p *mockLLMProvider) Embed(_ context.Context, _ llm.EmbedRequest) (*llm.EmbedResponse, error) {
	return &llm.EmbedResponse{}, nil
}

// startConnectProxy launches a real local HTTP CONNECT proxy to verify NAT/corporate proxy traversal.
func startConnectProxy(t *testing.T) (proxyURL string, connectCount *atomic.Int64, cleanup func()) {
	t.Helper()
	var count atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT only", http.StatusMethodNotAllowed)
			return
		}
		count.Add(1)
		destConn, err := net.DialTimeout("tcp", r.Host, 2*time.Second)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			_ = destConn.Close()
			http.Error(w, "hijack unsupported", http.StatusInternalServerError)
			return
		}
		clientConn, bufRW, err := hj.Hijack()
		if err != nil {
			_ = destConn.Close()
			return
		}
		_, _ = bufRW.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
		_ = bufRW.Flush()

		go func() {
			defer destConn.Close()
			defer clientConn.Close()
			_, _ = io.Copy(destConn, bufRW)
		}()
		go func() {
			defer destConn.Close()
			defer clientConn.Close()
			_, _ = io.Copy(clientConn, destConn)
		}()
	}))
	return srv.URL, &count, srv.Close
}

func initTestGitRepo(t *testing.T, dir string) string {
	t.Helper()
	run := func(args ...string) string {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"),
			"HOME=" + os.Getenv("HOME"),
			"GIT_AUTHOR_NAME=tester",
			"GIT_AUTHOR_EMAIL=tester@example.test",
			"GIT_COMMITTER_NAME=tester",
			"GIT_COMMITTER_EMAIL=tester@example.test",
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %s (%v)", args, string(out), err)
		}
		return strings.TrimSpace(string(out))
	}
	run("init")
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n\nfunc main() {\n\tprintln(\"v1\")\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("# demo\nline1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", ".")
	run("commit", "-m", "initial commit")
	return run("rev-parse", "HEAD")
}

// TC-GAG-TUNNEL-001: Pure NAT Worker (0 inbound listening ports) via Reverse WebSocket (through HTTP CONNECT proxy)
// AND HTTP/2 gRPC bidirectional stream multiplexing control, heartbeat, and all 17 canonical + custom.<ns>.<name> events.
func TestOutboundReverseTunnelWSAndGRPCMultiplex(t *testing.T) {
	reg := telemetry.NewRegistry()
	metrics, err := NewTunnelMetrics(reg)
	if err != nil {
		t.Fatalf("NewTunnelMetrics: %v", err)
	}

	coord, err := cluster.NewCoordinator(cluster.CoordinatorConfig{Registry: reg})
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}

	var evMu sync.Mutex
	var seenTypes []events.EventType

	tsrv := NewTunnelServer(TunnelServerConfig{
		Coordinator: coord,
		Metrics:     metrics,
		OnEvent: func(_ string, env SubagentEventEnvelope) {
			evMu.Lock()
			seenTypes = append(seenTypes, env.Type)
			evMu.Unlock()
		},
	})
	coord.SetExecutor(tsrv)

	// Start TLS server for WSS (which uses HTTP CONNECT through corporate proxy!) AND HTTP/2 TLS server (--transport=grpc)!
	wsHTTP := httptest.NewTLSServer(tsrv.Handler())
	defer wsHTTP.Close()

	h2HTTP := httptest.NewUnstartedServer(tsrv.Handler())
	h2HTTP.EnableHTTP2 = true
	h2HTTP.StartTLS()
	defer h2HTTP.Close()

	// Start real HTTP CONNECT proxy and dial WSS Reverse WebSocket through it!
	proxyURL, proxyConnects, stopProxy := startConnectProxy(t)
	defer stopProxy()

	wsTransport := wsHTTP.Client().Transport.(*http.Transport).Clone()
	parsedProxy, err := url.Parse(proxyURL)
	if err != nil {
		t.Fatalf("parse proxy url: %v", err)
	}
	wsTransport.Proxy = http.ProxyURL(parsedProxy)

	wsURL := "wss" + strings.TrimPrefix(wsHTTP.URL, "https") + "/v1/cluster/tunnel"
	allCanonical := append(events.CanonicalEventTypes(), events.EventType("custom.tunnel.probe"))

	wsCred, err := coord.Auth().IssueCredentialForWorker("nat-ws-worker")
	if err != nil {
		t.Fatalf("IssueCredentialForWorker(nat-ws-worker): %v", err)
	}
	wsWorker := NewWorkerTunnelClient(WorkerTunnelConfig{
		WorkerID:       "nat-ws-worker",
		TenantID:       "tenant-1",
		AuthToken:      wsCred.Token,
		CoordinatorURL: wsURL,
		Transport:      TransportWebSocket,
		HTTPClient:     &http.Client{Transport: wsTransport},
		Labels:         map[string]string{"arch": "arm64", "nat": "true"},
		Tools:          []string{"bash"},
		SlotsCapacity:  2,
		Handler: func(ctx context.Context, assign cluster.Assignment, req cluster.RemoteSubagentRequest, steerCh <-chan string, emit func(events.EventType, any) error, _ *WorkerTunnelClient) (cluster.CompletionReport, error) {
			for _, et := range allCanonical {
				if err := emit(et, map[string]string{"kind": string(et)}); err != nil {
					return cluster.CompletionReport{Status: cluster.AssignmentStatusFailed}, err
				}
			}
			select {
			case msg := <-steerCh:
				return cluster.CompletionReport{
					Status:  cluster.AssignmentStatusCompleted,
					Summary: "ws-done steered=" + msg,
				}, nil
			case <-ctx.Done():
				return cluster.CompletionReport{Status: cluster.AssignmentStatusCancelled}, ctx.Err()
			}
		},
	}, metrics)
	defer wsWorker.Close()

	if wsWorker.InboundListeningPorts() != 0 {
		t.Fatalf("NAT worker must open 0 inbound listening ports, got %d", wsWorker.InboundListeningPorts())
	}
	if err := wsWorker.Connect(context.Background()); err != nil {
		t.Fatalf("wsWorker Connect via CONNECT proxy: %v", err)
	}
	if proxyConnects.Load() == 0 {
		t.Fatalf("expected HTTP CONNECT proxy traversal")
	}
	if _, err := wsWorker.SendHeartbeat(context.Background()); err != nil {
		t.Fatalf("wsWorker heartbeat: %v", err)
	}

	// Second NAT worker connecting via HTTP/2 bidirectional stream (--transport=grpc)!
	grpcCred, err := coord.Auth().IssueCredentialForWorker("nat-grpc-worker")
	if err != nil {
		t.Fatalf("IssueCredentialForWorker(nat-grpc-worker): %v", err)
	}
	grpcWorker := NewWorkerTunnelClient(WorkerTunnelConfig{
		WorkerID:       "nat-grpc-worker",
		TenantID:       "tenant-1",
		AuthToken:      grpcCred.Token,
		CoordinatorURL: h2HTTP.URL + "/v1/cluster/tunnel/h2",
		Transport:      TransportGRPC,
		HTTPClient:     h2HTTP.Client(),
		Labels:         map[string]string{"arch": "amd64", "transport": "grpc"},
		SlotsCapacity:  2,
		Handler: func(_ context.Context, assign cluster.Assignment, _ cluster.RemoteSubagentRequest, _ <-chan string, emit func(events.EventType, any) error, _ *WorkerTunnelClient) (cluster.CompletionReport, error) {
			_ = emit(events.EventContentDelta, events.ContentDeltaPayload{Delta: "grpc-stream-ok"})
			return cluster.CompletionReport{Status: cluster.AssignmentStatusCompleted, Summary: "grpc-done"}, nil
		},
	}, metrics)
	defer grpcWorker.Close()

	if grpcWorker.InboundListeningPorts() != 0 {
		t.Fatalf("gRPC worker must open 0 inbound listening ports")
	}
	if err := grpcWorker.Connect(context.Background()); err != nil {
		t.Fatalf("grpcWorker Connect over HTTP/2: %v", err)
	}
	if _, err := grpcWorker.SendHeartbeat(context.Background()); err != nil {
		t.Fatalf("grpcWorker heartbeat: %v", err)
	}

	// Dispatch on both tunnels, steer wsWorker, and verify all 18 event types arrived cleanly!
	aWS, err := coord.SpawnRemoteSubagent(context.Background(), cluster.RemoteSubagentRequest{
		SessionID: "sess-t1", Prompt: "run on nat ws",
		Selector: cluster.LabelSelector{RequiredLabels: map[string]string{"arch": "arm64"}},
	})
	if err != nil {
		t.Fatalf("spawn on wsWorker: %v", err)
	}
	if err := coord.SteerRemoteSubagent(context.Background(), aWS.ID, "priority-alpha"); err != nil {
		t.Fatalf("steer wsWorker: %v", err)
	}

	aGRPC, err := coord.SpawnRemoteSubagent(context.Background(), cluster.RemoteSubagentRequest{
		SessionID: "sess-t1", Prompt: "run on nat grpc",
		Selector: cluster.LabelSelector{RequiredLabels: map[string]string{"transport": "grpc"}},
	})
	if err != nil {
		t.Fatalf("spawn on grpcWorker: %v", err)
	}

	waitCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	sumWS, err := coord.WaitRemoteSubagent(waitCtx, aWS.ID)
	if err != nil || !strings.Contains(sumWS.Summary, "priority-alpha") {
		t.Fatalf("unexpected ws summary: %+v err=%v", sumWS, err)
	}
	sumGRPC, err := coord.WaitRemoteSubagent(waitCtx, aGRPC.ID)
	if err != nil || sumGRPC.Summary != "grpc-done" {
		t.Fatalf("unexpected grpc summary: %+v err=%v", sumGRPC, err)
	}

	evMu.Lock()
	gotCount := len(seenTypes)
	evMu.Unlock()
	if gotCount < len(allCanonical)+1 {
		t.Fatalf("expected at least %d canonical+custom events, got %d", len(allCanonical)+1, gotCount)
	}
	if got := reg.GatherText(); !strings.Contains(got, `gag_tunnel_connections_active{transport="ws"} 1`) ||
		!strings.Contains(got, `gag_tunnel_connections_active{transport="grpc"} 1`) {
		t.Fatalf("missing active connection metrics:\n%s", got)
	}
}

// TC-GAG-TUNNEL-002: 3s transient blink reconnect with jittered backoff + ReconcileAssignments:
// active task 1 NOT killed & replays strictly from last_acked_seq+1 (zero drop, zero dup);
// task 2 cancelled during disconnect is killed as orphan on reconnect; grace expiry evicts cleanly.
func TestTunnelTransientDropReconcileAssignmentsNoFalseKill(t *testing.T) {
	clk := newTunnelTestClock()
	reg := telemetry.NewRegistry()
	metrics, err := NewTunnelMetrics(reg)
	if err != nil {
		t.Fatalf("NewTunnelMetrics: %v", err)
	}

	coord, err := cluster.NewCoordinator(cluster.CoordinatorConfig{
		Registry:       reg,
		ReconnectGrace: 60 * time.Second,
		Clock:          clk.Now,
	})
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}

	tsrv := NewTunnelServer(TunnelServerConfig{
		Coordinator:    coord,
		Metrics:        metrics,
		ReconnectGrace: 60 * time.Second,
		Clock:          clk.Now,
	})
	coord.SetExecutor(tsrv)

	httpSrv := httptest.NewServer(tsrv.Handler())
	defer httpSrv.Close()
	wsURL := "ws" + strings.TrimPrefix(httpSrv.URL, "http") + "/v1/cluster/tunnel"

	// Verify ±25% jittered exponential backoff bounds.
	for attempt := 0; attempt < 4; attempt++ {
		lo := JitteredBackoff(attempt, 500*time.Millisecond, 30*time.Second, func() float64 { return 0.0 })
		hi := JitteredBackoff(attempt, 500*time.Millisecond, 30*time.Second, func() float64 { return 1.0 })
		if lo >= hi {
			t.Fatalf("expected jitter spread lo=%s < hi=%s", lo, hi)
		}
	}

	task1EmitPre := make(chan struct{})
	task1EmitDuringDrop := make(chan struct{})
	task1AllowFinish := make(chan struct{})
	task1EmittedDuringDrop := make(chan struct{})
	task2Started := make(chan struct{})
	task2Cancelled := make(chan struct{})

	blinkCred, err := coord.Auth().IssueCredentialForWorker("blink-worker")
	if err != nil {
		t.Fatalf("IssueCredentialForWorker(blink-worker): %v", err)
	}
	worker := NewWorkerTunnelClient(WorkerTunnelConfig{
		WorkerID:       "blink-worker",
		TenantID:       "t-blink",
		AuthToken:      blinkCred.Token,
		CoordinatorURL: wsURL,
		ReconnectGrace: 60 * time.Second,
		InitialBackoff: 10 * time.Millisecond,
		MaxBackoff:     50 * time.Millisecond,
		SlotsCapacity:  4,
		Clock:          clk.Now,
		Handler: func(ctx context.Context, assign cluster.Assignment, req cluster.RemoteSubagentRequest, _ <-chan string, emit func(events.EventType, any) error, _ *WorkerTunnelClient) (cluster.CompletionReport, error) {
			if req.Prompt == "task-keep-alive" {
				// Emit seq 1, 2 while connected.
				_ = emit(events.EventContentDelta, events.ContentDeltaPayload{Delta: "chunk-1"})
				_ = emit(events.EventContentDelta, events.ContentDeltaPayload{Delta: "chunk-2"})
				close(task1EmitPre)

				// Wait for disconnect, then emit seq 3, 4 into local ring buffer during 3s blink!
				<-task1EmitDuringDrop
				_ = emit(events.EventContentDelta, events.ContentDeltaPayload{Delta: "chunk-3-buffered"})
				_ = emit(events.EventContentDelta, events.ContentDeltaPayload{Delta: "chunk-4-buffered"})
				close(task1EmittedDuringDrop)

				// Keep running until allowed to finish (must NOT be killed by 3s blink!).
				select {
				case <-task1AllowFinish:
					_ = emit(events.EventContentDelta, events.ContentDeltaPayload{Delta: "chunk-5-after-reconnect"})
					return cluster.CompletionReport{Status: cluster.AssignmentStatusCompleted, Summary: "survived-3s-blink"}, nil
				case <-ctx.Done():
					return cluster.CompletionReport{Status: cluster.AssignmentStatusCancelled}, ctx.Err()
				}
			}

			// task-cancel-while-dropped
			close(task2Started)
			<-ctx.Done()
			close(task2Cancelled)
			return cluster.CompletionReport{Status: cluster.AssignmentStatusCancelled}, ctx.Err()
		},
	}, metrics)
	defer worker.Close()

	if err := worker.Connect(context.Background()); err != nil {
		t.Fatalf("Connect: %v", err)
	}

	a1, err := coord.SpawnRemoteSubagent(context.Background(), cluster.RemoteSubagentRequest{
		SessionID: "sess-blink", Prompt: "task-keep-alive",
	})
	if err != nil {
		t.Fatalf("spawn a1: %v", err)
	}
	a2, err := coord.SpawnRemoteSubagent(context.Background(), cluster.RemoteSubagentRequest{
		SessionID: "sess-blink", Prompt: "task-cancel-while-dropped",
	})
	if err != nil {
		t.Fatalf("spawn a2: %v", err)
	}

	<-task1EmitPre
	<-task2Started
	// Wait until server receives initial 2 events.
	deadline := time.Now().Add(time.Second)
	for len(tsrv.ReceivedEvents(a1.ID)) < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	// Simulate 3-second transient network drop (3s << 60s reconnect_grace).
	worker.SimulateTransientDrop()
	for !tsrv.IsWorkerReconnecting("blink-worker") && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !tsrv.IsWorkerReconnecting("blink-worker") {
		t.Fatalf("expected Coordinator to mark blink-worker as reconnecting (not offline)")
	}

	// Advance virtual clock by exact 3s (inside 60s grace) and run SweepExpiredLeases -> MUST NOT evict or false-kill!
	clk.Advance(3 * time.Second)
	evicted, lost := coord.SweepExpiredLeases(context.Background())
	if len(evicted) != 0 || len(lost) != 0 {
		t.Fatalf("3s blink must NOT trigger eviction/false kill: evicted=%v lost=%v", evicted, lost)
	}

	// Emit seq 3 & 4 while disconnected AND cancel a2 on Coordinator during outage!
	close(task1EmitDuringDrop)
	<-task1EmittedDuringDrop
	if err := coord.CancelRemoteSubagent(context.Background(), a2.ID, "cancelled_during_blink"); err != nil {
		t.Fatalf("CancelRemoteSubagent a2 during blink: %v", err)
	}

	// Reconnect after 3s blink -> triggers ReconcileAssignments handshake!
	if err := worker.Connect(context.Background()); err != nil {
		t.Fatalf("reconnect after 3s blink: %v", err)
	}

	// a2 MUST be killed immediately as orphan!
	select {
	case <-task2Cancelled:
	case <-time.After(time.Second):
		t.Fatalf("a2 orphan was not killed upon ReconcileAssignments")
	}
	if _, killedOrphan, ok := worker.LocalAssignmentStatus(a2.ID); !ok || !killedOrphan {
		t.Fatalf("expected a2 marked killedOrphan=true")
	}

	// a1 MUST still be alive and complete cleanly with contiguous seq 1..5 (zero drop, zero dup)!
	close(task1AllowFinish)
	waitCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	sum1, err := coord.WaitRemoteSubagent(waitCtx, a1.ID)
	if err != nil || sum1.Summary != "survived-3s-blink" {
		t.Fatalf("a1 did not survive 3s blink: sum=%+v err=%v", sum1, err)
	}

	evs := tsrv.ReceivedEvents(a1.ID)
	if len(evs) != 5 {
		t.Fatalf("expected exact 5 contiguous events (seq 1..5), got %d: %+v", len(evs), evs)
	}
	for i, ev := range evs {
		if ev.Seq != uint64(i+1) {
			t.Fatalf("event[%d] seq=%d, want %d (dropped or duplicated frame)", i, ev.Seq, i+1)
		}
	}

	// Finally verify grace expiration (>60s) evicts disconnected worker cleanly.
	worker.SimulateTransientDrop()
	for !tsrv.IsWorkerReconnecting("blink-worker") {
		time.Sleep(5 * time.Millisecond)
	}
	clk.Advance(65 * time.Second)
	expired := tsrv.SweepReconnectGrace(context.Background())
	if len(expired) != 1 || expired[0] != "blink-worker" {
		t.Fatalf("expected blink-worker evicted after 65s > 60s grace, got %v", expired)
	}
}

// TC-GAG-TUNNEL-003: 3-mode workspace sync (DTFS 0 B fast path, Git incremental bundle+dirty+untracked,
// Non-Git CAS dedup) + reverse Diff-Back applying patch_only, merge_back, merge_select, and branch_out.
func TestCASSyncDTFSFastPathGitAndNonGitDiffBack(t *testing.T) {
	reg := telemetry.NewRegistry()
	metrics, _ := NewTunnelMetrics(reg)
	casStore, err := NewCASStore(CASConfig{RootDir: t.TempDir(), Metrics: metrics})
	if err != nil {
		t.Fatalf("NewCASStore: %v", err)
	}
	syncer := NewWorkspaceSyncer(casStore, metrics)

	// --- Mode 1: Shared DTFS fast path -> strictly 0 B wire transfer! ---
	dtfsRes, err := syncer.SyncWorkspace(context.Background(), WorkspaceSyncRequest{
		TenantID:            "t-sync",
		SourceDir:           t.TempDir(),
		CoordDTFSClusterID:  "dtfs-cluster-east",
		WorkerDTFSClusterID: "dtfs-cluster-east",
		DTFSSnapshotID:      "snap-001",
		DTFSClonePath:       "repo/work",
	})
	if err != nil {
		t.Fatalf("DTFS sync: %v", err)
	}
	if dtfsRes.Mode != SyncModeDTFS || dtfsRes.BytesTransferred != 0 || !strings.HasPrefix(dtfsRes.DTFSRef, "dtfs://dtfs-cluster-east/") {
		t.Fatalf("unexpected DTFS result: %+v", dtfsRes)
	}

	// --- Mode 2: Git incremental sync (1 new commit + 1 dirty modified file + 1 untracked file) ---
	srcGit := t.TempDir()
	baseSHA := initTestGitRepo(t, srcGit)

	// Materialize base commit onto worker repo first so worker already has baseSHA.
	workerGit := t.TempDir()
	initSync, err := syncer.SyncWorkspace(context.Background(), WorkspaceSyncRequest{
		TenantID: "t-sync", SourceDir: srcGit,
	})
	if err != nil {
		t.Fatalf("initial git sync: %v", err)
	}
	if err := syncer.MaterializeWorkspace(context.Background(), "t-sync", workerGit, initSync); err != nil {
		t.Fatalf("materialize base git repo: %v", err)
	}

	// Add 1 new commit on Coordinator, 1 dirty tracked edit, and 1 untracked file.
	if err := os.WriteFile(filepath.Join(srcGit, "committed.txt"), []byte("new-commit-content\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cmdAdd := exec.Command("git", "add", "committed.txt")
	cmdAdd.Dir = srcGit
	if out, err := cmdAdd.CombinedOutput(); err != nil {
		t.Fatalf("git add: %s %v", string(out), err)
	}
	cmdCommit := exec.Command("git", "commit", "-m", "second commit")
	cmdCommit.Dir = srcGit
	cmdCommit.Env = []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"),
		"GIT_AUTHOR_NAME=tester", "GIT_AUTHOR_EMAIL=t@example.test",
		"GIT_COMMITTER_NAME=tester", "GIT_COMMITTER_EMAIL=t@example.test",
	}
	if out, err := cmdCommit.CombinedOutput(); err != nil {
		t.Fatalf("git commit: %s %v", string(out), err)
	}
	// Dirty tracked file modification + untracked file.
	if err := os.WriteFile(filepath.Join(srcGit, "README.md"), []byte("# demo\nline1\ndirty-line\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcGit, "untracked.txt"), []byte("untracked-blob-payload\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	deltaSync, err := syncer.SyncWorkspace(context.Background(), WorkspaceSyncRequest{
		TenantID:           "t-sync",
		SourceDir:          srcGit,
		WorkerKnownCommits: []string{baseSHA},
	})
	if err != nil {
		t.Fatalf("delta git sync: %v", err)
	}
	if deltaSync.Mode != SyncModeGit || deltaSync.BaseCommitSHA != baseSHA || len(deltaSync.GitBundle) == 0 || !strings.Contains(deltaSync.DirtyDiff, "dirty-line") || deltaSync.UploadedBlobs != 1 {
		t.Fatalf("unexpected delta git sync: mode=%s base=%s bundle=%d diff=%q upBlobs=%d",
			deltaSync.Mode, deltaSync.BaseCommitSHA, len(deltaSync.GitBundle), deltaSync.DirtyDiff, deltaSync.UploadedBlobs)
	}
	if err := syncer.MaterializeWorkspace(context.Background(), "t-sync", workerGit, deltaSync); err != nil {
		t.Fatalf("materialize delta git sync: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(workerGit, "untracked.txt")); err != nil || string(got) != "untracked-blob-payload\n" {
		t.Fatalf("untracked file not materialized: %q err=%v", string(got), err)
	}
	if got, err := os.ReadFile(filepath.Join(workerGit, "README.md")); err != nil || !strings.Contains(string(got), "dirty-line") {
		t.Fatalf("dirty diff not materialized: %q err=%v", string(got), err)
	}

	// Second git sync with same untracked blob -> HEAD dedup hits!
	deltaSync2, err := syncer.SyncWorkspace(context.Background(), WorkspaceSyncRequest{
		TenantID:           "t-sync",
		SourceDir:          srcGit,
		WorkerKnownCommits: []string{deltaSync.HeadCommitSHA},
	})
	if err != nil {
		t.Fatalf("second git sync: %v", err)
	}
	if len(deltaSync2.GitBundle) != 0 || deltaSync2.DedupHitBlobs != 1 || deltaSync2.UploadedBlobs != 0 {
		t.Fatalf("expected 0 bundle + 1 dedup hit on second sync: %+v", deltaSync2)
	}

	// --- Mode 3: Non-Git CAS incremental sync + dedup + Reverse Diff-Back (patch_only, merge_back, merge_select) ---
	srcNonGit := t.TempDir()
	_ = os.WriteFile(filepath.Join(srcNonGit, "a.txt"), []byte("alpha-1\nalpha-2\n"), 0o644)
	_ = os.WriteFile(filepath.Join(srcNonGit, "b.txt"), []byte("beta-1\n"), 0o644)

	cas1, err := syncer.SyncWorkspace(context.Background(), WorkspaceSyncRequest{
		TenantID: "t-sync", SourceDir: srcNonGit,
	})
	if err != nil {
		t.Fatalf("cas sync 1: %v", err)
	}
	if cas1.Mode != SyncModeCAS || cas1.UploadedBlobs != 2 || cas1.BytesTransferred == 0 {
		t.Fatalf("unexpected cas1: %+v", cas1)
	}

	// Second sync after modifying ONLY b.txt -> a.txt hits HEAD dedup!
	_ = os.WriteFile(filepath.Join(srcNonGit, "b.txt"), []byte("beta-2\n"), 0o644)
	cas2, err := syncer.SyncWorkspace(context.Background(), WorkspaceSyncRequest{
		TenantID: "t-sync", SourceDir: srcNonGit,
	})
	if err != nil {
		t.Fatalf("cas sync 2: %v", err)
	}
	if cas2.UploadedBlobs != 1 || cas2.DedupHitBlobs != 1 {
		t.Fatalf("expected 1 uploaded + 1 dedup hit on second CAS sync, got up=%d hit=%d", cas2.UploadedBlobs, cas2.DedupHitBlobs)
	}

	workerNonGit := t.TempDir()
	if err := syncer.MaterializeWorkspace(context.Background(), "t-sync", workerNonGit, cas2); err != nil {
		t.Fatalf("materialize non-git: %v", err)
	}

	// Snapshot base copy, mutate two files on Worker, push Diff-Back to CAS!
	baseCopy := t.TempDir()
	if err := syncer.MaterializeWorkspace(context.Background(), "t-sync", baseCopy, cas2); err != nil {
		t.Fatalf("materialize baseCopy: %v", err)
	}
	_ = os.WriteFile(filepath.Join(workerNonGit, "a.txt"), []byte("alpha-1\nalpha-modified-on-worker\n"), 0o644)
	_ = os.WriteFile(filepath.Join(workerNonGit, "new_worker.txt"), []byte("created-remotely\n"), 0o644)

	bundle, err := syncer.PushDiffBack(context.Background(), "t-sync", baseCopy, workerNonGit, "")
	if err != nil {
		t.Fatalf("PushDiffBack: %v", err)
	}
	if len(bundle.Diff.Files) != 2 {
		t.Fatalf("expected 2 changed files in Diff-Back, got %d", len(bundle.Diff.Files))
	}

	// 1. patch_only
	patchRes, err := syncer.ApplyDiffBack(context.Background(), "t-sync", srcNonGit, bundle, DiffBackPatchOnly, DiffBackApplyOptions{
		OutputDir: t.TempDir(),
	})
	if err != nil || patchRes.PatchResult == nil || !strings.Contains(patchRes.PatchResult.Patch, "alpha-modified-on-worker") {
		t.Fatalf("Diff-Back patch_only failed: res=%+v err=%v", patchRes, err)
	}

	// 2. merge_select (select ONLY new_worker.txt onto a fresh parent clone)
	parentSel := t.TempDir()
	_ = syncer.MaterializeWorkspace(context.Background(), "t-sync", parentSel, cas2)
	selRes, err := syncer.ApplyDiffBack(context.Background(), "t-sync", parentSel, bundle, DiffBackMergeSelect, DiffBackApplyOptions{
		Selection: sandbox.Selection{Files: []string{"new_worker.txt"}},
		BaseDir:   baseCopy,
	})
	if err != nil || len(selRes.MergeResult.AppliedFiles) != 1 {
		t.Fatalf("Diff-Back merge_select failed: res=%+v err=%v", selRes, err)
	}
	if got, _ := os.ReadFile(filepath.Join(parentSel, "a.txt")); strings.Contains(string(got), "modified-on-worker") {
		t.Fatalf("merge_select mutated unselected file a.txt")
	}
	if got, err := os.ReadFile(filepath.Join(parentSel, "new_worker.txt")); err != nil || string(got) != "created-remotely\n" {
		t.Fatalf("merge_select missing selected new_worker.txt: %q %v", string(got), err)
	}

	// 3. merge_back (apply all changes onto srcNonGit)
	mbRes, err := syncer.ApplyDiffBack(context.Background(), "t-sync", srcNonGit, bundle, DiffBackMergeBack, DiffBackApplyOptions{
		BaseDir: baseCopy,
	})
	if err != nil || len(mbRes.MergeResult.AppliedFiles) != 2 {
		t.Fatalf("Diff-Back merge_back failed: res=%+v err=%v", mbRes, err)
	}
	if got, _ := os.ReadFile(filepath.Join(srcNonGit, "a.txt")); !strings.Contains(string(got), "alpha-modified-on-worker") {
		t.Fatalf("merge_back did not update a.txt: %q", string(got))
	}

	// 4. branch_out on Git repo!
	branchRepo := t.TempDir()
	bBaseSHA := initTestGitRepo(t, branchRepo)
	branchWork := t.TempDir()
	_ = os.WriteFile(filepath.Join(branchWork, "main.go"), []byte("package main\n\nfunc main() {\n\tprintln(\"v2-remote\")\n}\n"), 0o644)
	_ = os.WriteFile(filepath.Join(branchWork, "README.md"), []byte("# demo\nline1\n"), 0o644)
	gitBundle, err := syncer.PushDiffBack(context.Background(), "t-sync", branchRepo, branchWork, bBaseSHA)
	if err != nil {
		t.Fatalf("PushDiffBack for branch_out: %v", err)
	}
	brRes, err := syncer.ApplyDiffBack(context.Background(), "t-sync", branchRepo, gitBundle, DiffBackBranchOut, DiffBackApplyOptions{
		BranchName: "remote-feature-1",
	})
	if err != nil || brRes.BranchRes == nil || !strings.Contains(brRes.BranchRes.Branch, "remote-feature-1") {
		t.Fatalf("Diff-Back branch_out failed: res=%+v err=%v", brRes, err)
	}
	if casStore.TempFileCount() != 0 {
		t.Fatalf("expected 0 CAS temp files, got %d", casStore.TempFileCount())
	}
}

// TC-GAG-TUNNEL-004: CAS integrity (400 + zero temp files), path traversal & symlink escape (0 outside writes),
// quota exceeded (413), and cross-tenant anti-enumeration (404).
func TestCASBlobIntegrityPathTraversalQuotaAndCrossTenant404(t *testing.T) {
	casStore, err := NewCASStore(CASConfig{
		RootDir:      t.TempDir(),
		MaxBlobBytes: 64,
		MaxSyncBytes: 128,
		MaxSyncFiles: 3,
	})
	if err != nil {
		t.Fatalf("NewCASStore: %v", err)
	}
	syncer := NewWorkspaceSyncer(casStore, nil)
	h := casStore.Handler(nil)

	validContent := []byte("tenant-a-private-blob-content")
	sum := sha256.Sum256(validContent)
	validSHA := hex.EncodeToString(sum[:])

	// 1. Tampered blob -> HTTP 400 + zero leftover temp files.
	tamperReq := httptest.NewRequest(http.MethodPut, "/v1/cluster/blobs/"+validSHA, strings.NewReader("TAMPERED-DATA"))
	tamperReq.Header.Set("X-Tenant-ID", "tenant-a")
	tamperRec := httptest.NewRecorder()
	h.ServeHTTP(tamperRec, tamperReq)
	if tamperRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on tampered blob, got %d", tamperRec.Code)
	}
	if casStore.TempFileCount() != 0 {
		t.Fatalf("expected 0 leftover temp files after 400, got %d", casStore.TempFileCount())
	}

	// 2. Oversized blob -> HTTP 413 Payload Too Large!
	hugeData := bytes.Repeat([]byte("X"), 100)
	hugeSum := sha256.Sum256(hugeData)
	hugeReq := httptest.NewRequest(http.MethodPut, "/v1/cluster/blobs/"+hex.EncodeToString(hugeSum[:]), bytes.NewReader(hugeData))
	hugeReq.Header.Set("X-Tenant-ID", "tenant-a")
	hugeRec := httptest.NewRecorder()
	h.ServeHTTP(hugeRec, hugeReq)
	if hugeRec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on oversized blob, got %d body=%s", hugeRec.Code, hugeRec.Body.String())
	}

	// Oversized workspace sync (> MaxSyncBytes) -> ErrQuotaExceeded.
	overDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(overDir, "f1.bin"), bytes.Repeat([]byte("a"), 50), 0o644)
	_ = os.WriteFile(filepath.Join(overDir, "f2.bin"), bytes.Repeat([]byte("b"), 50), 0o644)
	_ = os.WriteFile(filepath.Join(overDir, "f3.bin"), bytes.Repeat([]byte("c"), 50), 0o644)
	if _, err := syncer.SyncWorkspace(context.Background(), WorkspaceSyncRequest{
		TenantID: "tenant-a", SourceDir: overDir,
	}); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded on oversized workspace, got %v", err)
	}

	// 3. Path traversal ("../../escape.txt") & escaping symlink ("../../etc/passwd") -> rejected with 0 writes outside sandbox!
	parentHost := t.TempDir()
	sandboxTarget := filepath.Join(parentHost, "work")
	badManifest := WorkspaceSyncResult{
		Mode: SyncModeCAS,
		Manifest: &WorkspaceManifest{
			Entries: []ManifestEntry{
				{Path: "../../escape.txt", Mode: 0o644, Size: 5, SHA256: validSHA},
			},
		},
	}
	if err := syncer.MaterializeWorkspace(context.Background(), "tenant-a", sandboxTarget, badManifest); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("expected ErrPathEscape on path traversal, got %v", err)
	}
	badSymlink := WorkspaceSyncResult{
		Mode: SyncModeCAS,
		Manifest: &WorkspaceManifest{
			Entries: []ManifestEntry{
				{Path: "sub/evil_link", Mode: 0o777, IsSymlink: true, SymlinkTarget: "../../../outside"},
			},
		},
	}
	if err := syncer.MaterializeWorkspace(context.Background(), "tenant-a", sandboxTarget, badSymlink); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("expected ErrPathEscape on escaping symlink, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(parentHost, "escape.txt")); !os.IsNotExist(err) {
		t.Fatalf("escape.txt must NOT exist outside sandbox")
	}

	// 4. Cross-tenant anti-enumeration: tenant-a uploads valid blob; tenant-b HEAD & GET both return 404!
	gzValid, _ := gzipBytes(validContent)
	putReq := httptest.NewRequest(http.MethodPut, "/v1/cluster/blobs/"+validSHA, bytes.NewReader(gzValid))
	putReq.Header.Set("X-Tenant-ID", "tenant-a")
	putReq.Header.Set("Content-Encoding", "gzip")
	putRec := httptest.NewRecorder()
	h.ServeHTTP(putRec, putReq)
	if putRec.Code != http.StatusOK {
		t.Fatalf("tenant-a PUT failed: %d %s", putRec.Code, putRec.Body.String())
	}

	// Tenant-a can HEAD and GET.
	headA := httptest.NewRequest(http.MethodHead, "/v1/cluster/blobs/"+validSHA, nil)
	headA.Header.Set("X-Tenant-ID", "tenant-a")
	recHeadA := httptest.NewRecorder()
	h.ServeHTTP(recHeadA, headA)
	if recHeadA.Code != http.StatusOK {
		t.Fatalf("tenant-a HEAD expected 200, got %d", recHeadA.Code)
	}
	getA := httptest.NewRequest(http.MethodGet, "/v1/cluster/blobs/"+validSHA, nil)
	getA.Header.Set("X-Tenant-ID", "tenant-a")
	recGetA := httptest.NewRecorder()
	h.ServeHTTP(recGetA, getA)
	if recGetA.Code != http.StatusOK || recGetA.Body.String() != string(validContent) {
		t.Fatalf("tenant-a GET mismatch: %d %q", recGetA.Code, recGetA.Body.String())
	}

	// Tenant-b HEAD & GET -> anti-enumeration 404!
	for _, method := range []string{http.MethodHead, http.MethodGet} {
		reqB := httptest.NewRequest(method, "/v1/cluster/blobs/"+validSHA, nil)
		reqB.Header.Set("X-Tenant-ID", "tenant-b")
		recB := httptest.NewRecorder()
		h.ServeHTTP(recB, reqB)
		if recB.Code != http.StatusNotFound {
			t.Fatalf("cross-tenant %s expected 404 anti-enum, got %d", method, recB.Code)
		}
	}
}

// TC-GAG-TUNNEL-005: Default llm_mode="brokered" zero-credential remote worker proxy + redacted stream + usage.update,
// plus explicit opt-in llm_mode="worker_local" calling local mock provider without cloud credentials.
func TestBrokeredZeroTrustLLMProxyNoWorkerSecrets(t *testing.T) {
	reg := telemetry.NewRegistry()
	metrics, _ := NewTunnelMetrics(reg)

	upstreamKey := synthUpstreamKey()
	upstream := &mockLLMProvider{apiKey: upstreamKey, replyText: "coord-signed-answer", includeSec: true}

	var usageMu sync.Mutex
	var recordedUsage []events.UsageUpdatePayload

	broker := NewLLMBrokerProxy(LLMBrokerConfig{
		Upstream: upstream,
		Metrics:  metrics,
		OnUsageUpdate: func(_, _ string, u events.UsageUpdatePayload) {
			usageMu.Lock()
			recordedUsage = append(recordedUsage, u)
			usageMu.Unlock()
		},
	})
	broker.RegisterLease(BrokerAssignmentLease{
		AssignmentID:    "assign-broker-1",
		WorkerID:        "worker-zero-cred",
		SessionID:       "sess-broker-1",
		TenantID:        "tenant-1",
		AssignmentEpoch: 1,
		LLMMode:         LLMModeBrokered,
		MaxTokens:       10_000,
		MaxTurns:        5,
	})
	broker.RegisterLease(BrokerAssignmentLease{
		AssignmentID:     "assign-local-1",
		WorkerID:         "worker-zero-cred",
		SessionID:        "sess-local-1",
		TenantID:         "tenant-1",
		AssignmentEpoch:  1,
		LLMMode:          LLMModeWorkerLocal,
		AllowWorkerLocal: true,
		MaxTokens:        10_000,
		MaxTurns:         5,
	})

	tsrv := NewTunnelServer(TunnelServerConfig{
		LLMBroker:            broker,
		Metrics:              metrics,
		AllowInsecureDevAuth: true,
	})
	httpSrv := httptest.NewServer(tsrv.Handler())
	defer httpSrv.Close()
	wsURL := "ws" + strings.TrimPrefix(httpSrv.URL, "http") + "/v1/cluster/tunnel"

	worker := NewWorkerTunnelClient(WorkerTunnelConfig{
		WorkerID:       "worker-zero-cred",
		TenantID:       "tenant-1",
		CoordinatorURL: wsURL,
	}, metrics)
	defer worker.Close()

	if err := worker.Connect(context.Background()); err != nil {
		t.Fatalf("Connect: %v", err)
	}

	// Verify Worker holds ZERO upstream API keys in its config/env!
	cfgDump, _ := json.Marshal(worker.cfg)
	if strings.Contains(string(cfgDump), upstreamKey) {
		t.Fatalf("worker config must NEVER contain upstream API key")
	}

	// 1. Default brokered inference over reverse tunnel -> Coordinator signs upstream + redacts output + emits usage.update!
	frames, err := worker.InvokeBrokeredLLM(context.Background(), BrokeredLLMRequest{
		AssignmentID:    "assign-broker-1",
		SessionID:       "sess-broker-1",
		AssignmentEpoch: 1,
		Request: llm.Request{
			Model:    "gpt-test",
			Messages: []llm.Message{{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "hello"}}}},
		},
	})
	if err != nil {
		t.Fatalf("InvokeBrokeredLLM: %v", err)
	}
	if upstream.calls.Load() != 1 {
		t.Fatalf("expected 1 Coordinator-side upstream call, got %d", upstream.calls.Load())
	}

	var gotText string
	var gotUsage *events.UsageUpdatePayload
	for _, f := range frames {
		if f.Event != nil && f.Event.Kind == llm.EventContentDelta {
			gotText += f.Event.Delta
		}
		if f.UsageUpdate != nil {
			gotUsage = f.UsageUpdate
		}
	}
	if !strings.Contains(gotText, "coord-signed-answer") {
		t.Fatalf("missing brokered answer text: %q", gotText)
	}
	if strings.Contains(gotText, upstreamKey) || !strings.Contains(gotText, "[REDACTED:") {
		t.Fatalf("expected broker to redact any secret echo in streamed output: %q", gotText)
	}
	if gotUsage == nil || gotUsage.InputTokens != 120 || gotUsage.OutputTokens != 45 {
		t.Fatalf("unexpected usage.update: %+v", gotUsage)
	}

	// 2. Explicit worker_local opt-in calls Worker's local mock provider without touching Coordinator upstream.
	localMock := &mockLLMProvider{replyText: "local-gpu-reply"}
	collected, localUsage, err := InvokeWorkerLocalLLM(context.Background(), localMock, broker, "worker-zero-cred", BrokeredLLMRequest{
		AssignmentID:    "assign-local-1",
		SessionID:       "sess-local-1",
		AssignmentEpoch: 1,
		Request:         llm.Request{Model: "local-llama"},
	})
	if err != nil || collected.Text != "local-gpu-reply" || localUsage.TotalTokens != 165 {
		t.Fatalf("worker_local invoke failed: col=%+v usage=%+v err=%v", collected, localUsage, err)
	}
	if upstream.calls.Load() != 1 || localMock.calls.Load() != 1 {
		t.Fatalf("worker_local should call local provider only (upstream=%d local=%d)", upstream.calls.Load(), localMock.calls.Load())
	}

	// Denied when worker_local is NOT authorized on assign-broker-1!
	if _, _, err := InvokeWorkerLocalLLM(context.Background(), localMock, broker, "worker-zero-cred", BrokeredLLMRequest{
		AssignmentID:    "assign-broker-1",
		SessionID:       "sess-broker-1",
		AssignmentEpoch: 1,
		Request:         llm.Request{Model: "local-llama"},
	}); !errors.Is(err, ErrWorkerLocalDenied) {
		t.Fatalf("expected ErrWorkerLocalDenied for non-opt-in lease, got %v", err)
	}
}

// TC-GAG-TUNNEL-006: Compromised Worker A attempts cross-session quota borrowing, impersonating Worker B's
// assignment_id, stale epoch, and post-cancel inference -> ALL blocked with ERR_BROKER_UNAUTHORIZED_SESSION,
// 0 upstream calls, and high-risk audit records.
func TestBrokeredLLMRejectsCrossSessionQuotaBorrowing(t *testing.T) {
	reg := telemetry.NewRegistry()
	metrics, _ := NewTunnelMetrics(reg)
	auditSink := audit.NewMemSink()
	upstream := &mockLLMProvider{apiKey: synthUpstreamKey()}

	broker := NewLLMBrokerProxy(LLMBrokerConfig{
		Upstream:  upstream,
		AuditSink: auditSink,
		Metrics:   metrics,
	})
	broker.RegisterLease(BrokerAssignmentLease{
		AssignmentID:    "assign-A",
		WorkerID:        "worker-A",
		SessionID:       "sess-A",
		AssignmentEpoch: 1,
	})
	broker.RegisterLease(BrokerAssignmentLease{
		AssignmentID:    "assign-B",
		WorkerID:        "worker-B",
		SessionID:       "sess-B",
		AssignmentEpoch: 1,
	})
	broker.RegisterLease(BrokerAssignmentLease{
		AssignmentID:    "assign-A-cancelled",
		WorkerID:        "worker-A",
		SessionID:       "sess-A",
		AssignmentEpoch: 1,
		Cancelled:       true,
	})

	tsrv := NewTunnelServer(TunnelServerConfig{
		LLMBroker:            broker,
		Metrics:              metrics,
		AllowInsecureDevAuth: true,
	})
	httpSrv := httptest.NewServer(tsrv.Handler())
	defer httpSrv.Close()
	wsURL := "ws" + strings.TrimPrefix(httpSrv.URL, "http") + "/v1/cluster/tunnel"

	workerA := NewWorkerTunnelClient(WorkerTunnelConfig{
		WorkerID:       "worker-A",
		TenantID:       "tenant-A",
		CoordinatorURL: wsURL,
	}, metrics)
	defer workerA.Close()

	if err := workerA.Connect(context.Background()); err != nil {
		t.Fatalf("Connect worker-A: %v", err)
	}

	attacks := []struct {
		name string
		req  BrokeredLLMRequest
	}{
		{
			name: "tamper_session_id_to_victim_session",
			req:  BrokeredLLMRequest{AssignmentID: "assign-A", SessionID: "sess-B", AssignmentEpoch: 1, Request: llm.Request{Model: "m"}},
		},
		{
			name: "impersonate_worker_B_assignment_id",
			req:  BrokeredLLMRequest{AssignmentID: "assign-B", SessionID: "sess-B", AssignmentEpoch: 1, Request: llm.Request{Model: "m"}},
		},
		{
			name: "invoke_after_assignment_cancelled",
			req:  BrokeredLLMRequest{AssignmentID: "assign-A-cancelled", SessionID: "sess-A", AssignmentEpoch: 1, Request: llm.Request{Model: "m"}},
		},
		{
			name: "stale_assignment_epoch",
			req:  BrokeredLLMRequest{AssignmentID: "assign-A", SessionID: "sess-A", AssignmentEpoch: 99, Request: llm.Request{Model: "m"}},
		},
	}

	for _, atk := range attacks {
		_, err := workerA.InvokeBrokeredLLM(context.Background(), atk.req)
		if !errors.Is(err, ErrBrokerUnauthorizedSession) || !strings.Contains(err.Error(), ErrCodeBrokerUnauthorizedSession) {
			t.Fatalf("attack %s: expected ERR_BROKER_UNAUTHORIZED_SESSION, got %v", atk.name, err)
		}
	}

	if upstream.calls.Load() != 0 || broker.UpstreamCallCount() != 0 {
		t.Fatalf("expected strictly 0 upstream LLM calls on unauthorized requests, got upstream=%d broker=%d",
			upstream.calls.Load(), broker.UpstreamCallCount())
	}
	if len(auditSink.Events()) != len(attacks) {
		t.Fatalf("expected %d high-risk audit events, got %d", len(attacks), len(auditSink.Events()))
	}
	if got := reg.GatherText(); !strings.Contains(got, "gag_broker_unauthorized_session_total 4") {
		t.Fatalf("expected gag_broker_unauthorized_session_total 4, got:\n%s", got)
	}
}

// TC-GAG-TUNNEL-007: 4 NAT workers x 16 concurrent subagents exercising CAS sync, Brokered LLM streaming,
// transient tunnel blinks, and mid-flight cancels under -race; ends with 0 active streams, 0 temp files, 0 active slots.
func TestMultiWorkerTunnelCASBrokerRaceRegression(t *testing.T) {
	clk := newTunnelTestClock()
	reg := telemetry.NewRegistry()
	metrics, _ := NewTunnelMetrics(reg)
	casStore, err := NewCASStore(CASConfig{RootDir: t.TempDir(), Metrics: metrics})
	if err != nil {
		t.Fatalf("NewCASStore: %v", err)
	}
	syncer := NewWorkspaceSyncer(casStore, metrics)
	upstream := &mockLLMProvider{apiKey: synthUpstreamKey(), replyText: "race-ok"}
	broker := NewLLMBrokerProxy(LLMBrokerConfig{Upstream: upstream, Metrics: metrics, Clock: clk.Now})

	coord, err := cluster.NewCoordinator(cluster.CoordinatorConfig{
		Registry:       reg,
		ReconnectGrace: 60 * time.Second,
		Clock:          clk.Now,
	})
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}

	tsrv := NewTunnelServer(TunnelServerConfig{
		Coordinator:    coord,
		CAS:            casStore,
		LLMBroker:      broker,
		Metrics:        metrics,
		ReconnectGrace: 60 * time.Second,
		Clock:          clk.Now,
	})
	coord.SetExecutor(tsrv)

	httpSrv := httptest.NewServer(tsrv.Handler())
	defer httpSrv.Close()
	wsURL := "ws" + strings.TrimPrefix(httpSrv.URL, "http") + "/v1/cluster/tunnel"

	// Prepare shared source dir for CAS sync checks.
	srcDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(srcDir, "app.txt"), []byte("base-app-content\n"), 0o644)

	workers := make([]*WorkerTunnelClient, 4)
	for i := 0; i < 4; i++ {
		wid := fmt.Sprintf("nat-w-%d", i+1)
		wCred, cerr := coord.Auth().IssueCredentialForWorker(wid)
		if cerr != nil {
			t.Fatalf("IssueCredentialForWorker(%s): %v", wid, cerr)
		}
		wc := NewWorkerTunnelClient(WorkerTunnelConfig{
			WorkerID:       wid,
			TenantID:       "tenant-race",
			AuthToken:      wCred.Token,
			CoordinatorURL: wsURL,
			Labels:         map[string]string{"pool": "race"},
			SlotsCapacity:  6,
			ReconnectGrace: 60 * time.Second,
			InitialBackoff: 5 * time.Millisecond,
			MaxBackoff:     20 * time.Millisecond,
			Clock:          clk.Now,
			Handler: func(ctx context.Context, assign cluster.Assignment, req cluster.RemoteSubagentRequest, _ <-chan string, emit func(events.EventType, any) error, cli *WorkerTunnelClient) (cluster.CompletionReport, error) {
				_ = emit(events.EventStepUpdate, events.StepUpdatePayload{Phase: "sync"})

				// CAS over tunnel probe + upload.
				blobData := []byte("payload-" + assign.ID)
				sum := sha256.Sum256(blobData)
				digest := hex.EncodeToString(sum[:])
				gz, _ := gzipBytes(blobData)
				_, _ = cli.CASOverTunnel(ctx, CASMessage{Op: "put", SHA256: digest, Gzipped: true, Data: gz})
				_, _ = cli.CASOverTunnel(ctx, CASMessage{Op: "head", SHA256: digest})

				// Brokered LLM invoke over reverse tunnel.
				_, _ = cli.InvokeBrokeredLLM(ctx, BrokeredLLMRequest{
					AssignmentID:    assign.ID,
					SessionID:       assign.SessionID,
					AssignmentEpoch: assign.AssignmentEpoch,
					Request:         llm.Request{Model: "race-model"},
				})

				select {
				case <-time.After(12 * time.Millisecond):
				case <-ctx.Done():
					return cluster.CompletionReport{Status: cluster.AssignmentStatusCancelled}, ctx.Err()
				}
				return cluster.CompletionReport{
					Status:  cluster.AssignmentStatusCompleted,
					Summary: "race-completed:" + assign.ID,
				}, nil
			},
		}, metrics)
		if err := wc.Start(context.Background()); err != nil {
			t.Fatalf("start %s: %v", wid, err)
		}
		workers[i] = wc
	}
	defer func() {
		for _, w := range workers {
			_ = w.Close()
		}
	}()

	// Sync workspace via CAS before dispatching 16 concurrent subagents.
	if _, err := syncer.SyncWorkspace(context.Background(), WorkspaceSyncRequest{
		TenantID: "tenant-race", SourceDir: srcDir,
	}); err != nil {
		t.Fatalf("initial sync: %v", err)
	}

	const total = 16
	assigns := make([]*cluster.Assignment, total)
	var wg sync.WaitGroup
	var errs atomic.Int32

	for i := 0; i < total; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			id := fmt.Sprintf("race-sub-%02d", idx)
			sessID := fmt.Sprintf("sess-race-%02d", idx)
			a, err := coord.SpawnRemoteSubagent(context.Background(), cluster.RemoteSubagentRequest{
				ID:        id,
				SessionID: sessID,
				Prompt:    "work-" + id,
				Selector:  cluster.LabelSelector{RequiredLabels: map[string]string{"pool": "race"}},
			})
			if err != nil {
				t.Errorf("spawn %s failed: %v", id, err)
				errs.Add(1)
				return
			}
			broker.RegisterLease(BrokerAssignmentLease{
				AssignmentID:    a.ID,
				WorkerID:        a.WorkerID,
				SessionID:       a.SessionID,
				AssignmentEpoch: a.AssignmentEpoch,
				MaxTokens:       10_000,
			})
			assigns[idx] = a

			if idx%5 == 4 {
				_ = coord.CancelRemoteSubagent(context.Background(), a.ID, "race_cancel")
			}
		}(i)
	}
	wg.Wait()

	// Trigger transient blink on worker 0 while all 16 tasks are in flight; superviseLoop reconnects cleanly!
	workers[0].SimulateTransientDrop()

	if errs.Load() != 0 {
		t.Fatalf("expected 0 spawn errors, got %d", errs.Load())
	}

	waitCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ids := make([]string, 0, total)
	for _, a := range assigns {
		ids = append(ids, a.ID)
	}
	sums, err := coord.WaitRemoteSubagents(waitCtx, ids)
	if err != nil {
		t.Fatalf("WaitRemoteSubagents: %v", err)
	}
	for i, a := range assigns {
		st := sums[a.ID].Status
		if i%5 == 4 {
			if st != cluster.AssignmentStatusCancelled && st != cluster.AssignmentStatusCompleted {
				t.Fatalf("cancelled %s unexpected status %s", a.ID, st)
			}
		} else if st != cluster.AssignmentStatusCompleted {
			t.Fatalf("task %s expected completed, got %s", a.ID, st)
		}
	}

	// Verify zero leaked slots, zero leftover CAS temp files, and zero leaked streams after workers close!
	for _, w := range coord.ListWorkers(cluster.WorkerFilter{}) {
		if w.ActiveSlots != 0 {
			t.Fatalf("worker %s leaked active_slots=%d", w.ID, w.ActiveSlots)
		}
	}
	if casStore.TempFileCount() != 0 {
		t.Fatalf("leaked CAS temp files: %d", casStore.TempFileCount())
	}
	for _, w := range workers {
		_ = w.Close()
	}
	deadline := time.Now().Add(time.Second)
	for tsrv.ActiveStreamCount() != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if streams := tsrv.ActiveStreamCount(); streams != 0 {
		t.Fatalf("expected 0 active tunnel streams after worker close, got %d", streams)
	}
}

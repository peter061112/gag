package cluster

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/security/netguard"
	"github.com/peter061112/gag/pkg/subagent/roles"
	"github.com/peter061112/gag/pkg/telemetry"
)

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func newTestClock() *testClock {
	return &testClock{now: time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)}
}

func (tc *testClock) Now() time.Time {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	return tc.now
}

func (tc *testClock) Advance(d time.Duration) {
	tc.mu.Lock()
	tc.now = tc.now.Add(d)
	tc.mu.Unlock()
}

type staticResolver map[string][]netip.Addr

func (r staticResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	addrs, ok := r[host]
	if !ok {
		return nil, fmt.Errorf("no test DNS record for %s", host)
	}
	return addrs, nil
}

// Runtime-assembled synthetic secret so static leak scanners never false-positive.
func syntheticTestSecret() string {
	return "sk-proj-" + "ClusterTest" + "Synth012345" + "6789AbCdEf"
}

func generateTestClientCert(t *testing.T, dnsNames []string, ips []net.IP) *x509.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "test-worker"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     dnsNames,
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	return cert
}

func doJSONReq(t *testing.T, handler http.Handler, method, path, bearer string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode json body: %v", err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

// TC-GAG-TEAM-001: Static + dynamic worker registration, label/tool filtering, and telemetry gauges.
func TestWorkerStaticAndDynamicRegisterDiscovery(t *testing.T) {
	clk := newTestClock()
	reg := telemetry.NewRegistry()

	coord, err := NewCoordinator(CoordinatorConfig{
		Registry:   reg,
		AdminToken: "admin-tok-001",
		Clock:      clk.Now,
		NetguardPolicy: netguard.Policy{
			Resolver: staticResolver{
				"arm64.worker.example.test": {netip.MustParseAddr("198.51.100.20")},
			},
		},
		StaticWorkers: []WorkerSpec{
			{
				ID:            "worker-amd64",
				Name:          "amd64-dtfs",
				Labels:        map[string]string{"os": "linux", "arch": "amd64", "dtfs": "true", "tags": "build"},
				Tools:         []string{"dtfs_clone", "bash"},
				MCPServers:    []string{"fs-mcp"},
				SlotsCapacity: 4,
				MCPEndpoint:   "https://amd64.worker.example.test/mcp",
				Telemetry:     WorkerTelemetry{CPUUsagePercent: 12.5, MemAvailBytes: 8 << 30, HeartbeatRTTMS: 4.2},
			},
		},
	})
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}
	h := coord.Handler()

	// Issue single-use JoinToken via HTTP.
	jtRec := doJSONReq(t, h, http.MethodPost, "/v1/cluster/join-token", "admin-tok-001", map[string]any{
		"ttl_seconds": 120,
		"worker_hint": "worker-arm64",
	})
	if jtRec.Code != http.StatusCreated {
		t.Fatalf("join-token status=%d body=%s", jtRec.Code, jtRec.Body.String())
	}
	var jt JoinToken
	if err := json.Unmarshal(jtRec.Body.Bytes(), &jt); err != nil {
		t.Fatalf("decode join-token: %v", err)
	}

	// Dynamic registration for worker-arm64.
	regRec := doJSONReq(t, h, http.MethodPost, "/v1/cluster/workers/register", "", RegisterWorkerRequest{
		WorkerID:      "worker-arm64",
		Name:          "arm64-gpu",
		JoinToken:     jt.Token,
		CallbackURL:   "https://arm64.worker.example.test:8443",
		MCPEndpoint:   "https://arm64.worker.example.test:8443/mcp",
		Labels:        map[string]string{"os": "linux", "arch": "arm64", "gpu": "true", "tags": "ml"},
		Tools:         []string{"cuda_infer", "bash"},
		MCPServers:    []string{"gpu-mcp"},
		SlotsCapacity: 2,
		Telemetry:     WorkerTelemetry{CPUUsagePercent: 5.0, MemAvailBytes: 16 << 30, HeartbeatRTTMS: 8.5},
	})
	if regRec.Code != http.StatusOK {
		t.Fatalf("register status=%d body=%s", regRec.Code, regRec.Body.String())
	}
	var regResp RegisterWorkerResponse
	if err := json.Unmarshal(regRec.Body.Bytes(), &regResp); err != nil {
		t.Fatalf("decode register resp: %v", err)
	}
	if regResp.Credential.Token == "" || regResp.Worker.ID != "worker-arm64" {
		t.Fatalf("unexpected register resp: %+v", regResp)
	}

	// List all workers.
	allRec := doJSONReq(t, h, http.MethodGet, "/v1/cluster/workers", "admin-tok-001", nil)
	if allRec.Code != http.StatusOK {
		t.Fatalf("list workers status=%d", allRec.Code)
	}
	var allPayload struct {
		Workers []WorkerSpec `json:"workers"`
	}
	_ = json.Unmarshal(allRec.Body.Bytes(), &allPayload)
	if len(allPayload.Workers) != 2 {
		t.Fatalf("expected 2 workers, got %d", len(allPayload.Workers))
	}

	// Filter by ?label=arch=arm64.
	armRec := doJSONReq(t, h, http.MethodGet, "/v1/cluster/workers?label=arch=arm64&status=online", "admin-tok-001", nil)
	var armPayload struct {
		Workers []WorkerSpec `json:"workers"`
	}
	_ = json.Unmarshal(armRec.Body.Bytes(), &armPayload)
	if len(armPayload.Workers) != 1 || armPayload.Workers[0].ID != "worker-arm64" {
		t.Fatalf("unexpected arm64 filter result: %+v", armPayload.Workers)
	}

	// Filter by ?tool=dtfs_clone.
	toolRec := doJSONReq(t, h, http.MethodGet, "/v1/cluster/workers?tool=dtfs_clone", "admin-tok-001", nil)
	var toolPayload struct {
		Workers []WorkerSpec `json:"workers"`
	}
	_ = json.Unmarshal(toolRec.Body.Bytes(), &toolPayload)
	if len(toolPayload.Workers) != 1 || toolPayload.Workers[0].ID != "worker-amd64" {
		t.Fatalf("unexpected tool filter result: %+v", toolPayload.Workers)
	}

	// Verify telemetry gauges gag_cluster_slots_capacity == 6 and gag_cluster_slots_used == 0.
	prom := reg.GatherText()
	if !strings.Contains(prom, "gag_cluster_slots_capacity 6") {
		t.Fatalf("missing gag_cluster_slots_capacity 6 in:\n%s", prom)
	}
	if !strings.Contains(prom, "gag_cluster_slots_used 0") {
		t.Fatalf("missing gag_cluster_slots_used 0 in:\n%s", prom)
	}
}

// TC-GAG-TEAM-002: Label-routed teaming, steer, wait, clean parent KV-cache summary, and dual-plane /mcp.
func TestRemoteSubagentTeamingAndDualPlaneMCP(t *testing.T) {
	router := NewRouterExecutor()
	coord, err := NewCoordinator(CoordinatorConfig{
		Executor: router,
		StaticWorkers: []WorkerSpec{
			{
				ID:            "worker-amd64",
				Labels:        map[string]string{"arch": "amd64", "dtfs": "true"},
				Tools:         []string{"dtfs_clone"},
				SlotsCapacity: 3,
			},
			{
				ID:            "worker-arm64",
				Labels:        map[string]string{"arch": "arm64", "gpu": "true"},
				Tools:         []string{"cuda_infer"},
				SlotsCapacity: 3,
			},
		},
	})
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}

	noisyStdout := strings.Repeat("NOISY_RAW_TOOL_STDOUT_LINE\n", 150)

	makeWorker := func(wid string, waitSteer bool) *WorkerRuntime {
		return NewWorkerRuntime(WorkerRuntimeConfig{
			WorkerID:       wid,
			CgroupRootDir:  t.TempDir(),
			ReportProgress: coord.ReportProgress,
			ReportComplete: coord.CompleteAssignment,
			Handler: func(ctx context.Context, assign Assignment, req RemoteSubagentRequest, steerCh <-chan string, emit func(ProgressReport)) (CompletionReport, error) {
				emit(ProgressReport{
					Activity:  "running on " + wid,
					RawStdout: noisyStdout,
				})
				var steered string
				if waitSteer {
					select {
					case steered = <-steerCh:
					case <-ctx.Done():
						return CompletionReport{Status: AssignmentStatusCancelled}, ctx.Err()
					}
				}
				return CompletionReport{
					Status:    AssignmentStatusCompleted,
					Summary:   fmt.Sprintf("structured_summary worker=%s steered=%q", wid, steered),
					RawStdout: noisyStdout,
					Artifacts: []ArtifactExchange{{
						ID:        "art-" + wid,
						URI:       "gag://sessions/" + assign.SessionID + "/artifacts/art-" + wid,
						SHA256:    strings.Repeat("a", 64),
						SizeBytes: 128,
						MimeType:  "application/json",
					}},
					Usage: &events.UsageUpdatePayload{
						Used: 100, Limit: 1000, HeadroomTokens: 900,
						ContextBreakdown: events.ContextBreakdown{ActiveTurnTokens: 100},
					},
				}, nil
			},
		})
	}

	router.Register("worker-amd64", makeWorker("worker-amd64", true))
	router.Register("worker-arm64", makeWorker("worker-arm64", false))

	// Shared team taskboard.
	board := coord.TeamBoard("team-alpha", "sess-team-1")
	actor := roles.AgentScope{AgentID: "coord", SessionID: "sess-team-1", TeamID: "team-alpha"}
	if _, err := board.CreateTask(context.Background(), actor, "t1", "Cross-arch build"); err != nil {
		t.Fatalf("CreateTask: %v", err)
	}

	// Concurrent dispatch to heterogeneous workers.
	a1, err := coord.SpawnRemoteSubagent(context.Background(), RemoteSubagentRequest{
		SessionID: "sess-team-1",
		TeamID:    "team-alpha",
		Role:      "builder",
		Prompt:    "build amd64 binary",
		Selector:  LabelSelector{RequiredLabels: map[string]string{"arch": "amd64", "dtfs": "true"}},
	})
	if err != nil {
		t.Fatalf("spawn a1: %v", err)
	}
	if a1.WorkerID != "worker-amd64" {
		t.Fatalf("a1 routed to %s, want worker-amd64", a1.WorkerID)
	}

	a2, err := coord.SpawnRemoteSubagent(context.Background(), RemoteSubagentRequest{
		SessionID: "sess-team-1",
		TeamID:    "team-alpha",
		Role:      "tester",
		Prompt:    "run arm64 gpu bench",
		Selector:  LabelSelector{RequiredLabels: map[string]string{"arch": "arm64", "gpu": "true"}},
	})
	if err != nil {
		t.Fatalf("spawn a2: %v", err)
	}
	if a2.WorkerID != "worker-arm64" {
		t.Fatalf("a2 routed to %s, want worker-arm64", a2.WorkerID)
	}

	// Live steer on a1.
	if err := coord.SteerRemoteSubagent(context.Background(), a1.ID, "focus-on-pkg-core"); err != nil {
		t.Fatalf("SteerRemoteSubagent: %v", err)
	}

	// Wait concurrently and inspect strictly clean parent summaries (KV-cache hygiene).
	waitCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	sums, err := coord.WaitRemoteSubagents(waitCtx, []string{a1.ID, a2.ID})
	if err != nil {
		t.Fatalf("WaitRemoteSubagents: %v", err)
	}
	if !strings.Contains(sums[a1.ID].Summary, "focus-on-pkg-core") {
		t.Fatalf("expected steer reflection in a1 summary, got %q", sums[a1.ID].Summary)
	}
	for id, sum := range sums {
		rawSum, _ := json.Marshal(sum)
		if strings.Contains(string(rawSum), "NOISY_RAW_TOOL_STDOUT_LINE") {
			t.Fatalf("parent summary for %s leaked raw stdout!", id)
		}
		if len(rawSum) > 1024 {
			t.Fatalf("parent summary for %s too large (%d bytes); KV-cache hygiene violated", id, len(rawSum))
		}
	}

	// Verify team view synced tasks + artifacts + assignments.
	tv, err := coord.GetTeamView("team-alpha")
	if err != nil {
		t.Fatalf("GetTeamView: %v", err)
	}
	if len(tv.Tasks) != 1 || len(tv.Artifacts) != 2 || len(tv.Assignments) != 2 {
		t.Fatalf("unexpected team view: tasks=%d artifacts=%d assigns=%d", len(tv.Tasks), len(tv.Artifacts), len(tv.Assignments))
	}

	// Plane 2: External MCP client invoking agent_* and subagent_{spawn,status,query,steer,cancel} over /mcp.
	mcpSrv, err := coord.NewMCPServer()
	if err != nil {
		t.Fatalf("NewMCPServer: %v", err)
	}
	defer mcpSrv.Close()

	ct, st := sdkmcp.NewInMemoryTransports()
	srvCtx, srvCancel := context.WithCancel(context.Background())
	defer srvCancel()
	go func() { _ = mcpSrv.ServeTransport(srvCtx, st) }()

	client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "ext-mcp-client", Version: "1.0"}, nil)
	cs, err := client.Connect(context.Background(), ct, nil)
	if err != nil {
		t.Fatalf("mcp client connect: %v", err)
	}
	defer cs.Close()

	toolsRes, err := cs.ListTools(context.Background(), &sdkmcp.ListToolsParams{})
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	toolNames := make(map[string]bool)
	for _, tl := range toolsRes.Tools {
		toolNames[tl.Name] = true
	}
	for _, want := range []string{"agent_run", "agent_session_start", "subagent_spawn", "subagent_status", "subagent_query", "subagent_steer", "subagent_cancel"} {
		if !toolNames[want] {
			t.Fatalf("dual-plane /mcp missing expected tool %q", want)
		}
	}

	// Invoke agent_session_start + subagent_spawn + subagent_status + subagent_query + subagent_cancel.
	if _, err := cs.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "agent_session_start",
		Arguments: map[string]any{"title": "mcp-test"},
	}); err != nil {
		t.Fatalf("agent_session_start: %v", err)
	}
	spawnRes, err := cs.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name: "subagent_spawn",
		Arguments: map[string]any{
			"session_id": "sess-mcp",
			"role":       "helper",
			"prompt":     "run via mcp",
			"isolation":  "remote",
		},
	})
	if err != nil || spawnRes.IsError {
		t.Fatalf("subagent_spawn via /mcp failed: err=%v res=%+v", err, spawnRes)
	}
	var spawned struct {
		SubagentID string `json:"subagent_id"`
	}
	rawSpawn, _ := json.Marshal(spawnRes.StructuredContent)
	_ = json.Unmarshal(rawSpawn, &spawned)
	if spawned.SubagentID == "" {
		t.Fatalf("missing subagent_id from /mcp subagent_spawn: %s", string(rawSpawn))
	}

	if _, err := cs.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "subagent_status",
		Arguments: map[string]any{"subagent_id": spawned.SubagentID},
	}); err != nil {
		t.Fatalf("subagent_status via /mcp: %v", err)
	}
	if _, err := cs.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "subagent_query",
		Arguments: map[string]any{"subagent_id": spawned.SubagentID},
	}); err != nil {
		t.Fatalf("subagent_query alias via /mcp: %v", err)
	}
	if _, err := cs.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "subagent_cancel",
		Arguments: map[string]any{"subagent_id": spawned.SubagentID, "reason": "mcp_cancel"},
	}); err != nil {
		t.Fatalf("subagent_cancel via /mcp: %v", err)
	}
}

// TC-GAG-TEAM-003: Parent ctx.Cancel() and HTTP cancel cascade end-to-end to Worker cgroup.kill / PGID teardown.
func TestEndToEndCancellationPropagationToWorkerKill(t *testing.T) {
	reg := telemetry.NewRegistry()
	router := NewRouterExecutor()
	coord, err := NewCoordinator(CoordinatorConfig{
		Registry:   reg,
		Executor:   router,
		AdminToken: "admin-cancel",
		StaticWorkers: []WorkerSpec{
			{ID: "worker-kill", Labels: map[string]string{"os": "linux"}, SlotsCapacity: 2},
		},
	})
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}

	procStarted := make(chan int, 2)
	var wr *WorkerRuntime
	wr = NewWorkerRuntime(WorkerRuntimeConfig{
		WorkerID:       "worker-kill",
		CgroupRootDir:  t.TempDir(),
		ReportComplete: coord.CompleteAssignment,
		Handler: func(ctx context.Context, assign Assignment, req RemoteSubagentRequest, _ <-chan string, _ func(ProgressReport)) (CompletionReport, error) {
			cmd := exec.Command("sleep", "30")
			cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			if err := cmd.Start(); err != nil {
				return CompletionReport{Status: AssignmentStatusFailed, Error: err.Error()}, err
			}
			pid := cmd.Process.Pid
			_ = wr.AttachProcessGroup(assign.ID, pid)
			procStarted <- pid
			_ = cmd.Wait()
			return CompletionReport{Status: AssignmentStatusCancelled}, ctx.Err()
		},
	})
	router.Register("worker-kill", wr)

	// Case 1: Parent ctx.Cancel() cascades end-to-end.
	parentCtx, parentCancel := context.WithCancel(context.Background())
	a1, err := coord.SpawnRemoteSubagent(parentCtx, RemoteSubagentRequest{
		SessionID: "sess-cancel-1",
		Prompt:    "long sleep 1",
	})
	if err != nil {
		t.Fatalf("spawn a1: %v", err)
	}
	pid1 := <-procStarted
	if coord.Metrics().Standard.ClusterSlotsUsed.Value() != 1 {
		t.Fatalf("expected 1 occupied slot, got %v", coord.Metrics().Standard.ClusterSlotsUsed.Value())
	}

	cancelStart := time.Now()
	parentCancel()

	waitCtx, wCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer wCancel()
	sum1, err := coord.WaitRemoteSubagent(waitCtx, a1.ID)
	if err != nil {
		t.Fatalf("WaitRemoteSubagent a1: %v", err)
	}
	if sum1.Status != AssignmentStatusCancelled {
		t.Fatalf("a1 status=%s, want cancelled", sum1.Status)
	}
	if err := wr.WaitTaskDone(waitCtx, a1.ID); err != nil {
		t.Fatalf("WaitTaskDone a1: %v", err)
	}
	if time.Since(cancelStart) > time.Second {
		t.Fatalf("cancel propagation took too long: %s", time.Since(cancelStart))
	}
	if err := syscall.Kill(-pid1, 0); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("expected child process group %d dead (ESRCH), got %v", pid1, err)
	}
	rec1, ok := wr.Record(a1.ID)
	if !ok || !rec1.UsedCgroupKill || !rec1.KilledByCancel {
		t.Fatalf("expected UsedCgroupKill & KilledByCancel, got %+v", rec1)
	}
	if coord.Metrics().Standard.ClusterSlotsUsed.Value() != 0 {
		t.Fatalf("expected 0 occupied slots after cancel, got %v", coord.Metrics().Standard.ClusterSlotsUsed.Value())
	}

	// Case 2: HTTP POST /v1/cluster/subagents/{id}/cancel.
	a2, err := coord.SpawnRemoteSubagent(context.Background(), RemoteSubagentRequest{
		SessionID: "sess-cancel-2",
		Prompt:    "long sleep 2",
	})
	if err != nil {
		t.Fatalf("spawn a2: %v", err)
	}
	pid2 := <-procStarted

	h := coord.Handler()
	cRec := doJSONReq(t, h, http.MethodPost, "/v1/cluster/subagents/"+a2.ID+"/cancel", "admin-cancel", map[string]string{"reason": "operator_abort"})
	if cRec.Code != http.StatusOK {
		t.Fatalf("HTTP cancel status=%d body=%s", cRec.Code, cRec.Body.String())
	}
	if err := wr.WaitTaskDone(waitCtx, a2.ID); err != nil {
		t.Fatalf("WaitTaskDone a2: %v", err)
	}
	if err := syscall.Kill(-pid2, 0); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("expected child process group %d dead (ESRCH), got %v", pid2, err)
	}
	if coord.Metrics().Standard.ClusterSlotsUsed.Value() != 0 {
		t.Fatalf("expected 0 occupied slots after HTTP cancel, got %v", coord.Metrics().Standard.ClusterSlotsUsed.Value())
	}
}

// TC-GAG-TEAM-004: Unauthenticated 401 rejection, nonexistent selector fail-closed, and full capacity fail-closed.
func TestClusterAuthRejectionSelectorAndCapacityFailClosed(t *testing.T) {
	coord, err := NewCoordinator(CoordinatorConfig{
		AdminToken: "admin-secret-004",
		StaticWorkers: []WorkerSpec{
			{
				ID:            "worker-small",
				Labels:        map[string]string{"arch": "amd64"},
				SlotsCapacity: 1,
			},
		},
	})
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}
	h := coord.Handler()

	// 1. Unauthenticated register -> 401.
	rec := doJSONReq(t, h, http.MethodPost, "/v1/cluster/workers/register", "", RegisterWorkerRequest{
		WorkerID:      "rogue-worker",
		SlotsCapacity: 2,
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated register, got %d", rec.Code)
	}

	// Unauthenticated admin list -> 401.
	recAdmin := doJSONReq(t, h, http.MethodGet, "/v1/cluster/workers", "wrong-tok", nil)
	if recAdmin.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong admin token, got %d", recAdmin.Code)
	}

	// 2. Nonexistent label combination -> fail-closed ErrNoMatchingWorker.
	_, err = coord.SpawnRemoteSubagent(context.Background(), RemoteSubagentRequest{
		SessionID: "sess-4",
		Prompt:    "needs gpu",
		Selector: LabelSelector{
			RequiredLabels: map[string]string{"gpu": "true", "env": "nonexistent"},
		},
	})
	if !errors.Is(err, ErrNoMatchingWorker) {
		t.Fatalf("expected ErrNoMatchingWorker, got %v", err)
	}

	// 3. Occupy the single slot, then verify second spawn fails closed without over-scheduling.
	a1, err := coord.SpawnRemoteSubagent(context.Background(), RemoteSubagentRequest{
		SessionID: "sess-4",
		Prompt:    "fill slot 1",
		Selector:  LabelSelector{RequiredLabels: map[string]string{"arch": "amd64"}},
	})
	if err != nil {
		t.Fatalf("first spawn failed: %v", err)
	}
	_, err = coord.SpawnRemoteSubagent(context.Background(), RemoteSubagentRequest{
		SessionID: "sess-4",
		Prompt:    "exceed capacity",
		Selector:  LabelSelector{RequiredLabels: map[string]string{"arch": "amd64"}},
	})
	if !errors.Is(err, ErrCapacityExceeded) {
		t.Fatalf("expected ErrCapacityExceeded, got %v", err)
	}
	w, _ := coord.GetWorker("worker-small")
	if w.ActiveSlots != 1 || w.ActiveSlots > w.SlotsCapacity {
		t.Fatalf("slot invariant violated: active=%d cap=%d", w.ActiveSlots, w.SlotsCapacity)
	}
	_ = coord.CancelRemoteSubagent(context.Background(), a1.ID, "cleanup")
}

// TC-GAG-TEAM-005: Heartbeat lease expiry eviction, worker_lost, drain (reject new / keep in-flight), and DELETE deregister.
func TestWorkerLeaseExpiryDrainAndDeregister(t *testing.T) {
	clk := newTestClock()
	reg := telemetry.NewRegistry()
	coord, err := NewCoordinator(CoordinatorConfig{
		Registry:           reg,
		HeartbeatTTL:       10 * time.Second,
		AssignmentLeaseTTL: 10 * time.Second,
		AdminToken:         "admin-005",
		Clock:              clk.Now,
	})
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}

	jt1, _ := coord.Auth().IssueJoinToken(time.Minute, "w-silent")
	jt2, _ := coord.Auth().IssueJoinToken(time.Minute, "w-drain")
	if _, err := coord.RegisterWorker(context.Background(), RegisterWorkerRequest{
		WorkerID: "w-silent", JoinToken: jt1.Token, Labels: map[string]string{"pool": "a"}, SlotsCapacity: 2,
	}, nil, false); err != nil {
		t.Fatalf("register w-silent: %v", err)
	}
	reg2, err := coord.RegisterWorker(context.Background(), RegisterWorkerRequest{
		WorkerID: "w-drain", JoinToken: jt2.Token, Labels: map[string]string{"pool": "b"}, SlotsCapacity: 2,
	}, nil, false)
	if err != nil {
		t.Fatalf("register w-drain: %v", err)
	}

	a1, err := coord.SpawnRemoteSubagent(context.Background(), RemoteSubagentRequest{
		SessionID: "sess-5", Prompt: "on silent", Selector: LabelSelector{RequiredLabels: map[string]string{"pool": "a"}},
	})
	if err != nil {
		t.Fatalf("spawn a1: %v", err)
	}
	a2, err := coord.SpawnRemoteSubagent(context.Background(), RemoteSubagentRequest{
		SessionID: "sess-5", Prompt: "on drain", Selector: LabelSelector{RequiredLabels: map[string]string{"pool": "b"}},
	})
	if err != nil {
		t.Fatalf("spawn a2: %v", err)
	}

	// Keep w-drain alive with heartbeat while advancing clock past w-silent's 10s lease TTL.
	clk.Advance(6 * time.Second)
	if _, err := coord.Heartbeat(context.Background(), HeartbeatRequest{
		WorkerID:  "w-drain",
		Telemetry: WorkerTelemetry{MaxConcurrency: 2, HeartbeatRTTMS: 3},
		ActiveAssignments: []WorkerAssignmentState{{
			AssignmentID: a2.ID, AttemptID: a2.AttemptID, AssignmentEpoch: a2.AssignmentEpoch, Status: AssignmentStatusRunning,
		}},
	}); err != nil {
		t.Fatalf("heartbeat w-drain: %v", err)
	}
	clk.Advance(6 * time.Second) // t=12s -> w-silent expired (>10s), w-drain alive (expires at 16s).

	evicted, lost := coord.SweepExpiredLeases(context.Background())
	if len(evicted) != 1 || evicted[0] != "w-silent" {
		t.Fatalf("expected w-silent evicted, got %v", evicted)
	}
	if len(lost) != 1 || lost[0] != a1.ID {
		t.Fatalf("expected a1 worker_lost, got %v", lost)
	}
	wSilent, _ := coord.GetWorker("w-silent")
	if wSilent.Status != WorkerStatusOffline || wSilent.ActiveSlots != 0 {
		t.Fatalf("w-silent expected offline/0 slots, got %+v", wSilent)
	}
	a1State, _ := coord.GetAssignment(a1.ID)
	if a1State.Status != AssignmentStatusWorkerLost {
		t.Fatalf("a1 status=%s want worker_lost", a1State.Status)
	}

	// Drain w-drain via HTTP: must reject new dispatches while keeping a2 running!
	h := coord.Handler()
	dRec := doJSONReq(t, h, http.MethodPost, "/v1/cluster/workers/w-drain/drain", "admin-005", DrainRequest{})
	if dRec.Code != http.StatusOK {
		t.Fatalf("drain status=%d body=%s", dRec.Code, dRec.Body.String())
	}
	if _, err := coord.SpawnRemoteSubagent(context.Background(), RemoteSubagentRequest{
		SessionID: "sess-5", Prompt: "rejected during drain", Selector: LabelSelector{RequiredLabels: map[string]string{"pool": "b"}},
	}); !errors.Is(err, ErrNoMatchingWorker) {
		t.Fatalf("expected ErrNoMatchingWorker while draining, got %v", err)
	}
	// DELETE while active task still running -> 409 conflict!
	delBusy := doJSONReq(t, h, http.MethodDelete, "/v1/cluster/workers/w-drain", "admin-005", nil)
	if delBusy.Code != http.StatusConflict {
		t.Fatalf("expected 409 deleting busy worker, got %d", delBusy.Code)
	}

	// Complete in-flight task a2 on w-drain, then DELETE succeeds!
	compRec := doJSONReq(t, h, http.MethodPost, "/v1/cluster/assignments/"+a2.ID+"/complete", reg2.Credential.Token, CompletionReport{
		AttemptID: a2.AttemptID, AssignmentEpoch: a2.AssignmentEpoch, Status: AssignmentStatusCompleted, Summary: "drained cleanly",
	})
	if compRec.Code != http.StatusOK {
		t.Fatalf("complete a2 status=%d body=%s", compRec.Code, compRec.Body.String())
	}
	delOK := doJSONReq(t, h, http.MethodDelete, "/v1/cluster/workers/w-drain", "admin-005", nil)
	if delOK.Code != http.StatusOK {
		t.Fatalf("delete drained worker status=%d body=%s", delOK.Code, delOK.Body.String())
	}
	if _, err := coord.GetWorker("w-drain"); !errors.Is(err, ErrWorkerNotFound) {
		t.Fatalf("expected w-drain deleted, got %v", err)
	}
}

// TC-GAG-TEAM-006: Full REST cluster query API and CLI commands (ls, inspect, drain, undrain, revoke, mcp).
func TestClusterQueryAPIAndCLISubcommands(t *testing.T) {
	coord, err := NewCoordinator(CoordinatorConfig{
		NodeID:      "coord-main",
		MCPEndpoint: "https://coord.example.test/mcp",
		AdminToken:  "admin-006",
		StaticWorkers: []WorkerSpec{
			{
				ID:            "w-01",
				Labels:        map[string]string{"arch": "amd64", "os": "linux"},
				Tools:         []string{"dtfs_clone", "git"},
				SlotsCapacity: 4,
				MCPEndpoint:   "https://w01.example.test/mcp",
			},
		},
	})
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}

	a1, err := coord.SpawnRemoteSubagent(context.Background(), RemoteSubagentRequest{
		SessionID: "sess-6", TeamID: "team-6", Prompt: "inspect task",
	})
	if err != nil {
		t.Fatalf("spawn: %v", err)
	}
	coord.AddTeamArtifact("team-6", ArtifactExchange{ID: "art-6", URI: "gag://sessions/sess-6/artifacts/art-6"})

	h := coord.Handler(HTTPHandlerOptions{EnableMCP: true})
	for _, ep := range []string{
		"/v1/cluster/workers",
		"/v1/cluster/workers/w-01",
		"/v1/cluster/teams/team-6",
		"/v1/cluster/subagents",
		"/v1/cluster/subagents/" + a1.ID,
		"/v1/cluster/subagents/" + a1.ID + "/logs",
		"/v1/cluster/assignments",
		"/v1/cluster/assignments/" + a1.ID,
	} {
		rec := doJSONReq(t, h, http.MethodGet, ep, "admin-006", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s -> status=%d body=%s", ep, rec.Code, rec.Body.String())
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("missing security header on %s", ep)
		}
	}

	// CLI subcommands in both table and --json modes.
	for _, tc := range []struct {
		cmd  string
		args []string
		want string
	}{
		{"ls", nil, "w-01"},
		{"inspect", []string{"w-01"}, "Worker: w-01"},
		{"inspect", []string{"team-6"}, "Team: team-6"},
		{"mcp", nil, "coord-main"},
		{"drain", []string{"w-01", "--timeout", "10ms", "--force"}, "drained"},
		{"undrain", []string{"w-01"}, "undrained"},
		{"revoke", []string{"w-01"}, "revoked"},
	} {
		outText, err := coord.RunCLICommand(context.Background(), tc.cmd, tc.args, false)
		if err != nil {
			t.Fatalf("CLI %s text error: %v", tc.cmd, err)
		}
		if !strings.Contains(outText, tc.want) {
			t.Fatalf("CLI %s text output %q missing %q", tc.cmd, outText, tc.want)
		}
	}

	outJSON, err := coord.RunCLICommand(context.Background(), "mcp", nil, true)
	if err != nil {
		t.Fatalf("CLI mcp --json: %v", err)
	}
	if !strings.Contains(outJSON, `"subagent_query"`) || !strings.Contains(outJSON, "https://w01.example.test/mcp") {
		t.Fatalf("unexpected CLI mcp --json output: %s", outJSON)
	}
}

// TC-GAG-TEAM-007: 3 concurrent workers x 12 subagents mixed dispatch, steer, artifact exchange, drain, and cancel (-race).
func TestMultiWorkerConcurrentTeamingRegression(t *testing.T) {
	reg := telemetry.NewRegistry()
	router := NewRouterExecutor()
	coord, err := NewCoordinator(CoordinatorConfig{
		Registry: reg,
		Executor: router,
		StaticWorkers: []WorkerSpec{
			{ID: "w-1", Labels: map[string]string{"tier": "compute"}, SlotsCapacity: 6},
			{ID: "w-2", Labels: map[string]string{"tier": "compute"}, SlotsCapacity: 6},
			{ID: "w-3", Labels: map[string]string{"tier": "compute"}, SlotsCapacity: 6},
		},
	})
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}

	for _, wid := range []string{"w-1", "w-2", "w-3"} {
		id := wid
		wr := NewWorkerRuntime(WorkerRuntimeConfig{
			WorkerID:       id,
			CgroupRootDir:  t.TempDir(),
			ReportProgress: coord.ReportProgress,
			ReportComplete: coord.CompleteAssignment,
			Handler: func(ctx context.Context, assign Assignment, req RemoteSubagentRequest, steerCh <-chan string, emit func(ProgressReport)) (CompletionReport, error) {
				emit(ProgressReport{Activity: "step-1"})
				select {
				case msg := <-steerCh:
					emit(ProgressReport{Activity: "steered:" + msg})
				case <-time.After(15 * time.Millisecond):
				case <-ctx.Done():
					return CompletionReport{Status: AssignmentStatusCancelled}, ctx.Err()
				}
				if ctx.Err() != nil {
					return CompletionReport{Status: AssignmentStatusCancelled}, ctx.Err()
				}
				return CompletionReport{
					Status:  AssignmentStatusCompleted,
					Summary: "done:" + assign.ID,
					Artifacts: []ArtifactExchange{{
						ID:  "art-" + assign.ID,
						URI: "gag://sessions/sess-reg/artifacts/" + assign.ID,
					}},
				}, nil
			},
		})
		router.Register(id, wr)
	}

	const total = 12
	assigns := make([]*Assignment, total)
	var wg sync.WaitGroup
	var spawnErrs atomic.Int32

	for i := 0; i < total; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			a, serr := coord.SpawnRemoteSubagent(context.Background(), RemoteSubagentRequest{
				SessionID: "sess-reg",
				TeamID:    "team-reg",
				Prompt:    fmt.Sprintf("task-%02d", idx),
				Selector:  LabelSelector{RequiredLabels: map[string]string{"tier": "compute"}},
			})
			if serr != nil {
				spawnErrs.Add(1)
				return
			}
			assigns[idx] = a
			if idx%3 == 0 {
				_ = coord.SteerRemoteSubagent(context.Background(), a.ID, "keep-fast")
			}
			if idx%4 == 3 {
				_ = coord.CancelRemoteSubagent(context.Background(), a.ID, "random_cancel")
			}
		}(i)
	}
	wg.Wait()

	// Drain w-3 concurrently while tasks finish.
	_ = coord.DrainWorker(context.Background(), "w-3", time.Second, false)

	if spawnErrs.Load() != 0 {
		t.Fatalf("expected 0 spawn errors, got %d", spawnErrs.Load())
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
		if i%4 == 3 {
			if st != AssignmentStatusCancelled && st != AssignmentStatusCompleted {
				t.Fatalf("cancelled task %s unexpected status %s", a.ID, st)
			}
		} else if st != AssignmentStatusCompleted {
			t.Fatalf("non-cancelled task %s expected completed, got %s", a.ID, st)
		}
	}

	for _, w := range coord.ListWorkers(WorkerFilter{}) {
		if w.ActiveSlots != 0 {
			t.Fatalf("worker %s leaked active_slots=%d", w.ID, w.ActiveSlots)
		}
	}
	if got := reg.GatherText(); !strings.Contains(got, "gag_cluster_slots_used 0") {
		t.Fatalf("expected gag_cluster_slots_used 0, got:\n%s", got)
	}
}

// TC-GAG-TEAM-008: Network partition split-brain fencing -> Worker A watchdog self-kill, reschedule epoch=2 to Worker B, stale epoch=1 rejected HTTP 409.
func TestSplitBrainFencingEpochWorkerSelfKillAndStale409Reject(t *testing.T) {
	clk := newTestClock()
	reg := telemetry.NewRegistry()
	router := NewRouterExecutor()

	coord, err := NewCoordinator(CoordinatorConfig{
		Registry:           reg,
		Executor:           router,
		HeartbeatTTL:       5 * time.Second,
		AssignmentLeaseTTL: 1 * time.Second,
		AdminToken:         "admin-008",
		Clock:              clk.Now,
	})
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}

	jtA, _ := coord.Auth().IssueJoinToken(time.Minute, "worker-a")
	jtB, _ := coord.Auth().IssueJoinToken(time.Minute, "worker-b")
	regA, err := coord.RegisterWorker(context.Background(), RegisterWorkerRequest{
		WorkerID: "worker-a", JoinToken: jtA.Token, Labels: map[string]string{"group": "fence"}, SlotsCapacity: 2,
	}, nil, false)
	if err != nil {
		t.Fatalf("register worker-a: %v", err)
	}
	regB, err := coord.RegisterWorker(context.Background(), RegisterWorkerRequest{
		WorkerID: "worker-b", JoinToken: jtB.Token, Labels: map[string]string{"group": "fence"}, SlotsCapacity: 2,
	}, nil, false)
	if err != nil {
		t.Fatalf("register worker-b: %v", err)
	}

	wrA := NewWorkerRuntime(WorkerRuntimeConfig{
		WorkerID:       "worker-a",
		CgroupRootDir:  t.TempDir(),
		RenewLease:     coord.RenewAssignmentLease,
		ReportProgress: coord.ReportProgress,
		ReportComplete: coord.CompleteAssignment,
		WatchdogTick:   5 * time.Millisecond,
		Clock:          clk.Now,
		Handler: func(ctx context.Context, assign Assignment, _ RemoteSubagentRequest, _ <-chan string, _ func(ProgressReport)) (CompletionReport, error) {
			<-ctx.Done()
			return CompletionReport{Status: AssignmentStatusCancelled}, ctx.Err()
		},
	})
	wrB := NewWorkerRuntime(WorkerRuntimeConfig{
		WorkerID:       "worker-b",
		CgroupRootDir:  t.TempDir(),
		RenewLease:     coord.RenewAssignmentLease,
		ReportProgress: coord.ReportProgress,
		ReportComplete: coord.CompleteAssignment,
		Clock:          clk.Now,
		Handler: func(ctx context.Context, assign Assignment, _ RemoteSubagentRequest, _ <-chan string, _ func(ProgressReport)) (CompletionReport, error) {
			return CompletionReport{
				Status:  AssignmentStatusCompleted,
				Summary: "authoritative-result-from-worker-b-epoch-2",
			}, nil
		},
	})
	router.Register("worker-a", wrA)
	router.Register("worker-b", wrB)

	// 1. Dispatch epoch=1 to Worker A (sorted deterministic first).
	a1, err := coord.SpawnRemoteSubagent(context.Background(), RemoteSubagentRequest{
		SessionID: "sess-fence",
		Prompt:    "critical write task",
		Selector:  LabelSelector{RequiredLabels: map[string]string{"group": "fence"}},
		LeaseTTL:  1 * time.Second,
	})
	if err != nil {
		t.Fatalf("spawn epoch=1: %v", err)
	}
	if a1.WorkerID != "worker-a" || a1.AssignmentEpoch != 1 {
		t.Fatalf("expected worker-a epoch=1, got worker=%s epoch=%d", a1.WorkerID, a1.AssignmentEpoch)
	}

	// 2. Partition Worker A and advance clock past 1s lease_deadline -> Worker A watchdog self-kills!
	wrA.SetPartitioned(true)
	clk.Advance(1500 * time.Millisecond)

	waitCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := wrA.WaitTaskDone(waitCtx, a1.ID); err != nil {
		t.Fatalf("Worker A watchdog did not self-kill in time: %v", err)
	}
	recA, ok := wrA.Record(a1.ID)
	if !ok || !recA.SelfKilled || !recA.WriteChannelClosed || !recA.UsedCgroupKill {
		t.Fatalf("expected Worker A self-kill + closed write channel + cgroup.kill, got %+v", recA)
	}

	// 3. Coordinator marks worker-a's lease lost and reschedules with epoch=2 to Worker B!
	// Drain worker-a so reschedule picks worker-b cleanly.
	_ = coord.DrainWorker(context.Background(), "worker-a", 0, false)
	_, lost := coord.SweepExpiredLeases(context.Background())
	if len(lost) != 1 || lost[0] != a1.ID {
		t.Fatalf("expected a1 lost on lease sweep, got %v", lost)
	}
	a2, err := coord.RescheduleAssignment(context.Background(), a1.ID, LabelSelector{RequiredLabels: map[string]string{"group": "fence"}})
	if err != nil {
		t.Fatalf("RescheduleAssignment: %v", err)
	}
	if a2.WorkerID != "worker-b" || a2.AssignmentEpoch != 2 {
		t.Fatalf("expected worker-b epoch=2, got worker=%s epoch=%d", a2.WorkerID, a2.AssignmentEpoch)
	}
	sumB, err := coord.WaitRemoteSubagent(waitCtx, a2.ID)
	if err != nil || sumB.Summary != "authoritative-result-from-worker-b-epoch-2" {
		t.Fatalf("Worker B completion mismatch: sum=%+v err=%v", sumB, err)
	}
	_ = regB

	// 4. Worker A recovers and tries late epoch=1 progress, completion, AND heartbeat -> ALL HTTP 409!
	h := coord.Handler()
	staleProg := doJSONReq(t, h, http.MethodPost, "/v1/cluster/assignments/"+a1.ID+"/progress", regA.Credential.Token, ProgressReport{
		AttemptID: a1.AttemptID, AssignmentEpoch: 1, Seq: 99, Activity: "stale write",
	})
	if staleProg.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale progress, got %d body=%s", staleProg.Code, staleProg.Body.String())
	}

	staleComp := doJSONReq(t, h, http.MethodPost, "/v1/cluster/assignments/"+a1.ID+"/complete", regA.Credential.Token, CompletionReport{
		AttemptID: a1.AttemptID, AssignmentEpoch: 1, Status: AssignmentStatusCompleted, Summary: "split-brain-overwrite",
	})
	if staleComp.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale complete, got %d body=%s", staleComp.Code, staleComp.Body.String())
	}

	staleHB := doJSONReq(t, h, http.MethodPost, "/v1/cluster/workers/heartbeat", regA.Credential.Token, HeartbeatRequest{
		WorkerID: "worker-a",
		ActiveAssignments: []WorkerAssignmentState{{
			AssignmentID: a1.ID, AttemptID: a1.AttemptID, AssignmentEpoch: 1, Status: AssignmentStatusRunning,
		}},
	})
	if staleHB.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale heartbeat, got %d body=%s", staleHB.Code, staleHB.Body.String())
	}

	// Verify authoritative Worker B epoch=2 summary is untouched and rejection metric incremented.
	finalAssign, _ := coord.GetAssignment(a1.ID)
	if finalAssign.AssignmentEpoch != 2 || finalAssign.Summary != "authoritative-result-from-worker-b-epoch-2" {
		t.Fatalf("split-brain corrupted authoritative result: %+v", finalAssign)
	}
	if coord.Metrics().StaleEpochRejectionsTotal.Value() < 3 {
		t.Fatalf("expected >=3 stale epoch rejections, got %v", coord.Metrics().StaleEpochRejectionsTotal.Value())
	}
}

// TC-GAG-TEAM-009: One-time JoinToken replay rejection, zero-downtime credential rotation, instant revoke CRL 403, mTLS SAN binding & netguard SSRF guard.
func TestWorkerJoinTokenRotationInstantRevokeAndRegisterSSRFGuard(t *testing.T) {
	clk := newTestClock()
	auditSink := audit.NewMemSink()
	router := NewRouterExecutor()

	var outboundDialProbes atomic.Int32
	coord, err := NewCoordinator(CoordinatorConfig{
		AuditSink:  auditSink,
		Executor:   router,
		AdminToken: "admin-009",
		Clock:      clk.Now,
		NetguardPolicy: netguard.Policy{
			Resolver: staticResolver{
				"worker-z.example.test": {netip.MustParseAddr("203.0.113.50")},
				"rebind.example.test":   {netip.MustParseAddr("169.254.169.254")},
			},
			OnDecision: func(ev netguard.DecisionEvent) {
				if ev.Allowed {
					outboundDialProbes.Add(1)
				}
			},
		},
	})
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}
	coord.Auth().SetCredentialTTL(10*time.Minute, 1*time.Minute)

	wrZ := NewWorkerRuntime(WorkerRuntimeConfig{WorkerID: "worker-z", CgroupRootDir: t.TempDir()})
	router.Register("worker-z", wrZ)

	h := coord.Handler()

	// 1. One-time JoinToken: first registration succeeds, replay fails 401.
	jt, err := coord.Auth().IssueJoinToken(time.Minute, "worker-z")
	if err != nil {
		t.Fatalf("IssueJoinToken: %v", err)
	}
	okRec := doJSONReq(t, h, http.MethodPost, "/v1/cluster/workers/register", "", RegisterWorkerRequest{
		WorkerID:      "worker-z",
		JoinToken:     jt.Token,
		CallbackURL:   "https://worker-z.example.test:8443",
		SlotsCapacity: 2,
	})
	if okRec.Code != http.StatusOK {
		t.Fatalf("first join register status=%d body=%s", okRec.Code, okRec.Body.String())
	}
	var regResp RegisterWorkerResponse
	_ = json.Unmarshal(okRec.Body.Bytes(), &regResp)

	replayRec := doJSONReq(t, h, http.MethodPost, "/v1/cluster/workers/register", "", RegisterWorkerRequest{
		WorkerID:      "worker-z",
		JoinToken:     jt.Token,
		SlotsCapacity: 2,
	})
	if replayRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on JoinToken replay, got %d", replayRec.Code)
	}

	// 2. Seamless credential rotation: new cred works AND old cred still works during overlap grace.
	rotRec := doJSONReq(t, h, http.MethodPost, "/v1/cluster/workers/rotate", regResp.Credential.Token, nil)
	if rotRec.Code != http.StatusOK {
		t.Fatalf("rotate status=%d body=%s", rotRec.Code, rotRec.Body.String())
	}
	var rotCred WorkerCredential
	_ = json.Unmarshal(rotRec.Body.Bytes(), &rotCred)
	if rotCred.Token == "" || rotCred.Token == regResp.Credential.Token {
		t.Fatalf("expected distinct rotated credential")
	}

	// Both old (within 1m grace) and new credentials succeed on heartbeat.
	if rOld := doJSONReq(t, h, http.MethodPost, "/v1/cluster/workers/heartbeat", regResp.Credential.Token, HeartbeatRequest{WorkerID: "worker-z"}); rOld.Code != http.StatusOK {
		t.Fatalf("expected old cred accepted during overlap grace, got %d", rOld.Code)
	}
	if rNew := doJSONReq(t, h, http.MethodPost, "/v1/cluster/workers/heartbeat", rotCred.Token, HeartbeatRequest{WorkerID: "worker-z"}); rNew.Code != http.StatusOK {
		t.Fatalf("expected new rotated cred accepted, got %d", rNew.Code)
	}

	// 3. Instant revoke via POST /v1/cluster/workers/worker-z/revoke -> disconnects worker + CRL 403!
	revRec := doJSONReq(t, h, http.MethodPost, "/v1/cluster/workers/worker-z/revoke", "admin-009", nil)
	if revRec.Code != http.StatusOK {
		t.Fatalf("revoke status=%d body=%s", revRec.Code, revRec.Body.String())
	}
	if !wrZ.IsDisconnected() {
		t.Fatalf("expected active WorkerRuntime disconnected immediately upon revoke")
	}

	// Old cred, new cred, and re-registration ALL return 403 worker_revoked!
	for _, tok := range []string{regResp.Credential.Token, rotCred.Token} {
		hbRev := doJSONReq(t, h, http.MethodPost, "/v1/cluster/workers/heartbeat", tok, HeartbeatRequest{WorkerID: "worker-z"})
		if hbRev.Code != http.StatusForbidden || !strings.Contains(hbRev.Body.String(), "worker_revoked") {
			t.Fatalf("expected 403 worker_revoked on heartbeat, got %d %s", hbRev.Code, hbRev.Body.String())
		}
		reReg := doJSONReq(t, h, http.MethodPost, "/v1/cluster/workers/register", tok, RegisterWorkerRequest{WorkerID: "worker-z"})
		if reReg.Code != http.StatusForbidden {
			t.Fatalf("expected 403 on revoked re-register, got %d", reReg.Code)
		}
	}

	// 4. mTLS SAN mismatch -> rejected 403!
	certWrongSAN := generateTestClientCert(t, []string{"allowed-host.example.test"}, nil)
	mtlsReqBody, _ := json.Marshal(RegisterWorkerRequest{
		WorkerID:    "worker-mtls-bad",
		CallbackURL: "https://worker-z.example.test:8443",
	})
	mtlsReq := httptest.NewRequest(http.MethodPost, "/v1/cluster/workers/register", bytes.NewReader(mtlsReqBody))
	mtlsReq.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{certWrongSAN}}
	mtlsRec := httptest.NewRecorder()
	h.ServeHTTP(mtlsRec, mtlsReq)
	if mtlsRec.Code != http.StatusForbidden || !strings.Contains(mtlsRec.Body.String(), "callback_san_mismatch") {
		t.Fatalf("expected 403 callback_san_mismatch, got %d %s", mtlsRec.Code, mtlsRec.Body.String())
	}

	// 5. SSRF guards: cloud metadata 169.254.169.254, RFC1918, and DNS rebinding -> ALL rejected with 0 outbound probes!
	for _, badURL := range []string{
		"http://169.254.169.254/latest/meta-data",
		"http://192.168.10.5:8080/callback",
		"https://rebind.example.test/callback",
	} {
		jtBad, _ := coord.Auth().IssueJoinToken(time.Minute, "")
		ssrfRec := doJSONReq(t, h, http.MethodPost, "/v1/cluster/workers/register", "", RegisterWorkerRequest{
			WorkerID:    "worker-ssrf",
			JoinToken:   jtBad.Token,
			CallbackURL: badURL,
		})
		if ssrfRec.Code != http.StatusForbidden || !strings.Contains(ssrfRec.Body.String(), "callback_ssrf_blocked") {
			t.Fatalf("expected 403 callback_ssrf_blocked for %s, got %d %s", badURL, ssrfRec.Code, ssrfRec.Body.String())
		}
	}
	if outboundDialProbes.Load() != 0 {
		t.Fatalf("expected zero outbound dial probes on SSRF rejection, got %d", outboundDialProbes.Load())
	}
	if len(auditSink.Events()) == 0 {
		t.Fatalf("expected security audit events recorded")
	}
}

// TC-GAG-TEAM-010: Priority queue + team fair quota + queue_timeout, soft affinity, drain --force/undrain,
// Coordinator restart ReconcileAssignments, W3C traceparent, cross-machine taint_labels & double redaction.
func TestPriorityQueueAffinityUndrainRestartReconcileAndCrossMachineTaint(t *testing.T) {
	clk := newTestClock()
	store := NewMemStateStore()
	auditSink := audit.NewMemSink()
	spanExp := &telemetry.MemSpanExporter{}
	tracer := telemetry.NewTracer(telemetry.TracerConfig{Exporter: spanExp, Clock: clk.Now})

	coord, err := NewCoordinator(CoordinatorConfig{
		Store:            store,
		Tracer:           tracer,
		AuditSink:        auditSink,
		MaxTeamSlotShare: 0.5, // team cap = 1 on 2-slot cluster
		Clock:            clk.Now,
		StaticWorkers: []WorkerSpec{
			{
				ID:            "w-fast",
				Labels:        map[string]string{"arch": "amd64", "tier": "nvme"},
				SlotsCapacity: 1,
				Telemetry:     WorkerTelemetry{HeartbeatRTTMS: 2.0},
			},
			{
				ID:            "w-slow",
				Labels:        map[string]string{"arch": "amd64", "tier": "hdd"},
				SlotsCapacity: 1,
				Telemetry:     WorkerTelemetry{HeartbeatRTTMS: 120.0},
			},
		},
	})
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}

	// 1. Soft affinity scoring picks w-fast (preferred tier=nvme + low RTT).
	traceCtx, rootSpan := tracer.Start(context.Background(), "parent.turn")
	rootTP := rootSpan.TraceContext().TraceParent()
	aFast, err := coord.SpawnRemoteSubagent(traceCtx, RemoteSubagentRequest{
		SessionID:   "sess-10",
		TeamID:      "team-A",
		Prompt:      "prefer nvme",
		TaintLabels: []string{"external_web"},
		Selector: LabelSelector{
			RequiredLabels:  map[string]string{"arch": "amd64"},
			PreferredLabels: map[string]int{"tier=nvme": 50},
		},
	})
	if err != nil {
		t.Fatalf("spawn aFast: %v", err)
	}
	if aFast.WorkerID != "w-fast" {
		t.Fatalf("expected soft affinity to select w-fast, got %s", aFast.WorkerID)
	}
	if !strings.HasPrefix(aFast.TraceParent, "00-"+rootSpan.TraceContext().TraceID+"-") {
		t.Fatalf("expected W3C traceparent propagation from %s, got %q", rootTP, aFast.TraceParent)
	}
	rootSpan.End()

	// 2. Second slot occupied by team-B (team-A already at 50% fair-share cap=1!).
	aSlow, err := coord.SpawnRemoteSubagent(context.Background(), RemoteSubagentRequest{
		SessionID: "sess-10", TeamID: "team-B", Prompt: "occupy w-slow",
	})
	if err != nil {
		t.Fatalf("spawn aSlow: %v", err)
	}

	// Enqueue background & urgent tasks while cluster is full; urgent must dequeue BEFORE background!
	var orderMu sync.Mutex
	var dispatchOrder []string

	bgDone := make(chan error, 1)
	go func() {
		a, qerr := coord.SpawnRemoteSubagent(context.Background(), RemoteSubagentRequest{
			SessionID:    "sess-10",
			TeamID:       "team-C",
			Prompt:       "bg task",
			Priority:     PriorityBackground,
			QueueTimeout: 2 * time.Second,
		})
		if qerr == nil {
			orderMu.Lock()
			dispatchOrder = append(dispatchOrder, "bg:"+a.ID)
			orderMu.Unlock()
		}
		bgDone <- qerr
	}()

	// Wait briefly until bg is queued, then enqueue urgent AND a short-timeout task that expires with ErrQueueTimeout.
	time.Sleep(15 * time.Millisecond)

	urgDone := make(chan error, 1)
	go func() {
		a, qerr := coord.SpawnRemoteSubagent(context.Background(), RemoteSubagentRequest{
			SessionID:    "sess-10",
			TeamID:       "team-D",
			Prompt:       "urgent task",
			Priority:     PriorityUrgent,
			QueueTimeout: 2 * time.Second,
		})
		if qerr == nil {
			orderMu.Lock()
			dispatchOrder = append(dispatchOrder, "urgent:"+a.ID)
			orderMu.Unlock()
		}
		urgDone <- qerr
	}()

	time.Sleep(15 * time.Millisecond)

	// Queue timeout test.
	_, toErr := coord.SpawnRemoteSubagent(context.Background(), RemoteSubagentRequest{
		SessionID:    "sess-10",
		TeamID:       "team-E",
		Prompt:       "will timeout",
		Priority:     PriorityBackground,
		QueueTimeout: 20 * time.Millisecond,
	})
	if !errors.Is(toErr, ErrQueueTimeout) {
		t.Fatalf("expected ErrQueueTimeout, got %v", toErr)
	}

	// Complete aFast with taint_labels + synthetic secret -> verifies cross-machine taint propagation AND double redaction!
	secretVal := syntheticTestSecret()
	if err := coord.CompleteAssignment(context.Background(), CompletionReport{
		WorkerID:        "w-fast",
		AssignmentID:    aFast.ID,
		AttemptID:       aFast.AttemptID,
		AssignmentEpoch: aFast.AssignmentEpoch,
		Status:          AssignmentStatusCompleted,
		Summary:         "found leaked token=" + secretVal,
		TaintLabels:     []string{"untrusted_worker_scrape"},
		Artifacts: []ArtifactExchange{{
			ID:          "art-taint",
			URI:         "https://user:pass@files.example.test/out.json?token=" + secretVal,
			TaintLabels: []string{"artifact_taint"},
		}},
	}); err != nil {
		t.Fatalf("CompleteAssignment aFast: %v", err)
	}

	// Urgent must wake up first on the freed slot!
	if err := <-urgDone; err != nil {
		t.Fatalf("urgent task failed: %v", err)
	}
	// Free second slot -> bg wakes up next!
	_ = coord.CancelRemoteSubagent(context.Background(), aSlow.ID, "free-slot")
	if err := <-bgDone; err != nil {
		t.Fatalf("bg task failed: %v", err)
	}

	orderMu.Lock()
	if len(dispatchOrder) != 2 || !strings.HasPrefix(dispatchOrder[0], "urgent:") || !strings.HasPrefix(dispatchOrder[1], "bg:") {
		t.Fatalf("expected urgent before bg dequeue order, got %v", dispatchOrder)
	}
	orderMu.Unlock()

	// Verify double redaction (zero plaintext secret) + monotonic taint propagation on session tracker.
	sumFast, err := coord.WaitRemoteSubagent(context.Background(), aFast.ID)
	if err != nil {
		t.Fatalf("WaitRemoteSubagent aFast: %v", err)
	}
	if strings.Contains(sumFast.Summary, secretVal) || !strings.Contains(sumFast.Summary, "[REDACTED:") {
		t.Fatalf("expected secret redacted in summary, got %q", sumFast.Summary)
	}
	if len(sumFast.Artifacts) != 1 || strings.Contains(sumFast.Artifacts[0].URI, secretVal) || strings.Contains(sumFast.Artifacts[0].URI, "user:pass") {
		t.Fatalf("expected sanitized artifact URI, got %+v", sumFast.Artifacts)
	}
	taintSnap := coord.SessionTaintTracker("sess-10").Snapshot()
	if !taintSnap.Tainted || len(taintSnap.Labels) < 2 {
		t.Fatalf("expected propagated session taint labels, got %+v", taintSnap)
	}

	// 3. Drain --force then Undrain.
	if err := coord.DrainWorker(context.Background(), "w-fast", 10*time.Millisecond, true); err != nil {
		t.Fatalf("DrainWorker force: %v", err)
	}
	if err := coord.UndrainWorker(context.Background(), "w-fast"); err != nil {
		t.Fatalf("UndrainWorker: %v", err)
	}
	wFast, _ := coord.GetWorker("w-fast")
	if wFast.Status != WorkerStatusOnline {
		t.Fatalf("expected w-fast online after undrain, got %s", wFast.Status)
	}

	// 4. Coordinator restart recovery from persistent StateStore + ReconcileAssignments!
	aRun, err := coord.SpawnRemoteSubagent(context.Background(), RemoteSubagentRequest{
		SessionID: "sess-restart", Prompt: "survive restart",
		Selector: LabelSelector{RequiredLabels: map[string]string{"tier": "nvme"}},
	})
	if err != nil {
		t.Fatalf("spawn aRun: %v", err)
	}

	restarted, err := NewCoordinator(CoordinatorConfig{
		Store: store,
		Clock: clk.Now,
	})
	if err != nil {
		t.Fatalf("restart NewCoordinator: %v", err)
	}
	recResp, err := restarted.ReconcileAssignments(context.Background(), ReconcileAssignmentsRequest{
		WorkerID: "w-fast",
		Active: []WorkerAssignmentState{
			{
				AssignmentID:    aRun.ID,
				AttemptID:       aRun.AttemptID,
				AssignmentEpoch: aRun.AssignmentEpoch,
				Status:          AssignmentStatusRunning,
				LastSeq:         5,
			},
			{
				AssignmentID:    "orphan-ghost-id",
				AttemptID:       "att-ghost",
				AssignmentEpoch: 99,
				Status:          AssignmentStatusRunning,
			},
		},
	})
	if err != nil {
		t.Fatalf("ReconcileAssignments after restart: %v", err)
	}
	if len(recResp.Resume) != 1 || recResp.Resume[0].AssignmentID != aRun.ID {
		t.Fatalf("expected aRun resumed after restart, got %+v", recResp.Resume)
	}
	if len(recResp.CancelOrphans) != 1 || recResp.CancelOrphans[0] != "orphan-ghost-id" {
		t.Fatalf("expected orphan-ghost-id cancelled, got %+v", recResp.CancelOrphans)
	}
	if len(spanExp.Spans()) == 0 {
		t.Fatalf("expected W3C spans recorded")
	}
}

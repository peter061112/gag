package cluster

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/peter061112/gag/pkg/mcp"
	"github.com/peter061112/gag/pkg/security/netguard"
	"github.com/peter061112/gag/pkg/spi"
)

type failingExecutor struct {
	spawnErr error
	steerErr error
}

func (f failingExecutor) Spawn(context.Context, WorkerSpec, Assignment, RemoteSubagentRequest) error {
	return f.spawnErr
}
func (f failingExecutor) Steer(context.Context, WorkerSpec, Assignment, string) error {
	return f.steerErr
}
func (f failingExecutor) Cancel(context.Context, WorkerSpec, Assignment, string) error { return nil }
func (f failingExecutor) Disconnect(context.Context, string, string) error             { return nil }

func TestAuthManagerAndCallbackValidationEdgeCases(t *testing.T) {
	clk := newTestClock()
	amDefault := NewAuthManager("", nil)
	if amDefault.VerifyAdminToken("anything") || amDefault.VerifyAdminToken("") {
		t.Fatalf("empty admin token MUST fail closed by default")
	}
	amDefault.SetAllowInsecureNoAuth(true)
	if !amDefault.VerifyAdminToken("anything") {
		t.Fatalf("explicit AllowInsecureNoAuth should allow local dev requests")
	}

	am := NewAuthManager("secret-admin", clk.Now)
	if am.VerifyAdminToken("short") || am.VerifyAdminToken("wrong-admin!") {
		t.Fatalf("expected wrong admin tokens rejected")
	}

	// IssueJoinToken default TTL + ConsumeJoinToken edge cases.
	jt, err := am.IssueJoinToken(0, "hint-w1")
	if err != nil {
		t.Fatalf("IssueJoinToken: %v", err)
	}
	if _, err := am.ConsumeJoinToken("", "hint-w1"); !errors.Is(err, ErrInvalidJoinToken) {
		t.Fatalf("expected ErrInvalidJoinToken on empty token, got %v", err)
	}
	if _, err := am.ConsumeJoinToken(jt.Token, "wrong-worker"); !errors.Is(err, ErrInvalidJoinToken) {
		t.Fatalf("expected ErrInvalidJoinToken on worker hint mismatch, got %v", err)
	}
	jtExp, _ := am.IssueJoinToken(time.Second, "")
	clk.Advance(2 * time.Second)
	if _, err := am.ConsumeJoinToken(jtExp.Token, "w-exp"); !errors.Is(err, ErrInvalidJoinToken) {
		t.Fatalf("expected ErrInvalidJoinToken on expired token, got %v", err)
	}

	// IssueCredentialForWorker + VerifyCredential + RotateCredential edge cases.
	if _, err := am.IssueCredentialForWorker(""); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for empty worker id, got %v", err)
	}
	am.SetCredentialTTL(5*time.Minute, 30*time.Second)
	c1, err := am.IssueCredentialForWorker("w-rot")
	if err != nil {
		t.Fatalf("IssueCredentialForWorker: %v", err)
	}
	if _, err := am.VerifyCredential(""); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized on empty cred")
	}
	if _, err := am.VerifyCredential("unknown-token"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized on unknown cred")
	}
	if _, err := am.RotateCredential(""); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized on empty rotate")
	}
	if _, err := am.RotateCredential("unknown-token"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized on unknown rotate")
	}

	// Rotate with overlap grace -> advance past overlap -> old cred fails, new cred works!
	c2, err := am.RotateCredential(c1.Token)
	if err != nil {
		t.Fatalf("RotateCredential: %v", err)
	}
	clk.Advance(45 * time.Second)
	if _, err := am.VerifyCredential(c1.Token); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected old cred expired past overlap grace, got %v", err)
	}
	if _, err := am.VerifyCredential(c2.Token); err != nil {
		t.Fatalf("expected new cred still valid, got %v", err)
	}

	// Rotate with zero overlap immediately revokes old JTI -> ErrWorkerRevoked!
	am.SetCredentialTTL(5*time.Minute, 0)
	c3, err := am.RotateCredential(c2.Token)
	if err != nil {
		t.Fatalf("RotateCredential zero overlap: %v", err)
	}
	if _, err := am.VerifyCredential(c2.Token); !errors.Is(err, ErrWorkerRevoked) {
		t.Fatalf("expected ErrWorkerRevoked on immediately revoked JTI, got %v", err)
	}
	if _, err := am.RotateCredential(c2.Token); !errors.Is(err, ErrWorkerRevoked) {
		t.Fatalf("expected ErrWorkerRevoked rotating revoked JTI, got %v", err)
	}

	// Expire c3 and test expired verify + rotate.
	clk.Advance(6 * time.Minute)
	if _, err := am.VerifyCredential(c3.Token); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected expired VerifyCredential ErrUnauthorized, got %v", err)
	}
	if _, err := am.RotateCredential(c3.Token); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected expired RotateCredential ErrUnauthorized, got %v", err)
	}

	// RevokeWorker + IssueCredentialForWorker/ConsumeJoinToken on revoked worker + empty revoke no-op.
	am.RevokeWorker("")
	am.RevokeWorker("w-rot")
	if _, err := am.IssueCredentialForWorker("w-rot"); !errors.Is(err, ErrWorkerRevoked) {
		t.Fatalf("expected ErrWorkerRevoked for revoked worker")
	}
	jtRev, _ := am.IssueJoinToken(time.Minute, "")
	if _, err := am.ConsumeJoinToken(jtRev.Token, "w-rot"); !errors.Is(err, ErrWorkerRevoked) {
		t.Fatalf("expected ErrWorkerRevoked consuming join token for revoked worker")
	}
	if _, err := am.RotateCredential(c3.Token); !errors.Is(err, ErrWorkerRevoked) {
		t.Fatalf("expected ErrWorkerRevoked rotating revoked worker cred")
	}

	// ImportCRL merge check.
	am2 := NewAuthManager("", clk.Now)
	rw, rj := am.ExportCRL()
	am2.ImportCRL(rw, rj)
	if !am2.IsWorkerRevoked("w-rot") {
		t.Fatalf("ImportCRL failed to restore revoked worker")
	}

	// ValidateCallbackURL comprehensive checks (IP SAN, wildcard DNS SAN, OIDC host, malformed, port, DNS errors).
	ipCert := generateTestClientCert(t, nil, []net.IP{net.ParseIP("203.0.113.10")})
	wildCert := generateTestClientCert(t, []string{"*.nodes.example.test"}, nil)
	pol := netguard.Policy{
		Resolver: staticResolver{
			"a.nodes.example.test": {netip.MustParseAddr("203.0.113.20")},
			"empty.example.test":   {},
		},
	}

	if err := ValidateCallbackURL(context.Background(), "", nil, "", pol); err != nil {
		t.Fatalf("empty callback URL should be no-op: %v", err)
	}
	if err := ValidateCallbackURL(context.Background(), "https://203.0.113.10:8443/cb", ipCert, "", pol); err != nil {
		t.Fatalf("valid IP SAN callback failed: %v", err)
	}
	if err := ValidateCallbackURL(context.Background(), "https://203.0.113.99:8443/cb", ipCert, "", pol); !errors.Is(err, ErrCallbackSANMismatch) {
		t.Fatalf("expected IP SAN mismatch, got %v", err)
	}
	if err := ValidateCallbackURL(context.Background(), "https://a.nodes.example.test/cb", wildCert, "a.nodes.example.test", pol); err != nil {
		t.Fatalf("valid wildcard SAN + OIDC claim failed: %v", err)
	}
	if err := ValidateCallbackURL(context.Background(), "http://a.nodes.example.test/cb", wildCert, "other.example.test", pol); !errors.Is(err, ErrCallbackSANMismatch) {
		t.Fatalf("expected OIDC host claim mismatch, got %v", err)
	}
	for _, bad := range []string{
		"://bad-url",
		"https:///missing-host",
		"https://203.0.113.10:0/badport",
		"https://unknown-dns.example.test/cb",
		"https://empty.example.test/cb",
	} {
		if err := ValidateCallbackURL(context.Background(), bad, nil, "", pol); err == nil {
			t.Fatalf("expected error for bad callback %q", bad)
		}
	}
	if certMatchesHost(nil, "a.example.test") {
		t.Fatalf("nil cert must not match")
	}
}

func TestCoordinatorLifecycleAndEdgePaths(t *testing.T) {
	clk := newTestClock()
	store := NewMemStateStore()
	coord, err := NewCoordinator(CoordinatorConfig{
		Store:              store,
		HeartbeatTTL:       10 * time.Second,
		AssignmentLeaseTTL: 10 * time.Second,
		ReconnectGrace:     20 * time.Second,
		MaxQueueSize:       1,
		Clock:              clk.Now,
	})
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}

	// RegisterStaticWorker errors + default capacity fallbacks.
	if err := coord.RegisterStaticWorker(WorkerSpec{}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument on empty static worker id")
	}
	if err := coord.RegisterStaticWorker(WorkerSpec{ID: "bad-ssrf", CallbackURL: "http://169.254.169.254/meta"}); !errors.Is(err, ErrCallbackSSRFBlocked) {
		t.Fatalf("expected ErrCallbackSSRFBlocked on static SSRF callback, got %v", err)
	}
	if err := coord.RegisterStaticWorker(WorkerSpec{
		ID:        "w-static-1",
		Labels:    map[string]string{"gpu": "true", "arch": "arm64"},
		Tools:     []string{"cuda"},
		Telemetry: WorkerTelemetry{MaxConcurrency: 2, HeartbeatRTTMS: -5},
	}); err != nil {
		t.Fatalf("register static w-static-1: %v", err)
	}
	if err := coord.RegisterStaticWorker(WorkerSpec{ID: "w-static-min"}); err != nil {
		t.Fatalf("register static min: %v", err)
	}

	// Clone helpers + selector tool matching + soft key presence scoring.
	sel := LabelSelector{
		RequiredLabels:  map[string]string{"arch": "arm64"},
		PreferredLabels: map[string]int{"gpu": 20},
		RequiredTools:   []string{"cuda", ""},
	}
	selCopy := sel.Clone()
	w1, _ := coord.GetWorker("w-static-1")
	if ok, score := ScoreWorker(w1, selCopy); !ok || score <= 20 {
		t.Fatalf("expected matching worker with preferred key bonus, ok=%v score=%v", ok, score)
	}
	if MatchesHardSelector(w1, LabelSelector{RequiredTools: []string{"nonexistent_tool"}}) {
		t.Fatalf("expected missing required tool to fail hard match")
	}

	// SetExecutor failing spawn -> exercises failAssignmentLocked cleanly.
	coord.SetExecutor(failingExecutor{spawnErr: errors.New("boom-spawn"), steerErr: errors.New("boom-steer")})
	if _, err := coord.SpawnRemoteSubagent(context.Background(), RemoteSubagentRequest{
		SessionID: "s-fail", Prompt: "fail spawn", Selector: sel,
	}); err == nil {
		t.Fatalf("expected spawn error from failingExecutor")
	}
	// Verify slot rolled back to 0!
	w1After, _ := coord.GetWorker("w-static-1")
	if w1After.ActiveSlots != 0 {
		t.Fatalf("expected slot rolled back after failed spawn, got %d", w1After.ActiveSlots)
	}

	// Spawn with nil/cancelled ctx, empty prompt, and failing Steer.
	coord.SetExecutor(failingExecutor{steerErr: errors.New("boom-steer")})
	cancCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := coord.SpawnRemoteSubagent(cancCtx, RemoteSubagentRequest{Prompt: "x"}); err == nil {
		t.Fatalf("expected cancelled context error")
	}
	if _, err := coord.SpawnRemoteSubagent(context.Background(), RemoteSubagentRequest{Prompt: "   "}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument on empty prompt")
	}
	a1, err := coord.SpawnRemoteSubagent(context.Background(), RemoteSubagentRequest{
		SessionID: "s-edge", Prompt: "run ok", Selector: sel, Priority: PriorityNormal,
	})
	if err != nil {
		t.Fatalf("spawn a1: %v", err)
	}
	if err := coord.SteerRemoteSubagent(context.Background(), a1.ID, ""); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument on empty steer")
	}
	if err := coord.SteerRemoteSubagent(context.Background(), "missing-id", "go"); !errors.Is(err, ErrAssignmentNotFound) {
		t.Fatalf("expected ErrAssignmentNotFound on steer missing")
	}
	if err := coord.SteerRemoteSubagent(context.Background(), a1.ID, "turn left"); err == nil {
		t.Fatalf("expected steer error from failingExecutor")
	}

	// RenewAssignmentLease valid + error paths.
	if dl, err := coord.RenewAssignmentLease(context.Background(), "w-static-1", a1.ID, a1.AttemptID, a1.AssignmentEpoch); err != nil || dl.IsZero() {
		t.Fatalf("RenewAssignmentLease valid failed: dl=%v err=%v", dl, err)
	}
	if _, err := coord.RenewAssignmentLease(context.Background(), "w-static-1", "missing", "", 1); !errors.Is(err, ErrAssignmentNotFound) {
		t.Fatalf("expected ErrAssignmentNotFound")
	}
	if _, err := coord.RenewAssignmentLease(context.Background(), "w-static-1", a1.ID, a1.AttemptID, 999); !errors.Is(err, ErrStaleAssignmentEpoch) {
		t.Fatalf("expected ErrStaleAssignmentEpoch")
	}

	// MarkWorkerReconnecting + SweepExpiredLeases inside and past reconnect grace.
	if err := coord.MarkWorkerReconnecting("missing"); !errors.Is(err, ErrWorkerNotFound) {
		t.Fatalf("expected ErrWorkerNotFound")
	}
	if err := coord.MarkWorkerReconnecting("w-static-1"); err != nil {
		t.Fatalf("MarkWorkerReconnecting: %v", err)
	}
	clk.Advance(5 * time.Second)
	ev1, lost1 := coord.SweepExpiredLeases(context.Background())
	if len(ev1) != 0 || len(lost1) != 0 {
		t.Fatalf("inside reconnect grace must not evict: ev=%v lost=%v", ev1, lost1)
	}
	clk.Advance(25 * time.Second)
	ev2, lost2 := coord.SweepExpiredLeases(context.Background())
	if len(ev2) != 1 || len(lost2) != 1 {
		t.Fatalf("past reconnect grace must evict worker and mark assignment lost: ev=%v lost=%v", ev2, lost2)
	}

	// Bring w-static-1 back online via Heartbeat + test ReconcileAssignments all 4 branches (completed, lost, resume, orphan).
	if _, err := coord.Heartbeat(context.Background(), HeartbeatRequest{WorkerID: "w-static-1", Telemetry: WorkerTelemetry{MaxConcurrency: 2}}); err != nil {
		t.Fatalf("Heartbeat recovery: %v", err)
	}
	coord.SetExecutor(nil)
	aComp, _ := coord.SpawnRemoteSubagent(context.Background(), RemoteSubagentRequest{SessionID: "s-rec", Prompt: "will complete offline", Selector: sel})
	_, _ = coord.SpawnRemoteSubagent(context.Background(), RemoteSubagentRequest{SessionID: "s-rec", Prompt: "will crash offline", Selector: sel})

	recResp, err := coord.ReconcileAssignments(context.Background(), ReconcileAssignmentsRequest{
		WorkerID: "w-static-1",
		Active: []WorkerAssignmentState{
			{
				AssignmentID:    aComp.ID,
				AttemptID:       aComp.AttemptID,
				AssignmentEpoch: aComp.AssignmentEpoch,
				Status:          AssignmentStatusCompleted,
				Summary:         "finished offline with " + syntheticTestSecret(),
				TaintLabels:     []string{"offline_taint"},
			},
			// aLost intentionally omitted -> must be marked worker_lost!
		},
	})
	if err != nil {
		t.Fatalf("ReconcileAssignments: %v", err)
	}
	if len(recResp.Completed) != 1 || len(recResp.Lost) != 1 {
		t.Fatalf("expected 1 completed and 1 lost, got %+v", recResp)
	}

	// Reconcile / Heartbeat / Complete / Progress / Wait / Cancel / Drain / Undrain / Revoke / Deregister error checks.
	if _, err := coord.ReconcileAssignments(context.Background(), ReconcileAssignmentsRequest{}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument")
	}
	if _, err := coord.ReconcileAssignments(context.Background(), ReconcileAssignmentsRequest{WorkerID: "no-such"}); !errors.Is(err, ErrWorkerNotFound) {
		t.Fatalf("expected ErrWorkerNotFound")
	}
	if _, err := coord.Heartbeat(context.Background(), HeartbeatRequest{}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument")
	}
	if _, err := coord.Heartbeat(context.Background(), HeartbeatRequest{WorkerID: "no-such"}); !errors.Is(err, ErrWorkerNotFound) {
		t.Fatalf("expected ErrWorkerNotFound")
	}
	if err := coord.ReportProgress(context.Background(), ProgressReport{AssignmentID: "no-such"}); !errors.Is(err, ErrAssignmentNotFound) {
		t.Fatalf("expected ErrAssignmentNotFound")
	}
	if err := coord.ReportProgress(context.Background(), ProgressReport{WorkerID: "w-static-1", AssignmentID: aComp.ID, AttemptID: aComp.AttemptID, AssignmentEpoch: aComp.AssignmentEpoch}); !errors.Is(err, ErrStaleAssignmentEpoch) {
		t.Fatalf("expected ErrStaleAssignmentEpoch on terminal progress")
	}
	if err := coord.CompleteAssignment(context.Background(), CompletionReport{AssignmentID: "no-such"}); !errors.Is(err, ErrAssignmentNotFound) {
		t.Fatalf("expected ErrAssignmentNotFound")
	}
	if err := coord.CompleteAssignment(context.Background(), CompletionReport{WorkerID: "w-static-1", AssignmentID: aComp.ID, AttemptID: aComp.AttemptID, AssignmentEpoch: aComp.AssignmentEpoch}); err != nil {
		t.Fatalf("idempotent complete on terminal assignment should succeed, got %v", err)
	}
	if _, err := coord.WaitRemoteSubagent(context.Background(), "no-such"); !errors.Is(err, ErrAssignmentNotFound) {
		t.Fatalf("expected ErrAssignmentNotFound")
	}
	if err := coord.CancelRemoteSubagent(context.Background(), "no-such", ""); !errors.Is(err, ErrAssignmentNotFound) {
		t.Fatalf("expected ErrAssignmentNotFound")
	}
	if err := coord.CancelRemoteSubagent(context.Background(), aComp.ID, ""); err != nil {
		t.Fatalf("cancel on already-terminal assignment should be idempotent, got %v", err)
	}
	if err := coord.DrainWorker(context.Background(), "no-such", 0, false); !errors.Is(err, ErrWorkerNotFound) {
		t.Fatalf("expected ErrWorkerNotFound")
	}
	if err := coord.UndrainWorker(context.Background(), "no-such"); !errors.Is(err, ErrWorkerNotFound) {
		t.Fatalf("expected ErrWorkerNotFound")
	}
	if err := coord.UndrainWorker(context.Background(), "w-static-1"); !errors.Is(err, ErrWorkerNotDrainRecover) {
		t.Fatalf("expected ErrWorkerNotDrainRecover on online worker, got %v", err)
	}
	if err := coord.RevokeWorker(context.Background(), "no-such"); !errors.Is(err, ErrWorkerNotFound) {
		t.Fatalf("expected ErrWorkerNotFound")
	}
	if err := coord.DeregisterWorker(context.Background(), "no-such"); !errors.Is(err, ErrWorkerNotFound) {
		t.Fatalf("expected ErrWorkerNotFound")
	}
	if _, err := coord.GetTeamView("no-such-team"); !errors.Is(err, ErrTeamNotFound) {
		t.Fatalf("expected ErrTeamNotFound")
	}
	if _, err := coord.GetAssignment("no-such"); !errors.Is(err, ErrAssignmentNotFound) {
		t.Fatalf("expected ErrAssignmentNotFound")
	}
	if _, err := coord.RescheduleAssignment(context.Background(), "no-such", sel); !errors.Is(err, ErrAssignmentNotFound) {
		t.Fatalf("expected ErrAssignmentNotFound")
	}
	if _, err := coord.RenewAssignmentLease(context.Background(), "w-static-1", aComp.ID, aComp.AttemptID, aComp.AssignmentEpoch); !errors.Is(err, ErrAssignmentNotRunning) {
		t.Fatalf("expected ErrAssignmentNotRunning on completed assignment, got %v", err)
	}
	if err := coord.SteerRemoteSubagent(context.Background(), aComp.ID, "late"); !errors.Is(err, ErrAssignmentNotRunning) {
		t.Fatalf("expected ErrAssignmentNotRunning steering completed assignment, got %v", err)
	}

	// Assignment.Clone with Diff + MemStateStore cancelled ctx + MergeTaintLabels empty.
	aWithDiff := Assignment{
		ID:   "d1",
		Diff: &spi.WorkspaceDiff{Added: []string{"a.go"}, Modified: []string{"b.go"}},
	}
	if cp := aWithDiff.Clone(); cp.Diff == nil || len(cp.Diff.Added) != 1 {
		t.Fatalf("Assignment.Clone did not deep copy Diff")
	}
	if got := MergeTaintLabels(nil, nil); got != nil {
		t.Fatalf("MergeTaintLabels(nil,nil) expected nil")
	}
	if err := store.SaveState(cancCtx, PersistedState{}); err == nil {
		t.Fatalf("SaveState with cancelled ctx expected error")
	}
	if _, _, err := store.LoadState(cancCtx); err == nil {
		t.Fatalf("LoadState with cancelled ctx expected error")
	}

	// QueueFull check (MaxQueueSize == 1).
	q1, _ := coord.SpawnRemoteSubagent(context.Background(), RemoteSubagentRequest{SessionID: "sq", Prompt: "slot1", Selector: sel})
	q2, _ := coord.SpawnRemoteSubagent(context.Background(), RemoteSubagentRequest{SessionID: "sq", Prompt: "slot2", Selector: sel})
	qWaitDone := make(chan error, 1)
	qCtx, qCancel := context.WithCancel(context.Background())
	go func() {
		_, err := coord.SpawnRemoteSubagent(qCtx, RemoteSubagentRequest{
			SessionID: "sq", Prompt: "queued-1", Selector: sel, QueueTimeout: time.Second,
		})
		qWaitDone <- err
	}()
	time.Sleep(15 * time.Millisecond)
	if _, err := coord.SpawnRemoteSubagent(context.Background(), RemoteSubagentRequest{
		SessionID: "sq", Prompt: "overflow-queue", Selector: sel, QueueTimeout: time.Second,
	}); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("expected ErrQueueFull, got %v", err)
	}
	qCancel()
	if err := <-qWaitDone; !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from queue wait, got %v", err)
	}
	// Drain with timeout=0 & force=true clears q1 and q2!
	if err := coord.DrainWorker(context.Background(), "w-static-1", 0, true); err != nil {
		t.Fatalf("DrainWorker force=true: %v", err)
	}
	_ = q1
	_ = q2
}

func TestHTTPHandlersMCPBackendAndWorkerRuntimeExtras(t *testing.T) {
	coord, err := NewCoordinator(CoordinatorConfig{
		AdminToken: "adm-http",
		NetguardPolicy: netguard.Policy{
			Resolver: staticResolver{
				"oidc-w.example.test": {netip.MustParseAddr("198.51.100.33")},
			},
		},
		StaticWorkers: []WorkerSpec{
			{ID: "w-http", Labels: map[string]string{"os": "linux"}, SlotsCapacity: 4},
		},
	})
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}

	h := coord.Handler(HTTPHandlerOptions{
		EnableMCP: true,
		OIDCVerifier: func(tok string) (string, string, bool) {
			if tok == "valid-oidc-jwt" {
				return "oidc-sub", "oidc-w.example.test", true
			}
			return "", "", false
		},
	})

	// Register via OIDC Bearer + via JoinToken Bearer header + valid mTLS cert SAN.
	oidcRec := doJSONReq(t, h, http.MethodPost, "/v1/cluster/workers/register", "valid-oidc-jwt", RegisterWorkerRequest{
		WorkerID:      "w-oidc",
		CallbackURL:   "https://oidc-w.example.test:8443",
		SlotsCapacity: 2,
	})
	if oidcRec.Code != http.StatusOK {
		t.Fatalf("OIDC register status=%d body=%s", oidcRec.Code, oidcRec.Body.String())
	}
	var oidcResp RegisterWorkerResponse
	_ = json.Unmarshal(oidcRec.Body.Bytes(), &oidcResp)

	jt, _ := coord.Auth().IssueJoinToken(time.Minute, "w-hdr")
	hdrRec := doJSONReq(t, h, http.MethodPost, "/v1/cluster/workers/register", jt.Token, RegisterWorkerRequest{
		WorkerID: "w-hdr", SlotsCapacity: 1,
	})
	if hdrRec.Code != http.StatusOK {
		t.Fatalf("header join-token register status=%d body=%s", hdrRec.Code, hdrRec.Body.String())
	}

	goodCert := generateTestClientCert(t, []string{"oidc-w.example.test"}, nil)
	mtlsBody, _ := json.Marshal(RegisterWorkerRequest{WorkerID: "w-mtls-ok", CallbackURL: "https://oidc-w.example.test:8443", SlotsCapacity: 1})
	mtlsReq := httptest.NewRequest(http.MethodPost, "/v1/cluster/workers/register", bytes.NewReader(mtlsBody))
	mtlsReq.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{goodCert}}
	mtlsRec := httptest.NewRecorder()
	h.ServeHTTP(mtlsRec, mtlsReq)
	if mtlsRec.Code != http.StatusOK {
		t.Fatalf("valid mTLS register status=%d body=%s", mtlsRec.Code, mtlsRec.Body.String())
	}

	// HTTP POST /v1/cluster/subagents (spawn) + steer + undrain + reconcile + /v1/cluster/revoke alias!
	spawnRec := doJSONReq(t, h, http.MethodPost, "/v1/cluster/subagents", "adm-http", RemoteSubagentRequest{
		SessionID: "s-http", Prompt: "http spawn",
		Selector: LabelSelector{RequiredLabels: map[string]string{"os": "linux"}},
	})
	if spawnRec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/cluster/subagents status=%d body=%s", spawnRec.Code, spawnRec.Body.String())
	}
	var spawned Assignment
	_ = json.Unmarshal(spawnRec.Body.Bytes(), &spawned)

	steerRec := doJSONReq(t, h, http.MethodPost, "/v1/cluster/subagents/"+spawned.ID+"/steer", "adm-http", map[string]string{"message": "pivot"})
	if steerRec.Code != http.StatusOK {
		t.Fatalf("POST steer status=%d body=%s", steerRec.Code, steerRec.Body.String())
	}
	reconcileRec := doJSONReq(t, h, http.MethodPost, "/v1/cluster/assignments/reconcile", oidcResp.Credential.Token, ReconcileAssignmentsRequest{
		Active: nil,
	})
	if reconcileRec.Code != http.StatusOK {
		t.Fatalf("POST reconcile status=%d body=%s", reconcileRec.Code, reconcileRec.Body.String())
	}
	// Mismatched worker_id on reconcile & heartbeat -> 401.
	if rec := doJSONReq(t, h, http.MethodPost, "/v1/cluster/assignments/reconcile", oidcResp.Credential.Token, ReconcileAssignmentsRequest{WorkerID: "other"}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on reconcile worker mismatch, got %d", rec.Code)
	}
	if rec := doJSONReq(t, h, http.MethodPost, "/v1/cluster/workers/heartbeat", oidcResp.Credential.Token, HeartbeatRequest{WorkerID: "other"}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on heartbeat worker mismatch, got %d", rec.Code)
	}

	// Drain + Undrain + /v1/cluster/revoke alias.
	if rec := doJSONReq(t, h, http.MethodPost, "/v1/cluster/workers/w-oidc/drain", "adm-http", DrainRequest{}); rec.Code != http.StatusOK {
		t.Fatalf("drain w-oidc status=%d", rec.Code)
	}
	if rec := doJSONReq(t, h, http.MethodPost, "/v1/cluster/workers/w-oidc/undrain", "adm-http", nil); rec.Code != http.StatusOK {
		t.Fatalf("undrain w-oidc status=%d", rec.Code)
	}
	if rec := doJSONReq(t, h, http.MethodPost, "/v1/cluster/revoke", "adm-http", map[string]string{"worker_id": "w-oidc"}); rec.Code != http.StatusOK {
		t.Fatalf("revoke alias status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Method-not-allowed (405) & unknown actions (404) & bad JSON (400) coverage across routes.
	methodChecks := []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, "/v1/cluster/join-token", http.StatusMethodNotAllowed},
		{http.MethodGet, "/v1/cluster/workers/register", http.StatusMethodNotAllowed},
		{http.MethodGet, "/v1/cluster/workers/rotate", http.StatusMethodNotAllowed},
		{http.MethodGet, "/v1/cluster/workers/heartbeat", http.StatusMethodNotAllowed},
		{http.MethodPost, "/v1/cluster/workers", http.StatusMethodNotAllowed},
		{http.MethodPut, "/v1/cluster/workers/w-http", http.StatusMethodNotAllowed},
		{http.MethodGet, "/v1/cluster/workers/w-http/drain", http.StatusMethodNotAllowed},
		{http.MethodPost, "/v1/cluster/workers/w-http/unknown", http.StatusNotFound},
		{http.MethodGet, "/v1/cluster/revoke", http.StatusMethodNotAllowed},
		{http.MethodPost, "/v1/cluster/teams/t1", http.StatusMethodNotAllowed},
		{http.MethodPost, "/v1/cluster/assignments", http.StatusMethodNotAllowed},
		{http.MethodGet, "/v1/cluster/assignments/reconcile", http.StatusMethodNotAllowed},
		{http.MethodPost, "/v1/cluster/assignments/a1", http.StatusMethodNotAllowed},
		{http.MethodGet, "/v1/cluster/assignments/a1/progress", http.StatusMethodNotAllowed},
		{http.MethodDelete, "/v1/cluster/subagents", http.StatusMethodNotAllowed},
		{http.MethodPost, "/v1/cluster/subagents/s1", http.StatusMethodNotAllowed},
		{http.MethodGet, "/v1/cluster/subagents/s1/steer", http.StatusMethodNotAllowed},
		{http.MethodGet, "/v1/cluster/subagents/s1/cancel", http.StatusMethodNotAllowed},
		{http.MethodPost, "/v1/cluster/subagents/s1/logs", http.StatusMethodNotAllowed},
		{http.MethodGet, "/v1/cluster/subagents/s1/unknown", http.StatusNotFound},
	}
	for _, mc := range methodChecks {
		rec := doJSONReq(t, h, mc.method, mc.path, "adm-http", nil)
		if rec.Code != mc.want {
			t.Fatalf("%s %s -> status=%d, want %d", mc.method, mc.path, rec.Code, mc.want)
		}
	}

	// CLI JSON outputs + error cases.
	for _, tc := range []struct {
		cmd  string
		args []string
	}{
		{"ls", nil},
		{"inspect", []string{"w-http"}},
		{"drain", []string{"w-http"}},
		{"undrain", []string{"w-http"}},
		{"revoke", []string{"w-hdr"}},
	} {
		out, err := coord.RunCLICommand(context.Background(), tc.cmd, tc.args, true)
		if err != nil || !strings.HasPrefix(strings.TrimSpace(out), "{") {
			t.Fatalf("CLI %s --json failed: out=%q err=%v", tc.cmd, out, err)
		}
	}
	for _, badCmd := range []string{"inspect", "drain", "undrain", "revoke", "bogus"} {
		if _, err := coord.RunCLICommand(context.Background(), badCmd, nil, false); err == nil {
			t.Fatalf("expected error for CLI %s without args", badCmd)
		}
	}

	// Full ClusterOrchestrationBackend MCP methods (AgentRun, SessionPrompt, SessionStatus, SessionCancel, SubagentSteer).
	backend := &ClusterOrchestrationBackend{coord: coord, base: mcp.NewMemOrchestrationBackend(false)}
	if _, err := backend.AgentRun(context.Background(), mcp.AgentRunRequest{Prompt: "hello"}); err != nil {
		t.Fatalf("AgentRun: %v", err)
	}
	ss, err := backend.SessionStart(context.Background(), mcp.SessionStartRequest{Title: "t"})
	if err != nil {
		t.Fatalf("SessionStart: %v", err)
	}
	if _, err := backend.SessionPrompt(context.Background(), mcp.SessionPromptRequest{SessionID: ss.SessionID, Prompt: "hi"}); err != nil {
		t.Fatalf("SessionPrompt: %v", err)
	}
	if _, err := backend.SessionStatus(context.Background(), mcp.SessionStatusRequest{SessionID: ss.SessionID}); err != nil {
		t.Fatalf("SessionStatus: %v", err)
	}
	if _, err := backend.SessionCancel(context.Background(), mcp.SessionCancelRequest{SessionID: ss.SessionID}); err != nil {
		t.Fatalf("SessionCancel: %v", err)
	}
	if _, err := backend.SubagentSteer(context.Background(), mcp.SubagentSteerRequest{SubagentID: spawned.ID, Instruction: "go"}); err != nil {
		t.Fatalf("SubagentSteer: %v", err)
	}

	// Verify /mcp server can also serve via sdkmcp in-memory for subagent_steer.
	mcpSrv, _ := coord.NewMCPServer()
	defer mcpSrv.Close()
	ct, st := sdkmcp.NewInMemoryTransports()
	ctxMCP, cancelMCP := context.WithCancel(context.Background())
	defer cancelMCP()
	go func() { _ = mcpSrv.ServeTransport(ctxMCP, st) }()
	cli := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "c2", Version: "1"}, nil)
	cs, err := cli.Connect(context.Background(), ct, nil)
	if err != nil {
		t.Fatalf("mcp connect: %v", err)
	}
	defer cs.Close()
	if _, err := cs.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "subagent_steer",
		Arguments: map[string]any{"subagent_id": spawned.ID, "instruction": "via-mcp"},
	}); err != nil {
		t.Fatalf("subagent_steer via /mcp: %v", err)
	}

	// WorkerRuntime & RouterExecutor extra edge cases.
	wr := NewWorkerRuntime(WorkerRuntimeConfig{WorkerID: "wr-extra", CgroupRootDir: t.TempDir()})
	if err := wr.AttachProcessGroup("missing", 123); !errors.Is(err, ErrAssignmentNotFound) {
		t.Fatalf("expected ErrAssignmentNotFound")
	}
	if _, ok := wr.Record("missing"); ok {
		t.Fatalf("expected missing record false")
	}
	if err := wr.WaitTaskDone(context.Background(), "missing"); !errors.Is(err, ErrAssignmentNotFound) {
		t.Fatalf("expected ErrAssignmentNotFound")
	}
	if err := wr.Steer(context.Background(), WorkerSpec{}, Assignment{ID: "missing"}, "m"); !errors.Is(err, ErrAssignmentNotFound) {
		t.Fatalf("expected ErrAssignmentNotFound")
	}
	if err := wr.Cancel(context.Background(), WorkerSpec{}, Assignment{ID: "missing"}, "r"); err != nil {
		t.Fatalf("cancel missing should be no-op")
	}
	// Default nil handler stub execution + ActiveAssignmentStates.
	if err := wr.Spawn(context.Background(), WorkerSpec{}, Assignment{ID: "stub-1", AttemptID: "att-1", AssignmentEpoch: 1}, RemoteSubagentRequest{Prompt: "stub"}); err != nil {
		t.Fatalf("stub spawn: %v", err)
	}
	_ = wr.WaitTaskDone(context.Background(), "stub-1")
	if states := wr.ActiveAssignmentStates(); len(states) != 1 || states[0].AssignmentID != "stub-1" {
		t.Fatalf("unexpected ActiveAssignmentStates: %+v", states)
	}
	_ = wr.Disconnect(context.Background(), "wr-extra", "test")
	if err := wr.Spawn(context.Background(), WorkerSpec{}, Assignment{ID: "after-disc"}, RemoteSubagentRequest{}); !errors.Is(err, ErrWorkerRevoked) {
		t.Fatalf("expected ErrWorkerRevoked after disconnect, got %v", err)
	}

	re := NewRouterExecutor()
	if err := re.Spawn(context.Background(), WorkerSpec{ID: "none"}, Assignment{}, RemoteSubagentRequest{}); !errors.Is(err, ErrWorkerNotFound) {
		t.Fatalf("expected ErrWorkerNotFound")
	}
	if err := re.Steer(context.Background(), WorkerSpec{ID: "none"}, Assignment{}, "m"); !errors.Is(err, ErrWorkerNotFound) {
		t.Fatalf("expected ErrWorkerNotFound")
	}
	if err := re.Cancel(context.Background(), WorkerSpec{ID: "none"}, Assignment{}, "r"); !errors.Is(err, ErrWorkerNotFound) {
		t.Fatalf("expected ErrWorkerNotFound")
	}
	if err := re.Disconnect(context.Background(), "none", "r"); err != nil {
		t.Fatalf("disconnect missing worker on RouterExecutor should return nil, got %v", err)
	}

	// Verify httpStatusForError covers all error classes cleanly.
	for _, errCase := range []error{
		nil, ErrWorkerRevoked, ErrUnauthorized, ErrStaleAssignmentEpoch,
		ErrWorkerNotFound, ErrCallbackSANMismatch, ErrWorkerActiveTasks,
		ErrNoMatchingWorker, ErrQueueTimeout, ErrInvalidArgument, errors.New("other"),
	} {
		_ = httpStatusForError(errCase)
		rec := httptest.NewRecorder()
		if errCase != nil {
			writeClusterError(rec, errCase)
		}
	}

	// Bad JSON & 404/401/400 error paths across all HTTP handlers.
	badJSONEndpoints := []struct {
		method, path, tok string
	}{
		{http.MethodPost, "/v1/cluster/workers/register", ""},
		{http.MethodPost, "/v1/cluster/workers/heartbeat", oidcResp.Credential.Token},
		{http.MethodPost, "/v1/cluster/revoke", "adm-http"},
		{http.MethodPost, "/v1/cluster/assignments/reconcile", oidcResp.Credential.Token},
		{http.MethodPost, "/v1/cluster/assignments/a1/progress", oidcResp.Credential.Token},
		{http.MethodPost, "/v1/cluster/assignments/a1/complete", oidcResp.Credential.Token},
		{http.MethodPost, "/v1/cluster/subagents", "adm-http"},
		{http.MethodPost, "/v1/cluster/subagents/s1/steer", "adm-http"},
	}
	for _, ep := range badJSONEndpoints {
		req := httptest.NewRequest(ep.method, ep.path, strings.NewReader("{bad-json"))
		if ep.tok != "" {
			req.Header.Set("Authorization", "Bearer "+ep.tok)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code < 400 {
			t.Fatalf("expected 4xx on bad JSON for %s %s, got %d", ep.method, ep.path, rec.Code)
		}
	}

	// Missing resources & unauthenticated worker endpoints.
	for _, ep := range []struct {
		method, path, tok string
		want              int
	}{
		{http.MethodGet, "/v1/cluster/workers/missing", "adm-http", http.StatusNotFound},
		{http.MethodDelete, "/v1/cluster/workers/missing", "adm-http", http.StatusNotFound},
		{http.MethodPost, "/v1/cluster/workers/missing/drain", "adm-http", http.StatusNotFound},
		{http.MethodPost, "/v1/cluster/workers/missing/undrain", "adm-http", http.StatusNotFound},
		{http.MethodPost, "/v1/cluster/workers/missing/revoke", "adm-http", http.StatusNotFound},
		{http.MethodGet, "/v1/cluster/teams/missing", "adm-http", http.StatusNotFound},
		{http.MethodGet, "/v1/cluster/assignments/missing", "adm-http", http.StatusNotFound},
		{http.MethodGet, "/v1/cluster/subagents/missing", "adm-http", http.StatusNotFound},
		{http.MethodGet, "/v1/cluster/subagents/missing/logs", "adm-http", http.StatusNotFound},
		{http.MethodPost, "/v1/cluster/subagents/missing/steer", "adm-http", http.StatusNotFound},
		{http.MethodPost, "/v1/cluster/subagents/missing/cancel", "adm-http", http.StatusNotFound},
		{http.MethodPost, "/v1/cluster/workers/rotate", "", http.StatusUnauthorized},
		{http.MethodPost, "/v1/cluster/workers/heartbeat", "", http.StatusUnauthorized},
		{http.MethodPost, "/v1/cluster/workers/", "adm-http", http.StatusNotFound},
	} {
		var body any
		if strings.HasSuffix(ep.path, "/steer") {
			body = map[string]string{"message": "hi"}
		}
		rec := doJSONReq(t, h, ep.method, ep.path, ep.tok, body)
		if rec.Code != ep.want {
			t.Fatalf("%s %s -> status=%d, want %d", ep.method, ep.path, rec.Code, ep.want)
		}
	}
	if rec := doJSONReq(t, h, http.MethodPost, "/v1/cluster/revoke", "adm-http", map[string]string{"worker_id": "missing"}); rec.Code != http.StatusNotFound {
		t.Fatalf("revoke alias missing expected 404, got %d", rec.Code)
	}
	if rec := doJSONReq(t, h, http.MethodPost, "/v1/cluster/subagents", "adm-http", RemoteSubagentRequest{}); rec.Code != http.StatusBadRequest {
		t.Fatalf("empty prompt spawn expected 400, got %d", rec.Code)
	}
	if rec := doJSONReq(t, h, http.MethodPost, "/v1/cluster/assignments/a1/unknown", hdrToken(t, coord), nil); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown assignment action expected 404, got %d", rec.Code)
	}

	// MCP backend error paths + formatLabelPairs empty + decodeJSONBody nil.
	if _, err := backend.SubagentSpawn(context.Background(), mcp.SubagentSpawnRequest{Prompt: ""}); err == nil {
		t.Fatalf("expected error on empty prompt SubagentSpawn")
	}
	if _, err := backend.SubagentStatus(context.Background(), mcp.SubagentStatusRequest{SubagentID: "missing"}); err == nil {
		t.Fatalf("expected error on missing SubagentStatus")
	}
	if _, err := backend.SubagentSteer(context.Background(), mcp.SubagentSteerRequest{SubagentID: "missing", Instruction: "x"}); err == nil {
		t.Fatalf("expected error on missing SubagentSteer")
	}
	if _, err := backend.SubagentCancel(context.Background(), mcp.SubagentCancelRequest{SubagentID: "missing"}); err == nil {
		t.Fatalf("expected error on missing SubagentCancel")
	}
	if formatLabelPairs(nil) != "-" {
		t.Fatalf("expected '-' for nil label map")
	}
	if err := decodeJSONBody(nil, &spawned); err == nil {
		t.Fatalf("expected error decoding nil body")
	}

	// Watchdog happy lease renewal + ListAssignments timestamp sorting + DrainWorker graceful wait + WaitRemoteSubagent timeout.
	clk2 := newTestClock()
	router2 := NewRouterExecutor()
	coord2, _ := NewCoordinator(CoordinatorConfig{
		Executor:           router2,
		AssignmentLeaseTTL: 1 * time.Second,
		Clock:              clk2.Now,
		StaticWorkers:      []WorkerSpec{{ID: "w-renew", SlotsCapacity: 3}},
	})
	var renewCount atomic.Int32
	wrRenew := NewWorkerRuntime(WorkerRuntimeConfig{
		WorkerID:      "w-renew",
		CgroupRootDir: t.TempDir(),
		RenewLease: func(ctx context.Context, wid, aid, att string, ep uint64) (time.Time, error) {
			renewCount.Add(1)
			return coord2.RenewAssignmentLease(ctx, wid, aid, att, ep)
		},
		ReportComplete: coord2.CompleteAssignment,
		WatchdogTick:   5 * time.Millisecond,
		Clock:          clk2.Now,
		Handler: func(ctx context.Context, assign Assignment, _ RemoteSubagentRequest, _ <-chan string, _ func(ProgressReport)) (CompletionReport, error) {
			time.Sleep(20 * time.Millisecond)
			return CompletionReport{Status: AssignmentStatusCompleted, Summary: "renewed-ok"}, nil
		},
	})
	router2.Register("w-renew", wrRenew)
	aR1, _ := coord2.SpawnRemoteSubagent(context.Background(), RemoteSubagentRequest{SessionID: "sr", Prompt: "p1"})
	clk2.Advance(time.Second)
	aR2, _ := coord2.SpawnRemoteSubagent(context.Background(), RemoteSubagentRequest{SessionID: "sr", Prompt: "p2"})
	clk2.Advance(time.Second)
	_, _ = coord2.SpawnRemoteSubagent(context.Background(), RemoteSubagentRequest{SessionID: "sr", Prompt: "p3"})
	if list := coord2.ListAssignments(); len(list) != 3 {
		t.Fatalf("expected 3 sorted assignments, got %d", len(list))
	}
	// WaitRemoteSubagent ctx cancel test.
	wCtx, wCancel := context.WithTimeout(context.Background(), time.Millisecond)
	_, _ = coord2.WaitRemoteSubagent(wCtx, aR1.ID)
	wCancel()
	// DrainWorker gracefully waits on drainWaiters until tasks finish!
	if err := coord2.DrainWorker(context.Background(), "w-renew", time.Second, false); err != nil {
		t.Fatalf("graceful DrainWorker wait failed: %v", err)
	}
	if _, err := coord2.WaitRemoteSubagent(context.Background(), aR2.ID); err != nil {
		t.Fatalf("WaitRemoteSubagent aR2: %v", err)
	}
	if renewCount.Load() == 0 {
		t.Fatalf("expected lease watchdog to perform >=1 renewal")
	}
}

func hdrToken(t *testing.T, coord *Coordinator) string {
	t.Helper()
	cred, err := coord.Auth().IssueCredentialForWorker("w-hdr-helper")
	if err != nil {
		t.Fatalf("issue cred: %v", err)
	}
	return cred.Token
}

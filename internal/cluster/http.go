package cluster

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/peter061112/gag/pkg/mcp"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
)

const maxClusterBodyBytes = 1 << 20 // 1 MiB

// HTTPHandlerOptions configures Coordinator.Handler() security and dual-plane /mcp mounting.
type HTTPHandlerOptions struct {
	// EnableMCP mounts the dual-plane Streamable HTTP /mcp surface backed by this Coordinator.
	EnableMCP bool
	// OIDCVerifier optionally verifies OIDC JWT bearer tokens for worker registration.
	// Returns (subject, claimHost, ok).
	OIDCVerifier func(token string) (string, string, bool)
}

// Handler builds an http.Handler exposing the complete REST control plane:
//   - POST   /v1/cluster/join-token
//   - POST   /v1/cluster/workers/register
//   - POST   /v1/cluster/workers/rotate
//   - POST   /v1/cluster/workers/heartbeat
//   - GET    /v1/cluster/workers
//   - GET    /v1/cluster/workers/{id}
//   - POST   /v1/cluster/workers/{id}/drain
//   - POST   /v1/cluster/workers/{id}/undrain
//   - POST   /v1/cluster/workers/{id}/revoke
//   - POST   /v1/cluster/revoke
//   - DELETE /v1/cluster/workers/{id}
//   - GET    /v1/cluster/teams/{id}
//   - GET    /v1/cluster/assignments
//   - POST   /v1/cluster/assignments/reconcile
//   - POST   /v1/cluster/assignments/{id}/progress
//   - POST   /v1/cluster/assignments/{id}/complete
//   - GET    /v1/cluster/subagents
//   - POST   /v1/cluster/subagents
//   - GET    /v1/cluster/subagents/{id}
//   - POST   /v1/cluster/subagents/{id}/steer
//   - POST   /v1/cluster/subagents/{id}/cancel
//   - /mcp   (dual-plane MCP surface when EnableMCP is true)
func (c *Coordinator) Handler(opts ...HTTPHandlerOptions) http.Handler {
	var opt HTTPHandlerOptions
	if len(opts) > 0 {
		opt = opts[0]
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/cluster/join-token", c.handleJoinToken)
	mux.HandleFunc("/v1/cluster/workers/register", func(w http.ResponseWriter, r *http.Request) {
		c.handleWorkerRegister(w, r, opt.OIDCVerifier)
	})
	mux.HandleFunc("/v1/cluster/workers/rotate", c.handleWorkerRotate)
	mux.HandleFunc("/v1/cluster/workers/heartbeat", c.handleWorkerHeartbeat)
	mux.HandleFunc("/v1/cluster/workers", c.handleWorkersCollection)
	mux.HandleFunc("/v1/cluster/workers/", c.handleWorkerItem)
	mux.HandleFunc("/v1/cluster/revoke", c.handleRevokeAlias)
	mux.HandleFunc("/v1/cluster/teams/", c.handleTeamItem)
	mux.HandleFunc("/v1/cluster/assignments/reconcile", c.handleReconcileAssignments)
	mux.HandleFunc("/v1/cluster/assignments", c.handleAssignmentsCollection)
	mux.HandleFunc("/v1/cluster/assignments/", c.handleAssignmentItem)
	mux.HandleFunc("/v1/cluster/subagents", c.handleSubagentsCollection)
	mux.HandleFunc("/v1/cluster/subagents/", c.handleSubagentItem)

	if opt.EnableMCP {
		if mcpSrv, err := c.NewMCPServer(); err == nil {
			if mcpHandler, err := mcpSrv.NewHTTPHandler(); err == nil {
				mux.Handle("/mcp", mcpHandler)
			}
		}
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Security baseline headers (FUN-120 / FUN-121).
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")

		ctx := telemetry.ExtractHTTP(r.Context(), r.Header)
		telemetry.InjectHTTP(ctx, w.Header())
		mux.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (c *Coordinator) requireAdmin(w http.ResponseWriter, r *http.Request) bool {
	tok := extractBearerToken(r)
	if !c.auth.VerifyAdminToken(tok) {
		writeClusterError(w, ErrUnauthorized)
		return false
	}
	return true
}

func (c *Coordinator) authenticateWorker(w http.ResponseWriter, r *http.Request) (WorkerCredential, bool) {
	tok := extractBearerToken(r)
	if tok == "" {
		writeClusterError(w, ErrUnauthorized)
		return WorkerCredential{}, false
	}
	cred, err := c.auth.VerifyCredential(tok)
	if err != nil {
		writeClusterError(w, err)
		return WorkerCredential{}, false
	}
	return cred, true
}

func (c *Coordinator) handleJoinToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if !c.requireAdmin(w, r) {
		return
	}
	var body struct {
		TTLSeconds int    `json:"ttl_seconds,omitempty"`
		WorkerHint string `json:"worker_hint,omitempty"`
	}
	if r.Body != nil {
		_ = decodeJSONBody(r.Body, &body)
	}
	ttl := time.Duration(body.TTLSeconds) * time.Second
	jt, err := c.auth.IssueJoinToken(ttl, body.WorkerHint)
	if err != nil {
		writeClusterError(w, err)
		return
	}
	c.recordAudit(r.Context(), "cluster.join_token.issued", "admin", "", "", "token_id="+jt.ID, false)
	writeJSON(w, http.StatusCreated, jt)
}

func (c *Coordinator) handleWorkerRegister(w http.ResponseWriter, r *http.Request, oidcVerifier func(string) (string, string, bool)) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req RegisterWorkerRequest
	if err := decodeJSONBody(r.Body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	// Defense-in-depth: never accept caller-supplied OIDCClaimHost from JSON.
	req.OIDCClaimHost = ""

	var peerCert *x509.Certificate
	authenticated := false
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		peerCert = r.TLS.PeerCertificates[0]
		authenticated = true
	}

	bearer := extractBearerToken(r)
	if bearer != "" {
		if strings.HasPrefix(bearer, "gjt_") && req.JoinToken == "" {
			req.JoinToken = bearer
		} else if cred, err := c.auth.VerifyCredential(bearer); errors.Is(err, ErrWorkerRevoked) {
			writeClusterError(w, err)
			return
		} else if err == nil {
			if cred.WorkerID != strings.TrimSpace(req.WorkerID) {
				writeJSON(w, http.StatusForbidden, map[string]string{
					"code":  "worker_id_mismatch",
					"error": "worker credential does not match requested worker_id",
				})
				return
			}
			authenticated = true
		} else if oidcVerifier != nil {
			if _, claimHost, ok := oidcVerifier(bearer); ok {
				authenticated = true
				req.OIDCClaimHost = claimHost
			}
		}
	}

	resp, err := c.RegisterWorker(r.Context(), req, peerCert, authenticated)
	if err != nil {
		writeClusterError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (c *Coordinator) handleWorkerRotate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	tok := extractBearerToken(r)
	cred, err := c.RotateWorkerCredential(r.Context(), tok)
	if err != nil {
		writeClusterError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, cred)
}

func (c *Coordinator) handleWorkerHeartbeat(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	cred, ok := c.authenticateWorker(w, r)
	if !ok {
		return
	}
	var req HeartbeatRequest
	if err := decodeJSONBody(r.Body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if req.WorkerID == "" {
		req.WorkerID = cred.WorkerID
	}
	if req.WorkerID != cred.WorkerID {
		writeClusterError(w, ErrUnauthorized)
		return
	}
	resp, err := c.Heartbeat(r.Context(), req)
	if err != nil {
		writeClusterError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (c *Coordinator) handleWorkersCollection(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if !c.requireAdmin(w, r) {
		return
	}
	q := r.URL.Query()
	filter := WorkerFilter{
		Labels: make(map[string]string),
		Status: WorkerStatus(strings.TrimSpace(q.Get("status"))),
		Tool:   strings.TrimSpace(q.Get("tool")),
	}
	for _, raw := range q["label"] {
		for _, pair := range strings.Split(raw, ",") {
			if k, v, ok := strings.Cut(strings.TrimSpace(pair), "="); ok && k != "" {
				filter.Labels[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		}
	}
	workers := c.ListWorkers(filter)
	writeJSON(w, http.StatusOK, map[string]any{"workers": workers})
}

func (c *Coordinator) handleWorkerItem(w http.ResponseWriter, r *http.Request) {
	if !c.requireAdmin(w, r) {
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/v1/cluster/workers/")
	if rest == "" {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "worker id required"})
		return
	}
	workerID, action, hasAction := strings.Cut(rest, "/")
	if !hasAction {
		switch r.Method {
		case http.MethodGet:
			ws, err := c.GetWorker(workerID)
			if err != nil {
				writeClusterError(w, err)
				return
			}
			var tasks []Assignment
			for _, a := range c.ListAssignments() {
				if a.WorkerID == workerID {
					tasks = append(tasks, a)
				}
			}
			writeJSON(w, http.StatusOK, map[string]any{"worker": ws, "assignments": tasks})
		case http.MethodDelete:
			if err := c.DeregisterWorker(r.Context(), workerID); err != nil {
				writeClusterError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "worker_id": workerID})
		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		}
		return
	}

	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	switch action {
	case "drain":
		var dr DrainRequest
		if r.Body != nil {
			_ = decodeJSONBody(r.Body, &dr)
		}
		if err := c.DrainWorker(r.Context(), workerID, time.Duration(dr.TimeoutSeconds)*time.Second, dr.Force); err != nil {
			writeClusterError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"worker_id": workerID, "status": WorkerStatusDraining})
	case "undrain":
		if err := c.UndrainWorker(r.Context(), workerID); err != nil {
			writeClusterError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"worker_id": workerID, "status": WorkerStatusOnline})
	case "revoke":
		if err := c.RevokeWorker(r.Context(), workerID); err != nil {
			writeClusterError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"worker_id": workerID, "status": WorkerStatusRevoked})
	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown worker action"})
	}
}

func (c *Coordinator) handleRevokeAlias(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if !c.requireAdmin(w, r) {
		return
	}
	var body struct {
		WorkerID string `json:"worker_id"`
	}
	if err := decodeJSONBody(r.Body, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := c.RevokeWorker(r.Context(), body.WorkerID); err != nil {
		writeClusterError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"worker_id": body.WorkerID, "status": WorkerStatusRevoked})
}

func (c *Coordinator) handleTeamItem(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if !c.requireAdmin(w, r) {
		return
	}
	teamID := strings.TrimPrefix(r.URL.Path, "/v1/cluster/teams/")
	view, err := c.GetTeamView(teamID)
	if err != nil {
		writeClusterError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

func (c *Coordinator) handleAssignmentsCollection(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if !c.requireAdmin(w, r) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"assignments": c.ListAssignments()})
}

func (c *Coordinator) handleReconcileAssignments(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	cred, ok := c.authenticateWorker(w, r)
	if !ok {
		return
	}
	var req ReconcileAssignmentsRequest
	if err := decodeJSONBody(r.Body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if req.WorkerID == "" {
		req.WorkerID = cred.WorkerID
	}
	if req.WorkerID != cred.WorkerID {
		writeClusterError(w, ErrUnauthorized)
		return
	}
	resp, err := c.ReconcileAssignments(r.Context(), req)
	if err != nil {
		writeClusterError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (c *Coordinator) handleAssignmentItem(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/v1/cluster/assignments/")
	assignID, action, hasAction := strings.Cut(rest, "/")
	if !hasAction {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		if !c.requireAdmin(w, r) {
			return
		}
		a, err := c.GetAssignment(assignID)
		if err != nil {
			writeClusterError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, a)
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	cred, ok := c.authenticateWorker(w, r)
	if !ok {
		return
	}
	switch action {
	case "progress":
		var rep ProgressReport
		if err := decodeJSONBody(r.Body, &rep); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		rep.AssignmentID = assignID
		rep.WorkerID = cred.WorkerID
		if err := c.ReportProgress(r.Context(), rep); err != nil {
			writeClusterError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"accepted": true})
	case "complete":
		var rep CompletionReport
		if err := decodeJSONBody(r.Body, &rep); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		rep.AssignmentID = assignID
		rep.WorkerID = cred.WorkerID
		if err := c.CompleteAssignment(r.Context(), rep); err != nil {
			writeClusterError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"accepted": true})
	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown assignment action"})
	}
}

func (c *Coordinator) handleSubagentsCollection(w http.ResponseWriter, r *http.Request) {
	if !c.requireAdmin(w, r) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"subagents": c.ListAssignments()})
	case http.MethodPost:
		var req RemoteSubagentRequest
		if err := decodeJSONBody(r.Body, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		assign, err := c.SpawnRemoteSubagent(r.Context(), req)
		if err != nil {
			writeClusterError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, assign)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (c *Coordinator) handleSubagentItem(w http.ResponseWriter, r *http.Request) {
	if !c.requireAdmin(w, r) {
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/v1/cluster/subagents/")
	subID, action, hasAction := strings.Cut(rest, "/")
	if !hasAction {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		a, err := c.GetAssignment(subID)
		if err != nil {
			writeClusterError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, a)
		return
	}
	switch action {
	case "steer":
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		var body struct {
			Message string `json:"message"`
		}
		if err := decodeJSONBody(r.Body, &body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if err := c.SteerRemoteSubagent(r.Context(), subID, body.Message); err != nil {
			writeClusterError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"steered": true, "id": subID})
	case "cancel":
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		var body struct {
			Reason string `json:"reason,omitempty"`
		}
		if r.Body != nil {
			_ = decodeJSONBody(r.Body, &body)
		}
		if err := c.CancelRemoteSubagent(r.Context(), subID, body.Reason); err != nil {
			writeClusterError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"cancelled": true, "id": subID})
	case "logs":
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		a, err := c.GetAssignment(subID)
		if err != nil {
			writeClusterError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"id": subID, "logs": a.ControlLogs})
	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown subagent action"})
	}
}

// --- Dual-Plane /mcp Integration (Plane 2) ---

// ClusterOrchestrationBackend adapts Coordinator to pkg/mcp.OrchestrationBackend so external
// MCP clients can discover and invoke agent_* and subagent_{spawn,status,query,steer,cancel}.
type ClusterOrchestrationBackend struct {
	coord *Coordinator
	base  *mcp.MemOrchestrationBackend
}

// NewMCPServer constructs a pkg/mcp.Server exposing the dual-plane /mcp surface for this Coordinator.
func (c *Coordinator) NewMCPServer() (*mcp.Server, error) {
	expose := true
	opts := mcp.ServerOptions{
		InsecureNoAuth:      c.allowInsecureNoAuth,
		ExposeOrchestration: &expose,
		Orchestrator: &ClusterOrchestrationBackend{
			coord: c,
			base:  mcp.NewMemOrchestrationBackend(false),
		},
		Redactor: c.redactor,
		Tracer:   c.tracer,
	}
	if !c.allowInsecureNoAuth {
		opts.Authenticator = c.authenticateMCPRequest
	}
	return mcp.NewServer(opts)
}

func (c *Coordinator) authenticateMCPRequest(r *http.Request) (spi.Principal, error) {
	tok := extractBearerToken(r)
	if tok == "" {
		return spi.Principal{}, ErrUnauthorized
	}
	if c.auth.VerifyAdminToken(tok) {
		return spi.Principal{
			Subject:  "cluster-admin",
			TenantID: "cluster",
			Roles:    []spi.Role{spi.RoleGlobalAdmin},
			Scopes:   []string{"*"},
		}, nil
	}
	if cred, err := c.auth.VerifyCredential(tok); err == nil {
		return spi.Principal{
			Subject:  cred.WorkerID,
			TenantID: "cluster",
			Roles:    []spi.Role{spi.RoleUser},
			Scopes:   []string{"*"},
		}, nil
	}
	return spi.Principal{}, ErrUnauthorized
}

func (b *ClusterOrchestrationBackend) AgentRun(ctx context.Context, req mcp.AgentRunRequest) (mcp.AgentRunResponse, error) {
	return b.base.AgentRun(ctx, req)
}

func (b *ClusterOrchestrationBackend) SessionStart(ctx context.Context, req mcp.SessionStartRequest) (mcp.SessionStartResponse, error) {
	return b.base.SessionStart(ctx, req)
}

func (b *ClusterOrchestrationBackend) SessionPrompt(ctx context.Context, req mcp.SessionPromptRequest) (mcp.SessionPromptResponse, error) {
	return b.base.SessionPrompt(ctx, req)
}

func (b *ClusterOrchestrationBackend) SessionStatus(ctx context.Context, req mcp.SessionStatusRequest) (mcp.SessionStatusResponse, error) {
	return b.base.SessionStatus(ctx, req)
}

func (b *ClusterOrchestrationBackend) SessionCancel(ctx context.Context, req mcp.SessionCancelRequest) (mcp.SessionCancelResponse, error) {
	return b.base.SessionCancel(ctx, req)
}

func (b *ClusterOrchestrationBackend) SubagentSpawn(ctx context.Context, req mcp.SubagentSpawnRequest) (mcp.SubagentSpawnResponse, error) {
	iso := spi.IsolationRemote
	if req.Isolation != "" {
		if parsed, err := spi.ParseSubagentIsolation(req.Isolation); err == nil {
			iso = parsed
		}
	}
	assign, err := b.coord.SpawnRemoteSubagent(ctx, RemoteSubagentRequest{
		SessionID: req.SessionID,
		Role:      req.Role,
		Prompt:    req.Prompt,
		Isolation: iso,
	})
	if err != nil {
		return mcp.SubagentSpawnResponse{}, err
	}
	return mcp.SubagentSpawnResponse{
		SubagentID: assign.ID,
		SessionID:  assign.SessionID,
		Isolation:  string(assign.Isolation),
		Status:     string(assign.Status),
		Summary:    assign.Summary,
	}, nil
}

func (b *ClusterOrchestrationBackend) SubagentStatus(_ context.Context, req mcp.SubagentStatusRequest) (mcp.SubagentStatusResponse, error) {
	a, err := b.coord.GetAssignment(req.SubagentID)
	if err != nil {
		return mcp.SubagentStatusResponse{}, err
	}
	return mcp.SubagentStatusResponse{
		SubagentID: a.ID,
		SessionID:  a.SessionID,
		Status:     string(a.Status),
		Logs:       a.ControlLogs,
		Summary:    a.Summary,
		Error:      a.Error,
	}, nil
}

func (b *ClusterOrchestrationBackend) SubagentSteer(ctx context.Context, req mcp.SubagentSteerRequest) (mcp.SubagentSteerResponse, error) {
	if err := b.coord.SteerRemoteSubagent(ctx, req.SubagentID, req.Instruction); err != nil {
		return mcp.SubagentSteerResponse{}, err
	}
	return mcp.SubagentSteerResponse{
		SubagentID: req.SubagentID,
		Accepted:   true,
		Status:     string(AssignmentStatusRunning),
	}, nil
}

func (b *ClusterOrchestrationBackend) SubagentCancel(ctx context.Context, req mcp.SubagentCancelRequest) (mcp.SubagentCancelResponse, error) {
	if err := b.coord.CancelRemoteSubagent(ctx, req.SubagentID, req.Reason); err != nil {
		return mcp.SubagentCancelResponse{}, err
	}
	return mcp.SubagentCancelResponse{
		SubagentID:         req.SubagentID,
		Cancelled:          true,
		ResourcesReclaimed: true,
		Status:             string(AssignmentStatusCancelled),
	}, nil
}

// --- CLI Formatting Helpers (g cluster ls / inspect / drain / undrain / revoke / mcp) ---

// RunCLICommand executes g cluster subcommands ("ls", "inspect", "drain", "undrain", "revoke", "mcp")
// against c and returns either human-readable table text or JSON when asJSON is true.
func (c *Coordinator) RunCLICommand(ctx context.Context, subcmd string, args []string, asJSON bool) (string, error) {
	switch subcmd {
	case "ls":
		workers := c.ListWorkers(WorkerFilter{})
		if asJSON {
			b, err := json.MarshalIndent(map[string]any{"workers": workers}, "", "  ")
			return string(b), err
		}
		var buf bytes.Buffer
		tw := tabwriter.NewWriter(&buf, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tSTATUS\tSLOTS\tLABELS\tTOOLS")
		for _, w := range workers {
			fmt.Fprintf(tw, "%s\t%s\t%d/%d\t%s\t%s\n",
				w.ID, w.Status, w.ActiveSlots, w.SlotsCapacity, formatLabelPairs(w.Labels), strings.Join(w.Tools, ","))
		}
		_ = tw.Flush()
		return buf.String(), nil

	case "inspect":
		if len(args) == 0 {
			return "", fmt.Errorf("%w: target worker-id or team-id is required", ErrInvalidArgument)
		}
		target := args[0]
		if w, err := c.GetWorker(target); err == nil {
			if asJSON {
				b, merr := json.MarshalIndent(w, "", "  ")
				return string(b), merr
			}
			return fmt.Sprintf("Worker: %s\nStatus: %s\nSlots: %d/%d\nLabels: %s\nTools: %s\nMCP: %s\n",
				w.ID, w.Status, w.ActiveSlots, w.SlotsCapacity, formatLabelPairs(w.Labels), strings.Join(w.Tools, ","), w.MCPEndpoint), nil
		}
		tv, err := c.GetTeamView(target)
		if err != nil {
			return "", err
		}
		if asJSON {
			b, merr := json.MarshalIndent(tv, "", "  ")
			return string(b), merr
		}
		return fmt.Sprintf("Team: %s\nTasks: %d\nAssignments: %d\nArtifacts: %d\n",
			tv.TeamID, len(tv.Tasks), len(tv.Assignments), len(tv.Artifacts)), nil

	case "drain":
		if len(args) == 0 {
			return "", fmt.Errorf("%w: worker-id is required", ErrInvalidArgument)
		}
		var timeout time.Duration
		force := false
		for i := 1; i < len(args); i++ {
			if args[i] == "--force" {
				force = true
			} else if args[i] == "--timeout" && i+1 < len(args) {
				if d, err := time.ParseDuration(args[i+1]); err == nil {
					timeout = d
				}
				i++
			}
		}
		if err := c.DrainWorker(ctx, args[0], timeout, force); err != nil {
			return "", err
		}
		if asJSON {
			b, err := json.Marshal(map[string]any{"worker_id": args[0], "status": WorkerStatusDraining, "force": force})
			return string(b), err
		}
		return fmt.Sprintf("worker %s drained (force=%v)\n", args[0], force), nil

	case "undrain":
		if len(args) == 0 {
			return "", fmt.Errorf("%w: worker-id is required", ErrInvalidArgument)
		}
		if err := c.UndrainWorker(ctx, args[0]); err != nil {
			return "", err
		}
		if asJSON {
			b, err := json.Marshal(map[string]any{"worker_id": args[0], "status": WorkerStatusOnline})
			return string(b), err
		}
		return fmt.Sprintf("worker %s undrained (status=online)\n", args[0]), nil

	case "revoke":
		if len(args) == 0 {
			return "", fmt.Errorf("%w: worker-id is required", ErrInvalidArgument)
		}
		if err := c.RevokeWorker(ctx, args[0]); err != nil {
			return "", err
		}
		if asJSON {
			b, err := json.Marshal(map[string]any{"worker_id": args[0], "status": WorkerStatusRevoked})
			return string(b), err
		}
		return fmt.Sprintf("worker %s revoked\n", args[0]), nil

	case "mcp":
		dir := c.ExportMCPDirectory()
		if asJSON {
			b, err := json.MarshalIndent(map[string]any{"mcp_nodes": dir}, "", "  ")
			return string(b), err
		}
		var buf bytes.Buffer
		tw := tabwriter.NewWriter(&buf, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "NODE\tROLE\tSTATUS\tENDPOINT\tTOOLS")
		for _, e := range dir {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", e.NodeID, e.Role, e.Status, e.MCPEndpoint, strings.Join(e.Tools, ","))
		}
		_ = tw.Flush()
		return buf.String(), nil

	default:
		return "", fmt.Errorf("%w: unknown cluster subcommand %q", ErrInvalidArgument, subcmd)
	}
}

func formatLabelPairs(m map[string]string) string {
	if len(m) == 0 {
		return "-"
	}
	pairs := make([]string, 0, len(m))
	for k, v := range m {
		pairs = append(pairs, k+"="+v)
	}
	// Deterministic output.
	for i := 0; i < len(pairs); i++ {
		for j := i + 1; j < len(pairs); j++ {
			if pairs[j] < pairs[i] {
				pairs[i], pairs[j] = pairs[j], pairs[i]
			}
		}
	}
	return strings.Join(pairs, ",")
}

func extractBearerToken(r *http.Request) string {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	return ""
}

func decodeJSONBody(r io.Reader, dst any) error {
	if r == nil {
		return errors.New("empty request body")
	}
	limited := io.LimitReader(r, maxClusterBodyBytes)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	return json.Unmarshal(raw, dst)
}

func writeClusterError(w http.ResponseWriter, err error) {
	status := httpStatusForError(err)
	code := "cluster_error"
	switch {
	case errors.Is(err, ErrWorkerRevoked):
		code = "worker_revoked"
	case errors.Is(err, ErrStaleAssignmentEpoch):
		code = "stale_assignment_epoch"
	case errors.Is(err, ErrNoMatchingWorker):
		code = "no_matching_worker"
	case errors.Is(err, ErrCapacityExceeded):
		code = "capacity_exceeded"
	case errors.Is(err, ErrQueueTimeout):
		code = "queue_timeout"
	case errors.Is(err, ErrCallbackSANMismatch):
		code = "callback_san_mismatch"
	case errors.Is(err, ErrCallbackSSRFBlocked):
		code = "callback_ssrf_blocked"
	case errors.Is(err, ErrUnauthorized), errors.Is(err, ErrInvalidJoinToken):
		code = "unauthorized"
	}
	writeJSON(w, status, map[string]string{
		"code":  code,
		"error": err.Error(),
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

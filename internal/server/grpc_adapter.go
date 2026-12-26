package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/peter061112/gag/pkg/auth/tenant"
	"github.com/peter061112/gag/pkg/gag"
	"github.com/peter061112/gag/pkg/governance/quota"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/sdk/httpapi"
)

// GRPCServicePathPrefix is the canonical gRPC-compatible JSON-over-HTTP/2 service prefix
// sharing the exact same underlying *gag.Runtime engine (FUN-120 G-06).
const GRPCServicePathPrefix = "/gag.v1.SessionControlService/"

// GRPCAdapter exposes a zero-external-dependency gRPC-compatible session control service
// (both programmatic Go RPC methods and HTTP `/gag.v1.SessionControlService/*` unary RPCs)
// sharing the exact same *gag.Runtime as the REST/SSE/WS/MCP surfaces.
type GRPCAdapter struct {
	srv *Server
}

// GRPC returns the optional gRPC-compatible control-plane adapter sharing this Server's Engine.
func (s *Server) GRPC() *GRPCAdapter {
	return &GRPCAdapter{srv: s}
}

// CreateSession creates a new session directly on the shared Engine.
func (g *GRPCAdapter) CreateSession(ctx context.Context, spec gag.SessionSpec) (gag.SessionMeta, error) {
	if g.srv.IsDraining() {
		return gag.SessionMeta{}, errors.New("server is draining")
	}
	sess, err := g.srv.rt.CreateSession(ctx, spec)
	if err != nil {
		return gag.SessionMeta{}, err
	}
	meta := sess.Meta()
	g.srv.recordSessionMeta(meta)
	return meta, nil
}

// GetSession retrieves a session and optional active RunSnapshot from the shared Engine.
func (g *GRPCAdapter) GetSession(ctx context.Context, sessionID string) (gag.SessionMeta, *gag.RunSnapshot, error) {
	sess, err := g.srv.rt.OpenSession(ctx, sessionID)
	if err != nil {
		return gag.SessionMeta{}, nil, err
	}
	var snap *gag.RunSnapshot
	if active := sess.ActiveRun(); active != nil {
		s := active.Snapshot()
		snap = &s
	}
	return sess.Meta(), snap, nil
}

// ListSessions lists caller-owned sessions from the shared Engine.
func (g *GRPCAdapter) ListSessions(ctx context.Context, filter gag.SessionFilter) ([]gag.SessionMeta, error) {
	return g.srv.rt.ListSessions(ctx, filter)
}

// StartTurn starts a new turn on the shared Engine.
func (g *GRPCAdapter) StartTurn(ctx context.Context, sessionID string, input gag.PromptInput) (*gag.RunHandle, error) {
	if g.srv.IsDraining() {
		return nil, errors.New("server is draining")
	}
	sess, err := g.srv.rt.OpenSession(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	return sess.StartRun(ctx, input)
}

// GetTree returns the branchable DAG tree for sessionID from the shared Engine.
func (g *GRPCAdapter) GetTree(ctx context.Context, sessionID string) (gag.SessionDAG, error) {
	sess, err := g.srv.rt.OpenSession(ctx, sessionID)
	if err != nil {
		return gag.SessionDAG{}, err
	}
	return sess.DAGTree(), nil
}

// GetResources returns the resource ledger for sessionID from the shared Engine.
func (g *GRPCAdapter) GetResources(ctx context.Context, sessionID string) (gag.SessionResources, error) {
	sess, err := g.srv.rt.OpenSession(ctx, sessionID)
	if err != nil {
		return gag.SessionResources{}, err
	}
	return sess.Resources(), nil
}

// DeleteSession deletes sessionID on the shared Engine.
func (g *GRPCAdapter) DeleteSession(ctx context.Context, sessionID string) error {
	if err := g.srv.rt.DeleteSession(ctx, sessionID); err != nil {
		return err
	}
	g.srv.deleteSessionIndex(sessionID)
	return nil
}

func isMutatingGRPCMethod(method string) bool {
	switch method {
	case "CreateSession", "StartTurn", "DeleteSession":
		return true
	default:
		return false
	}
}

// ServeHTTP handles unary RPC calls at /gag.v1.SessionControlService/{Method} using
// the server's standard authentication, Cookie CSRF, RBAC authorization, rate limiting,
// quota enforcement, body limits, security headers, and shared *gag.Runtime (C-7).
func (g *GRPCAdapter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}

	// Authenticate BEFORE reading body (M-12).
	p, err := g.srv.auth.Authenticate(r, false, "")
	if err != nil {
		if errors.Is(err, tenant.ErrAppScopeMismatch) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "app_scope_mismatch"})
			return
		}
		if errors.Is(err, errURLTokenForbidden) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "url_token_forbidden"})
			return
		}
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	ctx := spi.ContextWithPrincipal(r.Context(), p)
	r = r.WithContext(ctx)

	// Per-user QPS rate limit.
	if allowed, retrySec := g.srv.limiter.AllowRequest(p.OwnerID()); !allowed {
		if g.srv.srvMetrics != nil && g.srv.srvMetrics.rateLimitedTotal != nil {
			g.srv.srvMetrics.rateLimitedTotal.Inc("qps")
		}
		w.Header().Set("Retry-After", strconv.Itoa(retrySec))
		writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"error":               "rate_limited",
			"retry_after_seconds": retrySec,
		})
		return
	}

	method := strings.TrimPrefix(r.URL.Path, GRPCServicePathPrefix)

	// Enforce Cookie CSRF + Origin guard on mutating RPCs (C-7).
	if isMutatingGRPCMethod(method) && p.AuthType == spi.AuthTypeCookie {
		if err := g.srv.auth.VerifyCookieCSRF(r, p); err != nil {
			if errors.Is(err, tenant.ErrOriginNotAllowed) {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin_not_allowed"})
				return
			}
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "csrf_invalid"})
			return
		}
	}

	// Enforce body size limit AFTER auth, rate-limit, and CSRF checks.
	if !g.srv.enforceMaxBody(w, r, g.srv.cfg.MaxBodyBytes) {
		return
	}

	route := GRPCServicePathPrefix + method

	switch method {
	case "CreateSession":
		if !g.srv.authorize(w, r, p, httpapi.PermSessionWrite, httpapi.AuthzResource{Route: route}) {
			return
		}
		var spec gag.SessionSpec
		if err := decodeJSON(r, &spec, true); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return
		}
		meta, err := g.CreateSession(ctx, spec)
		if err != nil {
			writeMappedServerError(w, err)
			return
		}
		w.Header().Set("Grpc-Status", "0")
		writeJSON(w, http.StatusOK, meta)

	case "GetSession":
		var req struct {
			SessionID string `json:"session_id"`
		}
		if err := decodeJSON(r, &req, false); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return
		}
		if !g.srv.authorize(w, r, p, httpapi.PermSessionRead, httpapi.AuthzResource{SessionID: req.SessionID, Route: route}) {
			return
		}
		meta, snap, err := g.GetSession(ctx, req.SessionID)
		if err != nil {
			writeMappedServerError(w, err)
			return
		}
		resp := map[string]any{"session": meta}
		if snap != nil {
			resp["active_run"] = snap
		}
		w.Header().Set("Grpc-Status", "0")
		writeJSON(w, http.StatusOK, resp)

	case "ListSessions":
		if !g.srv.authorize(w, r, p, httpapi.PermSessionRead, httpapi.AuthzResource{Route: route}) {
			return
		}
		var f gag.SessionFilter
		_ = decodeJSON(r, &f, true)
		list, err := g.ListSessions(ctx, f)
		if err != nil {
			writeMappedServerError(w, err)
			return
		}
		w.Header().Set("Grpc-Status", "0")
		writeJSON(w, http.StatusOK, map[string]any{"sessions": list})

	case "StartTurn":
		if !g.srv.authorize(w, r, p, httpapi.PermSessionWrite, httpapi.AuthzResource{Route: route}) {
			return
		}
		var req struct {
			SessionID string          `json:"session_id"`
			Input     gag.PromptInput `json:"input"`
			Text      string          `json:"text,omitempty"`
		}
		if err := decodeJSON(r, &req, false); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return
		}
		if !g.srv.checkForeignPublicWrite(w, p, req.SessionID) {
			return
		}
		if !g.srv.authorize(w, r, p, httpapi.PermSessionWrite, httpapi.AuthzResource{SessionID: req.SessionID, Route: route}) {
			return
		}
		if g.srv.IsDraining() {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "draining"})
			return
		}
		if req.Input.Text == "" {
			req.Input.Text = req.Text
		}
		if strings.TrimSpace(req.Input.RunID) == "" {
			req.Input.RunID = "run-" + randomSecureHex(8)
		}

		// Per-user concurrent turn limit check.
		releaseTurn, allowed := g.srv.limiter.AcquireTurn(p.OwnerID())
		if !allowed {
			if g.srv.srvMetrics != nil && g.srv.srvMetrics.rateLimitedTotal != nil {
				g.srv.srvMetrics.rateLimitedTotal.Inc("concurrency")
			}
			w.Header().Set("Retry-After", "1")
			writeJSON(w, http.StatusTooManyRequests, map[string]any{
				"error":               "concurrency_limit_exceeded",
				"retry_after_seconds": 1,
			})
			return
		}

		// Hierarchical quota admission check.
		_, releaseQuota, qErr := reserveQuota(ctx, g.srv.cfg.QuotaLedger, p, req.SessionID, req.Input.RunID)
		if qErr != nil {
			releaseTurn()
			if g.srv.srvMetrics != nil && g.srv.srvMetrics.rateLimitedTotal != nil {
				g.srv.srvMetrics.rateLimitedTotal.Inc("quota")
			}
			var qe *quota.QuotaExceededError
			if errors.As(qErr, &qe) {
				qe.WriteHTTPResponse(w)
				return
			}
			w.Header().Set("Retry-After", "60")
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "quota_exceeded"})
			return
		}

		rh, err := g.StartTurn(ctx, req.SessionID, req.Input)
		if err != nil {
			releaseQuota()
			releaseTurn()
			writeMappedServerError(w, err)
			return
		}
		g.srv.trackActiveRun(p.OwnerID(), req.SessionID, rh, releaseTurn, releaseQuota)
		w.Header().Set("Grpc-Status", "0")
		writeJSON(w, http.StatusOK, map[string]any{
			"run_id":     rh.ID(),
			"session_id": req.SessionID,
			"snapshot":   rh.Snapshot(),
		})

	case "GetTree":
		var req struct {
			SessionID string `json:"session_id"`
		}
		if err := decodeJSON(r, &req, false); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return
		}
		if !g.srv.authorize(w, r, p, httpapi.PermSessionRead, httpapi.AuthzResource{SessionID: req.SessionID, Route: route}) {
			return
		}
		tree, err := g.GetTree(ctx, req.SessionID)
		if err != nil {
			writeMappedServerError(w, err)
			return
		}
		w.Header().Set("Grpc-Status", "0")
		writeJSON(w, http.StatusOK, tree)

	case "GetResources":
		var req struct {
			SessionID string `json:"session_id"`
		}
		if err := decodeJSON(r, &req, false); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return
		}
		if !g.srv.authorize(w, r, p, httpapi.PermSessionRead, httpapi.AuthzResource{SessionID: req.SessionID, Route: route}) {
			return
		}
		res, err := g.GetResources(ctx, req.SessionID)
		if err != nil {
			writeMappedServerError(w, err)
			return
		}
		w.Header().Set("Grpc-Status", "0")
		writeJSON(w, http.StatusOK, res)

	case "DeleteSession":
		if !g.srv.authorize(w, r, p, httpapi.PermSessionWrite, httpapi.AuthzResource{Route: route}) {
			return
		}
		var req struct {
			SessionID string `json:"session_id"`
		}
		if err := decodeJSON(r, &req, false); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return
		}
		if !g.srv.checkForeignPublicWrite(w, p, req.SessionID) {
			return
		}
		if !g.srv.authorize(w, r, p, httpapi.PermSessionWrite, httpapi.AuthzResource{SessionID: req.SessionID, Route: route}) {
			return
		}
		if err := g.DeleteSession(ctx, req.SessionID); err != nil {
			writeMappedServerError(w, err)
			return
		}
		w.Header().Set("Grpc-Status", "0")
		writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "session_id": req.SessionID})

	default:
		w.Header().Set("Grpc-Status", "12")
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unimplemented"})
	}
}

func decodeJSON(r *http.Request, dst any, allowEmpty bool) error {
	if r.Body == nil {
		if allowEmpty {
			return nil
		}
		return errors.New("empty body")
	}
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		if allowEmpty && err.Error() == "EOF" {
			return nil
		}
		return err
	}
	return nil
}

package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"

	"github.com/peter061112/gag/pkg/auth/tenant"
	"github.com/peter061112/gag/pkg/blob"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/gag"
	"github.com/peter061112/gag/pkg/governance/quota"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/sdk/httpapi"
	"github.com/peter061112/gag/sdk/streamhttp"
)

func (s *Server) serveControlPlane(w http.ResponseWriter, r *http.Request) string {
	// Normalize optional /api/v1/* host-embedded alias onto canonical /v1/*.
	normPath := r.URL.Path
	if normPath == "/api" || normPath == "/api/" {
		writeNotFound(w)
		return "unmatched"
	}
	if strings.HasPrefix(normPath, "/api/v1/") || normPath == "/api/v1" {
		normPath = strings.TrimPrefix(normPath, "/api")
		clone := r.Clone(r.Context())
		clone.URL.Path = normPath
		r = clone
	} else if strings.HasPrefix(normPath, "/api/") {
		writeNotFound(w)
		return "unmatched"
	}

	// Unauthenticated endpoint: POST /v1/auth/login (fail-closed disabled by default -> 403!).
	// Check enable flag before reading body to prevent unauthenticated body-buffering DoS.
	if normPath == "/v1/auth/login" {
		s.handleAuthLogin(w, r)
		return "auth.login"
	}

	// Cluster coordinator routes carry their own join-token / worker-token / admin-token auth.
	if strings.HasPrefix(normPath, "/v1/cluster/") || normPath == "/v1/cluster" {
		if s.clusterHandler == nil {
			writeNotFound(w)
			return "cluster.disabled"
		}
		if !s.enforceMaxBody(w, r, s.cfg.MaxBodyBytes) {
			return "payload_too_large"
		}
		s.clusterHandler.ServeHTTP(w, r)
		return "cluster"
	}

	// Detect stream subscribe routes so single-use ?stream_token=... is accepted ONLY there.
	streamSessionID, isStreamRoute := parseStreamSubscribePath(normPath, r.Method)

	// Authenticate caller BEFORE reading request body on protected routes (M-12)!
	p, authErr := s.auth.Authenticate(r, isStreamRoute, streamSessionID)
	if authErr != nil {
		if errors.Is(authErr, tenant.ErrAppScopeMismatch) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "app_scope_mismatch"})
			return "auth.app_scope"
		}
		if errors.Is(authErr, errURLTokenForbidden) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "url_token_forbidden"})
			return "auth.url_token_forbidden"
		}
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return "auth.unauthorized"
	}
	ctx := spi.ContextWithPrincipal(r.Context(), p)
	r = r.WithContext(ctx)

	// Cookie CSRF + Origin guard on non-safe methods (Bearer/PAT/JWT/mTLS/SharedToken bypass automatically).
	if p.AuthType == spi.AuthTypeCookie && !tenant.IsSafeHTTPMethod(r.Method) {
		if err := s.auth.VerifyCookieCSRF(r, p); err != nil {
			if errors.Is(err, tenant.ErrOriginNotAllowed) {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin_not_allowed"})
				return "auth.origin_denied"
			}
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "csrf_invalid"})
			return "auth.csrf_invalid"
		}
	}

	// Per-user QPS rate limit.
	if allowed, retrySec := s.limiter.AllowRequest(p.OwnerID()); !allowed {
		if s.srvMetrics != nil && s.srvMetrics.rateLimitedTotal != nil {
			s.srvMetrics.rateLimitedTotal.Inc("qps")
		}
		w.Header().Set("Retry-After", strconv.Itoa(retrySec))
		writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"error":               "rate_limited",
			"retry_after_seconds": retrySec,
		})
		return "rate_limited"
	}

	// Enforce hard request body limit AFTER authentication (honoring DefaultMaxUploadBytes 32 MiB on /attachments & /blobs).
	if !s.enforceMaxBody(w, r, s.bodyLimitForPath(normPath)) {
		return "payload_too_large"
	}

	// Wrap mutating requests with pkg/ha Idempotency-Key middleware.
	var routeLabel string
	dispatch := http.HandlerFunc(func(dw http.ResponseWriter, dr *http.Request) {
		routeLabel = s.dispatchV1(dw, dr, p, normPath)
	})
	if !tenant.IsSafeHTTPMethod(r.Method) {
		s.idemMiddleware(dispatch).ServeHTTP(w, r)
	} else {
		dispatch.ServeHTTP(w, r)
	}
	if routeLabel == "" {
		routeLabel = "v1.idempotent"
	}
	return routeLabel
}

func parseStreamSubscribePath(path, method string) (string, bool) {
	if method != http.MethodGet {
		return "", false
	}
	parts := splitSegments(path)
	// /v1/sessions/{id}/events or /v1/sessions/{id}/ws
	if len(parts) == 4 && parts[0] == "v1" && parts[1] == "sessions" && (parts[3] == "events" || parts[3] == "ws") {
		return parts[2], true
	}
	return "", false
}

func (s *Server) bodyLimitForPath(normPath string) int64 {
	parts := splitSegments(normPath)
	if len(parts) == 4 && parts[0] == "v1" && parts[1] == "sessions" && (parts[3] == "attachments" || parts[3] == "blobs") {
		if s.cfg.MaxBodyBytes > DefaultMaxUploadBytes {
			return s.cfg.MaxBodyBytes
		}
		return DefaultMaxUploadBytes
	}
	return s.cfg.MaxBodyBytes
}

func authUserView(p spi.Principal) map[string]any {
	view := map[string]any{
		"username":  p.Subject,
		"tenant_id": p.TenantID,
		"roles":     p.Roles,
	}
	if len(p.Roles) > 0 {
		view["role"] = string(p.Roles[0])
	}
	return view
}

func (s *Server) dispatchV1(w http.ResponseWriter, r *http.Request, p spi.Principal, normPath string) string {
	parts := splitSegments(normPath)
	if len(parts) < 2 || parts[0] != "v1" {
		writeNotFound(w)
		return "unmatched"
	}

	switch parts[1] {
	case "auth":
		return s.dispatchAuth(w, r, p, parts[2:])
	case "stop":
		return s.handleGlobalStop(w, r, p)
	case "archive-policy":
		return s.handleArchivePolicy(w, r, p)
	case "warmup":
		return s.handleWarmup(w, r, p)
	case "mcp-config":
		return s.handleMCPConfig(w, r, p, parts[2:])
	case "assist":
		return s.handleAssist(w, r, p, normPath)
	case "runs":
		return s.dispatchRuns(w, r, p, parts[2:])
	case "sessions":
		return s.dispatchSessions(w, r, p, parts[2:])
	case "shares":
		return s.handleGetShareByID(w, r, p, parts[2:])
	case "blobs":
		s.httpAPI.ServeHTTP(w, r)
		return "blobs.get"
	default:
		writeNotFound(w)
		return "unmatched"
	}
}

// --- Auth, Cookie Login (TC-PW-LOGIN), and cookieOnly=true PAT Endpoints ---

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	// Fail-closed: disabled by default in production!
	if !s.cfg.Auth.EnablePasswordTestLogin {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "password_login_disabled"})
		return
	}
	if !s.enforceMaxBody(w, r, s.cfg.MaxBodyBytes) {
		return
	}
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &body, false); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	p, ok := s.auth.AuthenticateTestPassword(strings.TrimSpace(body.Username), body.Password)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	sess := s.auth.CreateCookieSession(p)
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    sess.ID,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.cfg.Auth.CookieSecure,
		SameSite: http.SameSiteLaxMode,
		Expires:  sess.ExpiresAt,
	})
	http.SetCookie(w, &http.Cookie{
		Name:     csrfCookieName,
		Value:    sess.CSRFToken,
		Path:     "/",
		HttpOnly: false,
		Secure:   s.cfg.Auth.CookieSecure,
		SameSite: http.SameSiteLaxMode,
		Expires:  sess.ExpiresAt,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"principal":     sess.Principal,
		"user":          authUserView(sess.Principal),
		"csrf_token":    sess.CSRFToken,
		"expires_at":    sess.ExpiresAt,
	})
}

func (s *Server) dispatchAuth(w http.ResponseWriter, r *http.Request, p spi.Principal, rest []string) string {
	if len(rest) == 0 {
		writeNotFound(w)
		return "unmatched"
	}
	switch rest[0] {
	case "me":
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return "auth.me"
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"authenticated": true,
			"principal":     p,
			"user":          authUserView(p),
			"owner_id":      p.OwnerID(),
		})
		return "auth.me"

	case "logout":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return "auth.logout"
		}
		if ck, err := r.Cookie(sessionCookieName); err == nil && ck.Value != "" {
			s.auth.RevokeCookieSession(ck.Value)
		}
		http.SetCookie(w, &http.Cookie{
			Name:     sessionCookieName,
			Value:    "",
			Path:     "/",
			HttpOnly: true,
			Secure:   s.cfg.Auth.CookieSecure,
			SameSite: http.SameSiteLaxMode,
			Expires:  time.Unix(0, 0).UTC(),
			MaxAge:   -1,
		})
		http.SetCookie(w, &http.Cookie{
			Name:     csrfCookieName,
			Value:    "",
			Path:     "/",
			HttpOnly: false,
			Secure:   s.cfg.Auth.CookieSecure,
			SameSite: http.SameSiteLaxMode,
			Expires:  time.Unix(0, 0).UTC(),
			MaxAge:   -1,
		})
		writeJSON(w, http.StatusOK, map[string]any{"logged_out": true})
		return "auth.logout"

	case "tokens":
		// cookieOnly=true enforcement via pkg/auth/tenant.VerifyCookieOnly!
		if err := tenant.VerifyCookieOnly(p); err != nil {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "cookie_only"})
			return "auth.tokens.denied"
		}
		if len(rest) == 1 {
			switch r.Method {
			case http.MethodGet:
				writeJSON(w, http.StatusOK, map[string]any{"tokens": s.auth.ListPATs(p.OwnerID())})
				return "auth.tokens.list"
			case http.MethodPost:
				if p.IsReadOnly() {
					writeJSON(w, http.StatusForbidden, map[string]string{"error": "read_only_account"})
					return "auth.tokens.create"
				}
				var body struct {
					Name   string   `json:"name"`
					Scopes []string `json:"scopes"`
				}
				if err := decodeJSON(r, &body, true); err != nil {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
					return "auth.tokens.create"
				}
				rec, secret, err := s.auth.IssuePAT(p, body.Name, body.Scopes)
				if err != nil {
					writeJSON(w, http.StatusForbidden, map[string]string{"error": "insufficient_scope"})
					return "auth.tokens.create"
				}
				writeJSON(w, http.StatusCreated, map[string]any{
					"token":  rec,
					"secret": secret,
				})
				return "auth.tokens.create"
			default:
				w.Header().Set("Allow", "GET, POST")
				writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
				return "auth.tokens"
			}
		}
		if len(rest) == 2 && r.Method == http.MethodDelete {
			if p.IsReadOnly() {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "read_only_account"})
				return "auth.tokens.revoke"
			}
			if !s.auth.RevokePAT(p.OwnerID(), rest[1]) {
				writeNotFound(w)
				return "auth.tokens.revoke"
			}
			writeJSON(w, http.StatusOK, map[string]any{"revoked": true, "id": rest[1]})
			return "auth.tokens.revoke"
		}
		writeNotFound(w)
		return "unmatched"

	default:
		writeNotFound(w)
		return "unmatched"
	}
}

// --- Session Collection & Item Dispatch ---

func (s *Server) dispatchSessions(w http.ResponseWriter, r *http.Request, p spi.Principal, rest []string) string {
	// Collection routes: /v1/sessions
	if len(rest) == 0 {
		switch r.Method {
		case http.MethodGet:
			if !s.authorize(w, r, p, httpapi.PermSessionRead, httpapi.AuthzResource{Route: "/v1/sessions"}) {
				return "sessions.list"
			}
			s.httpAPI.ServeHTTP(w, r)
			return "sessions.list"
		case http.MethodPost:
			if s.IsDraining() {
				writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "draining"})
				return "sessions.create.draining"
			}
			if !s.authorize(w, r, p, httpapi.PermSessionWrite, httpapi.AuthzResource{Route: "/v1/sessions"}) {
				return "sessions.create"
			}
			var spec gag.SessionSpec
			if err := decodeJSON(r, &spec, true); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
				return "sessions.create"
			}
			sess, err := s.rt.CreateSession(r.Context(), spec)
			if err != nil {
				writeMappedServerError(w, err)
				return "sessions.create"
			}
			meta := sess.Meta()
			s.recordSessionMeta(meta)
			writeJSON(w, http.StatusCreated, meta)
			return "sessions.create"
		default:
			w.Header().Set("Allow", "GET, POST")
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return "sessions"
		}
	}

	// Collection-level governance actions: /v1/sessions/{order,archive,auto-archive}
	if len(rest) == 1 {
		switch rest[0] {
		case "order":
			if r.Method == http.MethodPut {
				return s.handleSessionsOrder(w, r, p)
			}
		case "archive":
			if r.Method == http.MethodPost {
				return s.handleSessionsArchive(w, r, p)
			}
		case "auto-archive":
			if r.Method == http.MethodPost {
				return s.handleSessionsAutoArchive(w, r, p)
			}
		}
	}

	sessionID := rest[0]
	sub := rest[1:]

	// Item route: /v1/sessions/{id}
	if len(sub) == 0 {
		switch r.Method {
		case http.MethodGet:
			if !s.authorize(w, r, p, httpapi.PermSessionRead, httpapi.AuthzResource{SessionID: sessionID, Route: "/v1/sessions/{id}"}) {
				return "sessions.get"
			}
			return s.handleGetSession(w, r, p, sessionID)
		case http.MethodPatch:
			if !s.checkForeignPublicWrite(w, p, sessionID) {
				return "sessions.patch"
			}
			if !s.authorize(w, r, p, httpapi.PermSessionWrite, httpapi.AuthzResource{SessionID: sessionID, Route: "/v1/sessions/{id}"}) {
				return "sessions.patch"
			}
			s.httpAPI.ServeHTTP(w, r)
			if sess, err := s.rt.OpenSession(r.Context(), sessionID); err == nil {
				s.recordSessionMeta(sess.Meta())
			}
			return "sessions.patch"
		case http.MethodDelete:
			if !s.checkForeignPublicWrite(w, p, sessionID) {
				return "sessions.delete"
			}
			if !s.authorize(w, r, p, httpapi.PermSessionWrite, httpapi.AuthzResource{SessionID: sessionID, Route: "/v1/sessions/{id}"}) {
				return "sessions.delete"
			}
			if err := s.rt.DeleteSession(r.Context(), sessionID); err != nil {
				writeMappedServerError(w, err)
				return "sessions.delete"
			}
			s.deleteSessionIndex(sessionID)
			writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "session_id": sessionID})
			return "sessions.delete"
		default:
			w.Header().Set("Allow", "GET, PATCH, DELETE")
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return "sessions.item"
		}
	}

	// Subresource routes under /v1/sessions/{id}/*
	switch sub[0] {
	case "stream-token":
		if len(sub) != 1 || r.Method != http.MethodPost {
			writeNotFound(w)
			return "unmatched"
		}
		return s.handleIssueStreamToken(w, r, p, sessionID)

	case "turns", "runs":
		if len(sub) == 1 && r.Method == http.MethodPost {
			return s.handleStartTurn(w, r, p, sessionID)
		}
		s.httpAPI.ServeHTTP(w, r)
		return "sessions.runs"

	case "ask-user":
		if len(sub) == 2 && r.Method == http.MethodPost {
			return s.handleResolveAskUser(w, r, p, sessionID, sub[1])
		}
		writeNotFound(w)
		return "unmatched"

	case "cancel":
		if len(sub) == 1 && r.Method == http.MethodPost {
			return s.handleCancelSession(w, r, p, sessionID)
		}
		writeNotFound(w)
		return "unmatched"

	case "events":
		if len(sub) == 1 && r.Method == http.MethodGet {
			return s.handleStreamSSE(w, r, p, sessionID)
		}
		writeNotFound(w)
		return "unmatched"

	case "ws":
		if len(sub) == 1 && r.Method == http.MethodGet {
			return s.handleStreamWS(w, r, p, sessionID)
		}
		writeNotFound(w)
		return "unmatched"

	case "meta":
		if len(sub) == 1 && r.Method == http.MethodPut {
			return s.handlePutSessionMeta(w, r, p, sessionID)
		}
		writeNotFound(w)
		return "unmatched"

	case "visibility":
		if len(sub) == 1 && r.Method == http.MethodPut {
			return s.handlePutSessionVisibility(w, r, p, sessionID)
		}
		writeNotFound(w)
		return "unmatched"

	case "head":
		if len(sub) == 1 && r.Method == http.MethodPut {
			return s.handlePutSessionHead(w, r, p, sessionID)
		}
		writeNotFound(w)
		return "unmatched"

	case "fork":
		if len(sub) == 1 && r.Method == http.MethodPost {
			return s.handleForkSession(w, r, p, sessionID)
		}
		writeNotFound(w)
		return "unmatched"

	case "messages":
		if len(sub) == 3 && sub[2] == "feedback" && r.Method == http.MethodPost {
			return s.handleMessageFeedback(w, r, p, sessionID, sub[1])
		}
		writeNotFound(w)
		return "unmatched"

	case "share":
		return s.handleSessionShare(w, r, p, sessionID, sub[1:])

	case "attachments":
		return s.handleSessionAttachments(w, r, p, sessionID, sub[1:])

	case "artifacts":
		return s.handleSessionArtifacts(w, r, p, sessionID, sub[1:])

	case "sandboxes":
		return s.handleSessionSandboxes(w, r, p, sessionID, sub[1:])

	case "tree", "resources":
		if len(sub) == 1 && r.Method == http.MethodGet {
			return s.handleReadPublicOrOwnSubresource(w, r, p, sessionID, sub[0])
		}
		s.httpAPI.ServeHTTP(w, r)
		return "sessions." + sub[0]

	case "approvals", "tools", "compact", "steer", "follow-up", "switch", "edit", "blobs", "custom-events", "title":
		if !s.checkForeignPublicWrite(w, p, sessionID) {
			return "sessions." + sub[0]
		}
		s.httpAPI.ServeHTTP(w, r)
		return "sessions." + sub[0]

	default:
		// Delegate remaining sdk/httpapi routes (export, subagents, etc.) with anti-enum 404.
		if !tenant.IsSafeHTTPMethod(r.Method) && !s.checkForeignPublicWrite(w, p, sessionID) {
			return "sessions.write_denied"
		}
		s.httpAPI.ServeHTTP(w, r)
		return "sessions.delegate"
	}
}

func (s *Server) authorize(w http.ResponseWriter, r *http.Request, p spi.Principal, perm httpapi.Permission, res httpapi.AuthzResource) bool {
	res.Method = r.Method
	if err := s.authorizer(r.Context(), p, perm, res); err != nil {
		if errors.Is(err, spi.ErrReadOnlyAccount) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "read_only_account"})
			return false
		}
		if errors.Is(err, tenant.ErrInsufficientScope) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "insufficient_scope"})
			return false
		}
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return false
	}
	return true
}

// checkForeignPublicWrite enforces FUN-120 G-03/G-09 distinction:
//   - Foreign access to a PRIVATE session (or any cross-tenant session) returns anti-enumeration 404.
//   - Same-tenant foreign WRITE attempt to a PUBLIC/SHARED read-only session returns explicit 403 forbidden.
func (s *Server) checkForeignPublicWrite(w http.ResponseWriter, p spi.Principal, sessionID string) bool {
	if p.IsReadOnly() {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "read_only_account"})
		return false
	}
	if p.HasRole(spi.RoleGlobalAdmin) {
		return true
	}
	idx, ok := s.lookupSessionIndex(sessionID)
	if !ok {
		return true
	}
	if idx.OwnerID != "" && idx.OwnerID != p.OwnerID() {
		ownerTenantID, _ := splitOwnerID(idx.OwnerID)
		if ownerTenantID != p.TenantID {
			writeNotFound(w)
			return false
		}
		if idx.IsPublic || idx.Visibility == gag.SessionVisibilityPublic || idx.Visibility == gag.SessionVisibilityShared {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
			return false
		}
		// Private session owned by someone else -> anti-enumeration 404!
		writeNotFound(w)
		return false
	}
	return true
}

func splitOwnerID(ownerID string) (tenantID, subject string) {
	t, subj, hasColon := strings.Cut(ownerID, ":")
	if !hasColon {
		return "default", ownerID
	}
	if t == "" {
		t = "default"
	}
	return t, subj
}

func (s *Server) lookupSessionIndex(sessionID string) (sessionIndexEntry, bool) {
	s.stateMu.RLock()
	idx, ok := s.sessionIndex[sessionID]
	s.stateMu.RUnlock()
	if ok {
		return idx, true
	}
	// Fallback hydration from durable RuntimeStore so visibility survives restarts.
	if s.rt != nil {
		if metas, err := s.rt.AllSessionMetas(context.Background()); err == nil {
			s.stateMu.Lock()
			for _, m := range metas {
				if m.ID == "" {
					continue
				}
				s.sessionIndex[m.ID] = sessionIndexEntry{
					OwnerID:    m.OwnerID,
					Visibility: m.Visibility,
					IsPublic:   m.IsPublic,
					Archived:   m.Archived,
				}
			}
			idx, ok = s.sessionIndex[sessionID]
			s.stateMu.Unlock()
			return idx, ok
		}
	}
	return sessionIndexEntry{}, false
}

func (s *Server) recordSessionMeta(meta gag.SessionMeta) {
	if meta.ID == "" {
		return
	}
	s.stateMu.Lock()
	s.sessionIndex[meta.ID] = sessionIndexEntry{
		OwnerID:    meta.OwnerID,
		Visibility: meta.Visibility,
		IsPublic:   meta.IsPublic,
		Archived:   meta.Archived,
	}
	snap := maps.Clone(s.sessionIndex)
	s.stateMu.Unlock()
	s.persistSessionIndex(snap)
}

func (s *Server) deleteSessionIndex(sessionID string) {
	s.stateMu.Lock()
	delete(s.sessionIndex, sessionID)
	snap := maps.Clone(s.sessionIndex)
	s.stateMu.Unlock()
	s.persistSessionIndex(snap)
}

func (s *Server) openPublicSessionForRead(ctx context.Context, caller spi.Principal, sessionID string) (*gag.Session, bool) {
	idx, ok := s.lookupSessionIndex(sessionID)
	if !ok || (!idx.IsPublic && idx.Visibility != gag.SessionVisibilityPublic) {
		return nil, false
	}
	ownerTenantID, subj := splitOwnerID(idx.OwnerID)
	// M-2: Strictly isolate public sessions within the owner's tenant unless caller is RoleGlobalAdmin.
	if !caller.HasRole(spi.RoleGlobalAdmin) && caller.TenantID != ownerTenantID {
		return nil, false
	}
	ownerCtx := spi.ContextWithPrincipal(ctx, spi.Principal{
		TenantID: ownerTenantID,
		Subject:  subj,
		Roles:    []spi.Role{spi.RoleUser},
		AuthType: spi.AuthTypeService,
	})
	sess, err := s.rt.OpenSession(ownerCtx, sessionID)
	if err != nil {
		return nil, false
	}
	return sess, true
}

func (s *Server) handleGetSession(w http.ResponseWriter, r *http.Request, p spi.Principal, sessionID string) string {
	sess, err := s.rt.OpenSession(r.Context(), sessionID)
	if err != nil {
		if errors.Is(err, gag.ErrSessionNotFound) {
			if pubSess, ok := s.openPublicSessionForRead(r.Context(), p, sessionID); ok {
				metaMap := structToMap(pubSess.Meta())
				tenant.StripShareOwnerFields(metaMap)
				writeJSON(w, http.StatusOK, map[string]any{
					"session":   metaMap,
					"read_only": true,
				})
				return "sessions.get.public"
			}
		}
		writeMappedServerError(w, err)
		return "sessions.get"
	}
	meta := sess.Meta()
	s.recordSessionMeta(meta)
	resp := map[string]any{
		"session": meta,
	}
	if active := sess.ActiveRun(); active != nil {
		resp["active_run"] = active.Snapshot()
	}
	if pend, ok, _ := s.askUserStore.LatestPending(p.OwnerID(), sessionID); ok {
		resp["pending_ask_user"] = pend.Request
	}
	writeJSON(w, http.StatusOK, resp)
	return "sessions.get"
}

func (s *Server) handleReadPublicOrOwnSubresource(w http.ResponseWriter, r *http.Request, p spi.Principal, sessionID, kind string) string {
	if !s.authorize(w, r, p, httpapi.PermSessionRead, httpapi.AuthzResource{SessionID: sessionID, Route: "/v1/sessions/{id}/" + kind}) {
		return "sessions." + kind
	}
	sess, err := s.rt.OpenSession(r.Context(), sessionID)
	if err != nil {
		if errors.Is(err, gag.ErrSessionNotFound) {
			if pubSess, ok := s.openPublicSessionForRead(r.Context(), p, sessionID); ok {
				if kind == "tree" {
					writeJSON(w, http.StatusOK, pubSess.DAGTree())
				} else {
					writeJSON(w, http.StatusOK, pubSess.Resources())
				}
				return "sessions." + kind
			}
		}
		writeMappedServerError(w, err)
		return "sessions." + kind
	}
	if kind == "tree" {
		writeJSON(w, http.StatusOK, sess.DAGTree())
	} else {
		writeJSON(w, http.StatusOK, sess.Resources())
	}
	return "sessions." + kind
}

// --- Turn Execution, 409 Active-Run Mutex, Concurrency/Quota Caps, and Cross-Restart ask_user ---

func (s *Server) handleStartTurn(w http.ResponseWriter, r *http.Request, p spi.Principal, sessionID string) string {
	if s.IsDraining() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "draining"})
		return "sessions.turns.draining"
	}
	if !s.checkForeignPublicWrite(w, p, sessionID) {
		return "sessions.turns.denied"
	}
	if !s.authorize(w, r, p, httpapi.PermSessionWrite, httpapi.AuthzResource{SessionID: sessionID, Route: "/v1/sessions/{id}/turns"}) {
		return "sessions.turns.denied"
	}

	var body struct {
		DeliveryMode    string            `json:"delivery_mode,omitempty"`
		Mode            string            `json:"mode,omitempty"`
		RunID           string            `json:"run_id,omitempty"`
		Text            string            `json:"text,omitempty"`
		Prompt          string            `json:"prompt,omitempty"`
		Model           string            `json:"model,omitempty"`
		Effort          spi.EffortLevel   `json:"effort,omitempty"`
		UltraConcurrent bool              `json:"ultra_concurrent,omitempty"`
		MaxTurns        int               `json:"max_turns,omitempty"`
		MaxToolCalls    int               `json:"max_tool_calls,omitempty"`
		Metadata        map[string]string `json:"metadata,omitempty"`
		Answers         json.RawMessage   `json:"answers,omitempty"`
		RequestID       string            `json:"request_id,omitempty"`
	}
	if err := decodeJSON(r, &body, false); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return "sessions.turns"
	}

	sess, err := s.rt.OpenSession(r.Context(), sessionID)
	if err != nil {
		writeMappedServerError(w, err)
		return "sessions.turns"
	}
	meta := sess.Meta()
	s.recordSessionMeta(meta)
	if meta.Archived {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "conversation_archived"})
		return "sessions.turns.archived"
	}

	text := body.Text
	if text == "" {
		text = body.Prompt
	}
	mode := strings.ToLower(strings.TrimSpace(body.DeliveryMode))
	if mode == "" {
		mode = strings.ToLower(strings.TrimSpace(body.Mode))
	}

	switch mode {
	case "steer":
		active := sess.ActiveRun()
		if active == nil {
			writeNotFound(w)
			return "sessions.turns.steer"
		}
		if err := active.Steer(r.Context(), text); err != nil {
			writeMappedServerError(w, err)
			return "sessions.turns.steer"
		}
		writeJSON(w, http.StatusAccepted, map[string]any{
			"mode":     "steer",
			"run_id":   active.ID(),
			"accepted": true,
		})
		return "sessions.turns.steer"

	case "follow_up", "followup":
		if err := sess.FollowUp(r.Context(), text); err != nil {
			writeMappedServerError(w, err)
			return "sessions.turns.follow_up"
		}
		writeJSON(w, http.StatusAccepted, map[string]any{
			"mode":   "follow_up",
			"queued": true,
		})
		return "sessions.turns.follow_up"
	}

	// Active run mutual exclusion -> explicit HTTP 409 {"error":"run_already_active","active_run_id":...}!
	if active := sess.ActiveRun(); active != nil {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":         "run_already_active",
			"active_run_id": active.ID(),
		})
		return "sessions.turns.conflict"
	}

	// Cross-restart ask_user answers[] recovery when answers[] is supplied on StartTurn!
	resumedReqID := ""
	md := body.Metadata
	if len(strings.TrimSpace(string(body.Answers))) > 0 && string(body.Answers) != "null" {
		ans, parseErr := parseFlexibleAskUserAnswers(body.Answers, text)
		if parseErr != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_answers"})
			return "sessions.turns"
		}
		var (
			pend  PendingAskUserRecord
			found bool
		)
		if strings.TrimSpace(body.RequestID) != "" {
			pend, found, _ = s.askUserStore.GetPending(p.OwnerID(), sessionID, strings.TrimSpace(body.RequestID))
		} else {
			pend, found, _ = s.askUserStore.LatestPending(p.OwnerID(), sessionID)
		}
		if found {
			_ = s.askUserStore.MarkResolved(p.OwnerID(), sessionID, pend.RequestID, ans)
			resumedReqID = pend.RequestID
			if strings.TrimSpace(text) == "" {
				text = formatClarificationResumePrompt(pend.RequestID, ans)
			}
			if md == nil {
				md = make(map[string]string)
			}
			md["resumed_clarification_request_id"] = pend.RequestID
		} else if strings.TrimSpace(text) == "" {
			text = formatClarificationResumePrompt("inline", ans)
		}
	}

	// Per-user concurrency limit check.
	releaseTurn, allowed := s.limiter.AcquireTurn(p.OwnerID())
	if !allowed {
		if s.srvMetrics != nil && s.srvMetrics.rateLimitedTotal != nil {
			s.srvMetrics.rateLimitedTotal.Inc("concurrency")
		}
		w.Header().Set("Retry-After", "1")
		writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"error":               "concurrency_limit_exceeded",
			"retry_after_seconds": 1,
		})
		return "sessions.turns.rate_limited"
	}

	// FUN-133 Hierarchical Quota admission check.
	runID := strings.TrimSpace(body.RunID)
	if runID == "" {
		runID = "run-" + randomSecureHex(8)
	}
	_, releaseQuota, qErr := reserveQuota(r.Context(), s.cfg.QuotaLedger, p, sessionID, runID)
	if qErr != nil {
		releaseTurn()
		if s.srvMetrics != nil && s.srvMetrics.rateLimitedTotal != nil {
			s.srvMetrics.rateLimitedTotal.Inc("quota")
		}
		var qe *quota.QuotaExceededError
		if errors.As(qErr, &qe) {
			qe.WriteHTTPResponse(w)
			return "sessions.turns.quota_exceeded"
		}
		w.Header().Set("Retry-After", "60")
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "quota_exceeded"})
		return "sessions.turns.quota_exceeded"
	}

	rh, err := sess.StartRun(r.Context(), gag.PromptInput{
		RunID:           runID,
		Text:            text,
		Model:           body.Model,
		Effort:          body.Effort,
		UltraConcurrent: body.UltraConcurrent,
		MaxTurns:        body.MaxTurns,
		MaxToolCalls:    body.MaxToolCalls,
		Metadata:        md,
	})
	if err != nil {
		releaseQuota()
		releaseTurn()
		if errors.Is(err, gag.ErrRunActive) {
			activeID := ""
			if act := sess.ActiveRun(); act != nil {
				activeID = act.ID()
			}
			writeJSON(w, http.StatusConflict, map[string]any{
				"error":         "run_already_active",
				"active_run_id": activeID,
			})
			return "sessions.turns.conflict"
		}
		writeMappedServerError(w, err)
		return "sessions.turns"
	}

	s.trackActiveRun(p.OwnerID(), sessionID, rh, releaseTurn, releaseQuota)

	resp := map[string]any{
		"run_id":     rh.ID(),
		"session_id": sessionID,
		"initial_seq": uint64(0),
		"snapshot":   rh.Snapshot(),
	}
	if resumedReqID != "" {
		resp["resumed_from_ask_user"] = true
		resp["request_id"] = resumedReqID
	}
	writeJSON(w, http.StatusAccepted, resp)
	return "sessions.turns.create"
}

func (s *Server) trackActiveRun(ownerID, sessionID string, rh *gag.RunHandle, releaseTurn, releaseQuota func()) {
	s.stateMu.Lock()
	runs := s.activeUserRuns[ownerID]
	if runs == nil {
		runs = make(map[string]*gag.RunHandle)
		s.activeUserRuns[ownerID] = runs
	}
	runs[rh.ID()] = rh
	s.stateMu.Unlock()

	sub, subErr := rh.Stream(0)

	s.lifeMu.Lock()
	if s.closed {
		s.lifeMu.Unlock()
		if subErr == nil && sub != nil {
			sub.Cancel()
		}
		releaseQuota()
		releaseTurn()
		s.stateMu.Lock()
		if m := s.activeUserRuns[ownerID]; m != nil {
			delete(m, rh.ID())
			if len(m) == 0 {
				delete(s.activeUserRuns, ownerID)
			}
		}
		s.stateMu.Unlock()
		return
	}
	s.bgWG.Add(1)
	s.lifeMu.Unlock()
	go func() {
		defer s.bgWG.Done()
		defer releaseQuota()
		defer releaseTurn()
		defer func() {
			s.stateMu.Lock()
			if m := s.activeUserRuns[ownerID]; m != nil {
				delete(m, rh.ID())
				if len(m) == 0 {
					delete(s.activeUserRuns, ownerID)
				}
			}
			s.stateMu.Unlock()
		}()

		var seenAskIDs []string
		handleFrame := func(f *events.EncodedFrame) {
			if f == nil || f.Type != events.EventAskUserRequest {
				return
			}
			var req events.AskUserRequestPayload
			if json.Unmarshal(f.RawJSON, &req) == nil && req.RequestID != "" {
				seenAskIDs = append(seenAskIDs, req.RequestID)
				_ = s.askUserStore.SavePending(PendingAskUserRecord{
					OwnerID:   ownerID,
					SessionID: sessionID,
					RunID:     rh.ID(),
					RequestID: req.RequestID,
					Request:   req,
				})
			}
		}

		if subErr == nil && sub != nil {
			defer sub.Cancel()
			for _, f := range sub.MissedFrames {
				handleFrame(f)
			}
			doneCh := make(chan gag.RunSnapshot, 1)
			go func() {
				snap, _ := rh.Wait(context.Background())
				doneCh <- snap
			}()
		watchLoop:
			for {
				select {
				case f, ok := <-sub.LiveChan:
					if !ok {
						snap := <-doneCh
						s.reconcileAskUserOnFinish(ownerID, sessionID, seenAskIDs, snap)
						break watchLoop
					}
					handleFrame(f)
				case snap := <-doneCh:
					s.reconcileAskUserOnFinish(ownerID, sessionID, seenAskIDs, snap)
					break watchLoop
				}
			}
		} else {
			snap, _ := rh.Wait(context.Background())
			s.reconcileAskUserOnFinish(ownerID, sessionID, seenAskIDs, snap)
		}
	}()
}

func (s *Server) reconcileAskUserOnFinish(ownerID, sessionID string, askIDs []string, snap gag.RunSnapshot) {
	// If the run completed cleanly live, remove temporary pending ask_user records;
	// if it was cancelled during server drain/restart, keep them persisted for recovery!
	if snap.Status == gag.RunStatusCompleted {
		for _, rid := range askIDs {
			_ = s.askUserStore.DeletePending(ownerID, sessionID, rid)
		}
	}
}

func (s *Server) handleResolveAskUser(w http.ResponseWriter, r *http.Request, p spi.Principal, sessionID, reqID string) string {
	if !s.checkForeignPublicWrite(w, p, sessionID) {
		return "sessions.ask_user"
	}
	if !s.authorize(w, r, p, httpapi.PermSessionWrite, httpapi.AuthzResource{SessionID: sessionID, RequestID: reqID, Route: "/v1/sessions/{id}/ask-user/{req_id}"}) {
		return "sessions.ask_user"
	}

	var body struct {
		Answers json.RawMessage `json:"answers,omitempty"`
		Text    string          `json:"text,omitempty"`
	}
	if err := decodeJSON(r, &body, false); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return "sessions.ask_user"
	}
	ans, err := parseFlexibleAskUserAnswers(body.Answers, body.Text)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_answers"})
		return "sessions.ask_user"
	}

	sess, err := s.rt.OpenSession(r.Context(), sessionID)
	if err != nil {
		writeMappedServerError(w, err)
		return "sessions.ask_user"
	}

	// 1. Live in-process resolution if active run is waiting on reqID.
	if err := sess.ResolveAskUser(r.Context(), reqID, ans); err == nil {
		_ = s.askUserStore.MarkResolved(p.OwnerID(), sessionID, reqID, ans)
		writeJSON(w, http.StatusOK, map[string]any{
			"resolved":   true,
			"resumed":    true,
			"request_id": reqID,
		})
		return "sessions.ask_user"
	} else if !errors.Is(err, gag.ErrAskUserNotFound) {
		writeMappedServerError(w, err)
		return "sessions.ask_user"
	}

	// 2. Cross-restart persisted recovery: look up persisted suspension point and resume cleanly!
	pend, ok, _ := s.askUserStore.GetPending(p.OwnerID(), sessionID, reqID)
	if !ok {
		writeNotFound(w)
		return "sessions.ask_user"
	}
	if s.IsDraining() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "draining"})
		return "sessions.ask_user"
	}

	// Enforce per-user concurrency limit and hierarchical quota on cross-restart resume (M-12)!
	releaseTurn, allowed := s.limiter.AcquireTurn(p.OwnerID())
	if !allowed {
		if s.srvMetrics != nil && s.srvMetrics.rateLimitedTotal != nil {
			s.srvMetrics.rateLimitedTotal.Inc("concurrency")
		}
		w.Header().Set("Retry-After", "1")
		writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"error":               "concurrency_limit_exceeded",
			"retry_after_seconds": 1,
		})
		return "sessions.ask_user.rate_limited"
	}

	runID := "run-" + randomSecureHex(8)
	_, releaseQuota, qErr := reserveQuota(r.Context(), s.cfg.QuotaLedger, p, sessionID, runID)
	if qErr != nil {
		releaseTurn()
		if s.srvMetrics != nil && s.srvMetrics.rateLimitedTotal != nil {
			s.srvMetrics.rateLimitedTotal.Inc("quota")
		}
		var qe *quota.QuotaExceededError
		if errors.As(qErr, &qe) {
			qe.WriteHTTPResponse(w)
			return "sessions.ask_user.quota_exceeded"
		}
		w.Header().Set("Retry-After", "60")
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "quota_exceeded"})
		return "sessions.ask_user.quota_exceeded"
	}

	if err := s.askUserStore.MarkResolved(p.OwnerID(), sessionID, reqID, ans); err != nil {
		releaseQuota()
		releaseTurn()
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "persist_failed"})
		return "sessions.ask_user"
	}

	resumePrompt := formatClarificationResumePrompt(pend.RequestID, ans)
	rh, startErr := sess.StartRun(r.Context(), gag.PromptInput{
		RunID: runID,
		Text:  resumePrompt,
		Metadata: map[string]string{
			"resumed_clarification_request_id": reqID,
		},
	})
	if startErr != nil {
		releaseQuota()
		releaseTurn()
		writeMappedServerError(w, startErr)
		return "sessions.ask_user"
	}
	s.trackActiveRun(p.OwnerID(), sessionID, rh, releaseTurn, releaseQuota)

	writeJSON(w, http.StatusOK, map[string]any{
		"resolved":   true,
		"resumed":    true,
		"request_id": reqID,
		"run_id":     rh.ID(),
		"snapshot":   rh.Snapshot(),
	})
	return "sessions.ask_user.resumed"
}

func (s *Server) handleCancelSession(w http.ResponseWriter, r *http.Request, p spi.Principal, sessionID string) string {
	if !s.checkForeignPublicWrite(w, p, sessionID) {
		return "sessions.cancel"
	}
	if !s.authorize(w, r, p, httpapi.PermSessionWrite, httpapi.AuthzResource{SessionID: sessionID, Route: "/v1/sessions/{id}/cancel"}) {
		return "sessions.cancel"
	}
	var body struct {
		SubagentID string `json:"subagent_id,omitempty"`
	}
	_ = decodeJSON(r, &body, true)

	sess, err := s.rt.OpenSession(r.Context(), sessionID)
	if err != nil {
		writeMappedServerError(w, err)
		return "sessions.cancel"
	}
	if strings.TrimSpace(body.SubagentID) != "" {
		if err := sess.CancelSubagent(r.Context(), strings.TrimSpace(body.SubagentID)); err != nil {
			writeMappedServerError(w, err)
			return "sessions.cancel.subagent"
		}
		writeJSON(w, http.StatusOK, map[string]any{"cancelled": true, "subagent_id": body.SubagentID})
		return "sessions.cancel.subagent"
	}
	active := sess.ActiveRun()
	if active == nil {
		writeJSON(w, http.StatusOK, map[string]any{"cancelled": false})
		return "sessions.cancel"
	}
	active.Cancel()
	writeJSON(w, http.StatusOK, map[string]any{"cancelled": true, "run_id": active.ID()})
	return "sessions.cancel"
}

// --- One-Time Stream Token & Zero-Copy SSE / WebSocket Streaming ---

func (s *Server) handleIssueStreamToken(w http.ResponseWriter, r *http.Request, p spi.Principal, sessionID string) string {
	if !s.authorize(w, r, p, httpapi.PermSessionRead, httpapi.AuthzResource{SessionID: sessionID, Route: "/v1/sessions/{id}/stream-token"}) {
		return "sessions.stream_token"
	}
	// Verify caller can access sessionID (own or public; private foreign returns anti-enum 404).
	if _, err := s.rt.OpenSession(r.Context(), sessionID); err != nil {
		if _, pubOK := s.openPublicSessionForRead(r.Context(), p, sessionID); !pubOK {
			writeMappedServerError(w, err)
			return "sessions.stream_token"
		}
	}
	tok, exp := s.auth.IssueStreamToken(p, sessionID)
	writeJSON(w, http.StatusCreated, map[string]any{
		"stream_token": tok,
		"session_id":   sessionID,
		"expires_at":   exp,
		"single_use":   true,
	})
	return "sessions.stream_token"
}

func (s *Server) handleStreamSSE(w http.ResponseWriter, r *http.Request, p spi.Principal, sessionID string) string {
	if !s.authorize(w, r, p, httpapi.PermSessionRead, httpapi.AuthzResource{SessionID: sessionID, Route: "/v1/sessions/{id}/events"}) {
		return "sessions.events"
	}
	sess, err := s.rt.OpenSession(r.Context(), sessionID)
	if err != nil {
		if pubSess, ok := s.openPublicSessionForRead(r.Context(), p, sessionID); ok {
			sess = pubSess
		} else {
			writeMappedServerError(w, err)
			return "sessions.events"
		}
	}

	broker := sess.Broker()
	if runID := strings.TrimSpace(r.URL.Query().Get("run_id")); runID != "" {
		if active := sess.ActiveRun(); active != nil && active.ID() == runID {
			broker = active.Broker()
		}
	}
	stopOnTerminal := strings.EqualFold(r.URL.Query().Get("stop_on_terminal"), "true") || r.URL.Query().Get("stop_on_terminal") == "1"
	sendInitial := strings.EqualFold(r.URL.Query().Get("snapshot"), "true") || r.URL.Query().Get("snapshot") == "1"

	if s.srvMetrics != nil && s.srvMetrics.activeStreams != nil {
		s.srvMetrics.activeStreams.Inc("sse")
		defer s.srvMetrics.activeStreams.Dec("sse")
	}

	mergedCtx, cancel := context.WithCancel(r.Context())
	defer cancel()
	go func() {
		select {
		case <-s.streamCtx.Done():
			cancel()
		case <-mergedCtx.Done():
		}
	}()

	_ = streamhttp.WriteSSE(mergedCtx, w, r, broker, streamhttp.SSEOptions{
		SendInitialSnapshot: sendInitial,
		StopOnTerminal:      stopOnTerminal,
	})
	return "sessions.events"
}

func (s *Server) handleStreamWS(w http.ResponseWriter, r *http.Request, p spi.Principal, sessionID string) string {
	if !s.authorize(w, r, p, httpapi.PermSessionRead, httpapi.AuthzResource{SessionID: sessionID, Route: "/v1/sessions/{id}/ws"}) {
		return "sessions.ws"
	}

	// CSWSH Origin allowlist check returns explicit JSON 403 with full security headers!
	if err := streamhttp.ValidateOrigin(r, s.cfg.Auth.AllowedOrigins, s.cfg.Auth.RequireWSOrigin); err != nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden_origin"})
		return "sessions.ws.origin_denied"
	}

	sess, err := s.rt.OpenSession(r.Context(), sessionID)
	if err != nil {
		if pubSess, ok := s.openPublicSessionForRead(r.Context(), p, sessionID); ok {
			sess = pubSess
		} else {
			writeMappedServerError(w, err)
			return "sessions.ws"
		}
	}

	broker := sess.Broker()
	if runID := strings.TrimSpace(r.URL.Query().Get("run_id")); runID != "" {
		if active := sess.ActiveRun(); active != nil && active.ID() == runID {
			broker = active.Broker()
		}
	}
	stopOnTerminal := strings.EqualFold(r.URL.Query().Get("stop_on_terminal"), "true") || r.URL.Query().Get("stop_on_terminal") == "1"
	sendInitial := strings.EqualFold(r.URL.Query().Get("snapshot"), "true") || r.URL.Query().Get("snapshot") == "1"

	if s.srvMetrics != nil && s.srvMetrics.activeStreams != nil {
		s.srvMetrics.activeStreams.Inc("ws")
		defer s.srvMetrics.activeStreams.Dec("ws")
	}

	mergedCtx, cancel := context.WithCancel(r.Context())
	defer cancel()
	go func() {
		select {
		case <-s.streamCtx.Done():
			cancel()
		case <-mergedCtx.Done():
		}
	}()
	r = r.WithContext(mergedCtx)

	_ = streamhttp.ServeWS(w, r, broker, streamhttp.WSOptions{
		AllowedOrigins:      s.cfg.Auth.AllowedOrigins,
		RequireOrigin:       s.cfg.Auth.RequireWSOrigin,
		SendInitialSnapshot: sendInitial,
		StopOnTerminal:      stopOnTerminal,
		OnClientMessage: func(ctx context.Context, _ websocket.MessageType, payload []byte) error {
			if p.IsReadOnly() || sess.OwnerID() != p.OwnerID() {
				return nil
			}
			var msg struct {
				Type string `json:"type"`
				Text string `json:"text"`
			}
			if json.Unmarshal(payload, &msg) != nil {
				return nil
			}
			switch msg.Type {
			case "steer":
				if act := sess.ActiveRun(); act != nil && strings.TrimSpace(msg.Text) != "" {
					_ = act.Steer(ctx, msg.Text)
				}
			case "cancel":
				if act := sess.ActiveRun(); act != nil {
					act.Cancel()
				}
			}
			return nil
		},
	})
	return "sessions.ws"
}

// --- Session Governance Endpoints (FUN-120 §2.1) ---

func (s *Server) handlePutSessionMeta(w http.ResponseWriter, r *http.Request, p spi.Principal, sessionID string) string {
	if !s.checkForeignPublicWrite(w, p, sessionID) {
		return "sessions.meta"
	}
	if !s.authorize(w, r, p, httpapi.PermSessionWrite, httpapi.AuthzResource{SessionID: sessionID, Route: "/v1/sessions/{id}/meta"}) {
		return "sessions.meta"
	}
	var body struct {
		Title  *string   `json:"title,omitempty"`
		Pinned *bool     `json:"pinned,omitempty"`
		Tags   *[]string `json:"tags,omitempty"`
		Intent *string   `json:"intent,omitempty"`
	}
	if err := decodeJSON(r, &body, false); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return "sessions.meta"
	}
	sess, err := s.rt.OpenSession(r.Context(), sessionID)
	if err != nil {
		writeMappedServerError(w, err)
		return "sessions.meta"
	}
	if sess.Meta().Archived {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "conversation_archived"})
		return "sessions.meta.archived"
	}
	updated, err := sess.PatchMeta(r.Context(), gag.MetaPatch{
		Title:  body.Title,
		Pinned: body.Pinned,
		Tags:   body.Tags,
		Intent: body.Intent,
	})
	if err != nil {
		writeMappedServerError(w, err)
		return "sessions.meta"
	}
	s.recordSessionMeta(updated)
	writeJSON(w, http.StatusOK, updated)
	return "sessions.meta"
}

func (s *Server) handlePutSessionVisibility(w http.ResponseWriter, r *http.Request, p spi.Principal, sessionID string) string {
	if !s.checkForeignPublicWrite(w, p, sessionID) {
		return "sessions.visibility"
	}
	if !s.authorize(w, r, p, httpapi.PermShareManage, httpapi.AuthzResource{SessionID: sessionID, Route: "/v1/sessions/{id}/visibility"}) {
		return "sessions.visibility"
	}
	var body struct {
		Visibility gag.SessionVisibility `json:"visibility"`
	}
	if err := decodeJSON(r, &body, false); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return "sessions.visibility"
	}
	if !body.Visibility.Valid() {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_visibility"})
		return "sessions.visibility"
	}
	sess, err := s.rt.OpenSession(r.Context(), sessionID)
	if err != nil {
		writeMappedServerError(w, err)
		return "sessions.visibility"
	}
	updated, err := sess.PatchMeta(r.Context(), gag.MetaPatch{Visibility: &body.Visibility})
	if err != nil {
		writeMappedServerError(w, err)
		return "sessions.visibility"
	}
	s.recordSessionMeta(updated)
	writeJSON(w, http.StatusOK, updated)
	return "sessions.visibility"
}

func (s *Server) handleSessionsOrder(w http.ResponseWriter, r *http.Request, p spi.Principal) string {
	if !s.authorize(w, r, p, httpapi.PermSessionWrite, httpapi.AuthzResource{Route: "/v1/sessions/order"}) {
		return "sessions.order"
	}
	var body struct {
		SessionIDs []string `json:"session_ids,omitempty"`
		Items      []struct {
			SessionID string `json:"session_id"`
			SortOrder int64  `json:"sort_order"`
		} `json:"items,omitempty"`
	}
	if err := decodeJSON(r, &body, false); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return "sessions.order"
	}

	type orderPair struct {
		id    string
		order int64
	}
	var pairs []orderPair
	if len(body.Items) > 0 {
		for _, it := range body.Items {
			pairs = append(pairs, orderPair{id: it.SessionID, order: it.SortOrder})
		}
	} else {
		for i, id := range body.SessionIDs {
			pairs = append(pairs, orderPair{id: id, order: int64(i + 1)})
		}
	}
	if len(pairs) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "empty_order_list"})
		return "sessions.order"
	}
	if len(pairs) > MaxOrderBatchSize {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "order_limit_exceeded"})
		return "sessions.order"
	}

	updated := make([]string, 0, len(pairs))
	for _, pair := range pairs {
		sess, err := s.rt.OpenSession(r.Context(), pair.id)
		if err != nil {
			continue
		}
		ord := pair.order
		meta, err := sess.PatchMeta(r.Context(), gag.MetaPatch{SortOrder: &ord})
		if err == nil {
			s.recordSessionMeta(meta)
			updated = append(updated, pair.id)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"updated": updated, "count": len(updated)})
	return "sessions.order"
}

func (s *Server) handleSessionsArchive(w http.ResponseWriter, r *http.Request, p spi.Principal) string {
	if !s.authorize(w, r, p, httpapi.PermSessionWrite, httpapi.AuthzResource{Route: "/v1/sessions/archive"}) {
		return "sessions.archive"
	}
	var body struct {
		SessionIDs []string `json:"session_ids"`
		Archived   *bool    `json:"archived,omitempty"`
	}
	if err := decodeJSON(r, &body, false); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return "sessions.archive"
	}
	archived := true
	if body.Archived != nil {
		archived = *body.Archived
	}
	updated := make([]string, 0, len(body.SessionIDs))
	for _, sid := range body.SessionIDs {
		sess, err := s.rt.OpenSession(r.Context(), sid)
		if err != nil {
			continue
		}
		meta, err := sess.PatchMeta(r.Context(), gag.MetaPatch{Archived: &archived})
		if err == nil {
			s.recordSessionMeta(meta)
			updated = append(updated, sid)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"archived":    archived,
		"session_ids": updated,
		"count":       len(updated),
	})
	return "sessions.archive"
}

func (s *Server) handleArchivePolicy(w http.ResponseWriter, r *http.Request, p spi.Principal) string {
	switch r.Method {
	case http.MethodGet:
		if !s.authorize(w, r, p, httpapi.PermSessionRead, httpapi.AuthzResource{Route: "/v1/archive-policy"}) {
			return "archive_policy.get"
		}
		s.stateMu.RLock()
		pol := s.archivePolicy[p.OwnerID()]
		s.stateMu.RUnlock()
		writeJSON(w, http.StatusOK, pol)
		return "archive_policy.get"

	case http.MethodPut:
		if !s.authorize(w, r, p, httpapi.PermSessionWrite, httpapi.AuthzResource{Route: "/v1/archive-policy"}) {
			return "archive_policy.put"
		}
		var pol ArchivePolicy
		if err := decodeJSON(r, &pol, false); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return "archive_policy.put"
		}
		if pol.MaxActiveCount < 0 || pol.InactiveDays < 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_archive_policy"})
			return "archive_policy.put"
		}
		s.stateMu.Lock()
		s.archivePolicy[p.OwnerID()] = pol
		s.stateMu.Unlock()
		writeJSON(w, http.StatusOK, pol)
		return "archive_policy.put"

	default:
		w.Header().Set("Allow", "GET, PUT")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return "archive_policy"
	}
}

func (s *Server) handleSessionsAutoArchive(w http.ResponseWriter, r *http.Request, p spi.Principal) string {
	if !s.authorize(w, r, p, httpapi.PermSessionWrite, httpapi.AuthzResource{Route: "/v1/sessions/auto-archive"}) {
		return "sessions.auto_archive"
	}
	var body struct {
		DryRun         bool `json:"dry_run"`
		MaxActiveCount *int `json:"max_active_count,omitempty"`
		InactiveDays   *int `json:"inactive_days,omitempty"`
	}
	if err := decodeJSON(r, &body, true); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return "sessions.auto_archive"
	}

	s.stateMu.RLock()
	pol := s.archivePolicy[p.OwnerID()]
	s.stateMu.RUnlock()
	if body.MaxActiveCount != nil {
		pol.MaxActiveCount = *body.MaxActiveCount
	}
	if body.InactiveDays != nil {
		pol.InactiveDays = *body.InactiveDays
	}

	if s.cfg.Store != nil {
		res, err := s.cfg.Store.RunAutoArchive(r.Context(), p.OwnerID(), spi.AutoArchiveOpts{
			MaxActiveCount: pol.MaxActiveCount,
			InactiveDays:   pol.InactiveDays,
			DryRun:         body.DryRun,
			Now:            s.cfg.Clock().UTC(),
		})
		if err != nil {
			writeMappedServerError(w, err)
			return "sessions.auto_archive"
		}
		writeJSON(w, http.StatusOK, res)
		return "sessions.auto_archive"
	}

	// Fallback execution against Runtime sessions (exempts pinned sessions!).
	all, err := s.rt.ListSessions(r.Context(), gag.SessionFilter{})
	if err != nil {
		writeMappedServerError(w, err)
		return "sessions.auto_archive"
	}
	now := s.cfg.Clock().UTC()
	var pinnedCount int
	var unpinned []gag.SessionMeta
	for _, m := range all {
		if m.Archived {
			continue
		}
		if m.Pinned {
			pinnedCount++
			continue
		}
		unpinned = append(unpinned, m)
	}
	slices.SortFunc(unpinned, func(a, b gag.SessionMeta) int {
		if a.LastActiveAt.Before(b.LastActiveAt) {
			return -1
		}
		if a.LastActiveAt.After(b.LastActiveAt) {
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})

	selected := make(map[string]struct{})
	var ids []string
	if pol.InactiveDays > 0 {
		cutoff := now.Add(-time.Duration(pol.InactiveDays) * 24 * time.Hour)
		for _, m := range unpinned {
			if !m.LastActiveAt.After(cutoff) {
				selected[m.ID] = struct{}{}
				ids = append(ids, m.ID)
			}
		}
	}
	if pol.MaxActiveCount > 0 {
		remaining := pinnedCount + (len(unpinned) - len(selected))
		if remaining > pol.MaxActiveCount {
			need := remaining - pol.MaxActiveCount
			for _, m := range unpinned {
				if need <= 0 {
					break
				}
				if _, ok := selected[m.ID]; ok {
					continue
				}
				selected[m.ID] = struct{}{}
				ids = append(ids, m.ID)
				need--
			}
		}
	}

	if !body.DryRun {
		tr := true
		for _, id := range ids {
			if sess, oErr := s.rt.OpenSession(r.Context(), id); oErr == nil {
				if updated, pErr := sess.PatchMeta(r.Context(), gag.MetaPatch{Archived: &tr}); pErr == nil {
					s.recordSessionMeta(updated)
				}
			}
		}
	}
	if ids == nil {
		ids = make([]string, 0)
	}
	writeJSON(w, http.StatusOK, spi.AutoArchiveResult{
		ArchivedIDs: ids,
		Count:       len(ids),
		DryRun:      body.DryRun,
	})
	return "sessions.auto_archive"
}

// --- DAG Fork, Head Switch & Feedback ---

func (s *Server) handleForkSession(w http.ResponseWriter, r *http.Request, p spi.Principal, sessionID string) string {
	if !s.checkForeignPublicWrite(w, p, sessionID) {
		return "sessions.fork"
	}
	if !s.authorize(w, r, p, httpapi.PermSessionWrite, httpapi.AuthzResource{SessionID: sessionID, Route: "/v1/sessions/{id}/fork"}) {
		return "sessions.fork"
	}
	var body struct {
		EntryID       string `json:"entry_id"`
		BranchLabel   string `json:"branch_label,omitempty"`
		CreateSession bool   `json:"create_session,omitempty"`
		NewSessionID  string `json:"new_session_id,omitempty"`
		NewTitle      string `json:"new_title,omitempty"`
	}
	if err := decodeJSON(r, &body, false); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return "sessions.fork"
	}
	sess, err := s.rt.OpenSession(r.Context(), sessionID)
	if err != nil {
		writeMappedServerError(w, err)
		return "sessions.fork"
	}
	var opts []gag.ForkOption
	if body.BranchLabel != "" {
		opts = append(opts, gag.WithForkBranchLabel(body.BranchLabel))
	}
	if body.CreateSession {
		opts = append(opts, gag.WithForkNewSession(body.NewSessionID, body.NewTitle))
	}
	res, err := sess.Fork(r.Context(), body.EntryID, opts...)
	if err != nil {
		writeMappedServerError(w, err)
		return "sessions.fork"
	}
	if res.DerivedSession != nil {
		s.recordSessionMeta(res.DerivedSession.Meta())
	}
	writeJSON(w, http.StatusOK, res)
	return "sessions.fork"
}

func (s *Server) handlePutSessionHead(w http.ResponseWriter, r *http.Request, p spi.Principal, sessionID string) string {
	if !s.checkForeignPublicWrite(w, p, sessionID) {
		return "sessions.head"
	}
	if !s.authorize(w, r, p, httpapi.PermSessionWrite, httpapi.AuthzResource{SessionID: sessionID, Route: "/v1/sessions/{id}/head"}) {
		return "sessions.head"
	}
	var body struct {
		LeafID      string `json:"leaf_id,omitempty"`
		HeadEntryID string `json:"head_entry_id,omitempty"`
		EntryID     string `json:"entry_id,omitempty"`
		Summary     string `json:"summary,omitempty"`
	}
	if err := decodeJSON(r, &body, false); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return "sessions.head"
	}
	target := body.LeafID
	if target == "" {
		target = body.HeadEntryID
	}
	if target == "" {
		target = body.EntryID
	}
	sess, err := s.rt.OpenSession(r.Context(), sessionID)
	if err != nil {
		writeMappedServerError(w, err)
		return "sessions.head"
	}
	if err := sess.SwitchBranch(r.Context(), target, body.Summary); err != nil {
		writeMappedServerError(w, err)
		return "sessions.head"
	}
	writeJSON(w, http.StatusOK, sess.DAGTree())
	return "sessions.head"
}

func (s *Server) handleMessageFeedback(w http.ResponseWriter, r *http.Request, p spi.Principal, sessionID, entryID string) string {
	if !s.checkForeignPublicWrite(w, p, sessionID) {
		return "sessions.feedback"
	}
	if !s.authorize(w, r, p, httpapi.PermSessionWrite, httpapi.AuthzResource{SessionID: sessionID, Route: "/v1/sessions/{id}/messages/{eid}/feedback"}) {
		return "sessions.feedback"
	}
	var body struct {
		Rating  string   `json:"rating"`
		Comment string   `json:"comment,omitempty"`
		Tags    []string `json:"tags,omitempty"`
	}
	if err := decodeJSON(r, &body, false); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return "sessions.feedback"
	}
	rating := strings.ToLower(strings.TrimSpace(body.Rating))
	if rating != "up" && rating != "down" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_rating"})
		return "sessions.feedback"
	}
	if len(body.Comment) > MaxFeedbackCommentBytes {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "comment_too_large"})
		return "sessions.feedback"
	}

	sess, err := s.rt.OpenSession(r.Context(), sessionID)
	if err != nil {
		writeMappedServerError(w, err)
		return "sessions.feedback"
	}
	dag := sess.DAGTree()
	nodeFound := false
	for _, n := range dag.Nodes {
		if n.ID == entryID {
			nodeFound = true
			break
		}
	}
	if !nodeFound {
		writeNotFound(w)
		return "sessions.feedback"
	}

	rec := feedbackRecord{
		SessionID: sessionID,
		EntryID:   entryID,
		OwnerID:   p.OwnerID(),
		Rating:    rating,
		Comment:   body.Comment,
		Tags:      slices.Clone(body.Tags),
		UpdatedAt: s.cfg.Clock().UTC(),
	}
	key := p.OwnerID() + "\x00" + sessionID + "\x00" + entryID
	s.stateMu.Lock()
	s.feedback[key] = rec
	s.stateMu.Unlock()

	writeJSON(w, http.StatusOK, rec)
	return "sessions.feedback"
}

// --- Read-Only Share Snapshots (Stripping owner_subject / owner_id / tenant_id) ---

func (s *Server) handleSessionShare(w http.ResponseWriter, r *http.Request, p spi.Principal, sessionID string, tail []string) string {
	// POST /v1/sessions/{id}/share  OR  POST /v1/sessions/{id}/share/{sid}
	if r.Method == http.MethodPost && len(tail) <= 1 {
		if !s.checkForeignPublicWrite(w, p, sessionID) {
			return "sessions.share.create"
		}
		if !s.authorize(w, r, p, httpapi.PermShareManage, httpapi.AuthzResource{SessionID: sessionID, Route: "/v1/sessions/{id}/share"}) {
			return "sessions.share.create"
		}
		sess, err := s.rt.OpenSession(r.Context(), sessionID)
		if err != nil {
			writeMappedServerError(w, err)
			return "sessions.share.create"
		}
		shareID := ""
		if len(tail) == 1 && strings.TrimSpace(tail[0]) != "" {
			shareID = strings.TrimSpace(tail[0])
		} else {
			shareID = "shr_" + randomSecureHex(8)
		}

		rawSnapshot := map[string]any{
			"session_id":    sessionID,
			"owner_subject": p.Subject,
			"owner_id":      p.OwnerID(),
			"tenant_id":     p.TenantID,
			"meta":          structToMap(sess.Meta()),
			"dag":           structToMap(sess.DAGTree()),
		}
		sanitized := tenant.SanitizeShareSnapshot(rawSnapshot)
		shareTok := "gsh_" + randomSecureHex(20)

		rec := &shareRecord{
			ShareID:    shareID,
			SessionID:  sessionID,
			OwnerID:    p.OwnerID(),
			ShareToken: shareTok,
			Snapshot:   sanitized,
			CreatedAt:  s.cfg.Clock().UTC(),
		}
		s.stateMu.Lock()
		s.shares[sessionID+"\x00"+shareID] = rec
		s.stateMu.Unlock()
		s.auth.RegisterShareToken(shareTok, p.TenantID, shareID, sessionID)

		writeJSON(w, http.StatusCreated, map[string]any{
			"share_id":    shareID,
			"session_id":  sessionID,
			"share_token": shareTok,
			"read_only":   true,
			"created_at":  rec.CreatedAt,
			"snapshot":    sanitized,
		})
		return "sessions.share.create"
	}

	if len(tail) != 1 {
		writeNotFound(w)
		return "unmatched"
	}
	shareID := tail[0]
	key := sessionID + "\x00" + shareID

	switch r.Method {
	case http.MethodGet:
		if !s.authorize(w, r, p, httpapi.PermSessionRead, httpapi.AuthzResource{SessionID: sessionID, Route: "/v1/sessions/{id}/share/{sid}"}) {
			return "sessions.share.get"
		}
		s.stateMu.RLock()
		rec, ok := s.shares[key]
		s.stateMu.RUnlock()
		if !ok || !canReadShare(p, rec, sessionID) {
			writeNotFound(w)
			return "sessions.share.get"
		}
		writeJSON(w, http.StatusOK, buildShareResponse(rec))
		return "sessions.share.get"

	case http.MethodDelete:
		if !s.checkForeignPublicWrite(w, p, sessionID) {
			return "sessions.share.delete"
		}
		if !s.authorize(w, r, p, httpapi.PermShareManage, httpapi.AuthzResource{SessionID: sessionID, Route: "/v1/sessions/{id}/share/{sid}"}) {
			return "sessions.share.delete"
		}
		s.stateMu.Lock()
		rec, ok := s.shares[key]
		if !ok || (rec.OwnerID != p.OwnerID() && !p.HasRole(spi.RoleGlobalAdmin)) {
			s.stateMu.Unlock()
			writeNotFound(w)
			return "sessions.share.delete"
		}
		delete(s.shares, key)
		s.stateMu.Unlock()
		s.auth.RevokeShareToken(rec.ShareToken)
		writeJSON(w, http.StatusOK, map[string]any{"revoked": true, "share_id": shareID})
		return "sessions.share.delete"

	default:
		w.Header().Set("Allow", "GET, POST, DELETE")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return "sessions.share"
	}
}

func canReadShare(p spi.Principal, rec *shareRecord, routeSessionID string) bool {
	if rec == nil {
		return false
	}
	if routeSessionID != "" && rec.SessionID != routeSessionID {
		return false
	}
	if p.AuthType == spi.AuthTypeSharedToken {
		if !p.HasScope("share:" + rec.ShareID) {
			return false
		}
		if !p.HasScope("session:" + rec.SessionID) {
			return false
		}
		if routeSessionID != "" && !p.HasScope("session:"+routeSessionID) {
			return false
		}
		return true
	}
	return rec.OwnerID == p.OwnerID() || p.HasRole(spi.RoleGlobalAdmin)
}

func buildShareResponse(rec *shareRecord) map[string]any {
	cleanSnap := tenant.SanitizeShareSnapshot(rec.Snapshot)
	resp := map[string]any{
		"share_id":   rec.ShareID,
		"session_id": rec.SessionID,
		"read_only":  true,
		"created_at": rec.CreatedAt,
		"snapshot":   cleanSnap,
	}
	if metaMap, ok := cleanSnap["meta"].(map[string]any); ok {
		if title, ok := metaMap["title"].(string); ok && title != "" {
			resp["title"] = title
		}
	}
	if dagMap, ok := cleanSnap["dag"].(map[string]any); ok {
		if headID, ok := dagMap["head_id"].(string); ok && headID != "" {
			resp["head_entry_id"] = headID
		}
		if nodes, ok := dagMap["nodes"]; ok {
			resp["nodes"] = nodes
		}
	}
	return resp
}

func (s *Server) handleGetShareByID(w http.ResponseWriter, r *http.Request, p spi.Principal, rest []string) string {
	if len(rest) != 1 || !isSafeSinglePathSegment(rest[0]) {
		writeNotFound(w)
		return "unmatched"
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return "shares.get"
	}
	shareID := rest[0]
	if !s.authorize(w, r, p, httpapi.PermSessionRead, httpapi.AuthzResource{Route: "/v1/shares/{shareId}"}) {
		return "shares.get"
	}

	s.stateMu.RLock()
	var matched *shareRecord
	for _, rec := range s.shares {
		if rec.ShareID == shareID && canReadShare(p, rec, "") {
			matched = rec
			break
		}
	}
	s.stateMu.RUnlock()
	if matched == nil {
		writeNotFound(w)
		return "shares.get"
	}
	writeJSON(w, http.StatusOK, buildShareResponse(matched))
	return "shares.get"
}

// --- Attachments & Artifacts with Path-Traversal Guard and CSP: sandbox ---

func (s *Server) handleSessionAttachments(w http.ResponseWriter, r *http.Request, p spi.Principal, sessionID string, tail []string) string {
	// POST /v1/sessions/{id}/attachments
	if len(tail) == 0 && r.Method == http.MethodPost {
		if !s.checkForeignPublicWrite(w, p, sessionID) {
			return "sessions.attachments.upload"
		}
		if !s.authorize(w, r, p, httpapi.PermSessionWrite, httpapi.AuthzResource{SessionID: sessionID, Route: "/v1/sessions/{id}/attachments"}) {
			return "sessions.attachments.upload"
		}
		sess, err := s.rt.OpenSession(r.Context(), sessionID)
		if err != nil {
			writeMappedServerError(w, err)
			return "sessions.attachments.upload"
		}
		data, err := io.ReadAll(r.Body)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "read_failed"})
			return "sessions.attachments.upload"
		}
		filename := strings.TrimSpace(r.URL.Query().Get("filename"))
		if filename == "" {
			filename = "attachment.bin"
		}
		if !isSafeSinglePathSegment(filename) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_filename"})
			return "sessions.attachments.upload"
		}
		ct := strings.TrimSpace(r.Header.Get("Content-Type"))
		if ct == "" {
			ct = "application/octet-stream"
		}

		if bs := s.rt.BlobStore(); bs != nil {
			meta, putErr := bs.Put(r.Context(), blob.PutRequest{
				OwnerID:     p.OwnerID(),
				SessionID:   sessionID,
				Filename:    filename,
				ContentType: ct,
				Data:        data,
			})
			if putErr != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": putErr.Error()})
				return "sessions.attachments.upload"
			}
			sess.RegisterAttachment(gag.AttachmentRef{
				BlobID:      meta.ID,
				Filename:    meta.Filename,
				ContentType: meta.ContentType,
				SizeBytes:   meta.SizeBytes,
				SHA256:      meta.SHA256,
				CreatedAt:   meta.CreatedAt,
			})
			writeJSON(w, http.StatusCreated, map[string]any{
				"attachment_id": meta.ID,
				"filename":      meta.Filename,
				"content_type":  meta.ContentType,
				"size_bytes":    meta.SizeBytes,
			})
			return "sessions.attachments.upload"
		}

		sum := sha256.Sum256(data)
		digest := hex.EncodeToString(sum[:])
		aid := "att_" + randomSecureHex(8)
		now := s.cfg.Clock().UTC()
		rec := attachmentRecord{
			ID:          aid,
			SessionID:   sessionID,
			OwnerID:     p.OwnerID(),
			Filename:    filename,
			ContentType: ct,
			SizeBytes:   int64(len(data)),
			Data:        data,
			CreatedAt:   now,
		}
		s.stateMu.Lock()
		s.attachments[aid] = rec
		s.stateMu.Unlock()

		sess.RegisterAttachment(gag.AttachmentRef{
			BlobID:      aid,
			Filename:    filename,
			ContentType: ct,
			SizeBytes:   int64(len(data)),
			SHA256:      digest,
			CreatedAt:   now,
		})
		writeJSON(w, http.StatusCreated, rec)
		return "sessions.attachments.upload"
	}

	// GET /v1/sessions/{id}/attachments/{aid}
	if len(tail) == 1 && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		if !s.authorize(w, r, p, httpapi.PermSessionRead, httpapi.AuthzResource{SessionID: sessionID, Route: "/v1/sessions/{id}/attachments/{aid}"}) {
			return "sessions.attachments.get"
		}
		aid := tail[0]
		if !isSafeSinglePathSegment(aid) || hasRawPathTraversal(r) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_path"})
			return "sessions.attachments.get"
		}

		// Mandatory browser sandbox isolation header on attachment downloads.
		w.Header().Set("Content-Security-Policy", "sandbox")

		if bs := s.rt.BlobStore(); bs != nil {
			meta, data, err := bs.Get(r.Context(), p.OwnerID(), aid)
			if err != nil {
				writeNotFound(w)
				return "sessions.attachments.get"
			}
			w.Header().Set("Content-Type", meta.ContentType)
			w.Header().Set("Content-Length", strconv.Itoa(len(data)))
			w.WriteHeader(http.StatusOK)
			if r.Method == http.MethodGet {
				_, _ = w.Write(data)
			}
			return "sessions.attachments.get"
		}

		s.stateMu.RLock()
		rec, ok := s.attachments[aid]
		s.stateMu.RUnlock()
		if !ok || rec.OwnerID != p.OwnerID() || rec.SessionID != sessionID {
			writeNotFound(w)
			return "sessions.attachments.get"
		}
		w.Header().Set("Content-Type", rec.ContentType)
		w.Header().Set("Content-Length", strconv.Itoa(len(rec.Data)))
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(rec.Data)
		}
		return "sessions.attachments.get"
	}

	writeNotFound(w)
	return "unmatched"
}

func (s *Server) handleSessionArtifacts(w http.ResponseWriter, r *http.Request, p spi.Principal, sessionID string, tail []string) string {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return "sessions.artifacts"
	}
	if !s.authorize(w, r, p, httpapi.PermSessionRead, httpapi.AuthzResource{SessionID: sessionID, Route: "/v1/sessions/{id}/artifacts"}) {
		return "sessions.artifacts"
	}
	if hasRawPathTraversal(r) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_path"})
		return "sessions.artifacts.traversal"
	}

	sess, err := s.rt.OpenSession(r.Context(), sessionID)
	if err != nil {
		writeMappedServerError(w, err)
		return "sessions.artifacts"
	}
	res := sess.Resources()

	// GET /v1/sessions/{id}/artifacts
	if len(tail) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{
			"session_id": sessionID,
			"artifacts":  res.Artifacts,
		})
		return "sessions.artifacts.list"
	}

	// Reject nested paths or traversal segments strictly!
	if len(tail) != 1 || !isSafeSinglePathSegment(tail[0]) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_path"})
		return "sessions.artifacts.traversal"
	}
	name := tail[0]

	w.Header().Set("Content-Security-Policy", "sandbox")

	// 1. Check direct registered artifact blob content first.
	blobKey := p.OwnerID() + "\x00" + sessionID + "\x00" + name
	s.stateMu.RLock()
	ab, hasBlob := s.artifactBlobs[blobKey]
	s.stateMu.RUnlock()
	if hasBlob {
		w.Header().Set("Content-Type", ab.ContentType)
		w.Header().Set("Content-Length", strconv.Itoa(len(ab.Data)))
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(ab.Data)
		}
		return "sessions.artifacts.get"
	}

	// 2. Match artifact metadata from SessionResources.
	for _, art := range res.Artifacts {
		if art.ID == name || art.Title == name {
			if art.Metadata != nil {
				if rawContent, ok := art.Metadata["content"].(string); ok {
					ct := art.MimeType
					if ct == "" {
						ct = "text/plain; charset=utf-8"
					}
					w.Header().Set("Content-Type", ct)
					w.Header().Set("Content-Length", strconv.Itoa(len(rawContent)))
					w.WriteHeader(http.StatusOK)
					if r.Method == http.MethodGet {
						_, _ = io.WriteString(w, rawContent)
					}
					return "sessions.artifacts.get"
				}
			}
			writeJSON(w, http.StatusOK, art)
			return "sessions.artifacts.get"
		}
	}

	writeNotFound(w)
	return "sessions.artifacts.get"
}

// --- Sandboxes (Mounted from pkg/sandbox.Manager) ---

func (s *Server) handleSessionSandboxes(w http.ResponseWriter, r *http.Request, p spi.Principal, sessionID string, tail []string) string {
	// Expected tail: [{lid}, "diff"|"apply"|"discard"]
	if len(tail) != 2 {
		writeNotFound(w)
		return "unmatched"
	}
	action := tail[1]
	if action == "diff" {
		if !s.authorize(w, r, p, httpapi.PermSessionRead, httpapi.AuthzResource{SessionID: sessionID, Route: "/v1/sessions/{id}/sandboxes/{lid}/diff"}) {
			return "sessions.sandboxes.diff"
		}
	} else if action == "apply" || action == "discard" {
		if !s.checkForeignPublicWrite(w, p, sessionID) {
			return "sessions.sandboxes." + action
		}
		if !s.authorize(w, r, p, httpapi.PermSessionWrite, httpapi.AuthzResource{SessionID: sessionID, Route: "/v1/sessions/{id}/sandboxes/{lid}/" + action}) {
			return "sessions.sandboxes." + action
		}
	} else {
		writeNotFound(w)
		return "unmatched"
	}

	if s.sandboxHandler == nil {
		writeNotFound(w)
		return "sessions.sandboxes.disabled"
	}
	s.sandboxHandler.ServeHTTP(w, r)
	return "sessions.sandboxes." + action
}

// --- Global Stop, Runs Inspection, Warmup, Assist, MCP Config ---

func (s *Server) handleGlobalStop(w http.ResponseWriter, r *http.Request, p spi.Principal) string {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return "stop"
	}
	if !s.authorize(w, r, p, httpapi.PermSessionWrite, httpapi.AuthzResource{Route: "/v1/stop"}) {
		return "stop"
	}

	// Strictly isolate emergency stop to caller's OwnerID!
	s.stateMu.RLock()
	var targets []*gag.RunHandle
	for _, rh := range s.activeUserRuns[p.OwnerID()] {
		targets = append(targets, rh)
	}
	s.stateMu.RUnlock()

	stoppedRunIDs := make([]string, 0, len(targets))
	for _, rh := range targets {
		rh.Cancel()
		stoppedRunIDs = append(stoppedRunIDs, rh.ID())
	}

	// Cancel any active subagents on caller's sessions as well.
	if sessions, err := s.rt.ListSessions(r.Context(), gag.SessionFilter{}); err == nil {
		for _, meta := range sessions {
			if sess, oErr := s.rt.OpenSession(r.Context(), meta.ID); oErr == nil {
				for _, sv := range sess.Subagents() {
					if sv.Status == spi.SubagentStatusRunning {
						_ = sess.CancelSubagent(r.Context(), sv.ID)
					}
				}
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"stopped":        true,
		"owner_id":       p.OwnerID(),
		"stopped_runs":   stoppedRunIDs,
		"stopped_count":  len(stoppedRunIDs),
	})
	return "stop"
}

func (s *Server) dispatchRuns(w http.ResponseWriter, r *http.Request, p spi.Principal, rest []string) string {
	if len(rest) == 0 || r.Method != http.MethodGet {
		writeNotFound(w)
		return "unmatched"
	}
	runID := rest[0]
	if !s.authorize(w, r, p, httpapi.PermSessionRead, httpapi.AuthzResource{RunID: runID, Route: "/v1/runs/{rid}"}) {
		return "runs.get"
	}
	snap, err := s.rt.GetRunSnapshot(r.Context(), runID)
	if err != nil {
		writeMappedServerError(w, err)
		return "runs.get"
	}

	if len(rest) == 1 || (len(rest) == 2 && rest[1] == "runtime") {
		writeJSON(w, http.StatusOK, snap)
		return "runs.runtime"
	}
	if len(rest) == 2 && rest[1] == "subagents" {
		writeJSON(w, http.StatusOK, map[string]any{
			"run_id":    runID,
			"subagents": snap.SubagentTree,
		})
		return "runs.subagents"
	}

	writeNotFound(w)
	return "unmatched"
}

func (s *Server) handleWarmup(w http.ResponseWriter, r *http.Request, p spi.Principal) string {
	switch r.Method {
	case http.MethodGet:
		if !s.authorize(w, r, p, httpapi.PermSessionRead, httpapi.AuthzResource{Route: "/v1/warmup"}) {
			return "warmup.get"
		}
	case http.MethodPost:
		if !s.authorize(w, r, p, httpapi.PermSessionWrite, httpapi.AuthzResource{Route: "/v1/warmup"}) {
			return "warmup.post"
		}
	default:
		w.Header().Set("Allow", "GET, POST")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return "warmup"
	}
	s.warmupHandler.ServeHTTP(w, r)
	return "warmup"
}

func (s *Server) handleAssist(w http.ResponseWriter, r *http.Request, p spi.Principal, normPath string) string {
	switch normPath {
	case "/v1/assist/voice/status":
		if !s.authorize(w, r, p, httpapi.PermSessionRead, httpapi.AuthzResource{Route: normPath}) {
			return "assist.voice.status"
		}
		s.assistHandler.HandleVoiceStatus(w, r)
		return "assist.voice.status"
	case "/v1/assist/voice/transcribe":
		if !s.authorize(w, r, p, httpapi.PermSessionWrite, httpapi.AuthzResource{Route: normPath}) {
			return "assist.voice.transcribe"
		}
		s.assistHandler.HandleVoiceTranscribe(w, r)
		return "assist.voice.transcribe"
	case "/v1/assist/voice/correct":
		if !s.authorize(w, r, p, httpapi.PermSessionWrite, httpapi.AuthzResource{Route: normPath}) {
			return "assist.voice.correct"
		}
		s.assistHandler.HandleVoiceCorrect(w, r)
		return "assist.voice.correct"
	case "/v1/assist/suggest":
		if !s.authorize(w, r, p, httpapi.PermSessionWrite, httpapi.AuthzResource{Route: normPath}) {
			return "assist.suggest"
		}
		s.assistHandler.HandleSuggest(w, r)
		return "assist.suggest"
	default:
		writeNotFound(w)
		return "unmatched"
	}
}

func (s *Server) handleMCPConfig(w http.ResponseWriter, r *http.Request, p spi.Principal, rest []string) string {
	switch r.Method {
	case http.MethodGet:
		if !s.authorize(w, r, p, httpapi.PermSessionRead, httpapi.AuthzResource{Route: "/v1/mcp-config"}) {
			return "mcp_config.list"
		}
		s.stateMu.RLock()
		out := make([]map[string]any, 0, len(s.mcpConfigs))
		for _, entry := range s.mcpConfigs {
			if entry.OwnerID == p.OwnerID() || p.HasRole(spi.RoleGlobalAdmin) {
				out = append(out, redactMCPConfigEntry(entry))
			}
		}
		s.stateMu.RUnlock()
		writeJSON(w, http.StatusOK, map[string]any{"servers": out})
		return "mcp_config.list"

	case http.MethodPost:
		if !s.authorize(w, r, p, httpapi.PermToolMutate, httpapi.AuthzResource{Route: "/v1/mcp-config"}) {
			return "mcp_config.upsert"
		}
		var entry MCPServerEntry
		if err := decodeJSON(r, &entry, false); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return "mcp_config.upsert"
		}
		name := strings.TrimSpace(entry.Name)
		if name == "" || !isSafeSinglePathSegment(name) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_mcp_name"})
			return "mcp_config.upsert"
		}
		if entry.Transport == "" {
			if entry.URL != "" {
				entry.Transport = "streamable_http"
			} else {
				entry.Transport = "stdio"
			}
		}
		if entry.URL != "" {
			u, uErr := url.Parse(entry.URL)
			if uErr != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_mcp_url"})
				return "mcp_config.upsert"
			}
		}
		entry.Name = name
		entry.OwnerID = p.OwnerID()
		entry.Enabled = true
		entry.UpdatedAt = s.cfg.Clock().UTC()

		key := p.OwnerID() + "\x00" + name
		s.stateMu.Lock()
		s.mcpConfigs[key] = entry
		s.stateMu.Unlock()

		// NEVER echo credentials plaintext back to the caller!
		writeJSON(w, http.StatusCreated, redactMCPConfigEntry(entry))
		return "mcp_config.upsert"

	case http.MethodDelete:
		if !s.authorize(w, r, p, httpapi.PermToolMutate, httpapi.AuthzResource{Route: "/v1/mcp-config"}) {
			return "mcp_config.delete"
		}
		name := ""
		if len(rest) == 1 {
			name = strings.TrimSpace(rest[0])
		} else {
			name = strings.TrimSpace(r.URL.Query().Get("name"))
			if name == "" && r.Body != nil {
				var body struct {
					Name string `json:"name"`
				}
				if decodeJSON(r, &body, true) == nil {
					name = strings.TrimSpace(body.Name)
				}
			}
		}
		if name == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name_required"})
			return "mcp_config.delete"
		}
		key := p.OwnerID() + "\x00" + name
		s.stateMu.Lock()
		_, ok := s.mcpConfigs[key]
		otherOwnerUsesName := false
		if ok {
			delete(s.mcpConfigs, key)
			for _, entry := range s.mcpConfigs {
				if entry.Name == name && entry.OwnerID != p.OwnerID() {
					otherOwnerUsesName = true
					break
				}
			}
		}
		s.stateMu.Unlock()
		if !ok {
			writeNotFound(w)
			return "mcp_config.delete"
		}
		if s.cfg.MCPClientManager != nil {
			// Strictly scope MCP client disconnect by OwnerID so User A cannot disconnect User B's MCP client (M-12).
			_ = s.cfg.MCPClientManager.Disconnect(p.OwnerID() + "\x00" + name)
			if p.HasRole(spi.RoleGlobalAdmin) && !otherOwnerUsesName {
				_ = s.cfg.MCPClientManager.Disconnect(name)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "name": name})
		return "mcp_config.delete"

	default:
		w.Header().Set("Allow", "GET, POST, DELETE")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return "mcp_config"
	}
}

func redactMCPConfigEntry(e MCPServerEntry) map[string]any {
	redactedHeaders := make(map[string]string, len(e.Headers))
	for k := range e.Headers {
		redactedHeaders[k] = "[REDACTED]"
	}
	redactedEnv := make(map[string]string, len(e.Env))
	for k := range e.Env {
		redactedEnv[k] = "[REDACTED]"
	}
	view := map[string]any{
		"name":                 e.Name,
		"transport":            e.Transport,
		"url":                  e.URL,
		"command":              e.Command,
		"args":                 e.Args,
		"headers":              redactedHeaders,
		"env":                  redactedEnv,
		"has_bearer_token":     e.BearerToken != "",
		"has_client_secret":    e.ClientSecret != "",
		"enabled":              e.Enabled,
		"updated_at":           e.UpdatedAt,
	}
	return view
}

// --- Helper utilities ---

func splitSegments(p string) []string {
	trimmed := strings.Trim(strings.TrimSpace(p), "/")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "/")
}

func isSafeSinglePathSegment(seg string) bool {
	if seg == "" || seg == "." || seg == ".." {
		return false
	}
	if strings.Contains(seg, "..") || strings.ContainsAny(seg, `/\`) || strings.IndexByte(seg, 0) >= 0 {
		return false
	}
	return true
}

func hasRawPathTraversal(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return false
	}
	raw := strings.ToLower(r.URL.EscapedPath())
	return strings.Contains(raw, "..") || strings.Contains(raw, "%2e%2e") || strings.Contains(raw, "%2f") || strings.Contains(raw, "%5c")
}

func structToMap(v any) map[string]any {
	b, err := json.Marshal(v)
	if err != nil {
		return map[string]any{}
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		return map[string]any{}
	}
	return out
}

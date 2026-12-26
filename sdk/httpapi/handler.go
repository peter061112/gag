package httpapi

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peter061112/gag/pkg/auth/tenant"
	"github.com/peter061112/gag/pkg/blob"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/gag"
	"github.com/peter061112/gag/pkg/policy"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/tools"
	"github.com/peter061112/gag/sdk/streamhttp"
)

const (
	maxJSONBodyBytes = 4 * 1024 * 1024
	maxBlobUploadLen = 32 * 1024 * 1024
)

var (
	canonicalNotFoundBody     = []byte(`{"error":"not_found"}`)
	canonicalUnauthorizedBody = []byte(`{"error":"unauthorized"}`)
	canonicalForbiddenBody    = []byte(`{"error":"forbidden"}`)
	canonicalCSRFInvalidBody  = []byte(`{"error":"csrf_invalid"}`)
)

type memBlobEntry struct {
	id          string
	ownerID     string
	sessionID   string
	filename    string
	contentType string
	sha256      string
	data        []byte
	createdAt   time.Time
}

// Handler is the embeddable pure-stdlib net/http control-plane adapter exposing
// all session/run/DAG/resources/approval/ask_user/tools/export/blob/SSE/WS endpoints
// in <= 10 lines of Go host code (FUN-141 §2.1).
type Handler struct {
	rt      *gag.Runtime
	opts    handlerOptions
	metrics *Metrics
	prefix  string

	blobMu  sync.RWMutex
	blobs   map[string]memBlobEntry
	blobSeq atomic.Uint64
}

// NewHandler constructs an embeddable HTTP control-plane Handler backed by rt.
func NewHandler(rt *gag.Runtime, opts ...Option) *Handler {
	var o handlerOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	if o.authorizer == nil {
		o.authorizer = DefaultRBACAuthorizer()
	}

	reg := o.metricsRegistry
	if reg == nil && rt != nil {
		reg = rt.MetricsRegistry()
	}
	var m *Metrics
	if reg != nil {
		if registered, err := RegisterMetrics(reg); err == nil {
			m = registered
		}
	}

	return &Handler{
		rt:      rt,
		opts:    o,
		metrics: m,
		prefix:  normalizeMountPrefix(o.mountPrefix),
		blobs:   make(map[string]memBlobEntry),
	}
}

// Mount attaches h onto mux at prefix (normalized with or without trailing slash),
// ensuring ALL paths under prefix (including unmatched subpaths) return structured
// JSON responses and NEVER fall through to a host SPA "/" fallback handler (FUN-141 §2.1).
func (h *Handler) Mount(mux *http.ServeMux, prefix string) {
	if mux == nil {
		return
	}
	norm := normalizeMountPrefix(prefix)
	if norm == "" {
		mux.Handle("/", h)
		return
	}
	stripped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clone := r.Clone(r.Context())
		trimmed := strings.TrimPrefix(r.URL.Path, norm)
		if trimmed == "" {
			trimmed = "/"
		} else if !strings.HasPrefix(trimmed, "/") {
			trimmed = "/" + trimmed
		}
		clone.URL.Path = trimmed
		h.serveNormalized(w, clone)
	})
	mux.Handle(norm, stripped)
	mux.Handle(norm+"/", stripped)
}

// ServeHTTP handles incoming HTTP requests, stripping any configured WithMountPrefix.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.prefix != "" && strings.HasPrefix(r.URL.Path, h.prefix) {
		rest := strings.TrimPrefix(r.URL.Path, h.prefix)
		if rest == "" || strings.HasPrefix(rest, "/") {
			clone := r.Clone(r.Context())
			if rest == "" {
				rest = "/"
			}
			clone.URL.Path = rest
			h.serveNormalized(w, clone)
			return
		}
	}
	h.serveNormalized(w, r)
}

// EmitCustomEvent validates eventType against ^custom\.[a-z][a-z0-9_-]{0,31}\.[a-z][a-z0-9_.-]{0,63}$
// and emits it onto runHandle's zero-copy event stream (prompt & FUN-141 contract).
func EmitCustomEvent(ctx context.Context, runHandle *gag.RunHandle, eventType events.EventType, payload any) error {
	if runHandle == nil {
		return fmt.Errorf("%w: run handle is nil", gag.ErrInvalidArgument)
	}
	if !events.IsCustom(eventType) {
		return fmt.Errorf("%w: %q must match custom.<ns>.<name>", gag.ErrInvalidCustomEvent, string(eventType))
	}
	return runHandle.EmitCustomEvent(ctx, eventType, payload)
}

// EmitCustomEvent validates eventType (plus any WithCustomEventValidator hook) and pushes
// the custom event zero-copy into the session's active run and session stream broker (FUN-141 §2.1.2).
func (h *Handler) EmitCustomEvent(ctx context.Context, sessionID string, eventType events.EventType, payload any) error {
	if !events.IsCustom(eventType) {
		return fmt.Errorf("%w: %q must match custom.<ns>.<name>", gag.ErrInvalidCustomEvent, string(eventType))
	}
	if h.opts.customEventValidator != nil {
		if err := h.opts.customEventValidator(eventType, payload); err != nil {
			return err
		}
	}
	if h.rt == nil {
		return fmt.Errorf("%w: runtime is nil", gag.ErrInvalidArgument)
	}
	sess, err := h.rt.OpenSession(ctx, sessionID)
	if err != nil {
		return err
	}
	if active := sess.ActiveRun(); active != nil {
		return active.EmitCustomEvent(ctx, eventType, payload)
	}
	_, err = sess.Broker().Publish(ctx, eventType, payload)
	return err
}

// secHeaderWriter guarantees mandatory security/cache headers on EVERY response
// (including errors, 404s, SSE, and WebSocket handshakes) while preserving Flusher/Hijacker/Unwrap.
type secHeaderWriter struct {
	http.ResponseWriter
	statusCode  int
	wroteHeader bool
}

func newSecHeaderWriter(w http.ResponseWriter) *secHeaderWriter {
	sw := &secHeaderWriter{ResponseWriter: w, statusCode: http.StatusOK}
	applySecurityHeaders(sw.Header())
	return sw
}

func applySecurityHeaders(h http.Header) {
	h.Set("Cache-Control", "private, no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
}

func (w *secHeaderWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.wroteHeader = true
		w.statusCode = code
		applySecurityHeaders(w.Header())
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *secHeaderWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

func (w *secHeaderWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *secHeaderWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *secHeaderWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.ErrUnsupported
	}
	return hj.Hijack()
}

func (h *Handler) serveNormalized(rawW http.ResponseWriter, r *http.Request) {
	w := newSecHeaderWriter(rawW)
	routeLabel := "unmatched"
	defer func() {
		if h.metrics != nil && h.metrics.RequestsTotal != nil {
			h.metrics.RequestsTotal.Inc(routeLabel, strconv.Itoa(w.statusCode))
		}
	}()

	if h.rt == nil {
		writeJSONStatus(w, http.StatusServiceUnavailable, map[string]string{"error": "runtime_unavailable"})
		return
	}

	// 1. Authentication (fail-closed -> 401 JSON).
	principal, authErr := h.authenticate(r)
	if authErr != nil {
		writeRawJSON(w, http.StatusUnauthorized, canonicalUnauthorizedBody)
		return
	}
	ctx := spi.ContextWithPrincipal(r.Context(), principal)
	r = r.WithContext(ctx)

	// 2. Cookie CSRF guard on non-safe methods (Bearer/PAT/JWT/mTLS/Service bypass automatically).
	if principal.AuthType == spi.AuthTypeCookie && !tenant.IsSafeHTTPMethod(r.Method) {
		if h.opts.csrfVerifier == nil {
			writeRawJSON(w, http.StatusForbidden, canonicalCSRFInvalidBody)
			return
		}
		if err := h.opts.csrfVerifier(r, principal); err != nil {
			writeRawJSON(w, http.StatusForbidden, canonicalCSRFInvalidBody)
			return
		}
	}

	// 3. Route dispatch.
	segs := splitPath(r.URL.Path)
	if len(segs) == 0 {
		writeAntiEnumNotFound(w)
		return
	}

	switch segs[0] {
	case "sessions":
		routeLabel = h.dispatchSessions(w, r, principal, segs[1:])
	case "runs":
		routeLabel = h.dispatchRuns(w, r, principal, segs[1:])
	case "blobs":
		routeLabel = h.dispatchBlobs(w, r, principal, segs[1:])
	default:
		// Unmatched subpath under mount prefix ALWAYS returns structured JSON 404 (never SPA HTML!).
		writeAntiEnumNotFound(w)
	}
}

func (h *Handler) authenticate(r *http.Request) (spi.Principal, error) {
	var (
		p   spi.Principal
		err error
	)
	if h.opts.authenticator != nil {
		p, err = h.opts.authenticator(r)
	} else {
		p, err = tenant.RequirePrincipal(r.Context())
	}
	if err != nil {
		return spi.Principal{}, err
	}
	p = tenant.NormalizePrincipal(p)
	if err := tenant.ValidatePrincipal(p); err != nil {
		return spi.Principal{}, err
	}
	return p, nil
}

func (h *Handler) authorize(w http.ResponseWriter, r *http.Request, p spi.Principal, perm Permission, res AuthzResource) bool {
	res.Method = r.Method
	if err := h.opts.authorizer(r.Context(), p, perm, res); err != nil {
		if h.metrics != nil && h.metrics.AuthzDeniedTotal != nil {
			h.metrics.AuthzDeniedTotal.Inc(string(perm))
		}
		if errors.Is(err, spi.ErrReadOnlyAccount) {
			writeJSONStatus(w, http.StatusForbidden, map[string]string{"error": "read_only_account"})
			return false
		}
		writeRawJSON(w, http.StatusForbidden, canonicalForbiddenBody)
		return false
	}
	return true
}

func (h *Handler) dispatchSessions(w http.ResponseWriter, r *http.Request, p spi.Principal, rest []string) string {
	// /sessions
	if len(rest) == 0 {
		switch r.Method {
		case http.MethodGet:
			if !h.authorize(w, r, p, PermSessionRead, AuthzResource{Route: "/sessions"}) {
				return "sessions.list"
			}
			h.handleListSessions(w, r)
			return "sessions.list"
		case http.MethodPost:
			if !h.authorize(w, r, p, PermSessionWrite, AuthzResource{Route: "/sessions"}) {
				return "sessions.create"
			}
			h.handleCreateSession(w, r)
			return "sessions.create"
		default:
			writeMethodNotAllowed(w, "GET, POST")
			return "sessions.method_not_allowed"
		}
	}

	sessionID := rest[0]
	sub := rest[1:]

	// /sessions/{id}
	if len(sub) == 0 {
		switch r.Method {
		case http.MethodGet:
			if !h.authorize(w, r, p, PermSessionRead, AuthzResource{SessionID: sessionID, Route: "/sessions/{id}"}) {
				return "sessions.get"
			}
			h.handleGetSession(w, r, sessionID)
			return "sessions.get"
		case http.MethodPatch:
			h.handlePatchSession(w, r, p, sessionID)
			return "sessions.patch"
		case http.MethodDelete:
			if !h.authorize(w, r, p, PermSessionWrite, AuthzResource{SessionID: sessionID, Route: "/sessions/{id}"}) {
				return "sessions.delete"
			}
			h.handleDeleteSession(w, r, sessionID)
			return "sessions.delete"
		default:
			writeMethodNotAllowed(w, "GET, PATCH, DELETE")
			return "sessions.item_method_not_allowed"
		}
	}

	switch sub[0] {
	case "title":
		if len(sub) != 1 {
			writeAntiEnumNotFound(w)
			return "unmatched"
		}
		if r.Method != http.MethodPut && r.Method != http.MethodPatch && r.Method != http.MethodPost {
			writeMethodNotAllowed(w, "PUT, PATCH, POST")
			return "sessions.title"
		}
		if !h.authorize(w, r, p, PermSessionWrite, AuthzResource{SessionID: sessionID, Route: "/sessions/{id}/title"}) {
			return "sessions.title"
		}
		h.handleSetTitle(w, r, sessionID)
		return "sessions.title"

	case "share":
		if len(sub) != 1 {
			writeAntiEnumNotFound(w)
			return "unmatched"
		}
		if r.Method != http.MethodPost && r.Method != http.MethodPut && r.Method != http.MethodPatch {
			writeMethodNotAllowed(w, "POST, PUT, PATCH")
			return "sessions.share"
		}
		if !h.authorize(w, r, p, PermShareManage, AuthzResource{SessionID: sessionID, Route: "/sessions/{id}/share"}) {
			return "sessions.share"
		}
		h.handleShareSession(w, r, sessionID)
		return "sessions.share"

	case "tree":
		if len(sub) != 1 {
			writeAntiEnumNotFound(w)
			return "unmatched"
		}
		if r.Method != http.MethodGet {
			writeMethodNotAllowed(w, "GET")
			return "sessions.tree"
		}
		if !h.authorize(w, r, p, PermSessionRead, AuthzResource{SessionID: sessionID, Route: "/sessions/{id}/tree"}) {
			return "sessions.tree"
		}
		h.handleGetTree(w, r, sessionID)
		return "sessions.tree"

	case "fork":
		if len(sub) != 1 {
			writeAntiEnumNotFound(w)
			return "unmatched"
		}
		if r.Method != http.MethodPost {
			writeMethodNotAllowed(w, "POST")
			return "sessions.fork"
		}
		if !h.authorize(w, r, p, PermSessionWrite, AuthzResource{SessionID: sessionID, Route: "/sessions/{id}/fork"}) {
			return "sessions.fork"
		}
		h.handleFork(w, r, sessionID)
		return "sessions.fork"

	case "switch":
		if len(sub) != 1 {
			writeAntiEnumNotFound(w)
			return "unmatched"
		}
		if r.Method != http.MethodPost {
			writeMethodNotAllowed(w, "POST")
			return "sessions.switch"
		}
		if !h.authorize(w, r, p, PermSessionWrite, AuthzResource{SessionID: sessionID, Route: "/sessions/{id}/switch"}) {
			return "sessions.switch"
		}
		h.handleSwitchBranch(w, r, sessionID)
		return "sessions.switch"

	case "edit":
		if len(sub) != 1 {
			writeAntiEnumNotFound(w)
			return "unmatched"
		}
		if r.Method != http.MethodPost {
			writeMethodNotAllowed(w, "POST")
			return "sessions.edit"
		}
		if !h.authorize(w, r, p, PermSessionWrite, AuthzResource{SessionID: sessionID, Route: "/sessions/{id}/edit"}) {
			return "sessions.edit"
		}
		h.handleEditAndRegenerate(w, r, sessionID)
		return "sessions.edit"

	case "resources":
		if len(sub) != 1 {
			writeAntiEnumNotFound(w)
			return "unmatched"
		}
		if r.Method != http.MethodGet {
			writeMethodNotAllowed(w, "GET")
			return "sessions.resources"
		}
		if !h.authorize(w, r, p, PermSessionRead, AuthzResource{SessionID: sessionID, Route: "/sessions/{id}/resources"}) {
			return "sessions.resources"
		}
		h.handleGetResources(w, r, sessionID)
		return "sessions.resources"

	case "subagents":
		if len(sub) == 1 && r.Method == http.MethodGet {
			if !h.authorize(w, r, p, PermSessionRead, AuthzResource{SessionID: sessionID, Route: "/sessions/{id}/subagents"}) {
				return "sessions.subagents"
			}
			h.handleListSubagents(w, r, sessionID)
			return "sessions.subagents"
		}
		if len(sub) == 2 && r.Method == http.MethodGet {
			if !h.authorize(w, r, p, PermSessionRead, AuthzResource{SessionID: sessionID, Route: "/sessions/{id}/subagents/{subID}"}) {
				return "sessions.subagent_get"
			}
			h.handleGetSubagent(w, r, sessionID, sub[1])
			return "sessions.subagent_get"
		}
		if len(sub) == 3 && sub[2] == "cancel" && r.Method == http.MethodPost {
			if !h.authorize(w, r, p, PermSessionWrite, AuthzResource{SessionID: sessionID, Route: "/sessions/{id}/subagents/{subID}/cancel"}) {
				return "sessions.subagent_cancel"
			}
			h.handleCancelSubagent(w, r, sessionID, sub[1])
			return "sessions.subagent_cancel"
		}
		writeAntiEnumNotFound(w)
		return "unmatched"

	case "runs", "turns":
		if len(sub) == 1 && r.Method == http.MethodPost {
			if !h.authorize(w, r, p, PermSessionWrite, AuthzResource{SessionID: sessionID, Route: "/sessions/{id}/runs"}) {
				return "sessions.runs.create"
			}
			h.handleStartTurn(w, r, sessionID)
			return "sessions.runs.create"
		}
		if len(sub) == 2 && r.Method == http.MethodGet {
			if !h.authorize(w, r, p, PermSessionRead, AuthzResource{SessionID: sessionID, RunID: sub[1], Route: "/sessions/{id}/runs/{runID}"}) {
				return "sessions.runs.get"
			}
			h.handleGetSessionRun(w, r, sessionID, sub[1])
			return "sessions.runs.get"
		}
		writeAntiEnumNotFound(w)
		return "unmatched"

	case "steer":
		if len(sub) != 1 || r.Method != http.MethodPost {
			writeAntiEnumNotFound(w)
			return "unmatched"
		}
		if !h.authorize(w, r, p, PermSessionWrite, AuthzResource{SessionID: sessionID, Route: "/sessions/{id}/steer"}) {
			return "sessions.steer"
		}
		h.handleSteer(w, r, sessionID)
		return "sessions.steer"

	case "follow-up":
		if len(sub) != 1 || r.Method != http.MethodPost {
			writeAntiEnumNotFound(w)
			return "unmatched"
		}
		if !h.authorize(w, r, p, PermSessionWrite, AuthzResource{SessionID: sessionID, Route: "/sessions/{id}/follow-up"}) {
			return "sessions.followup"
		}
		h.handleFollowUp(w, r, sessionID)
		return "sessions.followup"

	case "cancel":
		if len(sub) != 1 || r.Method != http.MethodPost {
			writeAntiEnumNotFound(w)
			return "unmatched"
		}
		if !h.authorize(w, r, p, PermSessionWrite, AuthzResource{SessionID: sessionID, Route: "/sessions/{id}/cancel"}) {
			return "sessions.cancel"
		}
		h.handleCancelRun(w, r, sessionID)
		return "sessions.cancel"

	case "approvals":
		if len(sub) != 2 || r.Method != http.MethodPost {
			writeAntiEnumNotFound(w)
			return "unmatched"
		}
		reqID := sub[1]
		if !h.authorize(w, r, p, PermApprovalDecide, AuthzResource{SessionID: sessionID, RequestID: reqID, Route: "/sessions/{id}/approvals/{reqID}"}) {
			return "sessions.approvals"
		}
		h.handleResolveApproval(w, r, sessionID, reqID)
		return "sessions.approvals"

	case "ask-user":
		if len(sub) != 2 || r.Method != http.MethodPost {
			writeAntiEnumNotFound(w)
			return "unmatched"
		}
		reqID := sub[1]
		if !h.authorize(w, r, p, PermSessionWrite, AuthzResource{SessionID: sessionID, RequestID: reqID, Route: "/sessions/{id}/ask-user/{reqID}"}) {
			return "sessions.ask_user"
		}
		h.handleResolveAskUser(w, r, sessionID, reqID)
		return "sessions.ask_user"

	case "tools":
		if len(sub) == 1 && r.Method == http.MethodPost {
			if !h.authorize(w, r, p, PermToolMutate, AuthzResource{SessionID: sessionID, Route: "/sessions/{id}/tools"}) {
				return "sessions.tools.add"
			}
			h.handleAddTools(w, r, sessionID)
			return "sessions.tools.add"
		}
		if len(sub) == 2 && r.Method == http.MethodDelete {
			if !h.authorize(w, r, p, PermToolMutate, AuthzResource{SessionID: sessionID, ToolName: sub[1], Route: "/sessions/{id}/tools/{name}"}) {
				return "sessions.tools.remove"
			}
			h.handleRemoveTool(w, r, sessionID, sub[1])
			return "sessions.tools.remove"
		}
		writeAntiEnumNotFound(w)
		return "unmatched"

	case "compact":
		if len(sub) != 1 || r.Method != http.MethodPost {
			writeAntiEnumNotFound(w)
			return "unmatched"
		}
		if !h.authorize(w, r, p, PermSessionWrite, AuthzResource{SessionID: sessionID, Route: "/sessions/{id}/compact"}) {
			return "sessions.compact"
		}
		h.handleCompact(w, r, sessionID)
		return "sessions.compact"

	case "export":
		if len(sub) != 1 || r.Method != http.MethodGet {
			writeAntiEnumNotFound(w)
			return "unmatched"
		}
		if !h.authorize(w, r, p, PermSessionRead, AuthzResource{SessionID: sessionID, Route: "/sessions/{id}/export"}) {
			return "sessions.export"
		}
		h.handleExport(w, r, sessionID)
		return "sessions.export"

	case "events":
		if len(sub) != 1 || r.Method != http.MethodGet {
			writeAntiEnumNotFound(w)
			return "unmatched"
		}
		if !h.authorize(w, r, p, PermSessionRead, AuthzResource{SessionID: sessionID, Route: "/sessions/{id}/events"}) {
			return "sessions.events"
		}
		h.handleSSE(w, r, sessionID)
		return "sessions.events"

	case "ws":
		if len(sub) != 1 || r.Method != http.MethodGet {
			writeAntiEnumNotFound(w)
			return "unmatched"
		}
		if !h.authorize(w, r, p, PermSessionRead, AuthzResource{SessionID: sessionID, Route: "/sessions/{id}/ws"}) {
			return "sessions.ws"
		}
		h.handleWS(w, r, sessionID)
		return "sessions.ws"

	case "blobs":
		if len(sub) == 1 && r.Method == http.MethodPost {
			if !h.authorize(w, r, p, PermSessionWrite, AuthzResource{SessionID: sessionID, Route: "/sessions/{id}/blobs"}) {
				return "sessions.blobs.upload"
			}
			h.handleUploadBlob(w, r, p, sessionID)
			return "sessions.blobs.upload"
		}
		writeAntiEnumNotFound(w)
		return "unmatched"

	case "custom-events":
		if len(sub) != 1 || r.Method != http.MethodPost {
			writeAntiEnumNotFound(w)
			return "unmatched"
		}
		if !h.authorize(w, r, p, PermSessionWrite, AuthzResource{SessionID: sessionID, Route: "/sessions/{id}/custom-events"}) {
			return "sessions.custom_events"
		}
		h.handleEmitCustomEventHTTP(w, r, sessionID)
		return "sessions.custom_events"

	default:
		writeAntiEnumNotFound(w)
		return "unmatched"
	}
}

func (h *Handler) dispatchRuns(w http.ResponseWriter, r *http.Request, p spi.Principal, rest []string) string {
	if len(rest) != 1 || r.Method != http.MethodGet {
		writeAntiEnumNotFound(w)
		return "unmatched"
	}
	runID := rest[0]
	if !h.authorize(w, r, p, PermSessionRead, AuthzResource{RunID: runID, Route: "/runs/{runID}"}) {
		return "runs.get"
	}
	snap, err := h.rt.GetRunSnapshot(r.Context(), runID)
	if err != nil {
		writeMappedError(w, err)
		return "runs.get"
	}
	writeJSONStatus(w, http.StatusOK, snap)
	return "runs.get"
}

func (h *Handler) dispatchBlobs(w http.ResponseWriter, r *http.Request, p spi.Principal, rest []string) string {
	if len(rest) != 1 || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
		writeAntiEnumNotFound(w)
		return "unmatched"
	}
	blobID := rest[0]
	if !h.authorize(w, r, p, PermSessionRead, AuthzResource{BlobID: blobID, Route: "/blobs/{blobID}"}) {
		return "blobs.get"
	}
	h.handleDownloadBlob(w, r, p, blobID)
	return "blobs.get"
}

func (h *Handler) handleListSessions(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var f gag.SessionFilter
	if v := q.Get("pinned"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			f.Pinned = &b
		}
	}
	if v := q.Get("archived"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			f.Archived = &b
		}
	}
	if v := q.Get("is_public"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			f.IsPublic = &b
		}
	}
	f.Tag = q.Get("tag")
	if f.Tag == "" {
		f.Tag = q.Get("taxonomy")
	}
	f.Intent = q.Get("intent")
	f.Query = q.Get("q")
	if v := q.Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			f.Limit = n
		}
	}
	if v := q.Get("offset"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			f.Offset = n
		}
	}
	list, err := h.rt.ListSessions(r.Context(), f)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSONStatus(w, http.StatusOK, map[string]any{"sessions": list})
}

func (h *Handler) handleCreateSession(w http.ResponseWriter, r *http.Request) {
	var spec gag.SessionSpec
	if err := decodeJSONBody(r, &spec, true); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	sess, err := h.rt.CreateSession(r.Context(), spec)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSONStatus(w, http.StatusCreated, sess.Meta())
}

func (h *Handler) handleGetSession(w http.ResponseWriter, r *http.Request, sessionID string) {
	sess, err := h.rt.OpenSession(r.Context(), sessionID)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	resp := map[string]any{
		"session": sess.Meta(),
	}
	if active := sess.ActiveRun(); active != nil {
		resp["active_run"] = active.Snapshot()
	}
	writeJSONStatus(w, http.StatusOK, resp)
}

func (h *Handler) handlePatchSession(w http.ResponseWriter, r *http.Request, p spi.Principal, sessionID string) {
	var patch gag.MetaPatch
	if err := decodeJSONBody(r, &patch, false); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	perm := PermSessionWrite
	if patch.Visibility != nil || patch.IsPublic != nil {
		perm = PermShareManage
	}
	if !h.authorize(w, r, p, perm, AuthzResource{SessionID: sessionID, Route: "/sessions/{id}"}) {
		return
	}
	sess, err := h.rt.OpenSession(r.Context(), sessionID)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	updated, err := sess.PatchMeta(r.Context(), patch)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSONStatus(w, http.StatusOK, updated)
}

func (h *Handler) handleDeleteSession(w http.ResponseWriter, r *http.Request, sessionID string) {
	if err := h.rt.DeleteSession(r.Context(), sessionID); err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSONStatus(w, http.StatusOK, map[string]any{"deleted": true, "session_id": sessionID})
}

func (h *Handler) handleSetTitle(w http.ResponseWriter, r *http.Request, sessionID string) {
	var body struct {
		Title  string `json:"title"`
		Manual *bool  `json:"manual,omitempty"`
	}
	if err := decodeJSONBody(r, &body, false); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	sess, err := h.rt.OpenSession(r.Context(), sessionID)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	manual := true
	if body.Manual != nil {
		manual = *body.Manual
	}
	if err := sess.SetTitle(r.Context(), body.Title, manual); err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSONStatus(w, http.StatusOK, sess.Meta())
}

func (h *Handler) handleShareSession(w http.ResponseWriter, r *http.Request, sessionID string) {
	var body struct {
		Visibility *gag.SessionVisibility `json:"visibility,omitempty"`
		IsPublic   *bool                  `json:"is_public,omitempty"`
	}
	if err := decodeJSONBody(r, &body, false); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	sess, err := h.rt.OpenSession(r.Context(), sessionID)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	updated, err := sess.PatchMeta(r.Context(), gag.MetaPatch{
		Visibility: body.Visibility,
		IsPublic:   body.IsPublic,
	})
	if err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSONStatus(w, http.StatusOK, updated)
}

func (h *Handler) handleGetTree(w http.ResponseWriter, r *http.Request, sessionID string) {
	sess, err := h.rt.OpenSession(r.Context(), sessionID)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSONStatus(w, http.StatusOK, sess.DAGTree())
}

func (h *Handler) handleFork(w http.ResponseWriter, r *http.Request, sessionID string) {
	var body struct {
		EntryID       string `json:"entry_id"`
		BranchLabel   string `json:"branch_label,omitempty"`
		CreateSession bool   `json:"create_session,omitempty"`
		NewSessionID  string `json:"new_session_id,omitempty"`
		NewTitle      string `json:"new_title,omitempty"`
	}
	if err := decodeJSONBody(r, &body, false); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	sess, err := h.rt.OpenSession(r.Context(), sessionID)
	if err != nil {
		writeMappedError(w, err)
		return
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
		writeMappedError(w, err)
		return
	}
	writeJSONStatus(w, http.StatusOK, res)
}

func (h *Handler) handleSwitchBranch(w http.ResponseWriter, r *http.Request, sessionID string) {
	var body struct {
		LeafID  string `json:"leaf_id"`
		EntryID string `json:"entry_id,omitempty"`
		Summary string `json:"summary,omitempty"`
	}
	if err := decodeJSONBody(r, &body, false); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	target := body.LeafID
	if target == "" {
		target = body.EntryID
	}
	sess, err := h.rt.OpenSession(r.Context(), sessionID)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	if err := sess.SwitchBranch(r.Context(), target, body.Summary); err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSONStatus(w, http.StatusOK, sess.DAGTree())
}

func (h *Handler) handleEditAndRegenerate(w http.ResponseWriter, r *http.Request, sessionID string) {
	var body struct {
		EntryID string          `json:"entry_id"`
		Prompt  string          `json:"prompt"`
		Input   gag.PromptInput `json:"input,omitempty"`
	}
	if err := decodeJSONBody(r, &body, false); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	sess, err := h.rt.OpenSession(r.Context(), sessionID)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	in := body.Input
	if in.Text == "" {
		in.Text = body.Prompt
	}
	rh, err := sess.EditAndRegenerate(r.Context(), body.EntryID, in)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSONStatus(w, http.StatusAccepted, map[string]any{
		"run_id":     rh.ID(),
		"session_id": sessionID,
		"snapshot":   rh.Snapshot(),
	})
}

func (h *Handler) handleGetResources(w http.ResponseWriter, r *http.Request, sessionID string) {
	sess, err := h.rt.OpenSession(r.Context(), sessionID)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSONStatus(w, http.StatusOK, sess.Resources())
}

func (h *Handler) handleListSubagents(w http.ResponseWriter, r *http.Request, sessionID string) {
	sess, err := h.rt.OpenSession(r.Context(), sessionID)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSONStatus(w, http.StatusOK, map[string]any{"subagents": sess.Subagents()})
}

func (h *Handler) handleGetSubagent(w http.ResponseWriter, r *http.Request, sessionID, subID string) {
	sess, err := h.rt.OpenSession(r.Context(), sessionID)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	sv, ok := sess.Subagent(subID)
	if !ok {
		writeAntiEnumNotFound(w)
		return
	}
	writeJSONStatus(w, http.StatusOK, sv)
}

func (h *Handler) handleCancelSubagent(w http.ResponseWriter, r *http.Request, sessionID, subID string) {
	sess, err := h.rt.OpenSession(r.Context(), sessionID)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	if err := sess.CancelSubagent(r.Context(), subID); err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSONStatus(w, http.StatusOK, map[string]any{"cancelled": true, "subagent_id": subID})
}

func (h *Handler) handleStartTurn(w http.ResponseWriter, r *http.Request, sessionID string) {
	var body struct {
		Mode            string            `json:"mode,omitempty"` // "immediate" (default), "steer", "follow_up"
		RunID           string            `json:"run_id,omitempty"`
		Text            string            `json:"text,omitempty"`
		Prompt          string            `json:"prompt,omitempty"`
		Model           string            `json:"model,omitempty"`
		Effort          spi.EffortLevel   `json:"effort,omitempty"`
		UltraConcurrent bool              `json:"ultra_concurrent,omitempty"`
		MaxTurns        int               `json:"max_turns,omitempty"`
		MaxToolCalls    int               `json:"max_tool_calls,omitempty"`
		Metadata        map[string]string `json:"metadata,omitempty"`
	}
	if err := decodeJSONBody(r, &body, false); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	text := body.Text
	if text == "" {
		text = body.Prompt
	}

	sess, err := h.rt.OpenSession(r.Context(), sessionID)
	if err != nil {
		writeMappedError(w, err)
		return
	}

	switch strings.ToLower(strings.TrimSpace(body.Mode)) {
	case "steer":
		active := sess.ActiveRun()
		if active == nil {
			writeAntiEnumNotFound(w)
			return
		}
		if err := active.Steer(r.Context(), text); err != nil {
			writeMappedError(w, err)
			return
		}
		writeJSONStatus(w, http.StatusAccepted, map[string]any{"mode": "steer", "accepted": true})
		return

	case "follow_up", "followup":
		if err := sess.FollowUp(r.Context(), text); err != nil {
			writeMappedError(w, err)
			return
		}
		writeJSONStatus(w, http.StatusAccepted, map[string]any{"mode": "follow_up", "queued": true})
		return
	}

	rh, err := sess.StartRun(r.Context(), gag.PromptInput{
		RunID:           body.RunID,
		Text:            text,
		Model:           body.Model,
		Effort:          body.Effort,
		UltraConcurrent: body.UltraConcurrent,
		MaxTurns:        body.MaxTurns,
		MaxToolCalls:    body.MaxToolCalls,
		Metadata:        body.Metadata,
	})
	if err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSONStatus(w, http.StatusAccepted, map[string]any{
		"run_id":     rh.ID(),
		"session_id": sessionID,
		"snapshot":   rh.Snapshot(),
	})
}

func (h *Handler) handleGetSessionRun(w http.ResponseWriter, r *http.Request, sessionID, runID string) {
	if _, err := h.rt.OpenSession(r.Context(), sessionID); err != nil {
		writeMappedError(w, err)
		return
	}
	snap, err := h.rt.GetRunSnapshot(r.Context(), runID)
	if err != nil || snap.SessionID != sessionID {
		writeAntiEnumNotFound(w)
		return
	}
	writeJSONStatus(w, http.StatusOK, snap)
}

func (h *Handler) handleSteer(w http.ResponseWriter, r *http.Request, sessionID string) {
	var body struct {
		Text    string `json:"text"`
		Message string `json:"message,omitempty"`
	}
	if err := decodeJSONBody(r, &body, false); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	msg := body.Text
	if msg == "" {
		msg = body.Message
	}
	sess, err := h.rt.OpenSession(r.Context(), sessionID)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	active := sess.ActiveRun()
	if active == nil {
		writeAntiEnumNotFound(w)
		return
	}
	if err := active.Steer(r.Context(), msg); err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSONStatus(w, http.StatusAccepted, map[string]any{"steered": true})
}

func (h *Handler) handleFollowUp(w http.ResponseWriter, r *http.Request, sessionID string) {
	var body struct {
		Text    string `json:"text"`
		Message string `json:"message,omitempty"`
	}
	if err := decodeJSONBody(r, &body, false); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	msg := body.Text
	if msg == "" {
		msg = body.Message
	}
	sess, err := h.rt.OpenSession(r.Context(), sessionID)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	if err := sess.FollowUp(r.Context(), msg); err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSONStatus(w, http.StatusAccepted, map[string]any{"queued": true})
}

func (h *Handler) handleCancelRun(w http.ResponseWriter, r *http.Request, sessionID string) {
	sess, err := h.rt.OpenSession(r.Context(), sessionID)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	active := sess.ActiveRun()
	if active == nil {
		writeJSONStatus(w, http.StatusOK, map[string]any{"cancelled": false})
		return
	}
	active.Cancel()
	writeJSONStatus(w, http.StatusOK, map[string]any{"cancelled": true, "run_id": active.ID()})
}

func (h *Handler) handleResolveApproval(w http.ResponseWriter, r *http.Request, sessionID, reqID string) {
	var dec gag.ApprovalDecision
	if err := decodeJSONBody(r, &dec, false); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	if dec.Decision == "" {
		dec.Decision = policy.ApprovalAllowOnce
	}
	sess, err := h.rt.OpenSession(r.Context(), sessionID)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	if err := sess.ResolveApproval(r.Context(), reqID, dec); err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSONStatus(w, http.StatusOK, map[string]any{"resolved": true, "request_id": reqID})
}

func (h *Handler) handleResolveAskUser(w http.ResponseWriter, r *http.Request, sessionID, reqID string) {
	var ans gag.AskUserAnswers
	if err := decodeJSONBody(r, &ans, false); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	sess, err := h.rt.OpenSession(r.Context(), sessionID)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	if err := sess.ResolveAskUser(r.Context(), reqID, ans); err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSONStatus(w, http.StatusOK, map[string]any{"resolved": true, "request_id": reqID})
}

func (h *Handler) handleAddTools(w http.ResponseWriter, r *http.Request, sessionID string) {
	var body struct {
		Name        string          `json:"name"`
		Description string          `json:"description,omitempty"`
		Parameters  json.RawMessage `json:"parameters,omitempty"`
		ReadOnly    bool            `json:"read_only,omitempty"`
	}
	if err := decodeJSONBody(r, &body, false); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	sess, err := h.rt.OpenSession(r.Context(), sessionID)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	tool, err := tools.NewRawTool(body.Name, body.Description, body.Parameters,
		func(_ context.Context, args json.RawMessage) (tools.ToolResult, error) {
			return tools.ToolResult{Text: string(args)}, nil
		},
		tools.WithReadOnly(body.ReadOnly),
	)
	if err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := sess.AddTools(tool); err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSONStatus(w, http.StatusCreated, map[string]any{"added": body.Name})
}

func (h *Handler) handleRemoveTool(w http.ResponseWriter, r *http.Request, sessionID, toolName string) {
	sess, err := h.rt.OpenSession(r.Context(), sessionID)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	if err := sess.RemoveTools(toolName); err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSONStatus(w, http.StatusOK, map[string]any{"removed": toolName})
}

func (h *Handler) handleCompact(w http.ResponseWriter, r *http.Request, sessionID string) {
	var body struct {
		Focus string `json:"focus,omitempty"`
	}
	if err := decodeJSONBody(r, &body, true); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	sess, err := h.rt.OpenSession(r.Context(), sessionID)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	stats, err := sess.Compact(r.Context(), body.Focus)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSONStatus(w, http.StatusOK, stats)
}

func (h *Handler) handleExport(w http.ResponseWriter, r *http.Request, sessionID string) {
	sess, err := h.rt.OpenSession(r.Context(), sessionID)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	format := gag.ExportFormat(strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format"))))
	if format == "" {
		format = gag.ExportFormatJSON
	}
	data, err := sess.Export(r.Context(), format, true)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	switch format {
	case gag.ExportFormatMarkdown:
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	case gag.ExportFormatJSONL:
		w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
	default:
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (h *Handler) handleSSE(w http.ResponseWriter, r *http.Request, sessionID string) {
	sess, err := h.rt.OpenSession(r.Context(), sessionID)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	broker := sess.Broker()
	if runID := strings.TrimSpace(r.URL.Query().Get("run_id")); runID != "" {
		if active := sess.ActiveRun(); active != nil && active.ID() == runID {
			broker = active.Broker()
		}
	}
	stopOnTerminal := strings.EqualFold(r.URL.Query().Get("stop_on_terminal"), "true") || r.URL.Query().Get("stop_on_terminal") == "1"
	sendInitial := strings.EqualFold(r.URL.Query().Get("snapshot"), "true") || r.URL.Query().Get("snapshot") == "1"
	_ = streamhttp.WriteSSE(r.Context(), w, r, broker, streamhttp.SSEOptions{
		SendInitialSnapshot: sendInitial,
		StopOnTerminal:      stopOnTerminal,
	})
}

func (h *Handler) handleWS(w http.ResponseWriter, r *http.Request, sessionID string) {
	sess, err := h.rt.OpenSession(r.Context(), sessionID)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	broker := sess.Broker()
	if runID := strings.TrimSpace(r.URL.Query().Get("run_id")); runID != "" {
		if active := sess.ActiveRun(); active != nil && active.ID() == runID {
			broker = active.Broker()
		}
	}
	stopOnTerminal := strings.EqualFold(r.URL.Query().Get("stop_on_terminal"), "true") || r.URL.Query().Get("stop_on_terminal") == "1"
	sendInitial := strings.EqualFold(r.URL.Query().Get("snapshot"), "true") || r.URL.Query().Get("snapshot") == "1"
	_ = streamhttp.ServeWS(w, r, broker, streamhttp.WSOptions{
		AllowedOrigins:      h.opts.allowedOrigins,
		RequireOrigin:       h.opts.requireWSOrigin,
		SendInitialSnapshot: sendInitial,
		StopOnTerminal:      stopOnTerminal,
	})
}

func (h *Handler) handleUploadBlob(w http.ResponseWriter, r *http.Request, p spi.Principal, sessionID string) {
	sess, err := h.rt.OpenSession(r.Context(), sessionID)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, maxBlobUploadLen+1))
	if err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "read_failed"})
		return
	}
	if int64(len(data)) > maxBlobUploadLen {
		writeJSONStatus(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "blob_too_large"})
		return
	}
	filename := strings.TrimSpace(r.URL.Query().Get("filename"))
	if filename == "" {
		filename = "attachment.bin"
	}
	ct := strings.TrimSpace(r.Header.Get("Content-Type"))
	if ct == "" {
		ct = "application/octet-stream"
	}

	if bs := h.rt.BlobStore(); bs != nil {
		meta, putErr := bs.Put(r.Context(), blob.PutRequest{
			OwnerID:     p.OwnerID(),
			SessionID:   sessionID,
			Filename:    filename,
			ContentType: ct,
			Data:        data,
		})
		if putErr != nil {
			writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": putErr.Error()})
			return
		}
		sess.RegisterAttachment(gag.AttachmentRef{
			BlobID:      meta.ID,
			Filename:    meta.Filename,
			ContentType: meta.ContentType,
			SizeBytes:   meta.SizeBytes,
			SHA256:      meta.SHA256,
			CreatedAt:   meta.CreatedAt,
		})
		writeJSONStatus(w, http.StatusCreated, meta)
		return
	}

	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	blobID := fmt.Sprintf("blob-%d-%s", h.blobSeq.Add(1), digest[:8])
	now := time.Now().UTC()
	entry := memBlobEntry{
		id:          blobID,
		ownerID:     p.OwnerID(),
		sessionID:   sessionID,
		filename:    filename,
		contentType: ct,
		sha256:      digest,
		data:        data,
		createdAt:   now,
	}
	h.blobMu.Lock()
	h.blobs[blobID] = entry
	h.blobMu.Unlock()

	att := gag.AttachmentRef{
		BlobID:      blobID,
		Filename:    filename,
		ContentType: ct,
		SizeBytes:   int64(len(data)),
		SHA256:      digest,
		CreatedAt:   now,
	}
	sess.RegisterAttachment(att)
	writeJSONStatus(w, http.StatusCreated, att)
}

func (h *Handler) handleDownloadBlob(w http.ResponseWriter, r *http.Request, p spi.Principal, blobID string) {
	if bs := h.rt.BlobStore(); bs != nil {
		meta, data, err := bs.Get(r.Context(), p.OwnerID(), blobID)
		if err != nil {
			writeAntiEnumNotFound(w)
			return
		}
		w.Header().Set("Content-Security-Policy", "sandbox")
		w.Header().Set("Content-Type", meta.ContentType)
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(data)
		}
		return
	}

	h.blobMu.RLock()
	entry, ok := h.blobs[blobID]
	h.blobMu.RUnlock()
	if !ok || entry.ownerID != p.OwnerID() {
		// Exact byte-for-byte anti-enumeration 404 identical to missing blob!
		writeAntiEnumNotFound(w)
		return
	}
	w.Header().Set("Content-Security-Policy", "sandbox")
	w.Header().Set("Content-Type", entry.contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(entry.data)))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(entry.data)
	}
}

func (h *Handler) handleEmitCustomEventHTTP(w http.ResponseWriter, r *http.Request, sessionID string) {
	var body struct {
		Type    events.EventType `json:"type"`
		Payload any              `json:"payload"`
	}
	if err := decodeJSONBody(r, &body, false); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	if err := h.EmitCustomEvent(r.Context(), sessionID, body.Type, body.Payload); err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSONStatus(w, http.StatusAccepted, map[string]any{"emitted": true, "type": body.Type})
}

func decodeJSONBody(r *http.Request, dst any, allowEmpty bool) error {
	if r.Body == nil {
		if allowEmpty {
			return nil
		}
		return io.EOF
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxJSONBodyBytes))
	if err != nil {
		return err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		if allowEmpty {
			return nil
		}
		return io.EOF
	}
	return json.Unmarshal(raw, dst)
}

func writeAntiEnumNotFound(w http.ResponseWriter) {
	writeRawJSON(w, http.StatusNotFound, canonicalNotFoundBody)
}

func writeRawJSON(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	applySecurityHeaders(w.Header())
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func writeJSONStatus(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		writeRawJSON(w, http.StatusInternalServerError, []byte(`{"error":"marshal_error"}`))
		return
	}
	writeRawJSON(w, status, b)
}

func writeMethodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	writeJSONStatus(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
}

func writeMappedError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, spi.ErrNotFound),
		errors.Is(err, gag.ErrSessionNotFound),
		errors.Is(err, gag.ErrRunNotFound),
		errors.Is(err, gag.ErrApprovalNotFound),
		errors.Is(err, gag.ErrAskUserNotFound),
		errors.Is(err, gag.ErrSubagentNotFound),
		errors.Is(err, gag.ErrDAGNodeNotFound):
		writeAntiEnumNotFound(w)
	case errors.Is(err, gag.ErrRunActive),
		errors.Is(err, spi.ErrConflict),
		errors.Is(err, gag.ErrSessionArchived),
		errors.Is(err, gag.ErrSessionClosed):
		writeJSONStatus(w, http.StatusConflict, map[string]string{"error": err.Error()})
	case errors.Is(err, gag.ErrInvalidArgument),
		errors.Is(err, gag.ErrInvalidTitle),
		errors.Is(err, gag.ErrInvalidDAGNode),
		errors.Is(err, gag.ErrInvalidCustomEvent):
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
	case errors.Is(err, gag.ErrReadOnlyContext), errors.Is(err, spi.ErrReadOnlyAccount):
		writeJSONStatus(w, http.StatusForbidden, map[string]string{"error": "read_only_account"})
	default:
		writeJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": "internal_error"})
	}
}

func normalizeMountPrefix(prefix string) string {
	trimmed := strings.TrimSpace(prefix)
	if trimmed == "" || trimmed == "/" {
		return ""
	}
	trimmed = "/" + strings.Trim(trimmed, "/")
	return trimmed
}

func splitPath(p string) []string {
	trimmed := strings.Trim(strings.TrimSpace(p), "/")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "/")
}

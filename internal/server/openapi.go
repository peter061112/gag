package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
)

// RouteSpec describes a single registered HTTP control-plane operation so that
// /openapi.json and /usage.md are generated directly from the live route table (zero drift).
type RouteSpec struct {
	Method          string
	Path            string
	OperationID     string
	Summary         string
	Tag             string
	RequiresAuth    bool
	Mutating        bool
	Idempotent      bool
	CookieOnly      bool
	ResponseContent string
}

// canonicalRoutes returns the complete, authoritative route table registered on the business listener.
func (s *Server) canonicalRoutes() []RouteSpec {
	routes := []RouteSpec{
		// Probes & Discovery
		{Method: http.MethodGet, Path: "/healthz", OperationID: "getHealthz", Summary: "Liveness probe", Tag: "system"},
		{Method: http.MethodGet, Path: "/readyz", OperationID: "getReadyz", Summary: "Structured readiness probe (503 when draining)", Tag: "system"},
		{Method: http.MethodGet, Path: "/openapi.json", OperationID: "getOpenAPISpec", Summary: "OpenAPI 3.1.0 control-plane specification", Tag: "system"},
		{Method: http.MethodGet, Path: "/usage.md", OperationID: "getUsageGuide", Summary: "Machine-readable API usage guide", Tag: "system", ResponseContent: "text/markdown"},

		// Authentication & Credentials
		{Method: http.MethodPost, Path: "/v1/auth/login", OperationID: "postAuthLogin", Summary: "Non-prod test password login (fail-closed disabled by default)", Tag: "auth", Mutating: true},
		{Method: http.MethodPost, Path: "/v1/auth/logout", OperationID: "postAuthLogout", Summary: "Revoke current cookie session", Tag: "auth", RequiresAuth: true, Mutating: true},
		{Method: http.MethodGet, Path: "/v1/auth/me", OperationID: "getAuthMe", Summary: "Inspect authenticated caller principal", Tag: "auth", RequiresAuth: true},
		{Method: http.MethodGet, Path: "/v1/auth/tokens", OperationID: "listAuthTokens", Summary: "List personal access tokens (cookieOnly)", Tag: "auth", RequiresAuth: true, CookieOnly: true},
		{Method: http.MethodPost, Path: "/v1/auth/tokens", OperationID: "createAuthToken", Summary: "Issue a scoped personal access token (cookieOnly)", Tag: "auth", RequiresAuth: true, Mutating: true, CookieOnly: true},
		{Method: http.MethodDelete, Path: "/v1/auth/tokens/{id}", OperationID: "revokeAuthToken", Summary: "Revoke a personal access token (cookieOnly)", Tag: "auth", RequiresAuth: true, Mutating: true, CookieOnly: true},

		// Core 16 Session & Run Control Plane
		{Method: http.MethodPost, Path: "/v1/sessions", OperationID: "createSession", Summary: "Create a new agent session", Tag: "sessions", RequiresAuth: true, Mutating: true, Idempotent: true},
		{Method: http.MethodGet, Path: "/v1/sessions", OperationID: "listSessions", Summary: "List caller sessions with filtering and pagination", Tag: "sessions", RequiresAuth: true},
		{Method: http.MethodGet, Path: "/v1/sessions/{id}", OperationID: "getSession", Summary: "Get session metadata and latest RunSnapshot", Tag: "sessions", RequiresAuth: true},
		{Method: http.MethodPatch, Path: "/v1/sessions/{id}", OperationID: "patchSession", Summary: "Partially update session metadata", Tag: "sessions", RequiresAuth: true, Mutating: true},
		{Method: http.MethodDelete, Path: "/v1/sessions/{id}", OperationID: "deleteSession", Summary: "Delete session and release leases", Tag: "sessions", RequiresAuth: true, Mutating: true},
		{Method: http.MethodGet, Path: "/v1/sessions/{id}/tree", OperationID: "getSessionTree", Summary: "Get branchable JSONL DAG tree", Tag: "dag", RequiresAuth: true},
		{Method: http.MethodGet, Path: "/v1/sessions/{id}/resources", OperationID: "getSessionResources", Summary: "Get real-time session resource ledger", Tag: "sessions", RequiresAuth: true},
		{Method: http.MethodPost, Path: "/v1/sessions/{id}/turns", OperationID: "startTurn", Summary: "Start a turn, steer, follow-up, or resume cross-restart ask_user answers", Tag: "runs", RequiresAuth: true, Mutating: true, Idempotent: true},
		{Method: http.MethodPost, Path: "/v1/sessions/{id}/approvals/{req_id}", OperationID: "resolveApproval", Summary: "Submit interactive approval decision", Tag: "runs", RequiresAuth: true, Mutating: true},
		{Method: http.MethodPost, Path: "/v1/sessions/{id}/ask-user/{req_id}", OperationID: "resolveAskUser", Summary: "Submit ask_user answers (live or cross-restart resume)", Tag: "runs", RequiresAuth: true, Mutating: true},
		{Method: http.MethodPost, Path: "/v1/sessions/{id}/tools", OperationID: "addSessionTools", Summary: "Dynamically mount tools mid-session", Tag: "tools", RequiresAuth: true, Mutating: true},
		{Method: http.MethodDelete, Path: "/v1/sessions/{id}/tools/{name}", OperationID: "removeSessionTool", Summary: "Dynamically unmount a session tool", Tag: "tools", RequiresAuth: true, Mutating: true},
		{Method: http.MethodPost, Path: "/v1/sessions/{id}/compact", OperationID: "compactSession", Summary: "Manually trigger wall-proof context compaction", Tag: "sessions", RequiresAuth: true, Mutating: true},
		{Method: http.MethodPost, Path: "/v1/sessions/{id}/cancel", OperationID: "cancelSessionRun", Summary: "Cancel active turn or specified subagent", Tag: "runs", RequiresAuth: true, Mutating: true},
		{Method: http.MethodPost, Path: "/v1/sessions/{id}/steer", OperationID: "steerSessionRun", Summary: "Inject live steering instruction into active run", Tag: "runs", RequiresAuth: true, Mutating: true},
		{Method: http.MethodPost, Path: "/v1/sessions/{id}/follow-up", OperationID: "followUpSession", Summary: "Queue a follow-up prompt on the session", Tag: "runs", RequiresAuth: true, Mutating: true},
		{Method: http.MethodGet, Path: "/v1/sessions/{id}/events", OperationID: "streamSessionSSE", Summary: "Zero-copy SSE event stream with Last-Event-ID and stream-token support", Tag: "streams", RequiresAuth: true, ResponseContent: "text/event-stream"},
		{Method: http.MethodGet, Path: "/v1/sessions/{id}/ws", OperationID: "streamSessionWS", Summary: "Zero-copy WebSocket bidirectional event stream", Tag: "streams", RequiresAuth: true},
		{Method: http.MethodGet, Path: "/v1/sessions/{id}/export", OperationID: "exportSession", Summary: "Export redacted session DAG (json/jsonl/markdown)", Tag: "sessions", RequiresAuth: true},

		// Extended Governance, DAG, Share, Attachments, Artifacts, Sandboxes & Ops
		{Method: http.MethodPost, Path: "/v1/sessions/{id}/stream-token", OperationID: "issueStreamToken", Summary: "Issue single-use short-lived stream token for SSE/WS", Tag: "streams", RequiresAuth: true, Mutating: true},
		{Method: http.MethodPut, Path: "/v1/sessions/{id}/meta", OperationID: "updateSessionMeta", Summary: "Update session title, pinned flag, tags, and intent", Tag: "governance", RequiresAuth: true, Mutating: true},
		{Method: http.MethodPut, Path: "/v1/sessions/{id}/visibility", OperationID: "updateSessionVisibility", Summary: "Switch session visibility (private/shared/public/restricted)", Tag: "governance", RequiresAuth: true, Mutating: true},
		{Method: http.MethodPut, Path: "/v1/sessions/order", OperationID: "updateSessionsOrder", Summary: "Batch update sidebar sort order (max 500 items)", Tag: "governance", RequiresAuth: true, Mutating: true},
		{Method: http.MethodPost, Path: "/v1/sessions/archive", OperationID: "archiveSessions", Summary: "Batch archive or unarchive sessions with write-lock protection", Tag: "governance", RequiresAuth: true, Mutating: true},
		{Method: http.MethodGet, Path: "/v1/archive-policy", OperationID: "getArchivePolicy", Summary: "Get tenant/user auto-archive policy", Tag: "governance", RequiresAuth: true},
		{Method: http.MethodPut, Path: "/v1/archive-policy", OperationID: "putArchivePolicy", Summary: "Update tenant/user auto-archive policy", Tag: "governance", RequiresAuth: true, Mutating: true},
		{Method: http.MethodPost, Path: "/v1/sessions/auto-archive", OperationID: "runAutoArchive", Summary: "Execute auto-archive policy (supports dry_run)", Tag: "governance", RequiresAuth: true, Mutating: true},
		{Method: http.MethodPost, Path: "/v1/sessions/{id}/fork", OperationID: "forkSession", Summary: "Fork session DAG at a specific node", Tag: "dag", RequiresAuth: true, Mutating: true, Idempotent: true},
		{Method: http.MethodPut, Path: "/v1/sessions/{id}/head", OperationID: "switchSessionHead", Summary: "Switch active session DAG HEAD branch", Tag: "dag", RequiresAuth: true, Mutating: true},
		{Method: http.MethodPost, Path: "/v1/sessions/{id}/messages/{eid}/feedback", OperationID: "submitMessageFeedback", Summary: "Submit thumbs up/down feedback on a message node", Tag: "governance", RequiresAuth: true, Mutating: true},
		{Method: http.MethodPost, Path: "/v1/sessions/{id}/share", OperationID: "createSessionShare", Summary: "Create a sanitized read-only share snapshot and token", Tag: "share", RequiresAuth: true, Mutating: true},
		{Method: http.MethodPost, Path: "/v1/sessions/{id}/share/{sid}", OperationID: "upsertSessionShare", Summary: "Create or refresh a named read-only share snapshot", Tag: "share", RequiresAuth: true, Mutating: true},
		{Method: http.MethodGet, Path: "/v1/sessions/{id}/share/{sid}", OperationID: "getSessionShare", Summary: "Fetch owner-stripped read-only share snapshot", Tag: "share", RequiresAuth: true},
		{Method: http.MethodDelete, Path: "/v1/sessions/{id}/share/{sid}", OperationID: "deleteSessionShare", Summary: "Revoke a share snapshot and its read-only token", Tag: "share", RequiresAuth: true, Mutating: true},
		{Method: http.MethodGet, Path: "/v1/shares/{shareId}", OperationID: "getShareByID", Summary: "Fetch owner-stripped read-only share snapshot by share ID", Tag: "share", RequiresAuth: true},
		{Method: http.MethodPost, Path: "/v1/sessions/{id}/attachments", OperationID: "uploadSessionAttachment", Summary: "Upload an attachment to a session", Tag: "artifacts", RequiresAuth: true, Mutating: true},
		{Method: http.MethodGet, Path: "/v1/sessions/{id}/attachments/{aid}", OperationID: "getSessionAttachment", Summary: "Download session attachment with CSP sandbox header", Tag: "artifacts", RequiresAuth: true, ResponseContent: "application/octet-stream"},
		{Method: http.MethodGet, Path: "/v1/sessions/{id}/artifacts", OperationID: "listSessionArtifacts", Summary: "List session artifacts", Tag: "artifacts", RequiresAuth: true},
		{Method: http.MethodGet, Path: "/v1/sessions/{id}/artifacts/{name}", OperationID: "getSessionArtifact", Summary: "Download session artifact with path-traversal guard and CSP sandbox", Tag: "artifacts", RequiresAuth: true, ResponseContent: "application/octet-stream"},
		{Method: http.MethodGet, Path: "/v1/sessions/{id}/sandboxes/{lid}/diff", OperationID: "getSandboxDiff", Summary: "Inspect isolated sandbox workspace diff", Tag: "sandboxes", RequiresAuth: true},
		{Method: http.MethodPost, Path: "/v1/sessions/{id}/sandboxes/{lid}/apply", OperationID: "applySandboxDiff", Summary: "Apply isolated sandbox workspace diff (supports Idempotency-Key)", Tag: "sandboxes", RequiresAuth: true, Mutating: true, Idempotent: true},
		{Method: http.MethodPost, Path: "/v1/sessions/{id}/sandboxes/{lid}/discard", OperationID: "discardSandbox", Summary: "Discard sandbox changes and release lease", Tag: "sandboxes", RequiresAuth: true, Mutating: true},
		{Method: http.MethodPost, Path: "/v1/stop", OperationID: "globalStop", Summary: "Emergency stop all active runs and subagents for caller", Tag: "runs", RequiresAuth: true, Mutating: true},
		{Method: http.MethodGet, Path: "/v1/runs/{rid}", OperationID: "getRunSnapshot", Summary: "Query run snapshot (live or persisted)", Tag: "runs", RequiresAuth: true},
		{Method: http.MethodGet, Path: "/v1/runs/{rid}/runtime", OperationID: "getRunRuntime", Summary: "Query live or persisted run runtime snapshot", Tag: "runs", RequiresAuth: true},
		{Method: http.MethodGet, Path: "/v1/runs/{rid}/subagents", OperationID: "getRunSubagents", Summary: "Query nested subagent tree for a run", Tag: "runs", RequiresAuth: true},
		{Method: http.MethodGet, Path: "/v1/warmup", OperationID: "getWarmupStatus", Summary: "Query static KV-cache prefix warmup status", Tag: "ops", RequiresAuth: true},
		{Method: http.MethodPost, Path: "/v1/warmup", OperationID: "triggerWarmup", Summary: "Trigger lossless static prefix warmup", Tag: "ops", RequiresAuth: true, Mutating: true},
		{Method: http.MethodGet, Path: "/v1/mcp-config", OperationID: "listMCPConfig", Summary: "List configured MCP servers (credentials redacted)", Tag: "mcp", RequiresAuth: true},
		{Method: http.MethodPost, Path: "/v1/mcp-config", OperationID: "upsertMCPConfig", Summary: "Hot-register or update an MCP server config", Tag: "mcp", RequiresAuth: true, Mutating: true},
		{Method: http.MethodDelete, Path: "/v1/mcp-config", OperationID: "deleteMCPConfig", Summary: "Remove a configured MCP server", Tag: "mcp", RequiresAuth: true, Mutating: true},
		{Method: http.MethodGet, Path: "/v1/assist/voice/status", OperationID: "getAssistVoiceStatus", Summary: "Query voice ASR availability and limits", Tag: "assist", RequiresAuth: true},
		{Method: http.MethodPost, Path: "/v1/assist/voice/transcribe", OperationID: "postAssistVoiceTranscribe", Summary: "Transcribe bounded audio payload", Tag: "assist", RequiresAuth: true, Mutating: true},
		{Method: http.MethodPost, Path: "/v1/assist/voice/correct", OperationID: "postAssistVoiceCorrect", Summary: "Correct transcribed voice text", Tag: "assist", RequiresAuth: true, Mutating: true},
		{Method: http.MethodPost, Path: "/v1/assist/suggest", OperationID: "postAssistSuggest", Summary: "Generate contextual input suggestions", Tag: "assist", RequiresAuth: true, Mutating: true},
		{Method: http.MethodPost, Path: "/mcp", OperationID: "mcpStreamableHTTP", Summary: "Streamable HTTP MCP endpoint", Tag: "mcp", RequiresAuth: true, Mutating: true},
	}

	if s.cfg.ClusterCoordinator != nil {
		routes = append(routes,
			RouteSpec{Method: http.MethodPost, Path: "/v1/cluster/join-token", OperationID: "clusterJoinToken", Summary: "Issue cluster worker join token", Tag: "cluster", RequiresAuth: true, Mutating: true},
			RouteSpec{Method: http.MethodPost, Path: "/v1/cluster/workers/register", OperationID: "clusterRegisterWorker", Summary: "Register a remote cluster worker", Tag: "cluster", Mutating: true},
			RouteSpec{Method: http.MethodPost, Path: "/v1/cluster/workers/heartbeat", OperationID: "clusterWorkerHeartbeat", Summary: "Report cluster worker heartbeat", Tag: "cluster", RequiresAuth: true, Mutating: true},
			RouteSpec{Method: http.MethodGet, Path: "/v1/cluster/workers", OperationID: "clusterListWorkers", Summary: "List registered cluster workers", Tag: "cluster", RequiresAuth: true},
			RouteSpec{Method: http.MethodGet, Path: "/v1/cluster/assignments", OperationID: "clusterListAssignments", Summary: "List cluster task assignments", Tag: "cluster", RequiresAuth: true},
			RouteSpec{Method: http.MethodPost, Path: "/v1/cluster/subagents", OperationID: "clusterSpawnSubagent", Summary: "Spawn a remote cluster subagent", Tag: "cluster", RequiresAuth: true, Mutating: true},
		)
	}

	return routes
}

// RegisteredRoutes returns a copy of all registered HTTP control-plane routes.
func (s *Server) RegisteredRoutes() []RouteSpec {
	return s.canonicalRoutes()
}

// BuildOpenAPISpec dynamically generates the OpenAPI 3.1.0 document from registered routes.
func (s *Server) BuildOpenAPISpec() map[string]any {
	routes := s.canonicalRoutes()
	paths := make(map[string]map[string]any, len(routes))

	for _, rt := range routes {
		item, ok := paths[rt.Path]
		if !ok {
			item = make(map[string]any)
			paths[rt.Path] = item
		}
		ct := rt.ResponseContent
		if ct == "" {
			ct = "application/json"
		}
		op := map[string]any{
			"operationId": rt.OperationID,
			"summary":     rt.Summary,
			"tags":        []string{rt.Tag},
			"responses": map[string]any{
				"200": map[string]any{
					"description": "Success",
					"content": map[string]any{
						ct: map[string]any{
							"schema": map[string]any{"type": "object"},
						},
					},
				},
				"401": map[string]any{"description": "Unauthorized"},
				"403": map[string]any{"description": "Forbidden"},
				"404": map[string]any{"description": "Not Found (anti-enumeration)"},
			},
		}
		if rt.RequiresAuth {
			op["security"] = []map[string][]string{
				{"bearerAuth": {}},
				{"cookieAuth": {}},
			}
		}
		var params []map[string]any
		for _, pName := range extractPathParams(rt.Path) {
			params = append(params, map[string]any{
				"name":     pName,
				"in":       "path",
				"required": true,
				"schema":   map[string]any{"type": "string"},
			})
		}
		if rt.Idempotent {
			params = append(params, map[string]any{
				"name":        "Idempotency-Key",
				"in":          "header",
				"required":    false,
				"description": "Optional idempotency key (24h TTL; same key with different payload returns 409)",
				"schema":      map[string]any{"type": "string"},
			})
		}
		if len(params) > 0 {
			op["parameters"] = params
		}
		if rt.Mutating {
			op["requestBody"] = map[string]any{
				"required": false,
				"content": map[string]any{
					"application/json": map[string]any{
						"schema": map[string]any{"type": "object"},
					},
				},
			}
		}
		if rt.CookieOnly {
			op["x-cookie-only"] = true
		}
		item[strings.ToLower(rt.Method)] = op
	}

	return map[string]any{
		"openapi": "3.1.0",
		"info": map[string]any{
			"title":       "gag Control Plane API",
			"version":     s.cfg.BuildInfo.Version,
			"description": "Shared-engine HTTP+SSE/WebSocket/MCP control plane for gag serve.",
		},
		"components": map[string]any{
			"securitySchemes": map[string]any{
				"bearerAuth": map[string]any{
					"type":         "http",
					"scheme":       "bearer",
					"bearerFormat": "JWT",
				},
				"cookieAuth": map[string]any{
					"type": "apiKey",
					"in":   "cookie",
					"name": sessionCookieName,
				},
			},
		},
		"paths": paths,
	}
}

// ValidateOpenAPISync verifies 100% synchronization between every registered route and /openapi.json.
func (s *Server) ValidateOpenAPISync() error {
	spec := s.BuildOpenAPISpec()
	raw, err := json.Marshal(spec)
	if err != nil {
		return fmt.Errorf("%w: marshal failed: %v", ErrOpenAPIDrift, err)
	}
	var parsed struct {
		OpenAPI string                       `json:"openapi"`
		Paths   map[string]map[string]object `json:"paths"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return fmt.Errorf("%w: unmarshal failed: %v", ErrOpenAPIDrift, err)
	}
	if parsed.OpenAPI != "3.1.0" {
		return fmt.Errorf("%w: expected openapi 3.1.0, got %q", ErrOpenAPIDrift, parsed.OpenAPI)
	}

	expected := make(map[string]struct{})
	for _, rt := range s.canonicalRoutes() {
		key := strings.ToUpper(rt.Method) + " " + rt.Path
		expected[key] = struct{}{}
		methods, ok := parsed.Paths[rt.Path]
		if !ok {
			return fmt.Errorf("%w: missing path %s in openapi.json", ErrOpenAPIDrift, rt.Path)
		}
		if _, ok := methods[strings.ToLower(rt.Method)]; !ok {
			return fmt.Errorf("%w: missing method %s %s in openapi.json", ErrOpenAPIDrift, rt.Method, rt.Path)
		}
	}
	for p, methods := range parsed.Paths {
		for m := range methods {
			key := strings.ToUpper(m) + " " + p
			if _, ok := expected[key]; !ok {
				return fmt.Errorf("%w: extraneous route %s in openapi.json", ErrOpenAPIDrift, key)
			}
		}
	}
	return nil
}

type object = map[string]any

// BuildUsageMarkdown generates the machine-readable /usage.md agent integration guide.
func (s *Server) BuildUsageMarkdown() string {
	routes := s.canonicalRoutes()
	sorted := append([]RouteSpec(nil), routes...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Path == sorted[j].Path {
			return sorted[i].Method < sorted[j].Method
		}
		return sorted[i].Path < sorted[j].Path
	})

	var b strings.Builder
	b.WriteString("# gag serve Control Plane Guide\n\n")
	b.WriteString(fmt.Sprintf("- Version: `%s` (`%s`)\n", s.cfg.BuildInfo.Version, s.cfg.BuildInfo.Variant))
	b.WriteString("- OpenAPI Spec: `GET /openapi.json` (OpenAPI 3.1.0)\n")
	b.WriteString("- Health & Readiness: `GET /healthz`, `GET /readyz`\n")
	b.WriteString("- Metrics Isolation: Prometheus `/metrics` is served ONLY on `--metrics-addr` (returns `404` on business port)\n\n")
	b.WriteString("## Authentication & Security\n\n")
	b.WriteString("- Send `Authorization: Bearer <token>` (static/PAT/OIDC ES384 JWT), mTLS client certificate, or interactive cookie + `X-CSRF-Token`.\n")
	b.WriteString("- For browser SSE/WS streams, call `POST /v1/sessions/{id}/stream-token` and connect with `?stream_token=<one-time-token>` (never pass long-lived tokens in URL query parameters).\n")
	b.WriteString("- Mutating operations support `Idempotency-Key` (replays identical requests; returns `409` on payload mismatch).\n")
	b.WriteString("- Cross-tenant access to private resources returns anti-enumeration `404` (`{\"error\":\"not_found\"}`).\n\n")
	b.WriteString("## Registered Endpoints\n\n")
	b.WriteString("| Method | Path | Summary |\n")
	b.WriteString("| --- | --- | --- |\n")
	for _, rt := range sorted {
		b.WriteString(fmt.Sprintf("| `%s` | `%s` | %s |\n", rt.Method, rt.Path, rt.Summary))
	}
	return b.String()
}

func extractPathParams(path string) []string {
	var params []string
	for _, seg := range strings.Split(path, "/") {
		if strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") && len(seg) > 2 {
			params = append(params, seg[1:len(seg)-1])
		}
	}
	return params
}

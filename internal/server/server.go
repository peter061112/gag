package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peter061112/gag/internal/uiembed"
	"github.com/peter061112/gag/pkg/assist"
	"github.com/peter061112/gag/pkg/auth/tenant"
	"github.com/peter061112/gag/pkg/gag"
	"github.com/peter061112/gag/pkg/ha/idempotency"
	"github.com/peter061112/gag/pkg/kv"
	"github.com/peter061112/gag/pkg/mcp"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
	"github.com/peter061112/gag/sdk/httpapi"
)

type schemaVersionProvider interface {
	SchemaVersion(ctx context.Context) (int, error)
}

type serverMetrics struct {
	requestsTotal    *telemetry.CounterVec
	requestDuration  *telemetry.HistogramVec
	readyGauge       *telemetry.GaugeVec
	activeStreams    *telemetry.GaugeVec
	rateLimitedTotal *telemetry.CounterVec
}

func registerServerMetrics(reg *telemetry.Registry) *serverMetrics {
	if reg == nil {
		return &serverMetrics{}
	}
	sm := &serverMetrics{}
	sm.requestsTotal, _ = reg.RegisterCounterVec(telemetry.MetricOpts{
		Name:   "gag_server_requests_total",
		Help:   "Total HTTP control-plane requests served by gag serve.",
		Labels: []string{"surface", "route", "status"},
	})
	sm.requestDuration, _ = reg.RegisterHistogramVec(telemetry.MetricOpts{
		Name:    "gag_server_request_duration_seconds",
		Help:    "HTTP control-plane request latency in seconds.",
		Labels:  []string{"route"},
		Buckets: telemetry.DefaultLatencyBuckets,
	})
	sm.readyGauge, _ = reg.RegisterGaugeVec(telemetry.MetricOpts{
		Name: "gag_server_ready",
		Help: "Readiness indicator (1 = ready, 0 = draining or not ready).",
	})
	sm.activeStreams, _ = reg.RegisterGaugeVec(telemetry.MetricOpts{
		Name:   "gag_server_active_streams",
		Help:   "Current number of active SSE and WebSocket subscriptions.",
		Labels: []string{"transport"},
	})
	sm.rateLimitedTotal, _ = reg.RegisterCounterVec(telemetry.MetricOpts{
		Name:   "gag_server_rate_limited_total",
		Help:   "Total requests rejected with HTTP 429 partitioned by reason.",
		Labels: []string{"reason"},
	})
	return sm
}

type sessionIndexEntry struct {
	OwnerID    string                `json:"owner_id"`
	Visibility gag.SessionVisibility `json:"visibility"`
	IsPublic   bool                  `json:"is_public"`
	Archived   bool                  `json:"archived"`
}

type shareRecord struct {
	ShareID    string         `json:"share_id"`
	SessionID  string         `json:"session_id"`
	OwnerID    string         `json:"-"`
	ShareToken string         `json:"-"`
	Snapshot   map[string]any `json:"snapshot"`
	CreatedAt  time.Time      `json:"created_at"`
}

type feedbackRecord struct {
	SessionID string    `json:"session_id"`
	EntryID   string    `json:"entry_id"`
	OwnerID   string    `json:"owner_id"`
	Rating    string    `json:"rating"` // "up" | "down"
	Comment   string    `json:"comment,omitempty"`
	Tags      []string  `json:"tags,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

type attachmentRecord struct {
	ID          string    `json:"attachment_id"`
	SessionID   string    `json:"session_id"`
	OwnerID     string    `json:"owner_id"`
	Filename    string    `json:"filename"`
	ContentType string    `json:"content_type"`
	SizeBytes   int64     `json:"size_bytes"`
	Data        []byte    `json:"-"`
	CreatedAt   time.Time `json:"created_at"`
}

type artifactBlobRecord struct {
	Name        string
	ContentType string
	Data        []byte
}

// ArchivePolicy configures per-owner automatic archival thresholds.
type ArchivePolicy struct {
	MaxActiveCount int `json:"max_active_count"`
	InactiveDays   int `json:"inactive_days"`
}

// MCPServerEntry captures a managed MCP server entry stored via /v1/mcp-config.
type MCPServerEntry struct {
	Name         string            `json:"name"`
	Transport    string            `json:"transport,omitempty"`
	URL          string            `json:"url,omitempty"`
	Command      string            `json:"command,omitempty"`
	Args         []string          `json:"args,omitempty"`
	Headers      map[string]string `json:"headers,omitempty"`
	Env          map[string]string `json:"env,omitempty"`
	BearerToken  string            `json:"bearer_token,omitempty"`
	ClientSecret string            `json:"client_secret,omitempty"`
	Enabled      bool              `json:"enabled"`
	OwnerID      string            `json:"owner_id,omitempty"`
	UpdatedAt    time.Time         `json:"updated_at"`
}

// Server is the headless shared-engine control plane for `gag serve` / `gag server` (FUN-120).
// It hosts a single *gag.Runtime shared across REST/SSE/WebSocket, embedded Web UI,
// /mcp Streamable HTTP, and optional gRPC adapter, with physically isolated --metrics-addr.
type Server struct {
	cfg            Config
	rt             *gag.Runtime
	ownsRuntime    bool
	metricsReg     *telemetry.Registry
	stdMetrics     *telemetry.StandardMetrics
	srvMetrics     *serverMetrics
	auth           *authManager
	authorizer     httpapi.Authorizer
	limiter        *userLimiter
	idemMiddleware func(http.Handler) http.Handler
	httpAPI        *httpapi.Handler
	staticHandler  http.Handler
	warmupHandler  http.Handler
	assistHandler  *assist.Handler
	sandboxHandler http.Handler
	clusterHandler http.Handler
	mcpServer      *mcp.Server
	ownsMCPServer  bool
	mcpHandler     http.Handler
	mcpArtifacts   *mcp.MemArtifactProvider
	askUserStore   AskUserStore

	startedAt time.Time
	draining  atomic.Bool

	businessHandler http.Handler
	metricsHandler  http.Handler

	// Runtime lifecycle state (listeners, servers, streams, watchers).
	lifeMu         sync.Mutex
	started        bool
	closed         bool
	businessLn     net.Listener
	metricsLn      net.Listener
	businessServer *http.Server
	metricsServer  *http.Server
	udsPath        string
	serveErrCh     chan error

	streamCtx    context.Context
	streamCancel context.CancelFunc
	bgWG         sync.WaitGroup

	// Governance & control-plane state protected by stateMu.
	stateMu        sync.RWMutex
	sessionIndex   map[string]sessionIndexEntry
	archivePolicy  map[string]ArchivePolicy
	shares         map[string]*shareRecord
	feedback       map[string]feedbackRecord
	attachments    map[string]attachmentRecord
	artifactBlobs  map[string]artifactBlobRecord // key: ownerID + "\x00" + sessionID + "\x00" + name
	mcpConfigs     map[string]MCPServerEntry
	activeUserRuns map[string]map[string]*gag.RunHandle // ownerID -> runID -> RunHandle
}

// New constructs a fully wired headless Server with shared Engine, security baselines,
// zero-drift OpenAPI 3.1.0 spec, and isolated metrics handler.
func New(cfg Config) (*Server, error) {
	if err := cfg.normalize(); err != nil {
		return nil, err
	}

	reg := cfg.MetricsRegistry
	if reg == nil && cfg.Runtime != nil {
		reg = cfg.Runtime.MetricsRegistry()
	}
	if reg == nil {
		reg = telemetry.NewRegistry()
	}

	stdMetrics := cfg.StandardMetrics
	if stdMetrics == nil && cfg.Runtime != nil {
		stdMetrics = cfg.Runtime.StandardMetrics()
	}
	if stdMetrics == nil {
		if sm, err := telemetry.NewStandardMetrics(reg); err == nil {
			stdMetrics = sm
		}
	}
	if stdMetrics != nil {
		stdMetrics.SetBuildInfo(cfg.BuildInfo.Version, cfg.BuildInfo.Commit, cfg.BuildInfo.GoVersion)
	}

	rt := cfg.Runtime
	ownsRuntime := false
	if rt == nil {
		var rtOpts []gag.Option
		rtOpts = append(rtOpts, gag.WithTelemetry(reg, stdMetrics))
		if cfg.Store != nil {
			rtOpts = append(rtOpts, gag.WithStore(cfg.Store))
		}
		if cfg.DataDir != "" {
			rtOpts = append(rtOpts, gag.WithConfig(gag.Config{
				DataDir: cfg.DataDir,
				Surface: "server",
			}))
		} else {
			rtOpts = append(rtOpts, gag.WithConfig(gag.Config{
				Surface: "server",
			}))
		}
		if cfg.AuditSink != nil {
			rtOpts = append(rtOpts, gag.WithAuditSink(cfg.AuditSink))
		}
		if cfg.Tracer != nil {
			rtOpts = append(rtOpts, gag.WithTracer(cfg.Tracer))
		}
		var err error
		rt, err = gag.NewRuntime(rtOpts...)
		if err != nil {
			return nil, fmt.Errorf("server: init default runtime: %w", err)
		}
		ownsRuntime = true
	}

	askStore := cfg.AskUserStore
	if askStore == nil {
		askPath := ""
		if strings.TrimSpace(cfg.DataDir) != "" {
			askPath = filepath.Join(cfg.DataDir, "ask_user_state.json")
		}
		var err error
		askStore, err = NewFileAskUserStore(askPath)
		if err != nil {
			if ownsRuntime {
				_ = rt.Shutdown(context.Background())
			}
			return nil, fmt.Errorf("server: init ask_user store: %w", err)
		}
	}

	idemStore := cfg.IdempotencyStore
	if idemStore == nil {
		idemStore = idempotency.NewMemStore(cfg.Clock)
	}

	authorizer := cfg.Auth.Authorizer
	if authorizer == nil {
		authorizer = httpapi.DefaultRBACAuthorizer()
	}

	authMgr := newAuthManager(cfg.Auth, cfg.StreamTokenTTL, cfg.Clock)
	srvMetrics := registerServerMetrics(reg)
	if srvMetrics.readyGauge != nil {
		srvMetrics.readyGauge.Set(1)
	}

	streamCtx, streamCancel := context.WithCancel(context.Background())

	s := &Server{
		cfg:            cfg,
		rt:             rt,
		ownsRuntime:    ownsRuntime,
		metricsReg:     reg,
		stdMetrics:     stdMetrics,
		srvMetrics:     srvMetrics,
		auth:           authMgr,
		authorizer:     authorizer,
		limiter:        newUserLimiter(cfg.RateLimit, cfg.Clock),
		askUserStore:   askStore,
		startedAt:      cfg.Clock().UTC(),
		serveErrCh:     make(chan error, 2),
		streamCtx:      streamCtx,
		streamCancel:   streamCancel,
		sessionIndex:   make(map[string]sessionIndexEntry),
		archivePolicy:  make(map[string]ArchivePolicy),
		shares:         make(map[string]*shareRecord),
		feedback:       make(map[string]feedbackRecord),
		attachments:    make(map[string]attachmentRecord),
		artifactBlobs:  make(map[string]artifactBlobRecord),
		mcpConfigs:     make(map[string]MCPServerEntry),
		activeUserRuns: make(map[string]map[string]*gag.RunHandle),
		mcpArtifacts:   mcp.NewMemArtifactProvider(),
	}

	// Mount pkg/ha/idempotency Idempotency-Key middleware for mutating /v1/* requests.
	s.idemMiddleware = idempotency.NewMiddleware(idempotency.MiddlewareConfig{
		Store:        idemStore,
		TTL:          cfg.IdempotencyTTL,
		MaxBodyBytes: cfg.MaxBodyBytes,
		OwnerExtractor: func(r *http.Request) string {
			if p, ok := spi.PrincipalFromContext(r.Context()); ok {
				return p.OwnerID()
			}
			return ""
		},
		RoutePattern: func(r *http.Request) string {
			return r.URL.Path
		},
	})

	// Mount sdk/httpapi Handler delegating core session/run endpoints onto shared Runtime.
	s.httpAPI = httpapi.NewHandler(
		rt,
		httpapi.WithMountPrefix("/v1"),
		httpapi.WithAuthenticator(func(r *http.Request) (spi.Principal, error) {
			if p, ok := spi.PrincipalFromContext(r.Context()); ok {
				return p, nil
			}
			return s.auth.Authenticate(r, false, "")
		}),
		httpapi.WithAuthorizer(authorizer),
		httpapi.WithCSRFVerifier(s.auth.VerifyCookieCSRF),
		httpapi.WithAllowedOrigins(cfg.Auth.AllowedOrigins...),
		httpapi.WithRequireWSOrigin(cfg.Auth.RequireWSOrigin),
		httpapi.WithMetricsRegistry(reg),
	)

	// Mount optional subsystems with safe defaults.
	wm := cfg.WarmupManager
	if wm == nil {
		wm = kv.NewWarmupManager(nil, nil, kv.WarmupConfig{
			Enabled: false,
			Metrics: stdMetrics,
			Clock:   cfg.Clock,
		})
	}
	s.warmupHandler = wm.Handler()

	ah := cfg.AssistHandler
	if ah == nil {
		ah = assist.NewHandler(assist.HandlerConfig{RequireAuth: true})
	}
	s.assistHandler = ah

	if cfg.SandboxManager != nil {
		s.sandboxHandler = cfg.SandboxManager.RESTHandler(func(r *http.Request) string {
			if p, ok := spi.PrincipalFromContext(r.Context()); ok {
				return p.OwnerID()
			}
			return ""
		})
	}

	if cfg.ClusterCoordinator != nil {
		s.clusterHandler = cfg.ClusterCoordinator.Handler()
	}

	// Mount /mcp Streamable HTTP endpoint wired to the shared Engine.
	mcpSrv := cfg.MCPServer
	if mcpSrv == nil {
		exposeOrch := true
		mcpOpts := mcp.ServerOptions{
			InsecureNoAuth:      cfg.Auth.AllowAnonymous,
			AllowedOrigins:      cfg.Auth.AllowedOrigins,
			ExposeOrchestration: &exposeOrch,
			ExposeResources:     true,
			EnableAsyncTasks:    true,
			Orchestrator:        newRuntimeMCPBackend(s),
			Artifacts:           s.mcpArtifacts,
			Redactor:            rt.Redactor(),
			Tracer:              cfg.Tracer,
			AuditSink:           cfg.AuditSink,
		}
		if !cfg.Auth.AllowAnonymous {
			mcpOpts.Authenticator = func(r *http.Request) (spi.Principal, error) {
				return s.auth.Authenticate(r, false, "")
			}
		} else if cfg.Auth.DefaultPrincipal != nil {
			mcpOpts.DefaultPrincipal = cfg.Auth.DefaultPrincipal
		}
		var err error
		mcpSrv, err = mcp.NewServer(mcpOpts)
		if err != nil {
			if ownsRuntime {
				_ = rt.Shutdown(context.Background())
			}
			return nil, fmt.Errorf("server: init mcp server: %w", err)
		}
		s.ownsMCPServer = true
	}
	s.mcpServer = mcpSrv
	mcpHandler, err := mcpSrv.NewHTTPHandler()
	if err != nil {
		if s.ownsMCPServer {
			_ = mcpSrv.Close()
		}
		if ownsRuntime {
			_ = rt.Shutdown(context.Background())
		}
		return nil, fmt.Errorf("server: build mcp http handler: %w", err)
	}
	s.mcpHandler = mcpHandler

	// Mount embedded Web UI static handler (accepting Mock fs.FS even under -tags noembedui).
	if !cfg.DisableStaticUI {
		staticFS := cfg.StaticFS
		if staticFS == nil {
			staticFS = uiembed.Dist()
		}
		if staticFS != nil {
			s.staticHandler = uiembed.NewStaticHandler(staticFS, uiembed.StaticOptions{
				MountPrefix: cfg.MountPrefix,
				AppVersion:  cfg.BuildInfo.Version,
			})
		}
	}

	s.businessHandler = s.buildBusinessHandler()
	s.metricsHandler = s.buildMetricsHandler()
	s.hydrateSessionIndex()
	return s, nil
}

func (s *Server) sessionIndexFilePath() string {
	if strings.TrimSpace(s.cfg.DataDir) == "" {
		return ""
	}
	return filepath.Join(strings.TrimSpace(s.cfg.DataDir), "session_index.json")
}

func (s *Server) hydrateSessionIndex() {
	// 1. Load persisted DataDir/session_index.json if present.
	if p := s.sessionIndexFilePath(); p != "" {
		if raw, err := os.ReadFile(p); err == nil && len(bytes.TrimSpace(raw)) > 0 {
			var loaded map[string]sessionIndexEntry
			if json.Unmarshal(raw, &loaded) == nil {
				s.stateMu.Lock()
				for id, entry := range loaded {
					if id != "" {
						s.sessionIndex[id] = entry
					}
				}
				s.stateMu.Unlock()
			}
		}
	}
	// 2. Hydrate from RuntimeStore persisted SessionMetas so visibility/IsPublic survive restarts
	// even when DataDir is omitted and a shared RuntimeStore is passed directly.
	if s.rt != nil {
		if metas, err := s.rt.AllSessionMetas(context.Background()); err == nil && len(metas) > 0 {
			s.stateMu.Lock()
			for _, meta := range metas {
				if meta.ID == "" {
					continue
				}
				s.sessionIndex[meta.ID] = sessionIndexEntry{
					OwnerID:    meta.OwnerID,
					Visibility: meta.Visibility,
					IsPublic:   meta.IsPublic,
					Archived:   meta.Archived,
				}
			}
			s.stateMu.Unlock()
		}
	}
}

func (s *Server) persistSessionIndex(snapshot map[string]sessionIndexEntry) {
	p := s.sessionIndexFilePath()
	if p == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return
	}
	raw, err := json.Marshal(snapshot)
	if err != nil {
		return
	}
	tmp := p + ".tmp." + randomSecureHex(6)
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, p)
}

// Runtime returns the shared in-process *gag.Runtime.
func (s *Server) Runtime() *gag.Runtime { return s.rt }

// MetricsRegistry returns the server's Prometheus telemetry.Registry.
func (s *Server) MetricsRegistry() *telemetry.Registry { return s.metricsReg }

// Handler returns the business-port HTTP handler (serving /v1/*, /api/v1/*, /mcp,
// /openapi.json, /usage.md, /healthz, /readyz, and static UI; /metrics returns 404).
func (s *Server) Handler() http.Handler { return s.businessHandler }

// MetricsHandler returns the physically isolated metrics-port HTTP handler
// (serving ONLY /metrics and /healthz).
func (s *Server) MetricsHandler() http.Handler { return s.metricsHandler }

// SetBearerToken dynamically adds or rotates a static bearer token at runtime.
func (s *Server) SetBearerToken(tok string, p spi.Principal) {
	s.auth.SetBearerToken(tok, p)
}

// RevokeBearerToken immediately revokes a static bearer token at runtime.
func (s *Server) RevokeBearerToken(tok string) {
	s.auth.RevokeBearerToken(tok)
}

// RegisterArtifactContent stores downloadable content for a session artifact (and registers it with MCP resources).
func (s *Server) RegisterArtifactContent(ownerID, sessionID, name, contentType string, data []byte) {
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	key := ownerID + "\x00" + sessionID + "\x00" + name
	s.stateMu.Lock()
	s.artifactBlobs[key] = artifactBlobRecord{
		Name:        name,
		ContentType: contentType,
		Data:        bytes.Clone(data),
	}
	s.stateMu.Unlock()

	if s.mcpArtifacts != nil {
		tenantID, _, _ := strings.Cut(ownerID, ":")
		s.mcpArtifacts.Put(mcp.SessionArtifact{
			SessionID:  sessionID,
			ArtifactID: name,
			Name:       name,
			MimeType:   contentType,
			Text:       string(data),
			OwnerID:    ownerID,
			TenantID:   tenantID,
		})
	}
}

// BeginDrain immediately flips /readyz to HTTP 503 and rejects new write runs while
// allowing in-flight streams and turns to drain cleanly.
func (s *Server) BeginDrain() {
	s.draining.Store(true)
	if s.srvMetrics != nil && s.srvMetrics.readyGauge != nil {
		s.srvMetrics.readyGauge.Set(0)
	}
}

// IsDraining reports whether the server has entered graceful shutdown drain mode.
func (s *Server) IsDraining() bool {
	return s.draining.Load()
}

// BusinessAddr returns the active bound business listener address (or "" if not started).
func (s *Server) BusinessAddr() string {
	s.lifeMu.Lock()
	defer s.lifeMu.Unlock()
	if s.businessLn == nil {
		return ""
	}
	return s.businessLn.Addr().String()
}

// MetricsAddr returns the active bound metrics listener address (or "" if disabled/not started).
func (s *Server) MetricsAddr() string {
	s.lifeMu.Lock()
	defer s.lifeMu.Unlock()
	if s.metricsLn == nil {
		return ""
	}
	return s.metricsLn.Addr().String()
}

// Start binds the business listener (TCP or secure 0600 UDS with SO_PEERCRED) and optional
// isolated metrics listener, starting both HTTP servers asynchronously.
func (s *Server) Start(ctx context.Context) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}

	s.lifeMu.Lock()
	if s.started {
		s.lifeMu.Unlock()
		return ErrAlreadyStarted
	}

	var (
		bizLn   net.Listener
		udsPath string
		err     error
	)
	if sockPath, isUDS := IsUnixListenAddr(s.cfg.Listen); isUDS {
		bizLn, err = listenUnixSecure(sockPath, s.cfg.UDSExpectedUID)
		udsPath = filepath.Clean(strings.TrimSpace(sockPath))
	} else {
		bizLn, err = net.Listen("tcp", s.cfg.Listen)
	}
	if err != nil {
		s.lifeMu.Unlock()
		return fmt.Errorf("server: listen business %s: %w", s.cfg.Listen, err)
	}

	var metLn net.Listener
	if strings.TrimSpace(s.cfg.MetricsAddr) != "" {
		metLn, err = net.Listen("tcp", s.cfg.MetricsAddr)
		if err != nil {
			_ = bizLn.Close()
			s.lifeMu.Unlock()
			return fmt.Errorf("server: listen metrics %s: %w", s.cfg.MetricsAddr, err)
		}
	}

	bizSrv := &http.Server{
		Handler:           s.businessHandler,
		ReadHeaderTimeout: s.cfg.ReadHeaderTimeout,
		ConnContext:       attachConnPeerCred,
	}
	var metSrv *http.Server
	if metLn != nil {
		metSrv = &http.Server{
			Handler:           s.metricsHandler,
			ReadHeaderTimeout: s.cfg.ReadHeaderTimeout,
		}
	}

	s.started = true
	s.businessLn = bizLn
	s.metricsLn = metLn
	s.businessServer = bizSrv
	s.metricsServer = metSrv
	s.udsPath = udsPath
	s.lifeMu.Unlock()

	go func() {
		if err := bizSrv.Serve(bizLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			select {
			case s.serveErrCh <- fmt.Errorf("business server: %w", err):
			default:
			}
		}
	}()
	if metSrv != nil {
		go func() {
			if err := metSrv.Serve(metLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				select {
				case s.serveErrCh <- fmt.Errorf("metrics server: %w", err):
				default:
				}
			}
		}()
	}
	return nil
}

// Run starts the server, blocks until ctx is cancelled or a listener error occurs,
// and performs a bounded graceful drain shutdown using Config.DrainTimeout.
func (s *Server) Run(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := s.Start(ctx); err != nil {
		return err
	}

	var serveErr error
	select {
	case <-ctx.Done():
	case serveErr = <-s.serveErrCh:
	}

	shutCtx, cancel := context.WithTimeout(context.Background(), s.cfg.DrainTimeout)
	defer cancel()
	shutErr := s.Shutdown(shutCtx)
	if serveErr != nil {
		return serveErr
	}
	return shutErr
}

// Shutdown immediately flips /readyz to 503, stops accepting new runs, drains in-flight
// HTTP requests and active streams up to ctx deadline, runs lease cleanup hooks,
// shuts down the shared Runtime cleanly, and removes any UDS socket file.
func (s *Server) Shutdown(ctx context.Context) error {
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), s.cfg.DrainTimeout)
		defer cancel()
	}

	s.BeginDrain()

	s.lifeMu.Lock()
	if s.closed {
		s.lifeMu.Unlock()
		return nil
	}
	s.closed = true
	bizSrv := s.businessServer
	metSrv := s.metricsServer
	udsPath := s.udsPath
	s.lifeMu.Unlock()

	// Cancel open SSE/WS stream contexts so http.Server.Shutdown unblocks promptly.
	s.streamCancel()

	var firstErr error
	recordErr := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}

	if bizSrv != nil {
		if err := bizSrv.Shutdown(ctx); err != nil {
			recordErr(err)
			_ = bizSrv.Close()
		}
	}
	if metSrv != nil {
		if err := metSrv.Shutdown(ctx); err != nil {
			recordErr(err)
			_ = metSrv.Close()
		}
	}

	// Ensure runtime & lease cleanup still get a bounded grace window even if HTTP drain
	// exhausted ctx (prevents leaking active runs/leases on shutdown deadline).
	cleanupCtx := ctx
	var cleanupCancel context.CancelFunc
	if cleanupCtx.Err() != nil {
		cleanupCtx, cleanupCancel = context.WithTimeout(context.Background(), 2*time.Second)
		defer cleanupCancel()
	}

	// Persist any live ask_user suspensions prior to runtime shutdown for cross-restart parity.
	s.snapshotLivePendingAskUsers()

	// Shut down the shared Runtime so active runs cancel, flush state, and release leases.
	if s.rt != nil {
		recordErr(s.rt.Shutdown(cleanupCtx))
	}

	// Wait for run watcher goroutines to finish releasing quotas and trackers.
	waitDone := make(chan struct{})
	go func() {
		s.bgWG.Wait()
		close(waitDone)
	}()
	select {
	case <-waitDone:
	case <-cleanupCtx.Done():
		recordErr(cleanupCtx.Err())
	}

	// Execute registered lease/sandbox/DTFS/MCP cleanup hooks.
	for _, hook := range s.cfg.LeaseCleanupHooks {
		if hook != nil {
			recordErr(hook(cleanupCtx))
		}
	}

	if s.ownsMCPServer && s.mcpServer != nil {
		recordErr(s.mcpServer.Close())
	}
	if udsPath != "" {
		_ = os.Remove(udsPath)
	}
	return firstErr
}

func (s *Server) snapshotLivePendingAskUsers() {
	s.stateMu.RLock()
	var live []*gag.RunHandle
	for _, runs := range s.activeUserRuns {
		for _, rh := range runs {
			live = append(live, rh)
		}
	}
	s.stateMu.RUnlock()

	for _, rh := range live {
		snap := rh.Snapshot()
		if snap.PendingAskUser != nil && snap.PendingAskUser.RequestID != "" {
			_ = s.askUserStore.SavePending(PendingAskUserRecord{
				OwnerID:   snap.OwnerID,
				SessionID: snap.SessionID,
				RunID:     snap.RunID,
				RequestID: snap.PendingAskUser.RequestID,
				Request:   *snap.PendingAskUser,
			})
		}
	}
}

func (s *Server) buildBusinessHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := s.cfg.Clock()
		ctx, tc, span := s.startRequestTrace(r)
		defer span.End()

		r = r.WithContext(ctx)
		w.Header().Set("X-Trace-Id", tc.TraceID)
		telemetry.InjectHTTP(ctx, w.Header())

		p := r.URL.Path

		// 1. Strict physical isolation: /metrics MUST return 404 + no-store on the business port!
		if p == "/metrics" || strings.HasPrefix(p, "/metrics/") {
			sw := newAPISecurityWriter(w, tc)
			writeJSON(sw, http.StatusNotFound, map[string]string{"error": "not_found"})
			s.recordRequestMetric("business", "metrics_blocked", sw.statusCode, start)
			return
		}

		// 2. Probes and machine-readable discovery endpoints.
		switch p {
		case "/healthz":
			sw := newAPISecurityWriter(w, tc)
			s.handleHealthz(sw, r)
			s.recordRequestMetric("business", "healthz", sw.statusCode, start)
			return
		case "/readyz":
			sw := newAPISecurityWriter(w, tc)
			s.handleReadyz(sw, r)
			s.recordRequestMetric("business", "readyz", sw.statusCode, start)
			return
		case "/openapi.json":
			sw := newAPISecurityWriter(w, tc)
			s.handleOpenAPI(sw, r)
			s.recordRequestMetric("business", "openapi", sw.statusCode, start)
			return
		case "/usage.md":
			sw := newAPISecurityWriter(w, tc)
			s.handleUsageMD(sw, r)
			s.recordRequestMetric("business", "usage", sw.statusCode, start)
			return
		}

		// 3. Streamable HTTP MCP endpoint (authenticate before body reading when auth is required).
		if p == "/mcp" || strings.HasPrefix(p, "/mcp/") {
			sw := newAPISecurityWriter(w, tc)
			if !s.cfg.Auth.AllowAnonymous {
				if _, authErr := s.auth.Authenticate(r, false, ""); authErr != nil {
					if errors.Is(authErr, tenant.ErrAppScopeMismatch) {
						writeJSON(sw, http.StatusForbidden, map[string]string{"error": "app_scope_mismatch"})
					} else if errors.Is(authErr, errURLTokenForbidden) {
						writeJSON(sw, http.StatusUnauthorized, map[string]string{"error": "url_token_forbidden"})
					} else {
						writeJSON(sw, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
					}
					s.recordRequestMetric("mcp", "mcp", sw.statusCode, start)
					return
				}
			}
			if !s.enforceMaxBody(sw, r, s.cfg.MaxBodyBytes) {
				s.recordRequestMetric("mcp", "mcp", sw.statusCode, start)
				return
			}
			s.mcpHandler.ServeHTTP(sw, r)
			s.recordRequestMetric("mcp", "mcp", sw.statusCode, start)
			return
		}

		// 4. Optional gRPC-compatible session control service (authenticates before body reading inside ServeHTTP).
		if s.cfg.EnableGRPC && strings.HasPrefix(p, GRPCServicePathPrefix) {
			sw := newAPISecurityWriter(w, tc)
			s.GRPC().ServeHTTP(sw, r)
			s.recordRequestMetric("grpc", "grpc", sw.statusCode, start)
			return
		}

		// 5. Primary /v1/* control plane and embedded /api/v1/* alias (NEVER falls through to SPA HTML!).
		if p == "/v1" || strings.HasPrefix(p, "/v1/") || p == "/api" || strings.HasPrefix(p, "/api/") {
			sw := newAPISecurityWriter(w, tc)
			routeLabel := s.serveControlPlane(sw, r)
			s.recordRequestMetric("api", routeLabel, sw.statusCode, start)
			return
		}

		// 6. Embedded Web UI static assets (preserves immutable/no-cache/304/404 no-store headers!).
		if s.staticHandler != nil {
			s.staticHandler.ServeHTTP(w, r)
			s.recordRequestMetric("ui", "static", http.StatusOK, start)
			return
		}

		sw := newAPISecurityWriter(w, tc)
		writeJSON(sw, http.StatusNotFound, map[string]string{"error": "not_found"})
		s.recordRequestMetric("business", "not_found", sw.statusCode, start)
	})
}

func (s *Server) buildMetricsHandler() http.Handler {
	promHandler := s.metricsReg.Handler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")

		switch r.URL.Path {
		case "/metrics":
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				w.Header().Set("Allow", "GET, HEAD")
				writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
				return
			}
			if s.cfg.Auth.MetricsAuth != nil && !s.cfg.Auth.MetricsAuth(r) {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
				return
			}
			if r.Method == http.MethodHead {
				w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
				w.WriteHeader(http.StatusOK)
				return
			}
			promHandler.ServeHTTP(w, r)
		case "/healthz":
			s.handleHealthz(w, r)
		default:
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
		}
	})
}

func (s *Server) startRequestTrace(r *http.Request) (context.Context, telemetry.TraceContext, telemetry.Span) {
	ctx := telemetry.ExtractHTTP(r.Context(), r.Header)
	tc, ok := telemetry.TraceFromContext(ctx)
	if !ok {
		tc = telemetry.TraceContext{
			TraceID: randomSecureHex(16),
			SpanID:  randomSecureHex(8),
			Flags:   0x01,
		}
		ctx = telemetry.ContextWithTrace(ctx, tc)
	}
	spanCtx, span := s.cfg.Tracer.Start(ctx, "http.server",
		telemetry.StringAttr("http.method", r.Method),
	)
	if spTC, ok := telemetry.TraceFromContext(spanCtx); ok {
		tc = spTC
	}
	return spanCtx, tc, span
}

func (s *Server) recordRequestMetric(surface, route string, status int, start time.Time) {
	if s.srvMetrics == nil {
		return
	}
	if s.srvMetrics.requestsTotal != nil {
		s.srvMetrics.requestsTotal.Inc(surface, route, strconv.Itoa(status))
	}
	if s.srvMetrics.requestDuration != nil {
		dur := s.cfg.Clock().Sub(start).Seconds()
		if dur < 0 {
			dur = 0
		}
		s.srvMetrics.requestDuration.Observe(dur, route)
	}
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	payload := map[string]any{
		"status":  "ok",
		"version": s.cfg.BuildInfo.Version,
		"variant": s.cfg.BuildInfo.Variant,
	}
	if r.Method == http.MethodHead {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		return
	}
	writeJSON(w, http.StatusOK, payload)
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}

	draining := s.IsDraining()
	schemaVer, storeOK := s.probeStoreHealth(r.Context())
	activeRuns := 0
	if s.rt != nil {
		activeRuns = s.rt.ActiveRunCount()
	}

	ready := !draining && storeOK && s.rt != nil
	statusLabel := "ready"
	httpStatus := http.StatusOK
	if draining {
		statusLabel = "draining"
		httpStatus = http.StatusServiceUnavailable
	} else if !ready {
		statusLabel = "not_ready"
		httpStatus = http.StatusServiceUnavailable
	}

	storeDep := "ok"
	if !storeOK {
		storeDep = "unhealthy"
	}
	runtimeDep := "ok"
	if draining {
		runtimeDep = "draining"
	}

	payload := map[string]any{
		"status":         statusLabel,
		"ready":          ready,
		"draining":       draining,
		"schema_version": schemaVer,
		"active_runs":    activeRuns,
		"store_ok":       storeOK,
		"dependencies": map[string]string{
			"store":   storeDep,
			"runtime": runtimeDep,
		},
	}

	if r.Method == http.MethodHead {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(httpStatus)
		return
	}
	writeJSON(w, httpStatus, payload)
}

func (s *Server) probeStoreHealth(ctx context.Context) (int, bool) {
	if s.cfg.StoreHealthCheck != nil {
		return s.cfg.StoreHealthCheck(ctx)
	}
	if s.cfg.Store != nil {
		if svp, ok := s.cfg.Store.(schemaVersionProvider); ok {
			ver, err := svp.SchemaVersion(ctx)
			if err != nil {
				return 0, false
			}
			return ver, true
		}
	}
	return s.cfg.SchemaVersion, true
}

func (s *Server) handleOpenAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	spec := s.BuildOpenAPISpec()
	if r.Method == http.MethodHead {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		return
	}
	writeJSON(w, http.StatusOK, spec)
}

func (s *Server) handleUsageMD(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	md := s.BuildUsageMarkdown()
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(md)))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = io.WriteString(w, md)
}

// enforceMaxBody wraps r.Body with http.MaxBytesReader and immediately rejects
// oversized bodies (both Content-Length and chunked) with HTTP 413 Payload Too Large.
func (s *Server) enforceMaxBody(w http.ResponseWriter, r *http.Request, limit int64) bool {
	if r.Body == nil || limit <= 0 {
		return true
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
		return true
	}
	if r.ContentLength > limit {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "payload_too_large"})
		return false
	}

	limited := http.MaxBytesReader(w, r.Body, limit)
	data, err := io.ReadAll(limited)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "payload_too_large"})
			return false
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "body_read_failed"})
		return false
	}
	r.Body = io.NopCloser(bytes.NewReader(data))
	return true
}

// apiSecurityWriter guarantees canonical security and cache headers on every API/probe/MCP response
// while preserving Flusher, Hijacker, and ResponseController Unwrap for zero-copy SSE/WS streaming.
type apiSecurityWriter struct {
	http.ResponseWriter
	tc          telemetry.TraceContext
	statusCode  int
	wroteHeader bool
}

func newAPISecurityWriter(w http.ResponseWriter, tc telemetry.TraceContext) *apiSecurityWriter {
	sw := &apiSecurityWriter{
		ResponseWriter: w,
		tc:             tc,
		statusCode:     http.StatusOK,
	}
	sw.applyHeaders()
	return sw
}

func (w *apiSecurityWriter) applyHeaders() {
	h := w.Header()
	h.Set("Cache-Control", "private, no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	if w.tc.TraceID != "" {
		h.Set("X-Trace-Id", w.tc.TraceID)
	}
}

func (w *apiSecurityWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.wroteHeader = true
		w.statusCode = code
		w.applyHeaders()
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *apiSecurityWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

func (w *apiSecurityWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *apiSecurityWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *apiSecurityWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.ErrUnsupported
	}
	return hj.Hijack()
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"marshal_error"}`))
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func writeNotFound(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte(`{"error":"not_found"}`))
}

func writeMappedServerError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, spi.ErrNotFound),
		errors.Is(err, gag.ErrSessionNotFound),
		errors.Is(err, gag.ErrRunNotFound),
		errors.Is(err, gag.ErrApprovalNotFound),
		errors.Is(err, gag.ErrAskUserNotFound),
		errors.Is(err, gag.ErrSubagentNotFound),
		errors.Is(err, gag.ErrDAGNodeNotFound):
		writeNotFound(w)
	case errors.Is(err, gag.ErrSessionArchived):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "conversation_archived"})
	case errors.Is(err, gag.ErrRunActive):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "run_already_active"})
	case errors.Is(err, spi.ErrConflict), errors.Is(err, gag.ErrSessionClosed):
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
	case errors.Is(err, gag.ErrInvalidArgument),
		errors.Is(err, gag.ErrInvalidTitle),
		errors.Is(err, gag.ErrInvalidDAGNode),
		errors.Is(err, gag.ErrInvalidCustomEvent):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
	case errors.Is(err, gag.ErrReadOnlyContext), errors.Is(err, spi.ErrReadOnlyAccount):
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "read_only_account"})
	default:
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal_error"})
	}
}

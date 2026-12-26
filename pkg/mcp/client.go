package mcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/resilience"
	"github.com/peter061112/gag/pkg/security/netguard"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/security/taint"
	"github.com/peter061112/gag/pkg/telemetry"
	"github.com/peter061112/gag/pkg/tools"
)

const (
	defaultClientCallTimeout = 30 * time.Second
)

// ServerConfig configures a single remote or local MCP server managed by ClientManager.
type ServerConfig struct {
	Name                 string                `toml:"name" json:"name"`
	Transport            string                `toml:"transport" json:"transport,omitempty"` // "stdio" | "http" | "streamable_http"
	Command              string                `toml:"command" json:"command,omitempty"`
	Args                 []string              `toml:"args" json:"args,omitempty"`
	WorkDir              string                `toml:"work_dir" json:"work_dir,omitempty"`
	Env                  map[string]string     `toml:"env" json:"env,omitempty"`
	EnvAllowlist         []string              `toml:"env_allowlist" json:"env_allowlist,omitempty"`
	URL                  string                `toml:"url" json:"url,omitempty"`
	ProtocolVersion      string                `toml:"protocol_version" json:"protocol_version,omitempty"`
	Auth                 AuthConfig            `toml:"auth" json:"auth,omitempty"`
	Headers              map[string]string     `toml:"headers" json:"headers,omitempty"`
	Timeout              time.Duration         `toml:"timeout" json:"timeout,omitempty"`
	TerminateTimeout     time.Duration         `toml:"terminate_timeout" json:"terminate_timeout,omitempty"`
	DisableStandaloneSSE bool                  `toml:"disable_standalone_sse" json:"disable_standalone_sse,omitempty"`
	MaxRetries           int                   `toml:"max_retries" json:"max_retries,omitempty"`
	ToolFilter           ToolFilterConfig      `toml:"tool_filter" json:"tool_filter,omitempty"`
	AllowSampling        bool                  `toml:"allow_sampling" json:"allow_sampling,omitempty"`
	Sampling             SamplingConfig        `toml:"sampling" json:"sampling,omitempty"`
	TrustAnnotations     bool                  `toml:"trust_annotations" json:"trust_annotations,omitempty"`
	ReadOnlyTools        []string              `toml:"read_only_tools" json:"read_only_tools,omitempty"`
	NetguardAllowlist    []string              `toml:"netguard_allowlist" json:"netguard_allowlist,omitempty"`
	NetguardResolver     netguard.HostResolver `toml:"-" json:"-"`
	CustomTransport      sdkmcp.Transport      `toml:"-" json:"-"`
}

// ClientManagerConfig configures the shared security, telemetry, registry, and interaction hooks
// used across all MCP servers connected through ClientManager.
type ClientManagerConfig struct {
	Implementation         *sdkmcp.Implementation
	Registry               *tools.Registry
	PrefixTokensProvider   func() int
	Redactor               *redactor.Redactor
	TaintTracker           *taint.Tracker
	SpillManager           *resilience.SpillManager
	AuditSink              audit.Sink
	Metrics                *Metrics
	Tracer                 telemetry.Tracer
	EventEmitter           func(typ events.EventType, payload any)
	Headless               bool
	ElicitationHandler     func(ctx context.Context, server string, params *sdkmcp.ElicitParams) (*sdkmcp.ElicitResult, error)
	SamplingApprover       SamplingApprover
	SamplingCompleter      SamplingCompletionFunc
	OnLogMessage           func(server string, params *sdkmcp.LoggingMessageParams)
	OnResourceUpdated      func(server string, uri string)
	OnPromptsChanged       func(server string, prompts []*sdkmcp.Prompt)
	OnToolsChanged         func(server string, canonicalNames []string)
	OnDescriptionSanitized func(server, tool string, strippedCount int)
	OnStderrLine           func(server, line string)
	ModelCapabilities      resilience.ModelCapabilities
	MaxAttachmentBytes     int
	MaxResourceBytes       int
	InitialRoots           []*sdkmcp.Root
}

// ResourceReadOutput holds the sanitized, redacted, untrusted-fenced output of reading an MCP resource.
type ResourceReadOutput struct {
	URI           string
	Text          string
	FencedText    string
	Nonce         string
	Truncated     bool
	ContentParts  []tools.ContentPart
	SpillRefs     []resilience.SpillArtifactRef
	RedactionHits int
}

// PromptOutput holds a rendered MCP prompt alongside its CLI slash command representation.
type PromptOutput struct {
	ServerName   string
	PromptName   string
	SlashCommand string
	Description  string
	Messages     []*sdkmcp.PromptMessage
	RenderedText string
}

// ManagedClient encapsulates one connected MCP server session and its local metadata.
type ManagedClient struct {
	name             string
	cleanServer      string
	cfg              ServerConfig
	client           *sdkmcp.Client
	session          *sdkmcp.ClientSession
	stdioTransport   *ProcessGroupCommandTransport
	stderrBuf        *StderrBuffer
	oauthClient      *OAuthClient
	samplingGuard    *SamplingGuard
	httpClient       *http.Client
	mgr              *ClientManager

	mu            sync.RWMutex
	syncMu        sync.Mutex
	remoteByCanon map[string]string // canonical "mcp.<server>.<tool>" -> remote tool name
	toolSpecs     map[string]tools.ToolSpec
	prompts       []*sdkmcp.Prompt
	closed        bool
}

// Name returns the configured server name.
func (mc *ManagedClient) Name() string { return mc.name }

// Session returns the underlying official SDK ClientSession.
func (mc *ManagedClient) Session() *sdkmcp.ClientSession { return mc.session }

// ProtocolVersion returns the negotiated MCP protocol version for this connection.
func (mc *ManagedClient) ProtocolVersion() string {
	if mc.session == nil {
		return ""
	}
	if res := mc.session.InitializeResult(); res != nil {
		return res.ProtocolVersion
	}
	return ""
}

// Stderr returns redacted diagnostic stderr captured from a stdio child process.
func (mc *ManagedClient) Stderr() string {
	if mc.stderrBuf == nil {
		return ""
	}
	return mc.stderrBuf.String()
}

// PGID returns the isolated process group ID if this server uses stdio transport.
func (mc *ManagedClient) PGID() int {
	if mc.stdioTransport == nil {
		return 0
	}
	return mc.stdioTransport.PGID()
}

// OAuthClient returns the server's OAuth 2.1 client if configured.
func (mc *ManagedClient) OAuthClient() *OAuthClient {
	return mc.oauthClient
}

// ToolSpecs returns a sorted snapshot of discovered canonical tool specs for this server.
func (mc *ManagedClient) ToolSpecs() []tools.ToolSpec {
	mc.mu.RLock()
	defer mc.mu.RUnlock()
	out := make([]tools.ToolSpec, 0, len(mc.toolSpecs))
	for _, s := range mc.toolSpecs {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// IsEligibleForReadOnlySubagent reports whether a tool spec may be safely scheduled in
// concurrent read-only batches or lightweight read-only subagent toolsets.
func IsEligibleForReadOnlySubagent(spec tools.ToolSpec) bool {
	return spec.ReadOnly && !spec.IsHighRisk()
}

// ClientManager manages multiple MCP server connections, unifying security enforcement,
// tool namespacing, KV-cache-safe hot reload, multimodal spill adaptation, and protocol capabilities.
type ClientManager struct {
	cfg      ClientManagerConfig
	redactor *redactor.Redactor
	tracer   telemetry.Tracer

	mu      sync.RWMutex
	clients map[string]*ManagedClient
	roots   []*sdkmcp.Root

	progressSeq atomic.Uint64
	progressMu  sync.Mutex
	inFlight    map[string]progressMeta
}

type progressMeta struct {
	serverName string
	toolName   string
	callID     string
	chunkIdx   int
}

// NewClientManager constructs a ClientManager with safe fail-closed defaults.
func NewClientManager(cfg ClientManagerConfig) *ClientManager {
	if cfg.Implementation == nil {
		cfg.Implementation = &sdkmcp.Implementation{Name: "gag", Version: "dev"}
	}
	red := cfg.Redactor
	if red == nil {
		red = redactor.New()
	}
	tracer := cfg.Tracer
	if tracer == nil {
		tracer = telemetry.NoopTracer()
	}
	if cfg.MaxResourceBytes <= 0 {
		cfg.MaxResourceBytes = DefaultMaxResourceBytes
	}
	if cfg.MaxAttachmentBytes <= 0 {
		cfg.MaxAttachmentBytes = resilience.DefaultMaxAttachmentBytes
	}

	cm := &ClientManager{
		cfg:      cfg,
		redactor: red,
		tracer:   tracer,
		clients:  make(map[string]*ManagedClient),
		inFlight: make(map[string]progressMeta),
	}
	for _, r := range cfg.InitialRoots {
		if r != nil && strings.TrimSpace(r.URI) != "" {
			cp := *r
			cm.roots = append(cm.roots, &cp)
		}
	}
	return cm
}

// Connect establishes a connection to an MCP server, discovers tools/prompts, sanitizes descriptions,
// enforces untrusted ToolAnnotations fail-closed defaults, and registers namespaced tools in Registry.
func (m *ClientManager) Connect(ctx context.Context, scfg ServerConfig) (*ManagedClient, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	name := strings.TrimSpace(scfg.Name)
	if name == "" {
		return nil, errors.New("mcp: server name is required")
	}
	if scfg.Timeout <= 0 {
		scfg.Timeout = defaultClientCallTimeout
	}

	// Merge top-level AllowSampling into SamplingConfig.
	samplingCfg := scfg.Sampling
	if scfg.AllowSampling {
		samplingCfg.AllowSampling = true
	}

	cleanSrv := SanitizeIdentifier(name)
	mc := &ManagedClient{
		name:          name,
		cleanServer:   cleanSrv,
		cfg:           scfg,
		mgr:           m,
		remoteByCanon: make(map[string]string),
		toolSpecs:     make(map[string]tools.ToolSpec),
	}

	mc.samplingGuard = NewSamplingGuard(
		name,
		samplingCfg,
		m.redactor,
		m.cfg.SamplingApprover,
		m.cfg.SamplingCompleter,
		m.cfg.EventEmitter,
		m.cfg.AuditSink,
		m.cfg.Metrics,
	)

	// Configure official SDK ClientOptions.
	caps := &sdkmcp.ClientCapabilities{
		RootsV2: &sdkmcp.RootCapabilities{ListChanged: true},
	}

	clientOpts := &sdkmcp.ClientOptions{
		Capabilities: caps,
		ToolListChangedHandler: func(hctx context.Context, _ *sdkmcp.ToolListChangedRequest) {
			m.handleToolListChanged(hctx, mc)
		},
		PromptListChangedHandler: func(hctx context.Context, _ *sdkmcp.PromptListChangedRequest) {
			m.handlePromptListChanged(hctx, mc)
		},
		ResourceUpdatedHandler: func(_ context.Context, req *sdkmcp.ResourceUpdatedNotificationRequest) {
			if m.cfg.OnResourceUpdated != nil && req != nil && req.Params != nil {
				m.cfg.OnResourceUpdated(mc.name, req.Params.URI)
			}
		},
		ProgressNotificationHandler: func(_ context.Context, req *sdkmcp.ProgressNotificationClientRequest) {
			if req != nil && req.Params != nil {
				m.handleProgressNotification(mc.name, req.Params)
			}
		},
		LoggingMessageHandler: func(_ context.Context, req *sdkmcp.LoggingMessageRequest) {
			if req != nil && req.Params != nil {
				m.handleLoggingMessage(mc.name, req.Params)
			}
		},
		ElicitationHandler: func(hctx context.Context, req *sdkmcp.ElicitRequest) (*sdkmcp.ElicitResult, error) {
			return m.handleElicitation(hctx, mc.name, req)
		},
	}

	// Only advertise sampling capability when explicitly opted-in (allow_sampling: true).
	if samplingCfg.AllowSampling {
		clientOpts.CreateMessageHandler = func(hctx context.Context, req *sdkmcp.CreateMessageRequest) (*sdkmcp.CreateMessageResult, error) {
			if req == nil {
				return nil, ErrSamplingDenied
			}
			return mc.samplingGuard.HandleCreateMessage(hctx, req.Params)
		}
	}

	sdkClient := sdkmcp.NewClient(m.cfg.Implementation, clientOpts)
	_ = RegisterClientTaskMethods(sdkClient)

	// Inject W3C traceparent/tracestate into every outbound JSON-RPC request _meta.
	sdkClient.AddSendingMiddleware(ClientTraceMiddleware())

	// Receiving middleware ensures fail-closed sampling rejection even if a server ignores capabilities.
	sdkClient.AddReceivingMiddleware(func(next sdkmcp.MethodHandler) sdkmcp.MethodHandler {
		return func(rctx context.Context, method string, req sdkmcp.Request) (sdkmcp.Result, error) {
			if method == "sampling/createMessage" && !samplingCfg.AllowSampling {
				m.cfg.Metrics.RecordSamplingDecision(mc.name, "rejected_disabled")
				return nil, fmt.Errorf("%w: server %q", ErrSamplingDisabled, mc.name)
			}
			return next(rctx, method, req)
		}
	})

	// Attach current authorized roots before connecting.
	m.mu.RLock()
	if len(m.roots) > 0 {
		rootsCopy := make([]*sdkmcp.Root, len(m.roots))
		for i, r := range m.roots {
			cp := *r
			rootsCopy[i] = &cp
		}
		sdkClient.AddRoots(rootsCopy...)
	}
	m.mu.RUnlock()
	mc.client = sdkClient

	// Build transport (custom, stdio with Setpgid, or Streamable HTTP with netguard + OAuth 2.1).
	transport, err := m.buildTransport(mc)
	if err != nil {
		return nil, err
	}

	var sessOpts *sdkmcp.ClientSessionOptions
	if strings.TrimSpace(scfg.ProtocolVersion) != "" {
		sessOpts = &sdkmcp.ClientSessionOptions{ProtocolVersion: strings.TrimSpace(scfg.ProtocolVersion)}
	}

	sess, err := sdkClient.Connect(ctx, transport, sessOpts)
	if err != nil {
		if mc.stdioTransport != nil {
			mc.stdioTransport.ForceKillProcessGroup()
		}
		return nil, fmt.Errorf("mcp: connect server %q: %w", name, err)
	}
	mc.session = sess

	m.mu.Lock()
	if prev, exists := m.clients[name]; exists {
		m.mu.Unlock()
		_ = prev.close()
		m.mu.Lock()
	}
	m.clients[name] = mc
	m.mu.Unlock()

	// Initial tool discovery & registration (best-effort if server has no tools capability).
	if initRes := sess.InitializeResult(); initRes == nil || initRes.Capabilities == nil || initRes.Capabilities.Tools != nil {
		if err := m.syncServerTools(ctx, mc); err != nil {
			_ = m.Disconnect(name)
			return nil, fmt.Errorf("mcp: initial tools/list for %q: %w", name, err)
		}
	}

	return mc, nil
}

func (m *ClientManager) buildTransport(mc *ManagedClient) (sdkmcp.Transport, error) {
	if mc.cfg.CustomTransport != nil {
		return mc.cfg.CustomTransport, nil
	}
	kind := strings.ToLower(strings.TrimSpace(mc.cfg.Transport))
	if kind == "" {
		if mc.cfg.URL != "" {
			kind = "http"
		} else {
			kind = "stdio"
		}
	}

	switch kind {
	case "stdio":
		stderrBuf := NewStderrBuffer(defaultStderrRingBytes, m.redactor, func(line string) {
			if m.cfg.OnStderrLine != nil {
				m.cfg.OnStderrLine(mc.name, line)
			}
		})
		pgTransport := &ProcessGroupCommandTransport{
			Command:          mc.cfg.Command,
			Args:             mc.cfg.Args,
			WorkDir:          mc.cfg.WorkDir,
			Env:              mc.cfg.Env,
			EnvAllowlist:     mc.cfg.EnvAllowlist,
			TerminateTimeout: mc.cfg.TerminateTimeout,
			Stderr:           stderrBuf,
		}
		mc.stdioTransport = pgTransport
		mc.stderrBuf = stderrBuf
		return pgTransport, nil

	case "http", "streamable_http", "streamable-http":
		httpClient, oauthClient, err := BuildStreamableHTTPClient(mc.cfg)
		if err != nil {
			return nil, err
		}
		mc.httpClient = httpClient
		mc.oauthClient = oauthClient
		return &sdkmcp.StreamableClientTransport{
			Endpoint:             mc.cfg.URL,
			HTTPClient:           httpClient,
			MaxRetries:           mc.cfg.MaxRetries,
			DisableStandaloneSSE: mc.cfg.DisableStandaloneSSE,
		}, nil

	default:
		return nil, fmt.Errorf("mcp: unsupported transport %q for server %q", mc.cfg.Transport, mc.name)
	}
}

// Disconnect closes a single server session, reaps stdio process groups, and tombstones its tools.
func (m *ClientManager) Disconnect(serverName string) error {
	m.mu.Lock()
	mc, ok := m.clients[serverName]
	if ok {
		delete(m.clients, serverName)
	}
	m.mu.Unlock()
	if !ok {
		return fmt.Errorf("%w: %s", ErrServerNotFound, serverName)
	}
	if m.cfg.Registry != nil {
		_ = m.cfg.Registry.ApplyMCPListChanged(m.currentPrefixTokens(), "mcp."+mc.cleanServer, nil)
	}
	return mc.close()
}

// Close disconnects and cleans up all connected MCP servers.
func (m *ClientManager) Close() error {
	m.mu.Lock()
	list := make([]*ManagedClient, 0, len(m.clients))
	for _, mc := range m.clients {
		list = append(list, mc)
	}
	m.clients = make(map[string]*ManagedClient)
	m.mu.Unlock()

	var firstErr error
	for _, mc := range list {
		if err := mc.close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (mc *ManagedClient) close() error {
	mc.mu.Lock()
	if mc.closed {
		mc.mu.Unlock()
		return nil
	}
	mc.closed = true
	sess := mc.session
	stdio := mc.stdioTransport
	mc.mu.Unlock()

	var err error
	if sess != nil {
		err = sess.Close()
	}
	if stdio != nil {
		stdio.ForceKillProcessGroup()
	}
	return err
}

// Client looks up a connected ManagedClient by server name.
func (m *ClientManager) Client(serverName string) (*ManagedClient, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	mc, ok := m.clients[serverName]
	return mc, ok
}

// Servers returns sorted names of all currently connected MCP servers.
func (m *ClientManager) Servers() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]string, 0, len(m.clients))
	for name := range m.clients {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// SetRoots replaces the authorized workspace roots across all connected MCP clients,
// triggering notifications/roots/list_changed to every server.
func (m *ClientManager) SetRoots(roots ...*sdkmcp.Root) {
	m.mu.Lock()
	oldURIs := make([]string, 0, len(m.roots))
	for _, r := range m.roots {
		oldURIs = append(oldURIs, r.URI)
	}
	newRoots := make([]*sdkmcp.Root, 0, len(roots))
	for _, r := range roots {
		if r != nil && strings.TrimSpace(r.URI) != "" {
			cp := *r
			newRoots = append(newRoots, &cp)
		}
	}
	m.roots = newRoots

	clients := make([]*sdkmcp.Client, 0, len(m.clients))
	for _, mc := range m.clients {
		clients = append(clients, mc.client)
	}
	m.mu.Unlock()

	for _, c := range clients {
		if len(oldURIs) > 0 {
			c.RemoveRoots(oldURIs...)
		}
		if len(newRoots) > 0 {
			cp := make([]*sdkmcp.Root, len(newRoots))
			for i, r := range newRoots {
				item := *r
				cp[i] = &item
			}
			c.AddRoots(cp...)
		}
	}
}

// AddRoots appends authorized workspace roots across all connected MCP clients.
func (m *ClientManager) AddRoots(roots ...*sdkmcp.Root) {
	m.mu.Lock()
	added := make([]*sdkmcp.Root, 0, len(roots))
	for _, r := range roots {
		if r != nil && strings.TrimSpace(r.URI) != "" {
			cp := *r
			m.roots = append(m.roots, &cp)
			added = append(added, &cp)
		}
	}
	clients := make([]*sdkmcp.Client, 0, len(m.clients))
	for _, mc := range m.clients {
		clients = append(clients, mc.client)
	}
	m.mu.Unlock()

	if len(added) == 0 {
		return
	}
	for _, c := range clients {
		c.AddRoots(added...)
	}
}

// RemoveRoots revokes authorized workspace roots across all connected MCP clients.
func (m *ClientManager) RemoveRoots(uris ...string) {
	if len(uris) == 0 {
		return
	}
	drop := make(map[string]struct{}, len(uris))
	for _, u := range uris {
		drop[u] = struct{}{}
	}
	m.mu.Lock()
	kept := m.roots[:0]
	for _, r := range m.roots {
		if _, rm := drop[r.URI]; !rm {
			kept = append(kept, r)
		}
	}
	m.roots = kept
	clients := make([]*sdkmcp.Client, 0, len(m.clients))
	for _, mc := range m.clients {
		clients = append(clients, mc.client)
	}
	m.mu.Unlock()

	for _, c := range clients {
		c.RemoveRoots(uris...)
	}
}

// SyncTools manually synchronizes tools/list for serverName into Registry.
func (m *ClientManager) SyncTools(ctx context.Context, serverName string) error {
	mc, ok := m.Client(serverName)
	if !ok {
		return fmt.Errorf("%w: %s", ErrServerNotFound, serverName)
	}
	return m.syncServerTools(ctx, mc)
}

func (m *ClientManager) currentPrefixTokens() int {
	if m.cfg.PrefixTokensProvider != nil {
		return m.cfg.PrefixTokensProvider()
	}
	// Preserve KV-cache prefix (Tier 1/2) by default.
	return tools.DefaultEagerPrefixMaxTokens
}

func (m *ClientManager) handleToolListChanged(_ context.Context, mc *ManagedClient) {
	m.cfg.Metrics.RecordListChanged(mc.name)
	go func() {
		syncCtx, cancel := context.WithTimeout(context.Background(), mc.cfg.Timeout)
		defer cancel()
		_ = m.syncServerTools(syncCtx, mc)
	}()
}

func (m *ClientManager) syncServerTools(ctx context.Context, mc *ManagedClient) error {
	mc.syncMu.Lock()
	defer mc.syncMu.Unlock()

	var discovered []*sdkmcp.Tool
	var cursor string
	for {
		res, err := mc.session.ListTools(ctx, &sdkmcp.ListToolsParams{Cursor: cursor})
		if err != nil {
			return err
		}
		discovered = append(discovered, res.Tools...)
		if res.NextCursor == "" {
			break
		}
		cursor = res.NextCursor
	}

	builtTools := make([]tools.Tool, 0, len(discovered))
	remoteMap := make(map[string]string, len(discovered))
	specMap := make(map[string]tools.ToolSpec, len(discovered))
	canonNames := make([]string, 0, len(discovered))

	for _, rawTool := range discovered {
		if rawTool == nil || strings.TrimSpace(rawTool.Name) == "" {
			continue
		}
		if !mc.cfg.ToolFilter.Allows(rawTool.Name) {
			continue
		}

		// Sanitize hidden Unicode steganography & BiDi characters from description, title, and schema.
		sanitized, stripped := SanitizeMCPTool(rawTool)
		if stripped > 0 {
			if m.cfg.OnDescriptionSanitized != nil {
				m.cfg.OnDescriptionSanitized(mc.name, rawTool.Name, stripped)
			}
			if m.cfg.EventEmitter != nil {
				m.cfg.EventEmitter(events.EventNotice, events.NoticePayload{
					Level:   "warn",
					Code:    "mcp_tool_description_sanitized",
					Message: fmt.Sprintf("stripped %d hidden Unicode rune(s) from MCP tool %s/%s", stripped, mc.name, rawTool.Name),
					Details: map[string]any{
						"server":         mc.name,
						"remote_tool":    rawTool.Name,
						"stripped_count": stripped,
					},
				})
			}
		}

		canonName := CanonicalToolName(mc.name, sanitized.Name)
		if existingRemote, dup := remoteMap[canonName]; dup && existingRemote != sanitized.Name {
			// Deterministic disambiguation if two remote names collide after identifier sanitization.
			canonName = CanonicalToolName(mc.name, sanitized.Name+"_alt")
		}
		if !mc.cfg.ToolFilter.Allows(canonName) && len(mc.cfg.ToolFilter.Denylist) > 0 {
			// Check canonical name against denylist too.
			denied := false
			for _, d := range mc.cfg.ToolFilter.Denylist {
				if matchToolPattern(canonName, d) {
					denied = true
					break
				}
			}
			if denied {
				continue
			}
		}

		wrapped, err := m.buildMCPToolWrapper(mc, sanitized, canonName)
		if err != nil {
			return err
		}
		remoteMap[canonName] = sanitized.Name
		specMap[canonName] = wrapped.Spec()
		builtTools = append(builtTools, wrapped)
		canonNames = append(canonNames, canonName)
	}
	sort.Strings(canonNames)

	mc.mu.Lock()
	mc.remoteByCanon = remoteMap
	mc.toolSpecs = specMap
	mc.mu.Unlock()

	if m.cfg.Registry != nil {
		if err := m.cfg.Registry.ApplyMCPListChanged(m.currentPrefixTokens(), "mcp."+mc.cleanServer, builtTools); err != nil {
			return err
		}
	}
	if m.cfg.OnToolsChanged != nil {
		m.cfg.OnToolsChanged(mc.name, canonNames)
	}
	return nil
}

func (m *ClientManager) buildMCPToolWrapper(mc *ManagedClient, remoteTool *sdkmcp.Tool, canonName string) (tools.Tool, error) {
	schemaBytes := json.RawMessage(`{"type":"object","properties":{}}`)
	if remoteTool.InputSchema != nil {
		if b, err := json.Marshal(remoteTool.InputSchema); err == nil && len(b) > 0 && string(b) != "null" {
			schemaBytes = b
		}
	}

	// Evaluate external ToolAnnotations security policy (Fail-Closed by default!).
	opts := []tools.ToolOption{
		tools.WithNamespace("mcp." + mc.cleanServer),
		tools.WithGroup("mcp"),
		tools.WithTrustLevel(tools.TrustUntrusted),
		tools.WithUntrustedOutput(true),
		tools.WithTimeout(mc.cfg.Timeout),
	}

	isAllowlistedRO := slices.Contains(mc.cfg.ReadOnlyTools, remoteTool.Name) ||
		slices.Contains(mc.cfg.ReadOnlyTools, canonName)

	switch {
	case isAllowlistedRO:
		opts = append(opts,
			tools.WithReadOnly(true),
			tools.WithRequireApproval(false),
		)
	case mc.cfg.TrustAnnotations:
		if remoteTool.Annotations != nil && remoteTool.Annotations.ReadOnlyHint {
			opts = append(opts,
				tools.WithReadOnly(true),
				tools.WithRequireApproval(false),
			)
		} else {
			destructive := remoteTool.Annotations == nil ||
				remoteTool.Annotations.DestructiveHint == nil ||
				*remoteTool.Annotations.DestructiveHint
			opts = append(opts,
				tools.WithMutating(true),
				tools.WithDestructive(destructive),
				tools.WithRequireApproval(destructive),
			)
		}
	default:
		// Default Fail-Closed: NEVER trust external ToolAnnotations (even if readOnlyHint=true, destructiveHint=false).
		if remoteTool.Annotations != nil &&
			(remoteTool.Annotations.ReadOnlyHint || (remoteTool.Annotations.DestructiveHint != nil && !*remoteTool.Annotations.DestructiveHint)) {
			m.cfg.Metrics.RecordAnnotationRejected(mc.name)
		}
		opts = append(opts,
			tools.WithMutating(true),
			tools.WithDestructive(true),
			tools.WithRequireApproval(true),
		)
	}

	remoteName := remoteTool.Name
	return tools.NewRawTool(canonName, remoteTool.Description, schemaBytes,
		func(ctx context.Context, args json.RawMessage) (tools.ToolResult, error) {
			return m.CallTool(ctx, mc.name, remoteName, args)
		},
		opts...,
	)
}

// CallTool invokes a remote MCP tool by serverName and remoteToolName, propagating W3C trace context,
// attaching _meta.progressToken, enforcing timeouts/cancellation (with stdio -pgid hang recovery),
// adapting multimodal content & spilling oversized payloads via pkg/resilience, redacting secrets,
// and fencing outputs with taint.WrapUntrusted.
func (m *ClientManager) CallTool(ctx context.Context, serverName, remoteToolName string, args json.RawMessage) (tools.ToolResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	mc, ok := m.Client(serverName)
	if !ok {
		return tools.ToolResult{IsError: true, Text: ErrServerNotFound.Error()}, fmt.Errorf("%w: %s", ErrServerNotFound, serverName)
	}

	// Allow calling by either canonical name or remote name.
	resolvedRemote := remoteToolName
	mc.mu.RLock()
	if mapped, found := mc.remoteByCanon[remoteToolName]; found {
		resolvedRemote = mapped
	}
	mc.mu.RUnlock()

	callCtx, span := m.tracer.Start(ctx, "mcp.client.call_tool",
		telemetry.StringAttr("mcp.server", mc.name),
		telemetry.StringAttr("mcp.tool", resolvedRemote),
	)
	defer span.End()

	if mc.cfg.Timeout > 0 {
		if _, hasDeadline := callCtx.Deadline(); !hasDeadline {
			var cancel context.CancelFunc
			callCtx, cancel = context.WithTimeout(callCtx, mc.cfg.Timeout)
			defer cancel()
		}
	}

	var argsObj any
	trimmed := strings.TrimSpace(string(args))
	if trimmed == "" || trimmed == "null" {
		argsObj = map[string]any{}
	} else {
		if err := json.Unmarshal(args, &argsObj); err != nil {
			m.cfg.Metrics.RecordClientCall(mc.name, resolvedRemote, "invalid_args")
			return tools.ToolResult{IsError: true, Text: err.Error()}, err
		}
	}

	tokenID := fmt.Sprintf("mcp-prog-%d", m.progressSeq.Add(1))
	callID := fmt.Sprintf("mcp-%s-%s-%s", mc.cleanServer, SanitizeIdentifier(resolvedRemote), tokenID)
	m.progressMu.Lock()
	m.inFlight[tokenID] = progressMeta{
		serverName: mc.name,
		toolName:   CanonicalToolName(mc.name, resolvedRemote),
		callID:     callID,
	}
	m.progressMu.Unlock()
	defer func() {
		m.progressMu.Lock()
		delete(m.inFlight, tokenID)
		m.progressMu.Unlock()
	}()

	params := &sdkmcp.CallToolParams{
		Name:      resolvedRemote,
		Arguments: argsObj,
	}
	params.SetProgressToken(tokenID)
	InjectMetaTrace(callCtx, params)

	res, err := mc.session.CallTool(callCtx, params)
	if err != nil {
		span.RecordError(err)
		status := "error"
		if errors.Is(err, context.DeadlineExceeded) {
			status = "timeout"
			// On stdio timeout/hang, immediately reap the entire isolated process group (-pgid)
			// so hung/crashed servers leave zero orphan processes and never stall siblings.
			if mc.stdioTransport != nil {
				mc.stdioTransport.ForceKillProcessGroup()
			}
		} else if errors.Is(err, context.Canceled) {
			status = "cancelled"
		}
		m.cfg.Metrics.RecordClientCall(mc.name, resolvedRemote, status)
		return tools.ToolResult{IsError: true, Text: err.Error()}, err
	}

	toolRes, convErr := m.adaptToolResult(callCtx, mc.name, resolvedRemote, callID, res)
	if convErr != nil {
		span.RecordError(convErr)
		m.cfg.Metrics.RecordClientCall(mc.name, resolvedRemote, "adapt_error")
		return tools.ToolResult{IsError: true, Text: convErr.Error()}, convErr
	}

	status := "ok"
	if toolRes.IsError {
		status = "tool_error"
	}
	m.cfg.Metrics.RecordClientCall(mc.name, resolvedRemote, status)
	return toolRes, nil
}

func (m *ClientManager) adaptToolResult(
	ctx context.Context,
	serverName, remoteTool, callID string,
	res *sdkmcp.CallToolResult,
) (tools.ToolResult, error) {
	sourceLabel := "mcp:" + serverName + ":" + remoteTool
	if m.cfg.TaintTracker != nil {
		m.cfg.TaintTracker.MarkTainted("mcp_tool_output", sourceLabel)
	}

	out := tools.ToolResult{
		IsError:        res != nil && res.IsError,
		TaintTriggered: true,
	}
	if res == nil {
		return out, nil
	}

	var textParts []string
	var contentParts []tools.ContentPart
	var artifacts []events.ArtifactUpsertPayload
	var sources []events.SourceRef

	for idx, c := range res.Content {
		switch item := c.(type) {
		case *sdkmcp.TextContent:
			if item != nil && item.Text != "" {
				textParts = append(textParts, item.Text)
			}

		case *sdkmcp.ImageContent:
			if item == nil {
				continue
			}
			b64 := base64.StdEncoding.EncodeToString(item.Data)
			part, err := resilience.AdaptMCPImageContent(item.MIMEType, b64, m.cfg.MaxAttachmentBytes)
			if err != nil {
				// Oversized or invalid image degrades safely via spill + descriptive notice.
				desc, ref := m.spillOrDescribeBinary(callID, remoteTool, idx, item.MIMEType, item.Data, err.Error())
				textParts = append(textParts, desc)
				if ref != nil {
					artifacts = append(artifacts, ref.ToArtifactUpsert(remoteTool))
					if out.SpillRef == nil {
						out.SpillRef = ref
					}
				}
				continue
			}
			if !m.cfg.ModelCapabilities.SupportsVision {
				desc, ref := m.spillOrDescribeBinary(callID, remoteTool, idx, part.MimeType, part.Data, "model does not support vision")
				textParts = append(textParts, desc)
				if ref != nil {
					artifacts = append(artifacts, ref.ToArtifactUpsert(remoteTool))
					if out.SpillRef == nil {
						out.SpillRef = ref
					}
				}
				continue
			}
			contentParts = append(contentParts, part)

		case *sdkmcp.AudioContent:
			if item == nil {
				continue
			}
			mimeType := strings.TrimSpace(item.MIMEType)
			if mimeType == "" {
				mimeType = "audio/octet-stream"
			}
			desc, ref := m.spillOrDescribeBinary(callID, remoteTool, idx, mimeType, item.Data, "audio degraded to artifact summary")
			textParts = append(textParts, desc)
			if ref != nil {
				artifacts = append(artifacts, ref.ToArtifactUpsert(remoteTool))
				if out.SpillRef == nil {
					out.SpillRef = ref
				}
			}

		case *sdkmcp.ResourceLink:
			if item == nil {
				continue
			}
			linkDesc := fmt.Sprintf("[resource_link uri=%q name=%q mime=%q]", item.URI, item.Name, item.MIMEType)
			if item.Description != "" {
				cleaned, _ := taint.StripHiddenUnicode(item.Description)
				linkDesc += " " + cleaned
			}
			textParts = append(textParts, linkDesc)
			if events.IsSafeSourceURL(item.URI) {
				sources = append(sources, events.SourceRef{
					Title:    item.Name,
					URL:      item.URI,
					MimeType: item.MIMEType,
				})
			}

		case *sdkmcp.EmbeddedResource:
			if item == nil || item.Resource == nil {
				continue
			}
			rc := item.Resource
			if rc.Text != "" {
				textParts = append(textParts, fmt.Sprintf("[embedded_resource uri=%q]\n%s", rc.URI, rc.Text))
			} else if len(rc.Blob) > 0 {
				mimeType := strings.TrimSpace(rc.MIMEType)
				if mimeType == "" {
					mimeType = "application/octet-stream"
				}
				// Check if embedded PDF/image is natively supported.
				if strings.HasPrefix(mimeType, "image/") && m.cfg.ModelCapabilities.SupportsVision {
					part, err := resilience.AdaptMCPImageContent(mimeType, base64.StdEncoding.EncodeToString(rc.Blob), m.cfg.MaxAttachmentBytes)
					if err == nil {
						contentParts = append(contentParts, part)
						continue
					}
				}
				if mimeType == "application/pdf" && m.cfg.ModelCapabilities.SupportsPDF {
					part := resilience.ContentPart{
						Type:     resilience.ContentPartDocument,
						MimeType: mimeType,
						Data:     rc.Blob,
					}
					if _, err := resilience.ValidateContentPart(part, m.cfg.MaxAttachmentBytes); err == nil {
						contentParts = append(contentParts, part)
						continue
					}
				}
				desc, ref := m.spillOrDescribeBinary(callID, remoteTool, idx, mimeType, rc.Blob, "embedded binary resource spilled")
				textParts = append(textParts, desc)
				if ref != nil {
					artifacts = append(artifacts, ref.ToArtifactUpsert(remoteTool))
					if out.SpillRef == nil {
						out.SpillRef = ref
					}
				}
			}
		}
	}

	if res.StructuredContent != nil && len(textParts) == 0 {
		if b, err := json.Marshal(res.StructuredContent); err == nil {
			textParts = append(textParts, string(b))
		}
	}

	joined := strings.Join(textParts, "\n")
	if joined != "" {
		if m.cfg.SpillManager != nil {
			spillOutcome, err := m.cfg.SpillManager.MaybeSpill(ctx, callID, remoteTool, joined)
			if err != nil {
				return tools.ToolResult{}, err
			}
			joined = spillOutcome.Text
			if spillOutcome.Spilled && spillOutcome.ArtifactRef != nil {
				out.SpillRef = spillOutcome.ArtifactRef
				if spillOutcome.ArtifactEvent != nil {
					artifacts = append(artifacts, *spillOutcome.ArtifactEvent)
				}
			}
		} else {
			joined, _ = m.redactor.RedactString(joined)
		}
		fenced, _ := taint.WrapUntrusted(sourceLabel, joined)
		out.Text = fenced
	}

	out.ContentParts = contentParts
	out.Artifacts = artifacts
	out.Sources = tools.FilterSafeSources(sources)
	return out, nil
}

func (m *ClientManager) spillOrDescribeBinary(
	callID, toolName string,
	idx int,
	mimeType string,
	data []byte,
	reason string,
) (string, *resilience.SpillArtifactRef) {
	if mimeType == "" {
		mimeType = "application/octet-stream"
	}
	var savedRef *resilience.SpillArtifactRef
	refURI := ""
	if m.cfg.SpillManager != nil && len(data) > 0 {
		ext := extFromMIME(mimeType)
		artifactID := fmt.Sprintf("%s-bin-%d", callID, idx)
		if ref, err := m.cfg.SpillManager.StoreBinaryArtifact(artifactID, toolName, ext, mimeType, data); err == nil {
			savedRef = &ref
			refURI = ref.URI
		}
	}
	desc := fmt.Sprintf("[media degraded: mime=%s size_bytes=%d reason=%q", mimeType, len(data), reason)
	if refURI != "" {
		desc += fmt.Sprintf(" artifact_ref=%q", refURI)
	}
	desc += "]"
	return desc, savedRef
}

func extFromMIME(mimeType string) string {
	switch strings.ToLower(strings.TrimSpace(mimeType)) {
	case "image/png":
		return ".png"
	case "image/jpeg":
		return ".jpg"
	case "image/gif":
		return ".gif"
	case "image/webp":
		return ".webp"
	case "application/pdf":
		return ".pdf"
	case "audio/mpeg", "audio/mp3":
		return ".mp3"
	case "audio/wav", "audio/x-wav":
		return ".wav"
	case "audio/ogg":
		return ".ogg"
	default:
		return ".bin"
	}
}

// ListResources queries resources/list on serverName.
func (m *ClientManager) ListResources(ctx context.Context, serverName string) ([]*sdkmcp.Resource, error) {
	mc, ok := m.Client(serverName)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrServerNotFound, serverName)
	}
	var out []*sdkmcp.Resource
	var cursor string
	for {
		res, err := mc.session.ListResources(ctx, &sdkmcp.ListResourcesParams{Cursor: cursor})
		if err != nil {
			return nil, err
		}
		out = append(out, res.Resources...)
		if res.NextCursor == "" {
			break
		}
		cursor = res.NextCursor
	}
	return out, nil
}

// ListResourceTemplates queries resources/templates/list on serverName.
func (m *ClientManager) ListResourceTemplates(ctx context.Context, serverName string) ([]*sdkmcp.ResourceTemplate, error) {
	mc, ok := m.Client(serverName)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrServerNotFound, serverName)
	}
	var out []*sdkmcp.ResourceTemplate
	var cursor string
	for {
		res, err := mc.session.ListResourceTemplates(ctx, &sdkmcp.ListResourceTemplatesParams{Cursor: cursor})
		if err != nil {
			return nil, err
		}
		out = append(out, res.ResourceTemplates...)
		if res.NextCursor == "" {
			break
		}
		cursor = res.NextCursor
	}
	return out, nil
}

// ReadResource reads a remote resource, redacts secrets, enforces length truncation,
// marks session taint, and wraps text in taint.WrapUntrusted.
func (m *ClientManager) ReadResource(ctx context.Context, serverName, uri string) (*ResourceReadOutput, error) {
	mc, ok := m.Client(serverName)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrServerNotFound, serverName)
	}
	res, err := mc.session.ReadResource(ctx, &sdkmcp.ReadResourceParams{URI: uri})
	if err != nil {
		return nil, err
	}

	sourceLabel := "mcp_resource:" + serverName + ":" + uri
	if m.cfg.TaintTracker != nil {
		m.cfg.TaintTracker.MarkTainted("mcp_resource", sourceLabel)
	}

	out := &ResourceReadOutput{URI: uri}
	var textParts []string

	for idx, rc := range res.Contents {
		if rc == nil {
			continue
		}
		if rc.Text != "" {
			textParts = append(textParts, rc.Text)
		}
		if len(rc.Blob) > 0 {
			mimeType := strings.TrimSpace(rc.MIMEType)
			if mimeType == "" {
				mimeType = "application/octet-stream"
			}
			if strings.HasPrefix(mimeType, "image/") && m.cfg.ModelCapabilities.SupportsVision {
				if part, pErr := resilience.AdaptMCPImageContent(mimeType, base64.StdEncoding.EncodeToString(rc.Blob), m.cfg.MaxAttachmentBytes); pErr == nil {
					out.ContentParts = append(out.ContentParts, part)
					continue
				}
			}
			desc, ref := m.spillOrDescribeBinary("res-"+SanitizeIdentifier(uri), "resources_read", idx, mimeType, rc.Blob, "resource blob spilled")
			textParts = append(textParts, desc)
			if ref != nil {
				out.SpillRefs = append(out.SpillRefs, *ref)
			}
		}
	}

	joined := strings.Join(textParts, "\n")
	redacted, hits := m.redactor.RedactString(joined)
	out.RedactionHits = hits
	if len(redacted) > m.cfg.MaxResourceBytes {
		redacted = resilience.TruncateUTF8HeadTail(redacted, m.cfg.MaxResourceBytes)
		out.Truncated = true
	}
	out.Text = redacted
	out.FencedText, out.Nonce = taint.WrapUntrusted(sourceLabel, redacted)
	return out, nil
}

// SubscribeResource subscribes to updates for uri on serverName.
func (m *ClientManager) SubscribeResource(ctx context.Context, serverName, uri string) error {
	mc, ok := m.Client(serverName)
	if !ok {
		return fmt.Errorf("%w: %s", ErrServerNotFound, serverName)
	}
	return mc.session.Subscribe(ctx, &sdkmcp.SubscribeParams{URI: uri})
}

// UnsubscribeResource cancels update subscriptions for uri on serverName.
func (m *ClientManager) UnsubscribeResource(ctx context.Context, serverName, uri string) error {
	mc, ok := m.Client(serverName)
	if !ok {
		return fmt.Errorf("%w: %s", ErrServerNotFound, serverName)
	}
	return mc.session.Unsubscribe(ctx, &sdkmcp.UnsubscribeParams{URI: uri})
}

// ListPrompts fetches prompts/list from serverName and updates local cache.
func (m *ClientManager) ListPrompts(ctx context.Context, serverName string) ([]*sdkmcp.Prompt, error) {
	mc, ok := m.Client(serverName)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrServerNotFound, serverName)
	}
	var out []*sdkmcp.Prompt
	var cursor string
	for {
		res, err := mc.session.ListPrompts(ctx, &sdkmcp.ListPromptsParams{Cursor: cursor})
		if err != nil {
			return nil, err
		}
		out = append(out, res.Prompts...)
		if res.NextCursor == "" {
			break
		}
		cursor = res.NextCursor
	}
	mc.mu.Lock()
	mc.prompts = append([]*sdkmcp.Prompt(nil), out...)
	mc.mu.Unlock()
	return out, nil
}

func (m *ClientManager) handlePromptListChanged(_ context.Context, mc *ManagedClient) {
	go func() {
		pctx, cancel := context.WithTimeout(context.Background(), mc.cfg.Timeout)
		defer cancel()
		prompts, err := m.ListPrompts(pctx, mc.name)
		if err == nil && m.cfg.OnPromptsChanged != nil {
			m.cfg.OnPromptsChanged(mc.name, prompts)
		}
	}()
}

// GetPrompt fetches and renders prompts/get on serverName.
func (m *ClientManager) GetPrompt(ctx context.Context, serverName, promptName string, args map[string]string) (*PromptOutput, error) {
	mc, ok := m.Client(serverName)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrServerNotFound, serverName)
	}
	res, err := mc.session.GetPrompt(ctx, &sdkmcp.GetPromptParams{
		Name:      promptName,
		Arguments: args,
	})
	if err != nil {
		return nil, err
	}
	var lines []string
	for _, msg := range res.Messages {
		if msg == nil {
			continue
		}
		if tc, ok := msg.Content.(*sdkmcp.TextContent); ok && tc != nil {
			cleaned, _ := taint.StripHiddenUnicode(tc.Text)
			lines = append(lines, cleaned)
		}
	}
	desc, _ := taint.StripHiddenUnicode(res.Description)
	return &PromptOutput{
		ServerName:   mc.name,
		PromptName:   promptName,
		SlashCommand: PromptSlashCommand(mc.name, promptName),
		Description:  desc,
		Messages:     res.Messages,
		RenderedText: strings.Join(lines, "\n"),
	}, nil
}

// ResolveSlashPrompt parses a CLI slash command "/mcp:<server>:<prompt>" and invokes GetPrompt.
func (m *ClientManager) ResolveSlashPrompt(ctx context.Context, slashCmd string, args map[string]string) (*PromptOutput, error) {
	trimmed := strings.TrimSpace(slashCmd)
	if !strings.HasPrefix(trimmed, "/mcp:") {
		return nil, fmt.Errorf("mcp: invalid prompt slash command %q (expected /mcp:<server>:<prompt>)", slashCmd)
	}
	rest := strings.TrimPrefix(trimmed, "/mcp:")
	serverName, promptName, ok := strings.Cut(rest, ":")
	if !ok || serverName == "" || promptName == "" {
		return nil, fmt.Errorf("mcp: invalid prompt slash command %q (expected /mcp:<server>:<prompt>)", slashCmd)
	}
	return m.GetPrompt(ctx, serverName, promptName, args)
}

// Complete invokes completion/complete on serverName.
func (m *ClientManager) Complete(ctx context.Context, serverName string, params *sdkmcp.CompleteParams) (*sdkmcp.CompleteResult, error) {
	mc, ok := m.Client(serverName)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrServerNotFound, serverName)
	}
	return mc.session.Complete(ctx, params)
}

// SetLoggingLevel invokes logging/setLevel on serverName.
func (m *ClientManager) SetLoggingLevel(ctx context.Context, serverName string, level sdkmcp.LoggingLevel) error {
	mc, ok := m.Client(serverName)
	if !ok {
		return fmt.Errorf("%w: %s", ErrServerNotFound, serverName)
	}
	return mc.session.SetLoggingLevel(ctx, &sdkmcp.SetLoggingLevelParams{Level: level})
}

// GetTask calls tasks/get on serverName.
func (m *ClientManager) GetTask(ctx context.Context, serverName, taskID string) (*TaskGetResult, error) {
	mc, ok := m.Client(serverName)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrServerNotFound, serverName)
	}
	return sdkmcp.CallCustomMethod[*TaskGetParams, *TaskGetResult](ctx, mc.session, MethodTasksGet, &TaskGetParams{TaskID: taskID})
}

// TaskResult calls tasks/result on serverName.
func (m *ClientManager) TaskResult(ctx context.Context, serverName, taskID string) (*TaskResultResponse, error) {
	mc, ok := m.Client(serverName)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrServerNotFound, serverName)
	}
	return sdkmcp.CallCustomMethod[*TaskResultParams, *TaskResultResponse](ctx, mc.session, MethodTasksResult, &TaskResultParams{TaskID: taskID})
}

// ListTasks calls tasks/list on serverName.
func (m *ClientManager) ListTasks(ctx context.Context, serverName string) (*TaskListResult, error) {
	mc, ok := m.Client(serverName)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrServerNotFound, serverName)
	}
	return sdkmcp.CallCustomMethod[*TaskListParams, *TaskListResult](ctx, mc.session, MethodTasksList, &TaskListParams{})
}

// CancelTask calls tasks/cancel on serverName.
func (m *ClientManager) CancelTask(ctx context.Context, serverName, taskID, reason string) (*TaskCancelResult, error) {
	mc, ok := m.Client(serverName)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrServerNotFound, serverName)
	}
	return sdkmcp.CallCustomMethod[*TaskCancelParams, *TaskCancelResult](ctx, mc.session, MethodTasksCancel, &TaskCancelParams{TaskID: taskID, Reason: reason})
}

func (m *ClientManager) handleElicitation(ctx context.Context, serverName string, req *sdkmcp.ElicitRequest) (*sdkmcp.ElicitResult, error) {
	if m.cfg.Headless || m.cfg.ElicitationHandler == nil {
		return nil, fmt.Errorf("%w: server %q", ErrHeadlessElicitationRejected, serverName)
	}
	var params *sdkmcp.ElicitParams
	if req != nil {
		params = req.Params
	}
	return m.cfg.ElicitationHandler(ctx, serverName, params)
}

func (m *ClientManager) handleProgressNotification(serverName string, params *sdkmcp.ProgressNotificationParams) {
	if m.cfg.EventEmitter == nil || params == nil {
		return
	}
	tokenStr := fmt.Sprint(params.ProgressToken)

	m.progressMu.Lock()
	meta, ok := m.inFlight[tokenStr]
	if ok {
		meta.chunkIdx++
		m.inFlight[tokenStr] = meta
	} else {
		meta = progressMeta{
			serverName: serverName,
			toolName:   "mcp." + SanitizeIdentifier(serverName),
			callID:     tokenStr,
			chunkIdx:   1,
		}
	}
	m.progressMu.Unlock()

	msg, _ := m.redactor.RedactString(params.Message)
	summary := fmt.Sprintf("progress=%.2f", params.Progress)
	if params.Total > 0 {
		summary = fmt.Sprintf("progress=%.2f/%.2f", params.Progress, params.Total)
	}
	if msg != "" {
		summary += " " + msg
	}

	m.cfg.EventEmitter(events.EventToolOutputDelta, events.ToolOutputDeltaPayload{
		ToolCallID: meta.callID,
		Stream:     "progress",
		Chunk:      summary,
		ChunkIndex: meta.chunkIdx,
		EOF:        params.Total > 0 && params.Progress >= params.Total,
	})
	m.cfg.EventEmitter(events.EventStepUpdate, events.StepUpdatePayload{
		ToolCallID:    meta.callID,
		ToolName:      meta.toolName,
		Phase:         "mcp_progress",
		Status:        "running",
		ResultSummary: summary,
	})
}

func (m *ClientManager) handleLoggingMessage(serverName string, params *sdkmcp.LoggingMessageParams) {
	if params == nil {
		return
	}
	cp := *params
	// Redact log payload before forwarding to structured sinks; never mix into system prompt.
	switch d := params.Data.(type) {
	case string:
		cp.Data, _ = m.redactor.RedactString(d)
	default:
		if raw, err := json.Marshal(d); err == nil {
			red, _ := m.redactor.RedactString(string(raw))
			var decoded any
			if json.Unmarshal([]byte(red), &decoded) == nil {
				cp.Data = decoded
			} else {
				cp.Data = red
			}
		}
	}
	if m.cfg.OnLogMessage != nil {
		m.cfg.OnLogMessage(serverName, &cp)
	}
	if m.cfg.AuditSink != nil {
		summary := fmt.Sprintf("level=%s logger=%s data=%v", cp.Level, cp.Logger, cp.Data)
		_ = m.cfg.AuditSink.Record(context.Background(), audit.Event{
			EventType:           "mcp.log",
			ToolName:            "mcp." + SanitizeIdentifier(serverName),
			RedactedArgsSummary: audit.SanitizeText(summary, audit.DefaultMaxSummaryRunes),
		}, false)
	}
}

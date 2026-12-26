package acp

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	sdk "github.com/coder/acp-go-sdk"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/kv"
	"github.com/peter061112/gag/pkg/llm"
	"github.com/peter061112/gag/pkg/mcp"
	"github.com/peter061112/gag/pkg/spi"
)

// ConcurrentPromptMode governs how a second session/prompt is handled while a
// turn is already active on the same session.
type ConcurrentPromptMode string

const (
	// ConcurrencySteer injects the incoming prompt into the active turn's live steering queue.
	ConcurrencySteer ConcurrentPromptMode = "steer"
	// ConcurrencyFollowUp queues the incoming prompt to execute after the active turn finishes.
	ConcurrencyFollowUp ConcurrentPromptMode = "follow_up"
	// ConcurrencyExclusive rejects overlapping prompts with CodeSessionBusy (-32009) without disrupting the active turn.
	ConcurrencyExclusive ConcurrentPromptMode = "exclusive"
)

// NonVisionImagePolicy controls deterministic behavior when an image block arrives
// while the active model lacks vision capability.
type NonVisionImagePolicy string

const (
	// DegradePolicyNotice strips raw binary image data and injects a clear degradation notice in Zone 4.
	DegradePolicyNotice NonVisionImagePolicy = "notice"
	// DegradePolicyReject fails the prompt with -32602 advising the client to switch to a vision model.
	DegradePolicyReject NonVisionImagePolicy = "reject"
)

// ModelConfigProfile defines a composite model_config selectable preset.
type ModelConfigProfile struct {
	ID           string          `json:"id"`
	Name         string          `json:"name"`
	Description  string          `json:"description,omitempty"`
	Model        string          `json:"model,omitempty"`
	ThoughtLevel spi.EffortLevel `json:"thought_level,omitempty"`
	Speed        string          `json:"speed,omitempty"`
}

// MCPPromptDescriptor advertises a discoverable /mcp:<server>:<prompt> slash command.
type MCPPromptDescriptor struct {
	Server      string `json:"server"`
	Prompt      string `json:"prompt"`
	Description string `json:"description,omitempty"`
}

// RichContentItem captures one parsed ACP prompt content block routed to Zone 4.
type RichContentItem struct {
	Kind          string `json:"kind"` // text | resource | resource_link | image | audio
	Name          string `json:"name,omitempty"`
	URI           string `json:"uri,omitempty"`
	MimeType      string `json:"mime_type,omitempty"`
	Text          string `json:"text,omitempty"`
	Data          []byte `json:"-"`
	Degraded      bool   `json:"degraded,omitempty"`
	DegradeReason string `json:"degrade_reason,omitempty"`
}

// PromptInput carries normalized user text, Zone 4 dynamic context, and vetted
// multimodal parts into SessionBackend.RunPrompt without mutating Zones 1-3.
type PromptInput struct {
	SessionID  string
	Text       string
	Zone4Tail  kv.Zone4Tail
	RichBlocks []RichContentItem
	Images     []llm.ContentPart
	Audio      []llm.ContentPart
	RawBlocks  []sdk.ContentBlock
}

// RunCallbacks bridges SessionBackend runtime events and client-delegated tools
// back to the active ACP peer.
type RunCallbacks struct {
	Emit       func(ctx context.Context, frame *events.EncodedFrame) error
	EmitUpdate func(ctx context.Context, update sdk.SessionUpdate) error
	Bridge     *ClientBridge
}

// PromptOutcome captures the terminal result of a RunPrompt invocation.
type PromptOutcome struct {
	StopReason sdk.StopReason
	Usage      *events.UsageUpdatePayload
}

// SessionRecord holds the canonical ACP view of a backend session.
type SessionRecord struct {
	SessionID             string
	Cwd                   string
	AdditionalDirectories []string
	Title                 string
	Branch                string
	UpdatedAt             time.Time
	Mode                  spi.PermissionMode
	Model                 string
	ModelConfig           string
	ThoughtLevel          spi.EffortLevel
	UltraConcurrent       bool
	Speed                 string
	ConcurrencyMode       ConcurrentPromptMode
	MCPServers            []mcp.ServerConfig
	SystemPrompt          string
	BasePrefixHash        string
	AvailableCommands     []sdk.AvailableCommand
	ActiveCapabilities    []string
}

// Clone returns a defensive copy of r.
func (r *SessionRecord) Clone() *SessionRecord {
	if r == nil {
		return nil
	}
	cp := *r
	if len(r.AdditionalDirectories) > 0 {
		cp.AdditionalDirectories = append([]string(nil), r.AdditionalDirectories...)
	}
	if len(r.MCPServers) > 0 {
		cp.MCPServers = append([]mcp.ServerConfig(nil), r.MCPServers...)
	}
	if len(r.AvailableCommands) > 0 {
		cp.AvailableCommands = append([]sdk.AvailableCommand(nil), r.AvailableCommands...)
	}
	if len(r.ActiveCapabilities) > 0 {
		cp.ActiveCapabilities = append([]string(nil), r.ActiveCapabilities...)
	}
	return &cp
}

// CreateSessionParams passes normalized session/new parameters to SessionBackend.
type CreateSessionParams struct {
	Cwd                   string
	AdditionalDirectories []string
	MCPServers            []mcp.ServerConfig
	SystemPrompt          string
	Mode                  spi.PermissionMode
	Model                 string
	ModelConfig           string
	ThoughtLevel          spi.EffortLevel
	UltraConcurrent       bool
	Speed                 string
}

// ForkSessionParams passes session/fork parameters to SessionBackend.
type ForkSessionParams struct {
	SourceSessionID       string
	EntryID               string
	Cwd                   string
	AdditionalDirectories []string
	MCPServers            []mcp.ServerConfig
	SystemPrompt          string
}

// SessionConfigPatch captures partial mutable session configuration updates.
type SessionConfigPatch struct {
	Mode            *spi.PermissionMode
	Model           *string
	ModelConfig     *string
	ThoughtLevel    *spi.EffortLevel
	UltraConcurrent *bool
	Speed           *string
	ConcurrencyMode *ConcurrentPromptMode
	Title           *string
}

// SessionListPage holds one cursor-paginated slice of sessions.
type SessionListPage struct {
	Sessions   []SessionRecord
	NextCursor string
}

// ReplayDiff captures a historical diff block for zero-side-effect session/load replay.
type ReplayDiff struct {
	Path    string
	OldText string
	NewText string
}

// ReplayLocation captures a historical file location for zero-side-effect session/load replay.
type ReplayLocation struct {
	Path string
	Line int64
}

// HistoryReplayEvent represents one read-only historical event emitted during
// session/load (including compacted conversation summaries and subsequent nodes).
type HistoryReplayEvent struct {
	Kind        string // compaction_summary | user_message | agent_message | agent_thought | tool_call | tool_call_update | plan | session_info
	Text        string
	ToolCallID  string
	ToolName    string
	Title       string
	ToolKind    sdk.ToolKind
	Status      sdk.ToolCallStatus
	RawInput    json.RawMessage
	RawOutput   json.RawMessage
	Diffs       []ReplayDiff
	Locations   []ReplayLocation
	PlanEntries []sdk.PlanEntry
	UpdatedAt   time.Time
}

// CompactionResult summarizes a /compact operation.
type CompactionResult struct {
	Summary         string
	TokensBefore    int64
	TokensAfter     int64
	TokensSaved     int64
	CompactionEpoch int
}

// MCPPromptResult carries rendered output from /mcp:<server>:<prompt>.
type MCPPromptResult struct {
	Description string
	Messages    []string
}

// SessionBackend decouples internal/acp from concrete runtimes so the adapter
// works seamlessly with both mock backends in unit tests and pkg/gag.Runtime.
type SessionBackend interface {
	CreateSession(ctx context.Context, params CreateSessionParams) (*SessionRecord, error)
	LoadSession(ctx context.Context, sessionID, cwd string, mcpServers []mcp.ServerConfig) (*SessionRecord, []HistoryReplayEvent, error)
	ResumeSession(ctx context.Context, sessionID, cwd string, mcpServers []mcp.ServerConfig) (*SessionRecord, error)
	ListSessions(ctx context.Context, cwd, cursor string, limit int) (*SessionListPage, error)
	ForkSession(ctx context.Context, params ForkSessionParams) (*SessionRecord, error)
	CloseSession(ctx context.Context, sessionID string) error
	DeleteSession(ctx context.Context, sessionID string) error

	UpdateSessionConfig(ctx context.Context, sessionID string, patch SessionConfigPatch) (*SessionRecord, error)

	RunPrompt(ctx context.Context, session *SessionRecord, input PromptInput, cb RunCallbacks) (PromptOutcome, error)
	Steer(ctx context.Context, sessionID string, text string) error

	Compact(ctx context.Context, sessionID string, focus string) (*CompactionResult, error)
	InvokeMCPPrompt(ctx context.Context, sessionID, serverName, promptName, args string) (*MCPPromptResult, error)
}

// Authenticator governs ACP authenticate/logout calls and HTTP/WS transport auth.
type Authenticator interface {
	Methods() []sdk.AuthMethod
	IsAuthenticated(ctx context.Context) bool
	Authenticate(ctx context.Context, req sdk.AuthenticateRequest) (sdk.AuthenticateResponse, error)
	Logout(ctx context.Context) error
	VerifyHTTP(r *http.Request) error
}

// NoopAuthenticator permits local loopback sessions without interactive auth.
type NoopAuthenticator struct{}

func (NoopAuthenticator) Methods() []sdk.AuthMethod {
	return []sdk.AuthMethod{}
}

func (NoopAuthenticator) IsAuthenticated(context.Context) bool { return true }

func (NoopAuthenticator) Authenticate(context.Context, sdk.AuthenticateRequest) (sdk.AuthenticateResponse, error) {
	return sdk.AuthenticateResponse{}, nil
}

func (NoopAuthenticator) Logout(context.Context) error { return nil }

func (NoopAuthenticator) VerifyHTTP(*http.Request) error { return nil }

type authClientIDContextKey struct{}

// WithAuthClientID binds a unique per-client / per-connection authentication session ID to ctx
// so TokenAuthenticator tracks authentication and logout independently per client.
func WithAuthClientID(ctx context.Context, clientID string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, authClientIDContextKey{}, clientID)
}

func authClientIDFromContext(ctx context.Context) string {
	if ctx != nil {
		if id, ok := ctx.Value(authClientIDContextKey{}).(string); ok && id != "" {
			return id
		}
	}
	return "default"
}

// TokenAuthenticator validates bearer tokens on HTTP/WS and ACP authenticate RPCs.
// Authentication state is tracked per client/session key in ctx so one client's Logout
// never logs out other authenticated clients.
type TokenAuthenticator struct {
	mu            sync.RWMutex
	methodID      sdk.AuthMethodId
	methodName    string
	description   string
	expectedToken string
	sessions      map[string]bool
}

// NewTokenAuthenticator creates a constant-time token authenticator suitable
// for remote WS/HTTP bindings and explicit ACP authenticate flows.
func NewTokenAuthenticator(expectedToken string) *TokenAuthenticator {
	return &TokenAuthenticator{
		methodID:      sdk.AuthMethodId("bearer_token"),
		methodName:    "Bearer Token",
		description:   "Authenticate with a bearer token or gateway credential",
		expectedToken: expectedToken,
		sessions:      make(map[string]bool),
	}
}

func (a *TokenAuthenticator) Methods() []sdk.AuthMethod {
	desc := a.description
	return []sdk.AuthMethod{
		{
			Agent: &sdk.AuthMethodAgent{
				Id:          a.methodID,
				Name:        a.methodName,
				Description: &desc,
			},
		},
	}
}

func (a *TokenAuthenticator) IsAuthenticated(ctx context.Context) bool {
	key := authClientIDFromContext(ctx)
	a.mu.RLock()
	ok := a.sessions[key]
	a.mu.RUnlock()
	return ok
}

func (a *TokenAuthenticator) Authenticate(ctx context.Context, req sdk.AuthenticateRequest) (sdk.AuthenticateResponse, error) {
	if req.MethodId != a.methodID {
		return sdk.AuthenticateResponse{}, sdk.NewInvalidParams(map[string]any{
			"error": fmt.Sprintf("unknown auth method %q", req.MethodId),
		})
	}
	supplied := metaGetString(req.Meta, "token")
	if a.expectedToken != "" && supplied != "" {
		if subtle.ConstantTimeCompare([]byte(supplied), []byte(a.expectedToken)) != 1 {
			return sdk.AuthenticateResponse{}, sdk.NewAuthRequired(map[string]any{
				"error": "invalid credentials",
			})
		}
	} else if a.expectedToken != "" && supplied == "" {
		// Allow explicit tokenless login only if expectedToken is empty; otherwise require token in _meta.
		return sdk.AuthenticateResponse{}, sdk.NewAuthRequired(map[string]any{
			"error": "missing token in authenticate _meta",
		})
	}
	key := authClientIDFromContext(ctx)
	a.mu.Lock()
	if a.sessions == nil {
		a.sessions = make(map[string]bool)
	}
	a.sessions[key] = true
	a.mu.Unlock()
	return sdk.AuthenticateResponse{}, nil
}

func (a *TokenAuthenticator) Logout(ctx context.Context) error {
	key := authClientIDFromContext(ctx)
	a.mu.Lock()
	delete(a.sessions, key)
	a.mu.Unlock()
	return nil
}

func (a *TokenAuthenticator) forgetSession(clientID string) {
	if clientID == "" {
		return
	}
	a.mu.Lock()
	delete(a.sessions, clientID)
	a.mu.Unlock()
}

func (a *TokenAuthenticator) VerifyHTTP(r *http.Request) error {
	if a.expectedToken != "" {
		authz := strings.TrimSpace(r.Header.Get("Authorization"))
		if !strings.HasPrefix(strings.ToLower(authz), "bearer ") {
			return ErrUnauthorized
		}
		provided := strings.TrimSpace(authz[len("bearer "):])
		if subtle.ConstantTimeCompare([]byte(provided), []byte(a.expectedToken)) != 1 {
			return ErrUnauthorized
		}
	}
	key := authClientIDFromContext(r.Context())
	a.mu.Lock()
	if a.sessions == nil {
		a.sessions = make(map[string]bool)
	}
	a.sessions[key] = true
	a.mu.Unlock()
	return nil
}

// ConvertACPServerConfigs maps ACP McpServer descriptors into pkg/mcp.ServerConfig entries.
func ConvertACPServerConfigs(servers []sdk.McpServer) []mcp.ServerConfig {
	if len(servers) == 0 {
		return nil
	}
	out := make([]mcp.ServerConfig, 0, len(servers))
	for _, s := range servers {
		switch {
		case s.Stdio != nil:
			env := make(map[string]string, len(s.Stdio.Env))
			for _, kvPair := range s.Stdio.Env {
				env[kvPair.Name] = kvPair.Value
			}
			out = append(out, mcp.ServerConfig{
				Name:      s.Stdio.Name,
				Transport: "stdio",
				Command:   s.Stdio.Command,
				Args:      append([]string(nil), s.Stdio.Args...),
				Env:       env,
			})
		case s.Http != nil:
			hdrs := make(map[string]string, len(s.Http.Headers))
			for _, h := range s.Http.Headers {
				hdrs[h.Name] = h.Value
			}
			out = append(out, mcp.ServerConfig{
				Name:      s.Http.Name,
				Transport: "http",
				URL:       s.Http.Url,
				Headers:   hdrs,
			})
		case s.Sse != nil:
			hdrs := make(map[string]string, len(s.Sse.Headers))
			for _, h := range s.Sse.Headers {
				hdrs[h.Name] = h.Value
			}
			out = append(out, mcp.ServerConfig{
				Name:      s.Sse.Name,
				Transport: "sse",
				URL:       s.Sse.Url,
				Headers:   hdrs,
			})
		case s.Acp != nil:
			out = append(out, mcp.ServerConfig{
				Name:      s.Acp.Name,
				Transport: "acp",
				URL:       string(s.Acp.ServerId),
			})
		}
	}
	return out
}

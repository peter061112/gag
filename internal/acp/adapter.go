package acp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"

	sdk "github.com/coder/acp-go-sdk"

	"github.com/peter061112/gag/pkg/config"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/policy"
	"github.com/peter061112/gag/pkg/proc"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/workspace"
)

// Legacy ACP v1 method name retained for full backwards compatibility.
const AgentMethodSessionSetModel = "session/set_model"

// SetSessionModelRequest is the ACP v1 legacy request routed to session/set_config_option(model).
type SetSessionModelRequest struct {
	Meta      sdk.Meta      `json:"_meta,omitempty"`
	SessionId sdk.SessionId `json:"sessionId"`
	ModelId   string        `json:"modelId"`
}

// SetSessionModelResponse is the ACP v1 legacy response for session/set_model.
type SetSessionModelResponse struct {
	Meta sdk.Meta `json:"_meta,omitempty"`
}

// AdapterConfig configures an ACP protocol Adapter.
type AdapterConfig struct {
	Backend                SessionBackend
	Catalog                *config.ModelCatalog
	Authenticator          Authenticator
	ApprovalStore          *policy.ApprovalStore
	Supervisor             *proc.Supervisor
	AgentName              string
	AgentTitle             string
	AgentVersion           string
	DefaultModel           string
	DefaultMode            spi.PermissionMode
	DefaultThoughtLevel    spi.EffortLevel
	DefaultSpeed           string
	DefaultConcurrencyMode ConcurrentPromptMode
	NonVisionPolicy        NonVisionImagePolicy
	ModelConfigs           []ModelConfigProfile
	MCPPrompts             []MCPPromptDescriptor
	ListPageSize           int
	Logger                 *slog.Logger
}

type activeSession struct {
	id         string
	mu         sync.RWMutex
	record     *SessionRecord
	mapper     *EventMapper
	bridge     *ClientBridge
	ws         *workspace.Workspace
	closed     bool
	runMu      sync.Mutex
	running    bool
	runCancel  context.CancelFunc
	runDone    chan struct{}
	followUpMu sync.Mutex
}

func (s *activeSession) snapshotRecord() *SessionRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.record.Clone()
}

func (s *activeSession) setRecord(rec *SessionRecord) {
	s.mu.Lock()
	s.record = rec.Clone()
	s.mu.Unlock()
}

func (s *activeSession) emitUpdate(ctx context.Context, update sdk.SessionUpdate) error {
	s.mu.RLock()
	bridge := s.bridge
	s.mu.RUnlock()
	if bridge == nil {
		return nil
	}
	return bridge.EmitUpdate(ctx, update)
}

// Adapter implements ACP v1 and ACP v2 Preview agent semantics on top of
// github.com/coder/acp-go-sdk and SessionBackend.
type Adapter struct {
	cfg AdapterConfig

	mu             sync.RWMutex
	protocolVer    sdk.ProtocolVersion
	v2Preview      bool
	clientCaps     sdk.ClientCapabilities
	clientInfo     *sdk.Implementation
	activeModel    string
	defaultCB      ClientCallbacks
	sessionCBs     map[string]ClientCallbacks
	sessions       map[string]*activeSession
	extHandler     sdk.ExtensionMethodHandler
}

// Compile-time interface assertions against github.com/coder/acp-go-sdk.
var (
	_ sdk.Agent                    = (*Adapter)(nil)
	_ sdk.AgentLoader              = (*Adapter)(nil)
	_ sdk.AgentUnstableForkSession = (*Adapter)(nil)
	_ sdk.ExtensionMethodHandler   = (*Adapter)(nil)
)

// NewAdapter constructs an Adapter with safe defaults.
func NewAdapter(cfg AdapterConfig) (*Adapter, error) {
	if cfg.Backend == nil {
		return nil, errors.New("acp: AdapterConfig.Backend is required")
	}
	if cfg.Catalog == nil {
		cfg.Catalog = config.NewModelCatalog()
	}
	if cfg.Authenticator == nil {
		cfg.Authenticator = NoopAuthenticator{}
	}
	if cfg.ApprovalStore == nil {
		cfg.ApprovalStore = policy.NewApprovalStore(nil)
	}
	if cfg.AgentName == "" {
		cfg.AgentName = "gag"
	}
	if cfg.AgentTitle == "" {
		cfg.AgentTitle = "GAG Coding Agent"
	}
	if cfg.AgentVersion == "" {
		cfg.AgentVersion = "0.1.0"
	}
	if cfg.DefaultModel == "" {
		cfg.DefaultModel = "gpt-5"
	}
	if !cfg.DefaultMode.Valid() {
		cfg.DefaultMode = spi.PermissionWorkspaceWrite
	}
	if !cfg.DefaultThoughtLevel.Valid() {
		cfg.DefaultThoughtLevel = spi.EffortMedium
	}
	if cfg.DefaultSpeed == "" {
		cfg.DefaultSpeed = SpeedStandard
	}
	if cfg.DefaultConcurrencyMode == "" {
		cfg.DefaultConcurrencyMode = ConcurrencySteer
	}
	if cfg.NonVisionPolicy == "" {
		cfg.NonVisionPolicy = DegradePolicyNotice
	}
	if len(cfg.ModelConfigs) == 0 {
		cfg.ModelConfigs = DefaultModelConfigProfiles()
	}
	if cfg.ListPageSize <= 0 {
		cfg.ListPageSize = 50
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Adapter{
		cfg:         cfg,
		protocolVer: ProtocolVersionV1,
		activeModel: cfg.DefaultModel,
		sessionCBs:  make(map[string]ClientCallbacks),
		sessions:    make(map[string]*activeSession),
	}, nil
}

// AttachAgentSideConnection binds an *sdk.AgentSideConnection as the outbound
// client callback sink.
func (a *Adapter) AttachAgentSideConnection(conn *sdk.AgentSideConnection) {
	a.BindClientCallbacks(conn)
}

// BindClientCallbacks installs the default outbound client callback sink.
func (a *Adapter) BindClientCallbacks(cb ClientCallbacks) {
	a.mu.Lock()
	a.defaultCB = cb
	for id, sess := range a.sessions {
		if _, dedicated := a.sessionCBs[id]; !dedicated {
			sess.bridge.SetCallbacks(cb)
		}
	}
	a.mu.Unlock()
}

// BindSessionCallbacks binds a dedicated outbound callback sink (such as a WS
// SessionStreamRouter) for a specific sessionID.
func (a *Adapter) BindSessionCallbacks(sessionID string, cb ClientCallbacks) {
	a.mu.Lock()
	if cb == nil {
		delete(a.sessionCBs, sessionID)
		cb = a.defaultCB
	} else {
		a.sessionCBs[sessionID] = cb
	}
	if sess, ok := a.sessions[sessionID]; ok {
		sess.bridge.SetCallbacks(cb)
	}
	a.mu.Unlock()
}

// SetExtensionHandler registers an optional handler for custom "_" extension methods.
func (a *Adapter) SetExtensionHandler(h sdk.ExtensionMethodHandler) {
	a.mu.Lock()
	a.extHandler = h
	a.mu.Unlock()
}

// SetActiveModel updates the default active model reflected in initialize promptCapabilities.
func (a *Adapter) SetActiveModel(modelID string) {
	a.mu.Lock()
	a.activeModel = modelID
	a.mu.Unlock()
}

// NegotiatedVersion returns the negotiated ACP protocol version and v2 preview flag.
func (a *Adapter) NegotiatedVersion() (sdk.ProtocolVersion, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.protocolVer, a.v2Preview
}

// SessionBridge returns the ClientBridge for an active session (for callers/tests).
func (a *Adapter) SessionBridge(sessionID string) (*ClientBridge, bool) {
	a.mu.RLock()
	sess, ok := a.sessions[sessionID]
	a.mu.RUnlock()
	if !ok {
		return nil, false
	}
	return sess.bridge, true
}

// SessionSnapshot returns a defensive copy of an active session's state.
func (a *Adapter) SessionSnapshot(sessionID string) (*SessionRecord, bool) {
	a.mu.RLock()
	sess, ok := a.sessions[sessionID]
	a.mu.RUnlock()
	if !ok {
		return nil, false
	}
	return sess.snapshotRecord(), true
}

// Initialize negotiates ACP v1 or ACP v2 Preview and dynamically derives promptCapabilities
// from the active model in ModelCatalog.
func (a *Adapter) Initialize(_ context.Context, req sdk.InitializeRequest) (sdk.InitializeResponse, error) {
	ver, isV2, err := NegotiateProtocolVersion(req.ProtocolVersion)
	if err != nil {
		return sdk.InitializeResponse{}, err
	}
	if !isV2 && strings.Contains(strings.ToLower(metaGetString(req.Meta, "protocolPreview")), "v2") {
		isV2 = true
	}

	a.mu.Lock()
	a.protocolVer = ver
	a.v2Preview = isV2
	a.clientCaps = req.ClientCapabilities
	a.clientInfo = req.ClientInfo
	activeModel := a.activeModel
	for _, sess := range a.sessions {
		sess.bridge.SetClientCapabilities(req.ClientCapabilities)
	}
	a.mu.Unlock()

	promptCaps := ComputePromptCapabilities(a.cfg.Catalog, activeModel)
	authMethods := a.cfg.Authenticator.Methods()
	if authMethods == nil {
		authMethods = []sdk.AuthMethod{}
	}

	metaMap := map[string]any{
		"activeModel": activeModel,
	}
	if isV2 {
		metaMap["protocolPreview"] = "v2-preview"
	}
	meta := makeMeta(metaMap)

	return sdk.InitializeResponse{
		ProtocolVersion: ver,
		AgentInfo: &sdk.Implementation{
			Name:    a.cfg.AgentName,
			Title:   sdk.Ptr(a.cfg.AgentTitle),
			Version: a.cfg.AgentVersion,
		},
		AgentCapabilities: sdk.AgentCapabilities{
			LoadSession: true,
			McpCapabilities: sdk.McpCapabilities{
				Http: true,
				Sse:  true,
				Acp:  true,
			},
			PromptCapabilities: promptCaps,
			SessionCapabilities: sdk.SessionCapabilities{
				List:                  &sdk.SessionListCapabilities{},
				Resume:                &sdk.SessionResumeCapabilities{},
				Close:                 &sdk.SessionCloseCapabilities{},
				Delete:                &sdk.SessionDeleteCapabilities{},
				Fork:                  &sdk.SessionForkCapabilities{},
				Options:               &sdk.SessionOptionsCapabilities{},
				AdditionalDirectories: &sdk.SessionAdditionalDirectoriesCapabilities{},
				SystemPrompt:          &sdk.SessionSystemPromptCapabilities{},
			},
		},
		AuthMethods: authMethods,
		Meta:        meta,
	}, nil
}

// Authenticate validates client credentials via the configured Authenticator.
func (a *Adapter) Authenticate(ctx context.Context, req sdk.AuthenticateRequest) (sdk.AuthenticateResponse, error) {
	return a.cfg.Authenticator.Authenticate(ctx, req)
}

// Logout terminates the current authenticated state.
func (a *Adapter) Logout(ctx context.Context, _ sdk.LogoutRequest) (sdk.LogoutResponse, error) {
	if err := a.cfg.Authenticator.Logout(ctx); err != nil {
		return sdk.LogoutResponse{}, ToRequestError(err)
	}
	return sdk.LogoutResponse{}, nil
}

func (a *Adapter) requireAuth(ctx context.Context) error {
	if a.cfg.Authenticator != nil && !a.cfg.Authenticator.IsAuthenticated(ctx) {
		return sdk.NewAuthRequired(map[string]any{
			"error":       "authentication required",
			"authMethods": a.cfg.Authenticator.Methods(),
		})
	}
	return nil
}

// NewSession creates a session, mounts client MCP servers, and applies InitialSessionConfigOption.
func (a *Adapter) NewSession(ctx context.Context, req sdk.NewSessionRequest) (sdk.NewSessionResponse, error) {
	if err := a.requireAuth(ctx); err != nil {
		return sdk.NewSessionResponse{}, err
	}
	if strings.TrimSpace(req.Cwd) == "" {
		return sdk.NewSessionResponse{}, sdk.NewInvalidParams(map[string]any{"error": "cwd is required"})
	}

	initPatch, reqErr := ApplyInitialConfigOptions(req.ConfigOptions, a.cfg.Catalog, a.cfg.ModelConfigs)
	if reqErr != nil {
		return sdk.NewSessionResponse{}, reqErr
	}

	params := CreateSessionParams{
		Cwd:                   req.Cwd,
		AdditionalDirectories: append([]string(nil), req.AdditionalDirectories...),
		MCPServers:            ConvertACPServerConfigs(req.McpServers),
		SystemPrompt:          extractSystemPrompt(req.SystemPrompt),
		Mode:                  a.cfg.DefaultMode,
		Model:                 a.currentDefaultModel(),
		ModelConfig:           "default",
		ThoughtLevel:          a.cfg.DefaultThoughtLevel,
		Speed:                 a.cfg.DefaultSpeed,
	}
	applyPatchToCreate(&params, initPatch)

	rec, err := a.cfg.Backend.CreateSession(ctx, params)
	if err != nil {
		return sdk.NewSessionResponse{}, ToRequestError(err)
	}
	a.fillRecordDefaults(rec)
	sess := a.registerSession(rec, contextCallbacks(ctx))

	// Emit initial available commands asynchronously-safe or immediately after setup.
	_ = sess.emitUpdate(ctx, sdk.SessionUpdate{
		AvailableCommandsUpdate: &sdk.SessionAvailableCommandsUpdate{
			AvailableCommands: a.sessionCommands(rec),
		},
	})

	return sdk.NewSessionResponse{
		SessionId:     sdk.SessionId(rec.SessionID),
		ConfigOptions: BuildConfigOptions(rec, a.cfg.Catalog, a.cfg.ModelConfigs),
		Modes:         BuildSessionModeState(rec.Mode),
	}, nil
}

// LoadSession restores a persisted session (including post-compaction history)
// and replays display updates with strictly ZERO LLM/tool/FS/permission side effects.
func (a *Adapter) LoadSession(ctx context.Context, req sdk.LoadSessionRequest) (sdk.LoadSessionResponse, error) {
	if err := a.requireAuth(ctx); err != nil {
		return sdk.LoadSessionResponse{}, err
	}
	if strings.TrimSpace(string(req.SessionId)) == "" {
		return sdk.LoadSessionResponse{}, sdk.NewInvalidParams(map[string]any{"error": "sessionId is required"})
	}

	initPatch, reqErr := ApplyInitialConfigOptions(req.ConfigOptions, a.cfg.Catalog, a.cfg.ModelConfigs)
	if reqErr != nil {
		return sdk.LoadSessionResponse{}, reqErr
	}

	rec, history, err := a.cfg.Backend.LoadSession(ctx, string(req.SessionId), req.Cwd, ConvertACPServerConfigs(req.McpServers))
	if err != nil {
		return sdk.LoadSessionResponse{}, ToRequestError(err)
	}
	a.fillRecordDefaults(rec)
	if !isEmptyPatch(initPatch) {
		updated, uErr := a.cfg.Backend.UpdateSessionConfig(ctx, rec.SessionID, initPatch)
		if uErr == nil && updated != nil {
			rec = updated
			a.fillRecordDefaults(rec)
		}
	}

	sess := a.registerSession(rec, contextCallbacks(ctx))

	// Replay compacted/linearized history purely as display session/update notifications:
	// ZERO LLM calls, ZERO tool execution, ZERO FS writes, ZERO permission prompts.
	for _, ev := range history {
		if update, ok := MapHistoryReplayEvent(ev); ok {
			_ = sess.emitUpdate(ctx, update)
		}
	}

	// Sync current config options, mode, and available commands after replay.
	_ = sess.emitUpdate(ctx, sdk.SessionUpdate{
		AvailableCommandsUpdate: &sdk.SessionAvailableCommandsUpdate{
			AvailableCommands: a.sessionCommands(rec),
		},
	})
	_ = sess.emitUpdate(ctx, sdk.SessionUpdate{
		ConfigOptionUpdate: &sdk.SessionConfigOptionUpdate{
			ConfigOptions: BuildConfigOptions(rec, a.cfg.Catalog, a.cfg.ModelConfigs),
		},
	})

	return sdk.LoadSessionResponse{
		ConfigOptions: BuildConfigOptions(rec, a.cfg.Catalog, a.cfg.ModelConfigs),
		Modes:         BuildSessionModeState(rec.Mode),
	}, nil
}

// ResumeSession rebinds an existing session handle and syncs config WITHOUT
// replaying historical messages (instant IDE window restore / reconnect).
func (a *Adapter) ResumeSession(ctx context.Context, req sdk.ResumeSessionRequest) (sdk.ResumeSessionResponse, error) {
	if err := a.requireAuth(ctx); err != nil {
		return sdk.ResumeSessionResponse{}, err
	}
	if strings.TrimSpace(string(req.SessionId)) == "" {
		return sdk.ResumeSessionResponse{}, sdk.NewInvalidParams(map[string]any{"error": "sessionId is required"})
	}

	initPatch, reqErr := ApplyInitialConfigOptions(req.ConfigOptions, a.cfg.Catalog, a.cfg.ModelConfigs)
	if reqErr != nil {
		return sdk.ResumeSessionResponse{}, reqErr
	}

	rec, err := a.cfg.Backend.ResumeSession(ctx, string(req.SessionId), req.Cwd, ConvertACPServerConfigs(req.McpServers))
	if err != nil {
		return sdk.ResumeSessionResponse{}, ToRequestError(err)
	}
	a.fillRecordDefaults(rec)
	if !isEmptyPatch(initPatch) {
		updated, uErr := a.cfg.Backend.UpdateSessionConfig(ctx, rec.SessionID, initPatch)
		if uErr == nil && updated != nil {
			rec = updated
			a.fillRecordDefaults(rec)
		}
	}

	sess := a.registerSession(rec, contextCallbacks(ctx))
	_ = sess.emitUpdate(ctx, sdk.SessionUpdate{
		AvailableCommandsUpdate: &sdk.SessionAvailableCommandsUpdate{
			AvailableCommands: a.sessionCommands(rec),
		},
	})

	return sdk.ResumeSessionResponse{
		ConfigOptions: BuildConfigOptions(rec, a.cfg.Catalog, a.cfg.ModelConfigs),
		Modes:         BuildSessionModeState(rec.Mode),
	}, nil
}

// ListSessions lists resumable sessions filtered by optional cwd with opaque cursor pagination.
func (a *Adapter) ListSessions(ctx context.Context, req sdk.ListSessionsRequest) (sdk.ListSessionsResponse, error) {
	if err := a.requireAuth(ctx); err != nil {
		return sdk.ListSessionsResponse{}, err
	}
	cwd := ""
	if req.Cwd != nil {
		cwd = *req.Cwd
	}
	cursor := ""
	if req.Cursor != nil {
		cursor = *req.Cursor
	}
	limit := a.cfg.ListPageSize
	if lim := metaGetInt(req.Meta, "limit"); lim > 0 {
		limit = lim
	}

	page, err := a.cfg.Backend.ListSessions(ctx, cwd, cursor, limit)
	if err != nil {
		return sdk.ListSessionsResponse{}, ToRequestError(err)
	}
	infos := make([]sdk.SessionInfo, 0, len(page.Sessions))
	for _, s := range page.Sessions {
		info := sdk.SessionInfo{
			SessionId:             sdk.SessionId(s.SessionID),
			Cwd:                   s.Cwd,
			AdditionalDirectories: append([]string(nil), s.AdditionalDirectories...),
		}
		if s.Title != "" {
			info.Title = sdk.Ptr(s.Title)
		}
		if !s.UpdatedAt.IsZero() {
			info.UpdatedAt = sdk.Ptr(s.UpdatedAt.UTC().Format(time.RFC3339))
		}
		if s.Branch != "" {
			info.Meta = makeMeta(map[string]any{"branch": s.Branch})
		}
		infos = append(infos, info)
	}
	resp := sdk.ListSessionsResponse{
		Sessions: infos,
	}
	if page.NextCursor != "" {
		resp.NextCursor = sdk.Ptr(page.NextCursor)
	}
	return resp, nil
}

// UnstableForkSession forks an existing session into a new DAG branch preserving
// shared KV prefix and returning initial config options.
func (a *Adapter) UnstableForkSession(ctx context.Context, req sdk.UnstableForkSessionRequest) (sdk.UnstableForkSessionResponse, error) {
	if err := a.requireAuth(ctx); err != nil {
		return sdk.UnstableForkSessionResponse{}, err
	}
	if strings.TrimSpace(string(req.SessionId)) == "" {
		return sdk.UnstableForkSessionResponse{}, sdk.NewInvalidParams(map[string]any{"error": "sessionId is required"})
	}

	initPatch, reqErr := ApplyInitialConfigOptions(req.ConfigOptions, a.cfg.Catalog, a.cfg.ModelConfigs)
	if reqErr != nil {
		return sdk.UnstableForkSessionResponse{}, reqErr
	}

	entryID := metaGetString(req.Meta, "entryId")

	rec, err := a.cfg.Backend.ForkSession(ctx, ForkSessionParams{
		SourceSessionID:       string(req.SessionId),
		EntryID:               entryID,
		Cwd:                   req.Cwd,
		AdditionalDirectories: append([]string(nil), req.AdditionalDirectories...),
		MCPServers:            ConvertACPServerConfigs(req.McpServers),
		SystemPrompt:          extractSystemPrompt(req.SystemPrompt),
	})
	if err != nil {
		return sdk.UnstableForkSessionResponse{}, ToRequestError(err)
	}
	a.fillRecordDefaults(rec)
	if !isEmptyPatch(initPatch) {
		updated, uErr := a.cfg.Backend.UpdateSessionConfig(ctx, rec.SessionID, initPatch)
		if uErr == nil && updated != nil {
			rec = updated
			a.fillRecordDefaults(rec)
		}
	}

	a.registerSession(rec, contextCallbacks(ctx))
	metaMap := map[string]any{}
	if rec.BasePrefixHash != "" {
		metaMap["basePrefixHash"] = rec.BasePrefixHash
	}
	if rec.Branch != "" {
		metaMap["branch"] = rec.Branch
	}

	return sdk.UnstableForkSessionResponse{
		SessionId:     sdk.SessionId(rec.SessionID),
		ConfigOptions: BuildConfigOptions(rec, a.cfg.Catalog, a.cfg.ModelConfigs),
		Modes:         BuildSessionModeState(rec.Mode),
		Meta:          makeMeta(metaMap),
	}, nil
}

// CloseSession cancels any active turn for the target session, releases its
// terminals and workspace/MCP leases, and unloads it without affecting sibling sessions.
func (a *Adapter) CloseSession(ctx context.Context, req sdk.CloseSessionRequest) (sdk.CloseSessionResponse, error) {
	if err := a.requireAuth(ctx); err != nil {
		return sdk.CloseSessionResponse{}, err
	}
	sid := string(req.SessionId)
	if strings.TrimSpace(sid) == "" {
		return sdk.CloseSessionResponse{}, sdk.NewInvalidParams(map[string]any{"error": "sessionId is required"})
	}

	a.mu.Lock()
	sess, existed := a.sessions[sid]
	if existed {
		delete(a.sessions, sid)
		delete(a.sessionCBs, sid)
	}
	a.mu.Unlock()

	if existed {
		a.teardownSession(sess)
	}
	if err := a.cfg.Backend.CloseSession(ctx, sid); err != nil {
		if !existed {
			return sdk.CloseSessionResponse{}, ToRequestError(err)
		}
		return sdk.CloseSessionResponse{}, ToRequestError(err)
	}
	return sdk.CloseSessionResponse{}, nil
}

// DeleteSession removes a session from persistent listing and closes it if active.
func (a *Adapter) DeleteSession(ctx context.Context, req sdk.DeleteSessionRequest) (sdk.DeleteSessionResponse, error) {
	if err := a.requireAuth(ctx); err != nil {
		return sdk.DeleteSessionResponse{}, err
	}
	sid := string(req.SessionId)
	a.mu.Lock()
	sess, existed := a.sessions[sid]
	if existed {
		delete(a.sessions, sid)
		delete(a.sessionCBs, sid)
	}
	a.mu.Unlock()
	if existed {
		a.teardownSession(sess)
	}
	if err := a.cfg.Backend.DeleteSession(ctx, sid); err != nil {
		return sdk.DeleteSessionResponse{}, ToRequestError(err)
	}
	return sdk.DeleteSessionResponse{}, nil
}

// SetSessionConfigOption applies validated updates for mode, model, model_config,
// thought_level, and speed, emitting config_option_update (and current_mode_update
// when mode changes).
func (a *Adapter) SetSessionConfigOption(ctx context.Context, req sdk.SetSessionConfigOptionRequest) (sdk.SetSessionConfigOptionResponse, error) {
	if err := a.requireAuth(ctx); err != nil {
		return sdk.SetSessionConfigOptionResponse{}, err
	}
	if req.ValueId == nil {
		return sdk.SetSessionConfigOptionResponse{}, sdk.NewInvalidParams(map[string]any{
			"error": "string valueId config option required",
		})
	}
	sid := string(req.ValueId.SessionId)
	sess, err := a.lookupSession(sid)
	if err != nil {
		return sdk.SetSessionConfigOptionResponse{}, err
	}

	patch, modeChanged, reqErr := ValidateConfigOption(
		req.ValueId.ConfigId,
		string(req.ValueId.Value),
		a.cfg.Catalog,
		a.cfg.ModelConfigs,
	)
	if reqErr != nil {
		return sdk.SetSessionConfigOptionResponse{}, reqErr
	}

	updated, bErr := a.cfg.Backend.UpdateSessionConfig(ctx, sid, patch)
	if bErr != nil {
		return sdk.SetSessionConfigOptionResponse{}, ToRequestError(bErr)
	}
	a.fillRecordDefaults(updated)
	sess.setRecord(updated)

	if patch.Model != nil {
		a.SetActiveModel(updated.Model)
	}

	opts := BuildConfigOptions(updated, a.cfg.Catalog, a.cfg.ModelConfigs)
	_ = sess.emitUpdate(ctx, sdk.SessionUpdate{
		ConfigOptionUpdate: &sdk.SessionConfigOptionUpdate{
			ConfigOptions: opts,
		},
	})
	if modeChanged {
		_ = sess.emitUpdate(ctx, sdk.SessionUpdate{
			CurrentModeUpdate: &sdk.SessionCurrentModeUpdate{
				CurrentModeId: sdk.SessionModeId(updated.Mode),
			},
		})
	}

	return sdk.SetSessionConfigOptionResponse{
		ConfigOptions: opts,
	}, nil
}

// SetSessionMode implements ACP v1 session/set_mode by routing losslessly through
// session/set_config_option(mode).
func (a *Adapter) SetSessionMode(ctx context.Context, req sdk.SetSessionModeRequest) (sdk.SetSessionModeResponse, error) {
	_, err := a.SetSessionConfigOption(ctx, sdk.SetSessionConfigOptionRequest{
		ValueId: &sdk.SetSessionConfigOptionValueId{
			SessionId: req.SessionId,
			ConfigId:  ConfigIDMode,
			Value:     sdk.SessionConfigValueId(req.ModeId),
		},
	})
	if err != nil {
		return sdk.SetSessionModeResponse{}, err
	}
	return sdk.SetSessionModeResponse{}, nil
}

// SetSessionModel implements ACP v1 legacy session/set_model by routing losslessly
// through session/set_config_option(model).
func (a *Adapter) SetSessionModel(ctx context.Context, req SetSessionModelRequest) (SetSessionModelResponse, error) {
	_, err := a.SetSessionConfigOption(ctx, sdk.SetSessionConfigOptionRequest{
		ValueId: &sdk.SetSessionConfigOptionValueId{
			SessionId: req.SessionId,
			ConfigId:  ConfigIDModel,
			Value:     sdk.SessionConfigValueId(req.ModelId),
		},
	})
	if err != nil {
		return SetSessionModelResponse{}, err
	}
	return SetSessionModelResponse{}, nil
}

// Prompt executes a user prompt turn, intercepting built-in slash commands, routing
// rich content blocks into Zone 4, handling concurrent overlapping prompts deterministically
// (steer / follow_up / exclusive), and streaming all session/update notifications.
func (a *Adapter) Prompt(ctx context.Context, req sdk.PromptRequest) (sdk.PromptResponse, error) {
	if err := a.requireAuth(ctx); err != nil {
		return sdk.PromptResponse{}, err
	}
	sid := string(req.SessionId)
	sess, err := a.lookupSession(sid)
	if err != nil {
		return sdk.PromptResponse{}, err
	}

	// Rebind per-connection callbacks if context carries a fresh connection sink.
	if cb := contextCallbacks(ctx); cb != nil {
		a.mu.RLock()
		_, hasDedicated := a.sessionCBs[sid]
		a.mu.RUnlock()
		if !hasDedicated {
			sess.bridge.SetCallbacks(cb)
		}
	}

	rec := sess.snapshotRecord()
	input, reqErr := ParsePromptContent(sid, req.Prompt, a.cfg.Catalog, rec.Model, a.cfg.NonVisionPolicy)
	if reqErr != nil {
		return sdk.PromptResponse{}, reqErr
	}

	// Built-in slash command interception (/compact, /fork, /model, /effort, /mcp:<srv>:<prompt>).
	if handled, resp, sErr := a.tryHandleSlashCommand(ctx, sess, input.Text); handled {
		return resp, sErr
	}

	// Concurrent turn handling: steer / follow_up / exclusive.
	mode := rec.ConcurrencyMode
	if mode == "" {
		mode = a.cfg.DefaultConcurrencyMode
	}

	sess.runMu.Lock()
	if sess.running {
		activeDone := sess.runDone
		sess.runMu.Unlock()
		switch mode {
		case ConcurrencySteer:
			if err := a.cfg.Backend.Steer(ctx, sid, input.Text); err != nil {
				return sdk.PromptResponse{}, ToRequestError(err)
			}
			_ = sess.emitUpdate(ctx, sdk.UpdateAgentThoughtText("[steer queued] "+input.Text))
			return sdk.PromptResponse{
				StopReason: sdk.StopReasonEndTurn,
				Meta:       makeMeta(map[string]any{"routed": "steer"}),
			}, nil
		case ConcurrencyFollowUp:
			sess.followUpMu.Lock()
			defer sess.followUpMu.Unlock()
			for {
				select {
				case <-activeDone:
				case <-ctx.Done():
					return sdk.PromptResponse{StopReason: sdk.StopReasonCancelled}, nil
				}
				sess.runMu.Lock()
				if !sess.running {
					break
				}
				activeDone = sess.runDone
				sess.runMu.Unlock()
			}
			// Fall through holding sess.runMu with sess.running == false!
		case ConcurrencyExclusive:
			return sdk.PromptResponse{}, NewSessionBusy(sid)
		default:
			return sdk.PromptResponse{}, NewSessionBusy(sid)
		}
	}

	runCtx, runCancel := context.WithCancel(ctx)
	runDone := make(chan struct{})
	sess.running = true
	sess.runCancel = runCancel
	sess.runDone = runDone
	sess.runMu.Unlock()

	defer func() {
		runCancel()
		sess.runMu.Lock()
		sess.running = false
		sess.runCancel = nil
		close(runDone)
		sess.runMu.Unlock()
	}()

	// Refresh latest record snapshot in case a prior turn updated config.
	rec = sess.snapshotRecord()
	cb := RunCallbacks{
		Emit: func(emitCtx context.Context, frame *events.EncodedFrame) error {
			updates, mErr := sess.mapper.MapFrame(frame)
			if mErr != nil {
				return mErr
			}
			for _, u := range updates {
				if err := sess.emitUpdate(emitCtx, u); err != nil {
					return err
				}
			}
			return nil
		},
		EmitUpdate: func(emitCtx context.Context, update sdk.SessionUpdate) error {
			return sess.emitUpdate(emitCtx, update)
		},
		Bridge: sess.bridge,
	}

	outcome, runErr := a.cfg.Backend.RunPrompt(runCtx, rec, input, cb)
	if runErr != nil {
		if errors.Is(runErr, context.Canceled) || runCtx.Err() != nil {
			sess.bridge.ReleaseAllTerminals()
			return sdk.PromptResponse{StopReason: sdk.StopReasonCancelled}, nil
		}
		return sdk.PromptResponse{}, ToRequestError(runErr)
	}

	stopReason := outcome.StopReason
	if stopReason == "" {
		stopReason = sdk.StopReasonEndTurn
	}
	resp := sdk.PromptResponse{StopReason: stopReason}
	if outcome.Usage != nil {
		resp.Usage = &sdk.Usage{
			InputTokens:       outcome.Usage.InputTokens,
			OutputTokens:      outcome.Usage.OutputTokens,
			TotalTokens:       outcome.Usage.TotalTokens,
			CachedReadTokens:  sdk.Ptr(outcome.Usage.CacheReadTokens),
			CachedWriteTokens: sdk.Ptr(outcome.Usage.CacheWriteTokens),
			ThoughtTokens:     sdk.Ptr(outcome.Usage.ReasoningTokens),
		}
	}
	return resp, nil
}

// Cancel immediately cancels any active turn and releases terminals for the target session.
func (a *Adapter) Cancel(_ context.Context, req sdk.CancelNotification) error {
	a.CancelSession(string(req.SessionId), "session_cancel")
	return nil
}

// CancelSession cancels any active turn and releases client terminals for sessionID.
func (a *Adapter) CancelSession(sessionID, _ string) {
	a.mu.RLock()
	sess, ok := a.sessions[sessionID]
	a.mu.RUnlock()
	if !ok {
		return
	}
	sess.runMu.Lock()
	cancel := sess.runCancel
	sess.runMu.Unlock()
	if cancel != nil {
		cancel()
	}
	sess.bridge.ReleaseAllTerminals()
}

// CancelAllSessions cascades cancellation to every active session and releases all terminals.
func (a *Adapter) CancelAllSessions(reason string) {
	a.mu.RLock()
	list := make([]*activeSession, 0, len(a.sessions))
	for _, s := range a.sessions {
		list = append(list, s)
	}
	a.mu.RUnlock()

	for _, s := range list {
		s.runMu.Lock()
		cancel := s.runCancel
		s.runMu.Unlock()
		if cancel != nil {
			cancel()
		}
		s.bridge.ReleaseAllTerminals()
	}
	a.cfg.Logger.Debug("cancelled all active ACP sessions", "reason", reason, "count", len(list))
}

// HandleExtensionMethod dispatches custom "_" ACP extension methods.
func (a *Adapter) HandleExtensionMethod(ctx context.Context, method string, params json.RawMessage) (any, error) {
	a.mu.RLock()
	h := a.extHandler
	a.mu.RUnlock()
	if h == nil {
		return nil, sdk.NewMethodNotFound(method)
	}
	return h.HandleExtensionMethod(ctx, method, params)
}

// DispatchRPC dispatches raw JSON-RPC method calls onto Adapter, covering all
// ACP v1, ACP v2 Preview, legacy session/set_model, and "_" extension methods.
func (a *Adapter) DispatchRPC(ctx context.Context, method string, params json.RawMessage) (any, *sdk.RequestError) {
	if strings.HasPrefix(method, "_") {
		resp, err := a.HandleExtensionMethod(ctx, method, params)
		if err != nil {
			return nil, ToRequestError(err)
		}
		return resp, nil
	}

	switch method {
	case sdk.AgentMethodInitialize:
		var p sdk.InitializeRequest
		if err := unmarshalAndValidate(params, &p); err != nil {
			return nil, err
		}
		resp, err := a.Initialize(ctx, p)
		return resp, ToRequestError(err)

	case sdk.AgentMethodAuthenticate:
		var p sdk.AuthenticateRequest
		if err := unmarshalAndValidate(params, &p); err != nil {
			return nil, err
		}
		resp, err := a.Authenticate(ctx, p)
		return resp, ToRequestError(err)

	case sdk.AgentMethodLogout:
		var p sdk.LogoutRequest
		if len(params) > 0 && string(params) != "null" {
			if err := unmarshalAndValidate(params, &p); err != nil {
				return nil, err
			}
		}
		resp, err := a.Logout(ctx, p)
		return resp, ToRequestError(err)

	case sdk.AgentMethodSessionNew:
		var p sdk.NewSessionRequest
		if err := unmarshalAndValidate(params, &p); err != nil {
			return nil, err
		}
		resp, err := a.NewSession(ctx, p)
		return resp, ToRequestError(err)

	case sdk.AgentMethodSessionLoad:
		var p sdk.LoadSessionRequest
		if err := unmarshalAndValidate(params, &p); err != nil {
			return nil, err
		}
		resp, err := a.LoadSession(ctx, p)
		return resp, ToRequestError(err)

	case sdk.AgentMethodSessionResume:
		var p sdk.ResumeSessionRequest
		if err := unmarshalAndValidate(params, &p); err != nil {
			return nil, err
		}
		resp, err := a.ResumeSession(ctx, p)
		return resp, ToRequestError(err)

	case sdk.AgentMethodSessionList:
		var p sdk.ListSessionsRequest
		if len(params) > 0 && string(params) != "null" {
			if err := unmarshalAndValidate(params, &p); err != nil {
				return nil, err
			}
		}
		resp, err := a.ListSessions(ctx, p)
		return resp, ToRequestError(err)

	case sdk.AgentMethodSessionFork:
		var p sdk.UnstableForkSessionRequest
		if err := unmarshalAndValidate(params, &p); err != nil {
			return nil, err
		}
		resp, err := a.UnstableForkSession(ctx, p)
		return resp, ToRequestError(err)

	case sdk.AgentMethodSessionClose:
		var p sdk.CloseSessionRequest
		if err := unmarshalAndValidate(params, &p); err != nil {
			return nil, err
		}
		resp, err := a.CloseSession(ctx, p)
		return resp, ToRequestError(err)

	case sdk.AgentMethodSessionDelete:
		var p sdk.DeleteSessionRequest
		if err := unmarshalAndValidate(params, &p); err != nil {
			return nil, err
		}
		resp, err := a.DeleteSession(ctx, p)
		return resp, ToRequestError(err)

	case sdk.AgentMethodSessionPrompt:
		var p sdk.PromptRequest
		if err := unmarshalAndValidate(params, &p); err != nil {
			return nil, err
		}
		resp, err := a.Prompt(ctx, p)
		return resp, ToRequestError(err)

	case sdk.AgentMethodSessionCancel:
		var p sdk.CancelNotification
		if err := unmarshalAndValidate(params, &p); err != nil {
			return nil, err
		}
		err := a.Cancel(ctx, p)
		return nil, ToRequestError(err)

	case sdk.AgentMethodSessionSetConfigOption:
		var p sdk.SetSessionConfigOptionRequest
		if err := unmarshalAndValidate(params, &p); err != nil {
			return nil, err
		}
		resp, err := a.SetSessionConfigOption(ctx, p)
		return resp, ToRequestError(err)

	case sdk.AgentMethodSessionSetMode:
		var p sdk.SetSessionModeRequest
		if err := unmarshalAndValidate(params, &p); err != nil {
			return nil, err
		}
		resp, err := a.SetSessionMode(ctx, p)
		return resp, ToRequestError(err)

	case AgentMethodSessionSetModel:
		var p SetSessionModelRequest
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, sdk.NewInvalidParams(map[string]any{"error": err.Error()})
		}
		if strings.TrimSpace(string(p.SessionId)) == "" || strings.TrimSpace(p.ModelId) == "" {
			return nil, sdk.NewInvalidParams(map[string]any{"error": "sessionId and modelId are required"})
		}
		resp, err := a.SetSessionModel(ctx, p)
		return resp, ToRequestError(err)

	default:
		return nil, sdk.NewMethodNotFound(method)
	}
}

func (a *Adapter) lookupSession(sessionID string) (*activeSession, error) {
	a.mu.RLock()
	sess, ok := a.sessions[sessionID]
	a.mu.RUnlock()
	if !ok {
		return nil, NewResourceNotFound("session", map[string]any{"sessionId": sessionID})
	}
	return sess, nil
}

func (a *Adapter) registerSession(rec *SessionRecord, ctxCB ClientCallbacks) *activeSession {
	a.mu.Lock()
	defer a.mu.Unlock()

	if existing, ok := a.sessions[rec.SessionID]; ok {
		existing.setRecord(rec)
		if cb, dedicated := a.sessionCBs[rec.SessionID]; dedicated {
			existing.bridge.SetCallbacks(cb)
		} else if ctxCB != nil {
			existing.bridge.SetCallbacks(ctxCB)
		}
		return existing
	}

	cb := a.defaultCB
	if dedicated, ok := a.sessionCBs[rec.SessionID]; ok {
		cb = dedicated
	} else if ctxCB != nil {
		cb = ctxCB
	}

	var ws *workspace.Workspace
	if rec.Cwd != "" {
		if st, err := os.Stat(rec.Cwd); err == nil && st.IsDir() {
			ws, _ = workspace.New(workspace.Config{RootDir: rec.Cwd})
		}
	}

	sess := &activeSession{
		id:     rec.SessionID,
		record: rec.Clone(),
		ws:     ws,
	}
	sess.bridge = NewClientBridge(
		rec.SessionID,
		rec.Cwd,
		a.clientCaps,
		cb,
		a.cfg.ApprovalStore,
		ws,
		a.cfg.Supervisor,
	)
	sess.mapper = NewEventMapper(
		a.clientCaps,
		func() []sdk.AvailableCommand {
			return a.sessionCommands(sess.snapshotRecord())
		},
		func() []sdk.SessionConfigOption {
			return BuildConfigOptions(sess.snapshotRecord(), a.cfg.Catalog, a.cfg.ModelConfigs)
		},
	)
	a.sessions[rec.SessionID] = sess
	return sess
}

func (a *Adapter) teardownSession(sess *activeSession) {
	if sess == nil {
		return
	}
	sess.runMu.Lock()
	cancel := sess.runCancel
	done := sess.runDone
	running := sess.running
	sess.runMu.Unlock()
	if cancel != nil {
		cancel()
	}
	if running && done != nil {
		select {
		case <-done:
		case <-time.After(1 * time.Second):
		}
	}
	sess.bridge.ReleaseAllTerminals()
	if sess.ws != nil {
		_ = sess.ws.Close()
	}
}

func (a *Adapter) currentDefaultModel() string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.activeModel != "" {
		return a.activeModel
	}
	return a.cfg.DefaultModel
}

func (a *Adapter) fillRecordDefaults(rec *SessionRecord) {
	if rec == nil {
		return
	}
	if !rec.Mode.Valid() {
		rec.Mode = a.cfg.DefaultMode
	}
	if rec.Model == "" {
		rec.Model = a.currentDefaultModel()
	}
	if rec.ModelConfig == "" {
		rec.ModelConfig = "default"
	}
	if !rec.ThoughtLevel.Valid() {
		rec.ThoughtLevel = a.cfg.DefaultThoughtLevel
	}
	if rec.Speed == "" {
		rec.Speed = a.cfg.DefaultSpeed
	}
	if rec.ConcurrencyMode == "" {
		rec.ConcurrencyMode = a.cfg.DefaultConcurrencyMode
	}
}

func (a *Adapter) sessionCommands(rec *SessionRecord) []sdk.AvailableCommand {
	if rec != nil && len(rec.AvailableCommands) > 0 {
		return append([]sdk.AvailableCommand(nil), rec.AvailableCommands...)
	}
	var skills []string
	if rec != nil {
		skills = rec.ActiveCapabilities
	}
	return DefaultAvailableCommands(a.cfg.MCPPrompts, skills)
}

func applyPatchToCreate(dst *CreateSessionParams, p SessionConfigPatch) {
	if p.Mode != nil {
		dst.Mode = *p.Mode
	}
	if p.Model != nil {
		dst.Model = *p.Model
	}
	if p.ModelConfig != nil {
		dst.ModelConfig = *p.ModelConfig
	}
	if p.ThoughtLevel != nil {
		dst.ThoughtLevel = *p.ThoughtLevel
	}
	if p.UltraConcurrent != nil {
		dst.UltraConcurrent = *p.UltraConcurrent
	}
	if p.Speed != nil {
		dst.Speed = *p.Speed
	}
}

func isEmptyPatch(p SessionConfigPatch) bool {
	return p.Mode == nil &&
		p.Model == nil &&
		p.ModelConfig == nil &&
		p.ThoughtLevel == nil &&
		p.UltraConcurrent == nil &&
		p.Speed == nil &&
		p.ConcurrencyMode == nil &&
		p.Title == nil
}

func extractSystemPrompt(sp *sdk.SystemPrompt) string {
	if sp == nil {
		return ""
	}
	raw, err := json.Marshal(sp)
	if err != nil {
		return ""
	}
	return string(raw)
}

type validatable interface {
	Validate() error
}

func unmarshalAndValidate(raw json.RawMessage, dst any) *sdk.RequestError {
	if len(raw) == 0 {
		raw = json.RawMessage("{}")
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return sdk.NewInvalidParams(map[string]any{"error": err.Error()})
	}
	if v, ok := dst.(validatable); ok {
		if err := v.Validate(); err != nil {
			return sdk.NewInvalidParams(map[string]any{"error": err.Error()})
		}
	}
	return nil
}

func marshalRawJSON(v any) json.RawMessage {
	if v == nil {
		return nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return b
}

type callbacksCtxKey struct{}

func withContextCallbacks(ctx context.Context, cb ClientCallbacks) context.Context {
	return context.WithValue(ctx, callbacksCtxKey{}, cb)
}

func contextCallbacks(ctx context.Context) ClientCallbacks {
	if ctx == nil {
		return nil
	}
	cb, _ := ctx.Value(callbacksCtxKey{}).(ClientCallbacks)
	return cb
}

// FormatSessionSummary returns a concise debug string for logs (always routed to stderr).
func FormatSessionSummary(rec *SessionRecord) string {
	if rec == nil {
		return "<nil>"
	}
	return fmt.Sprintf("session=%s model=%s mode=%s thought=%s", rec.SessionID, rec.Model, rec.Mode, rec.ThoughtLevel)
}

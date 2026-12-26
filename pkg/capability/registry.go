package capability

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

const defaultProviderTimeout = 2 * time.Second

type capEntry struct {
	spec CapabilitySpec

	// Per-capability mutex isolates lazy initialization so concurrent activations
	// of different capabilities do not serialize each other, while concurrent
	// activations of the same capability execute Provision at most once.
	provisionMu sync.Mutex
	provisioned bool
}

// Registry manages the neutral L0 core meta-tools, optional L0 static extensions,
// and on-demand L1 domain capability packs with fail-closed execution enforcement.
type Registry struct {
	mu sync.RWMutex

	l0Cfg          L0Config
	l0Tools        map[string]ToolSpec // sorted when exported
	metaAliases    map[string]string   // alias -> canonical meta-tool name
	capabilities   map[string]*capEntry
	capAliases     map[string]string // alias -> canonical capability ID
	skills         map[string]SkillSpec
	domainToolOwns map[string]string // tool name -> canonical capability ID

	activeCaps     map[string]bool // active canonical capability IDs
	persistentCaps map[string]bool // capabilities persisting across free-form turns
	loadedSkills   map[string]bool // loaded skill names
	activeRef      string
	zone2System    string
	zone2Hash      string
}

// NewRegistry initializes a neutral L0 capability registry with zero pre-activated
// L1 domain capabilities and zero keyword routing.
func NewRegistry(cfg L0Config) *Registry {
	if strings.TrimSpace(cfg.BaseSystemPrompt) == "" {
		cfg.BaseSystemPrompt = DefaultBaseSystemPrompt
	}

	r := &Registry{
		l0Cfg:          cfg,
		l0Tools:        make(map[string]ToolSpec),
		metaAliases:    buildMetaAliasMap(),
		capabilities:   make(map[string]*capEntry),
		capAliases:     make(map[string]string),
		skills:         make(map[string]SkillSpec),
		domainToolOwns: make(map[string]string),
		activeCaps:     make(map[string]bool),
		persistentCaps: make(map[string]bool),
		loadedSkills:   make(map[string]bool),
	}

	r.registerCoreMetaTools()
	if cfg.EnableDynamicToolGateway {
		r.registerGatewayTools()
	}
	if cfg.EnableLocalCodeRO {
		r.registerLocalCodeROTools()
	}

	r.zone2System = buildZone2Prompt(cfg.BaseSystemPrompt, cfg.MemoryIndex)
	r.zone2Hash = sha256Hex([]byte(r.zone2System))
	return r
}

func buildMetaAliasMap() map[string]string {
	return map[string]string{
		MetaActivateCapabilities:   MetaActivateCapabilities,
		AliasActivateCapability:    MetaActivateCapabilities,
		AliasEnableCapabilities:    MetaActivateCapabilities,
		AliasEnableCapability:      MetaActivateCapabilities,
		MetaDeactivateCapabilities: MetaDeactivateCapabilities,
		AliasDeactivateCapability:  MetaDeactivateCapabilities,
		AliasDisableCapabilities:   MetaDeactivateCapabilities,
		AliasDisableCapability:     MetaDeactivateCapabilities,
		MetaAskUser:                MetaAskUser,
		MetaDiscoverEnv:            MetaDiscoverEnv,
		MetaDispatchSubagent:       MetaDispatchSubagent,
		MetaListCapabilities:       MetaListCapabilities,
		MetaQuerySubagents:         MetaQuerySubagents,
		MetaUpdateTaskList:         MetaUpdateTaskList,
	}
}

func buildZone2Prompt(base, memoryIndex string) string {
	base = strings.TrimSpace(base)
	mem := strings.TrimSpace(memoryIndex)
	if mem == "" {
		return base
	}
	return base + "\n\n<memory_index>\n" + mem + "\n</memory_index>"
}

func (r *Registry) registerCoreMetaTools() {
	core := []ToolSpec{
		{
			Name:        MetaActivateCapabilities,
			Description: "Activate one or more registered domain capabilities or skills on demand.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"capabilities": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"skills":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"ref":          map[string]any{"type": "string"},
					"code_ref":     map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        MetaAskUser,
			Description: "Ask the user structured clarification questions.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"questions"},
				"properties": map[string]any{
					"request_id": map[string]any{"type": "string"},
					"title":      map[string]any{"type": "string"},
					"questions":  map[string]any{"type": "array"},
				},
			},
		},
		{
			Name:        MetaDeactivateCapabilities,
			Description: "Deactivate one or more active capabilities and release their resources.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"capabilities"},
				"properties": map[string]any{
					"capabilities": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				},
			},
		},
		{
			Name:        MetaDiscoverEnv,
			Description: "Inspect runtime environment facts on demand (read-only).",
			ReadOnly:    true,
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"scope":         map[string]any{"type": "string"},
					"include_git":   map[string]any{"type": "boolean"},
					"include_tools": map[string]any{"type": "boolean"},
					"include_mount": map[string]any{"type": "boolean"},
				},
			},
		},
		{
			Name:        MetaDispatchSubagent,
			Description: "Dispatch a parallel subtask to a subagent.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"prompt"},
				"properties": map[string]any{
					"prompt":    map[string]any{"type": "string"},
					"role":      map[string]any{"type": "string"},
					"isolation": map[string]any{"type": "string"},
					"max_steps": map[string]any{"type": "integer"},
				},
			},
		},
		{
			Name:        MetaListCapabilities,
			Description: "List registered capabilities in deterministic order.",
			ReadOnly:    true,
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"only_active": map[string]any{"type": "boolean"},
				},
			},
		},
		{
			Name:        MetaQuerySubagents,
			Description: "Query running and completed subagent states.",
			ReadOnly:    true,
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"subagent_ids": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				},
			},
		},
		{
			Name:        MetaUpdateTaskList,
			Description: "Update the structured progress task list for multi-step work.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"tasks"},
				"properties": map[string]any{
					"tasks": map[string]any{"type": "array"},
				},
			},
		},
	}

	for _, spec := range core {
		r.l0Tools[spec.Name] = spec
	}
}

func (r *Registry) registerGatewayTools() {
	gateway := []ToolSpec{
		{
			Name:        GatewayToolSearch,
			Description: "Search deferred dynamic and MCP tools by query.",
			ReadOnly:    true,
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"query"},
				"properties": map[string]any{
					"query": map[string]any{"type": "string"},
					"limit": map[string]any{"type": "integer"},
				},
			},
		},
		{
			Name:        GatewayToolCall,
			Description: "Invoke a dynamic or MCP tool through the gateway.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"name"},
				"properties": map[string]any{
					"name":      map[string]any{"type": "string"},
					"arguments": map[string]any{"type": "object"},
				},
			},
		},
	}
	for _, spec := range gateway {
		r.l0Tools[spec.Name] = spec
	}
}

func (r *Registry) registerLocalCodeROTools() {
	roTools := []ToolSpec{
		{
			Name:        LocalCodeToolFind,
			Description: "Find files in the local workspace (read-only).",
			ReadOnly:    true,
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"pattern": map[string]any{"type": "string"},
					"path":    map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        LocalCodeToolReadFile,
			Description: "Read a file from the local workspace (read-only).",
			ReadOnly:    true,
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"path"},
				"properties": map[string]any{
					"path":       map[string]any{"type": "string"},
					"start_line": map[string]any{"type": "integer"},
					"end_line":   map[string]any{"type": "integer"},
				},
			},
		},
		{
			Name:        LocalCodeToolRG,
			Description: "Search text patterns in local files (read-only).",
			ReadOnly:    true,
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"pattern"},
				"properties": map[string]any{
					"pattern": map[string]any{"type": "string"},
					"path":    map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        LocalCodeToolSyncRepo,
			Description: "Inspect or synchronize a local repository checkout to a ref.",
			ReadOnly:    true,
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"ref": map[string]any{"type": "string"},
				},
			},
		},
	}
	for _, spec := range roTools {
		if h, ok := r.l0Cfg.LocalCodeHandlers[spec.Name]; ok {
			spec.Handler = h
		}
		r.l0Tools[spec.Name] = spec
	}
}

// RegisterCapability registers an L1 domain capability pack without activating it.
func (r *Registry) RegisterCapability(spec CapabilitySpec) error {
	id := strings.TrimSpace(spec.ID)
	if id == "" {
		return fmt.Errorf("%w: capability id is required", ErrInvalidArguments)
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if _, exists := r.capabilities[id]; exists {
		return fmt.Errorf("%w: %s", ErrDuplicateCapability, id)
	}
	if target, exists := r.capAliases[id]; exists {
		return fmt.Errorf("%w: id %q conflicts with alias for %q", ErrDuplicateCapability, id, target)
	}

	seenTools := make(map[string]struct{}, len(spec.Tools))
	clonedTools := make([]ToolSpec, len(spec.Tools))
	for i, t := range spec.Tools {
		name := strings.TrimSpace(t.Name)
		if name == "" {
			return fmt.Errorf("%w: capability %q has unnamed tool", ErrInvalidArguments, id)
		}
		if _, dup := seenTools[name]; dup {
			return fmt.Errorf("%w: %s", ErrDuplicateTool, name)
		}
		if _, isL0 := r.l0Tools[name]; isL0 {
			return fmt.Errorf("%w: %s conflicts with L0 tool", ErrDuplicateTool, name)
		}
		if _, isAlias := r.metaAliases[name]; isAlias {
			return fmt.Errorf("%w: %s conflicts with core meta-tool alias", ErrDuplicateTool, name)
		}
		if owner, exists := r.domainToolOwns[name]; exists {
			return fmt.Errorf("%w: %s already owned by %s", ErrDuplicateTool, name, owner)
		}
		seenTools[name] = struct{}{}
		t.Name = name
		t.CapabilityID = id
		clonedTools[i] = t
	}

	specCopy := spec
	specCopy.ID = id
	if specCopy.Name == "" {
		specCopy.Name = id
	}
	specCopy.Tools = clonedTools
	if spec.URLBindings != nil {
		specCopy.URLBindings = maps.Clone(spec.URLBindings)
	}
	if spec.Aliases != nil {
		specCopy.Aliases = slices.Clone(spec.Aliases)
	}
	if spec.ContextProviders != nil {
		specCopy.ContextProviders = slices.Clone(spec.ContextProviders)
	}

	r.capabilities[id] = &capEntry{spec: specCopy}
	for _, alias := range specCopy.Aliases {
		a := strings.TrimSpace(alias)
		if a == "" || a == id {
			continue
		}
		if _, exists := r.capabilities[a]; !exists {
			r.capAliases[a] = id
		}
	}
	for _, t := range clonedTools {
		r.domainToolOwns[t.Name] = id
	}
	return nil
}

// RegisterSkill registers a skill whose metadata can declare required capabilities
// and context providers for on-demand activation.
func (r *Registry) RegisterSkill(spec SkillSpec) error {
	name := strings.TrimSpace(spec.Name)
	if name == "" {
		return fmt.Errorf("%w: skill name is required", ErrInvalidArguments)
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	cp := spec
	cp.Name = name
	if spec.RequiredCapabilities != nil {
		cp.RequiredCapabilities = slices.Clone(spec.RequiredCapabilities)
	}
	if spec.ContextProviders != nil {
		cp.ContextProviders = slices.Clone(spec.ContextProviders)
	}
	r.skills[name] = cp
	return nil
}

// Zone2SystemPrompt returns the immutable Zone 2 system prompt.
func (r *Registry) Zone2SystemPrompt() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.zone2System
}

// Zone2Hash returns the SHA-256 hex digest of Zone 2.
func (r *Registry) Zone2Hash() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.zone2Hash
}

// L0Tools returns the frozen Zone 1 L0 tool declarations sorted alphabetically.
func (r *Registry) L0Tools() []ToolSpec {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.l0ToolsRLocked()
}

func (r *Registry) l0ToolsRLocked() []ToolSpec {
	out := make([]ToolSpec, 0, len(r.l0Tools))
	for _, t := range r.l0Tools {
		out = append(out, t)
	}
	slices.SortFunc(out, func(a, b ToolSpec) int {
		return strings.Compare(a.Name, b.Name)
	})
	return out
}

// EffectiveTools returns L0 tools plus tools unlocked by currently active
// capabilities, strictly sorted alphabetically by tool name (order-independent).
func (r *Registry) EffectiveTools() []ToolSpec {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.effectiveToolsRLocked()
}

func (r *Registry) effectiveToolsRLocked() []ToolSpec {
	out := make([]ToolSpec, 0, len(r.l0Tools)+len(r.activeCaps)*4)
	for _, t := range r.l0Tools {
		out = append(out, t)
	}
	for id, active := range r.activeCaps {
		if !active {
			continue
		}
		if entry, ok := r.capabilities[id]; ok {
			out = append(out, entry.spec.Tools...)
		}
	}
	slices.SortFunc(out, func(a, b ToolSpec) int {
		return strings.Compare(a.Name, b.Name)
	})
	return out
}

// EffectiveToolsJSON returns the recursively key-sorted canonical JSON for EffectiveTools.
func (r *Registry) EffectiveToolsJSON() ([]byte, error) {
	return canonicalJSON(r.EffectiveTools())
}

// EffectiveToolsHash returns the SHA-256 hex digest of EffectiveToolsJSON.
func (r *Registry) EffectiveToolsHash() string {
	b, err := r.EffectiveToolsJSON()
	if err != nil {
		return ""
	}
	return sha256Hex(b)
}

// AssembleL0Request builds the neutral L0 request envelope for a user prompt.
// It NEVER performs keyword matching or automatic domain capability activation.
func (r *Registry) AssembleL0Request(userPrompt string) (L0Envelope, error) {
	r.mu.RLock()
	zone1 := r.l0ToolsRLocked()
	zone2 := r.zone2System
	zone2Hash := r.zone2Hash
	effTools := r.effectiveToolsRLocked()
	r.mu.RUnlock()

	z1Bytes, err := canonicalJSON(zone1)
	if err != nil {
		return L0Envelope{}, err
	}
	effBytes, err := canonicalJSON(effTools)
	if err != nil {
		return L0Envelope{}, err
	}

	totalBytes := len(z1Bytes) + len(zone2) + len(userPrompt)
	// Conservative token estimate (~3.2 bytes/token + message framing).
	estTokens := int(math.Ceil(float64(totalBytes)/3.2)) + 32

	return L0Envelope{
		Zone1Tools:           zone1,
		Zone1JSON:            z1Bytes,
		Zone1Hash:            sha256Hex(z1Bytes),
		Zone2SystemPrompt:    zone2,
		Zone2Hash:            zone2Hash,
		EffectiveToolsHash:   sha256Hex(effBytes),
		EstimatedInputTokens: estTokens,
	}, nil
}

// BeginFreeTurn resets ephemeral L1 capabilities back to clean L0 for a new
// unrelated free-form turn, keeping explicitly persistent capabilities intact
// and never touching Zone 2.
func (r *Registry) BeginFreeTurn(ctx context.Context) error {
	r.mu.RLock()
	toDeactivate := make([]string, 0)
	for id, active := range r.activeCaps {
		if active && !r.persistentCaps[id] {
			toDeactivate = append(toDeactivate, id)
		}
	}
	r.mu.RUnlock()

	slices.Sort(toDeactivate)
	if len(toDeactivate) == 0 {
		return nil
	}
	_, err := r.Deactivate(ctx, toDeactivate)
	return err
}

// ListCapabilities returns deterministic sorted summaries of registered capabilities.
func (r *Registry) ListCapabilities(onlyActive bool) []CapabilitySummary {
	r.mu.RLock()
	defer r.mu.RUnlock()

	ids := make([]string, 0, len(r.capabilities))
	for id := range r.capabilities {
		if onlyActive && !r.activeCaps[id] {
			continue
		}
		ids = append(ids, id)
	}
	slices.Sort(ids)

	out := make([]CapabilitySummary, 0, len(ids))
	for _, id := range ids {
		entry := r.capabilities[id]
		out = append(out, CapabilitySummary{
			ID:        entry.spec.ID,
			Name:      entry.spec.Name,
			Summary:   entry.spec.Summary,
			Active:    r.activeCaps[id],
			ToolCount: len(entry.spec.Tools),
		})
	}
	return out
}

// ActiveCapabilities returns the sorted canonical IDs of currently active capabilities.
func (r *Registry) ActiveCapabilities() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.activeCapsSortedRLocked()
}

func (r *Registry) activeCapsSortedRLocked() []string {
	ids := make([]string, 0, len(r.activeCaps))
	for id, active := range r.activeCaps {
		if active {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids
}

// IsCapabilityActive reports whether the given capability ID (or alias) is active.
func (r *Registry) IsCapabilityActive(idOrAlias string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	id := r.resolveCapIDRLocked(strings.TrimSpace(idOrAlias))
	return r.activeCaps[id]
}

func (r *Registry) resolveCapIDRLocked(raw string) string {
	if _, ok := r.capabilities[raw]; ok {
		return raw
	}
	if canonical, ok := r.capAliases[raw]; ok {
		return canonical
	}
	return raw
}

// Activate activates the requested capabilities and/or skills on demand, executing
// per-capability concurrency-safe lazy provisioning and collecting runtime context,
// URL bindings, guidance, unlocked tools, and non-fatal notices.
func (r *Registry) Activate(ctx context.Context, req ExplicitActivationRequest) (ActivateResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	notices := make([]Notice, 0)
	resolvedCapSet := make(map[string]struct{})
	loadedSkills := make([]LoadedSkill, 0)
	extraProviders := make([]ContextProvider, 0)

	r.mu.RLock()
	// Resolve explicit capability IDs and aliases.
	for _, rawID := range req.Capabilities {
		trimmed := strings.TrimSpace(rawID)
		if trimmed == "" {
			continue
		}
		if _, ok := r.capabilities[trimmed]; ok {
			resolvedCapSet[trimmed] = struct{}{}
			continue
		}
		if canonical, ok := r.capAliases[trimmed]; ok {
			resolvedCapSet[canonical] = struct{}{}
			notices = append(notices, Notice{
				Level:   "info",
				Code:    "alias_normalized",
				Source:  trimmed,
				Message: fmt.Sprintf("normalized capability alias %q to canonical id %q", trimmed, canonical),
			})
			continue
		}
		r.mu.RUnlock()
		return ActivateResult{}, fmt.Errorf("%w: %s", ErrUnknownCapability, trimmed)
	}

	// Resolve requested skills and infer their required capabilities & context providers.
	requestedSkills := slices.Clone(req.Skills)
	slices.Sort(requestedSkills)
	requestedSkills = slices.Compact(requestedSkills)

	for _, skName := range requestedSkills {
		trimmed := strings.TrimSpace(skName)
		if trimmed == "" {
			continue
		}
		sk, ok := r.skills[trimmed]
		if !ok {
			notices = append(notices, Notice{
				Level:   "warn",
				Code:    "skill_not_found",
				Source:  trimmed,
				Message: fmt.Sprintf("auxiliary skill %q not found; continuing without it", trimmed),
			})
			continue
		}
		summary := sk.Summary
		if summary == "" {
			summary = sk.Description
		}
		loadedSkills = append(loadedSkills, LoadedSkill{
			Name:    sk.Name,
			Summary: summary,
		})
		for _, depRaw := range sk.RequiredCapabilities {
			dep := r.resolveCapIDRLocked(strings.TrimSpace(depRaw))
			if _, ok := r.capabilities[dep]; !ok {
				r.mu.RUnlock()
				return ActivateResult{}, fmt.Errorf("%w: skill %q requires unknown capability %q", ErrUnknownCapability, sk.Name, depRaw)
			}
			resolvedCapSet[dep] = struct{}{}
		}
		extraProviders = append(extraProviders, sk.ContextProviders...)
	}

	targetIDs := make([]string, 0, len(resolvedCapSet))
	for id := range resolvedCapSet {
		targetIDs = append(targetIDs, id)
	}
	slices.Sort(targetIDs)

	entries := make([]*capEntry, len(targetIDs))
	for i, id := range targetIDs {
		entries[i] = r.capabilities[id]
	}
	r.mu.RUnlock()

	// Lazy-provision each capability under its own per-capability mutex (never holding r.mu).
	for _, entry := range entries {
		if err := ensureProvisioned(ctx, entry); err != nil {
			return ActivateResult{}, fmt.Errorf("capability %q provision failed: %w", entry.spec.ID, err)
		}
	}

	// Collect dynamic context providers without holding r.mu.
	runtimeContext := make(map[string]any)
	effectiveRef := strings.TrimSpace(req.Ref)
	if effectiveRef != "" {
		runtimeContext["ref"] = effectiveRef
	}

	for _, entry := range entries {
		for _, prov := range entry.spec.ContextProviders {
			if err := runContextProvider(ctx, prov, ContextRequest{
				CapabilityID: entry.spec.ID,
				Ref:          effectiveRef,
				Skills:       requestedSkills,
			}, runtimeContext, &notices); err != nil {
				return ActivateResult{}, err
			}
		}
	}
	for _, prov := range extraProviders {
		if err := runContextProvider(ctx, prov, ContextRequest{
			Ref:    effectiveRef,
			Skills: requestedSkills,
		}, runtimeContext, &notices); err != nil {
			return ActivateResult{}, err
		}
	}

	// Atomically commit active flags and assemble deterministic response contract.
	urlBindings := make(map[string]string)
	guidance := make(map[string]string)
	unlockedSet := make(map[string]struct{})

	r.mu.Lock()
	for _, entry := range entries {
		id := entry.spec.ID
		r.activeCaps[id] = true
		if req.PersistAcrossTurns {
			r.persistentCaps[id] = true
		}
		for k, v := range entry.spec.URLBindings {
			urlBindings[k] = v
		}
		if entry.spec.Guidance != "" {
			guidance[id] = entry.spec.Guidance
		}
		for _, t := range entry.spec.Tools {
			unlockedSet[t.Name] = struct{}{}
		}
	}
	for _, ls := range loadedSkills {
		r.loadedSkills[ls.Name] = true
	}
	if effectiveRef != "" {
		r.activeRef = effectiveRef
	}
	activeSorted := r.activeCapsSortedRLocked()
	effTools := r.effectiveToolsRLocked()
	r.mu.Unlock()

	unlockedTools := make([]string, 0, len(unlockedSet))
	for name := range unlockedSet {
		unlockedTools = append(unlockedTools, name)
	}
	slices.Sort(unlockedTools)

	effJSON, err := canonicalJSON(effTools)
	if err != nil {
		return ActivateResult{}, err
	}

	return ActivateResult{
		Activated:          targetIDs,
		Active:             activeSorted,
		URLBindings:        urlBindings,
		UnlockedTools:      unlockedTools,
		LoadedSkills:       loadedSkills,
		Guidance:           guidance,
		RuntimeContext:     runtimeContext,
		Notices:            notices,
		EffectiveToolsHash: sha256Hex(effJSON),
	}, nil
}

func ensureProvisioned(ctx context.Context, entry *capEntry) error {
	entry.provisionMu.Lock()
	defer entry.provisionMu.Unlock()
	if entry.provisioned {
		return nil
	}
	if entry.spec.Provision != nil {
		if err := entry.spec.Provision(ctx); err != nil {
			return err
		}
	}
	entry.provisioned = true
	return nil
}

func runContextProvider(
	ctx context.Context,
	prov ContextProvider,
	req ContextRequest,
	out map[string]any,
	notices *[]Notice,
) error {
	if prov.Provide == nil {
		return nil
	}
	timeout := prov.Timeout
	if timeout <= 0 {
		timeout = defaultProviderTimeout
	}
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	type provRes struct {
		data map[string]any
		err  error
	}
	ch := make(chan provRes, 1)
	go func() {
		data, err := prov.Provide(pctx, req)
		ch <- provRes{data: data, err: err}
	}()

	var res provRes
	select {
	case res = <-ch:
	case <-pctx.Done():
		res.err = pctx.Err()
	}

	if res.err != nil {
		if prov.Optional {
			*notices = append(*notices, Notice{
				Level:   "warn",
				Code:    "context_provider_degraded",
				Source:  prov.Name,
				Message: fmt.Sprintf("optional context provider %q degraded: %v", prov.Name, res.err),
			})
			return nil
		}
		return fmt.Errorf("context provider %q failed: %w", prov.Name, res.err)
	}
	for k, v := range res.data {
		out[k] = v
	}
	return nil
}

// Deactivate deactivates one or more capabilities, executing idempotent cleanup
// and immediately revoking tool execution permission (Fail-Closed).
func (r *Registry) Deactivate(ctx context.Context, idsOrAliases []string) (DeactivateResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	notices := make([]Notice, 0)
	resolved := make([]string, 0, len(idsOrAliases))
	seen := make(map[string]struct{}, len(idsOrAliases))

	r.mu.RLock()
	for _, raw := range idsOrAliases {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		id := r.resolveCapIDRLocked(trimmed)
		if id != trimmed {
			notices = append(notices, Notice{
				Level:   "info",
				Code:    "alias_normalized",
				Source:  trimmed,
				Message: fmt.Sprintf("normalized capability alias %q to canonical id %q", trimmed, id),
			})
		}
		if _, ok := r.capabilities[id]; !ok {
			r.mu.RUnlock()
			return DeactivateResult{}, fmt.Errorf("%w: %s", ErrUnknownCapability, trimmed)
		}
		if _, dup := seen[id]; !dup {
			seen[id] = struct{}{}
			resolved = append(resolved, id)
		}
	}
	slices.Sort(resolved)
	entries := make([]*capEntry, len(resolved))
	for i, id := range resolved {
		entries[i] = r.capabilities[id]
	}
	r.mu.RUnlock()

	revokedSet := make(map[string]struct{})
	deactivated := make([]string, 0, len(entries))

	for _, entry := range entries {
		id := entry.spec.ID

		// Check and mark inactive first so tools become fail-closed immediately.
		r.mu.Lock()
		wasActive := r.activeCaps[id]
		delete(r.activeCaps, id)
		delete(r.persistentCaps, id)
		r.mu.Unlock()

		// Run cleanup idempotently under per-capability mutex if provisioned or active.
		entry.provisionMu.Lock()
		shouldClean := wasActive || entry.provisioned
		var cleanErr error
		if shouldClean && entry.spec.Cleanup != nil {
			cleanErr = entry.spec.Cleanup(ctx)
		}
		entry.provisioned = false
		entry.provisionMu.Unlock()

		if cleanErr != nil {
			return DeactivateResult{}, fmt.Errorf("capability %q cleanup failed: %w", id, cleanErr)
		}
		if wasActive {
			deactivated = append(deactivated, id)
			for _, t := range entry.spec.Tools {
				revokedSet[t.Name] = struct{}{}
			}
		}
	}

	revoked := make([]string, 0, len(revokedSet))
	for name := range revokedSet {
		revoked = append(revoked, name)
	}
	slices.Sort(revoked)

	r.mu.RLock()
	activeSorted := r.activeCapsSortedRLocked()
	effTools := r.effectiveToolsRLocked()
	r.mu.RUnlock()

	effJSON, err := canonicalJSON(effTools)
	if err != nil {
		return DeactivateResult{}, err
	}

	return DeactivateResult{
		Deactivated:        deactivated,
		Active:             activeSorted,
		RevokedTools:       revoked,
		Notices:            notices,
		EffectiveToolsHash: sha256Hex(effJSON),
	}, nil
}

// HandleSlashSkillCommand parses an explicit "/skill <name> [ref=<ref>]" protocol
// command (zero keyword heuristics) and deterministically activates its declared capabilities.
func (r *Registry) HandleSlashSkillCommand(ctx context.Context, command string) (ActivateResult, error) {
	trimmed := strings.TrimSpace(command)
	if !strings.HasPrefix(trimmed, "/skill ") {
		return ActivateResult{}, fmt.Errorf("%w: expected '/skill <name>' protocol command", ErrInvalidArguments)
	}
	fields := strings.Fields(strings.TrimPrefix(trimmed, "/skill "))
	if len(fields) == 0 {
		return ActivateResult{}, fmt.Errorf("%w: missing skill name", ErrInvalidArguments)
	}
	skillName := fields[0]
	var ref string
	for _, tok := range fields[1:] {
		if after, ok := strings.CutPrefix(tok, "ref="); ok {
			ref = after
		}
	}
	return r.Activate(ctx, ExplicitActivationRequest{
		Source: "slash_skill",
		Skills: []string{skillName},
		Ref:    ref,
	})
}

// HandleAskUserReply deterministically carries over capability/skill/ref bindings
// confirmed by the user on a prior turn's ask_user interaction card.
func (r *Registry) HandleAskUserReply(ctx context.Context, reply AskUserReply) (ActivateResult, error) {
	if len(reply.Capabilities) == 0 && len(reply.Skills) == 0 {
		return ActivateResult{}, fmt.Errorf("%w: ask_user reply has no capability or skill bindings", ErrInvalidArguments)
	}
	return r.Activate(ctx, ExplicitActivationRequest{
		Source:             "ask_user_reply",
		Capabilities:       reply.Capabilities,
		Skills:             reply.Skills,
		Ref:                reply.Ref,
		PersistAcrossTurns: reply.PersistAcrossTurns,
	})
}

// PreservedGuidanceSnapshot returns the deterministic Guidance and URLBindings of
// all currently active L1 capabilities for preservation across Stage 2 compaction
// epochs (without mutating Zone 1 or Zone 2).
func (r *Registry) PreservedGuidanceSnapshot() GuidanceSnapshot {
	r.mu.RLock()
	defer r.mu.RUnlock()

	ids := r.activeCapsSortedRLocked()
	entries := make([]GuidanceEntry, 0, len(ids))
	for _, id := range ids {
		ce := r.capabilities[id]
		if ce == nil {
			continue
		}
		if ce.spec.Guidance == "" && len(ce.spec.URLBindings) == 0 {
			continue
		}
		entries = append(entries, GuidanceEntry{
			CapabilityID: id,
			Guidance:     ce.spec.Guidance,
			URLBindings:  maps.Clone(ce.spec.URLBindings),
		})
	}
	return GuidanceSnapshot{Entries: entries}
}

// Snapshot captures a serializable snapshot of active capabilities, skills, guidance,
// and bindings for DAG branch persistence (/fork and /tree).
func (r *Registry) Snapshot() State {
	r.mu.RLock()
	defer r.mu.RUnlock()

	active := r.activeCapsSortedRLocked()
	persistent := make([]string, 0, len(r.persistentCaps))
	for id, ok := range r.persistentCaps {
		if ok && r.activeCaps[id] {
			persistent = append(persistent, id)
		}
	}
	slices.Sort(persistent)

	skills := make([]string, 0, len(r.loadedSkills))
	for name, ok := range r.loadedSkills {
		if ok {
			skills = append(skills, name)
		}
	}
	slices.Sort(skills)

	urlBindings := make(map[string]string)
	guidance := make(map[string]string)
	for _, id := range active {
		if ce, ok := r.capabilities[id]; ok {
			for k, v := range ce.spec.URLBindings {
				urlBindings[k] = v
			}
			if ce.spec.Guidance != "" {
				guidance[id] = ce.spec.Guidance
			}
		}
	}

	st := State{
		ActiveCapabilities:     active,
		PersistentCapabilities: persistent,
		LoadedSkills:           skills,
		ActiveRef:              r.activeRef,
	}
	if len(urlBindings) > 0 {
		st.URLBindings = urlBindings
	}
	if len(guidance) > 0 {
		st.Guidance = guidance
	}
	return st
}

// Restore synchronizes active capabilities strictly to st (used when switching DAG
// branches via /fork or /tree). Capabilities active now but absent from st are
// deactivated immediately so their tools revert to Fail-Closed capability_not_active.
func (r *Registry) Restore(ctx context.Context, st State) error {
	if ctx == nil {
		ctx = context.Background()
	}

	wantActive := make(map[string]struct{}, len(st.ActiveCapabilities))
	for _, raw := range st.ActiveCapabilities {
		r.mu.RLock()
		id := r.resolveCapIDRLocked(strings.TrimSpace(raw))
		_, exists := r.capabilities[id]
		r.mu.RUnlock()
		if !exists {
			return fmt.Errorf("%w: %s", ErrUnknownCapability, raw)
		}
		wantActive[id] = struct{}{}
	}

	// Deactivate any currently active capability not present in target branch snapshot.
	r.mu.RLock()
	toDeactivate := make([]string, 0)
	for id, active := range r.activeCaps {
		if active {
			if _, keep := wantActive[id]; !keep {
				toDeactivate = append(toDeactivate, id)
			}
		}
	}
	r.mu.RUnlock()

	slices.Sort(toDeactivate)
	if len(toDeactivate) > 0 {
		if _, err := r.Deactivate(ctx, toDeactivate); err != nil {
			return err
		}
	}

	// Activate target branch capabilities (lazy-provisioning if needed).
	toActivate := make([]string, 0, len(wantActive))
	for id := range wantActive {
		toActivate = append(toActivate, id)
	}
	slices.Sort(toActivate)
	if len(toActivate) > 0 {
		if _, err := r.Activate(ctx, ExplicitActivationRequest{
			Source:       "dag_branch_restore",
			Capabilities: toActivate,
			Ref:          st.ActiveRef,
		}); err != nil {
			return err
		}
	}

	// Restore persistence flags, loaded skills, and activeRef accurately.
	r.mu.Lock()
	r.persistentCaps = make(map[string]bool, len(st.PersistentCapabilities))
	for _, id := range st.PersistentCapabilities {
		if r.activeCaps[id] {
			r.persistentCaps[id] = true
		}
	}
	r.loadedSkills = make(map[string]bool, len(st.LoadedSkills))
	for _, sk := range st.LoadedSkills {
		r.loadedSkills[sk] = true
	}
	r.activeRef = st.ActiveRef
	r.mu.Unlock()
	return nil
}

// ExecuteTool dispatches a tool invocation with:
//   - strict JSON validation for all core meta-tools (and compatibility aliases) BEFORE any handler executes;
//   - fail-closed ErrCapabilityNotActive enforcement for inactive L1 domain tools (handler call count == 0);
//   - ErrUnknownTool for unregistered tool names.
func (r *Registry) ExecuteTool(ctx context.Context, toolName string, rawArgs json.RawMessage) (ToolResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	name := strings.TrimSpace(toolName)

	// 1. Core meta-tools (including canonical singular/plural compatibility aliases).
	if canonicalMeta, ok := r.metaAliases[name]; ok {
		return r.executeCoreMetaTool(ctx, canonicalMeta, rawArgs)
	}

	// 2. Optional L0 static tools (dynamic gateway or local_code_ro).
	r.mu.RLock()
	l0Tool, isL0 := r.l0Tools[name]
	r.mu.RUnlock()
	if isL0 {
		return r.executeStaticL0Tool(ctx, l0Tool, rawArgs)
	}

	// 3. Domain capability tools: enforce Fail-Closed activation check!
	r.mu.RLock()
	capID, isDomain := r.domainToolOwns[name]
	if !isDomain {
		r.mu.RUnlock()
		return ToolResult{
			ToolName:  name,
			IsError:   true,
			ErrorCode: ErrCodeUnknownTool,
			Content:   fmt.Sprintf("unknown tool %q", name),
		}, fmt.Errorf("%w: %s", ErrUnknownTool, name)
	}
	active := r.activeCaps[capID]
	var spec ToolSpec
	if ce, ok := r.capabilities[capID]; ok {
		for _, t := range ce.spec.Tools {
			if t.Name == name {
				spec = t
				break
			}
		}
	}
	r.mu.RUnlock()

	if !active {
		return ToolResult{
			ToolName:  name,
			IsError:   true,
			ErrorCode: ErrCodeCapabilityNotActive,
			Content: fmt.Sprintf(
				"tool %q requires capability %q which is not active; call activate_capabilities first",
				name, capID,
			),
		}, fmt.Errorf("%w: capability %q for tool %q", ErrCapabilityNotActive, capID, name)
	}

	if spec.Handler == nil {
		return ToolResult{
			ToolName: name,
			Content:  fmt.Sprintf(`{"status":"ok","tool":%q}`, name),
		}, nil
	}
	return spec.Handler(ctx, rawArgs)
}

func (r *Registry) executeCoreMetaTool(ctx context.Context, canonical string, rawArgs json.RawMessage) (ToolResult, error) {
	invalidResult := func(err error) (ToolResult, error) {
		return ToolResult{
			ToolName:  canonical,
			IsError:   true,
			ErrorCode: ErrCodeInvalidArguments,
			Content:   err.Error(),
		}, err
	}

	switch canonical {
	case MetaListCapabilities:
		var args listCapabilitiesArgs
		if err := DecodeStrictJSON(rawArgs, &args); err != nil {
			return invalidResult(err)
		}
		if h, ok := r.l0Cfg.MetaHandlers[canonical]; ok && h != nil {
			return h(ctx, rawArgs)
		}
		onlyActive := args.OnlyActive != nil && *args.OnlyActive
		items := r.ListCapabilities(onlyActive)
		payload, _ := canonicalJSON(map[string]any{"capabilities": items})
		return ToolResult{ToolName: canonical, Content: string(payload), Data: items}, nil

	case MetaActivateCapabilities:
		var args activateCapabilitiesArgs
		if err := DecodeStrictJSON(rawArgs, &args); err != nil {
			return invalidResult(err)
		}
		if len(args.Capabilities) == 0 && len(args.Skills) == 0 {
			return invalidResult(fmt.Errorf("%w: at least one of capabilities or skills is required", ErrInvalidArguments))
		}
		if len(args.Capabilities) > 0 {
			if err := validateNonEmptyStrings("capabilities", args.Capabilities); err != nil {
				return invalidResult(err)
			}
		}
		if len(args.Skills) > 0 {
			if err := validateNonEmptyStrings("skills", args.Skills); err != nil {
				return invalidResult(err)
			}
		}
		ref := strings.TrimSpace(args.Ref)
		codeRef := strings.TrimSpace(args.CodeRef)
		if ref != "" && codeRef != "" && ref != codeRef {
			return invalidResult(fmt.Errorf("%w: conflicting ref (%q) and code_ref (%q)", ErrInvalidArguments, ref, codeRef))
		}
		if ref == "" {
			ref = codeRef
		}
		if h, ok := r.l0Cfg.MetaHandlers[canonical]; ok && h != nil {
			return h(ctx, rawArgs)
		}
		res, err := r.Activate(ctx, ExplicitActivationRequest{
			Source:       canonical,
			Capabilities: args.Capabilities,
			Skills:       args.Skills,
			Ref:          ref,
		})
		if err != nil {
			code := ErrCodeInvalidArguments
			if errors.Is(err, ErrUnknownCapability) {
				code = ErrCodeUnknownCapability
			}
			return ToolResult{ToolName: canonical, IsError: true, ErrorCode: code, Content: err.Error()}, err
		}
		payload, _ := canonicalJSON(res)
		return ToolResult{ToolName: canonical, Content: string(payload), Data: res}, nil

	case MetaDeactivateCapabilities:
		var args deactivateCapabilitiesArgs
		if err := DecodeStrictJSON(rawArgs, &args, "capabilities"); err != nil {
			return invalidResult(err)
		}
		if err := validateNonEmptyStrings("capabilities", args.Capabilities); err != nil {
			return invalidResult(err)
		}
		if h, ok := r.l0Cfg.MetaHandlers[canonical]; ok && h != nil {
			return h(ctx, rawArgs)
		}
		res, err := r.Deactivate(ctx, args.Capabilities)
		if err != nil {
			code := ErrCodeInvalidArguments
			if errors.Is(err, ErrUnknownCapability) {
				code = ErrCodeUnknownCapability
			}
			return ToolResult{ToolName: canonical, IsError: true, ErrorCode: code, Content: err.Error()}, err
		}
		payload, _ := canonicalJSON(res)
		return ToolResult{ToolName: canonical, Content: string(payload), Data: res}, nil

	case MetaDiscoverEnv:
		var args discoverEnvArgs
		if err := DecodeStrictJSON(rawArgs, &args); err != nil {
			return invalidResult(err)
		}
		if h, ok := r.l0Cfg.MetaHandlers[canonical]; ok && h != nil {
			return h(ctx, rawArgs)
		}
		cwd, _ := os.Getwd()
		envInfo := map[string]any{
			"os":            runtime.GOOS,
			"arch":          runtime.GOARCH,
			"workspace_dir": cwd,
		}
		if args.Scope != "" {
			envInfo["scope"] = args.Scope
		}
		payload, _ := canonicalJSON(envInfo)
		return ToolResult{ToolName: canonical, Content: string(payload), Data: envInfo}, nil

	case MetaAskUser:
		var args askUserArgs
		if err := DecodeStrictJSON(rawArgs, &args, "questions"); err != nil {
			return invalidResult(err)
		}
		if len(args.Questions) == 0 {
			return invalidResult(fmt.Errorf("%w: questions must not be empty", ErrInvalidArguments))
		}
		if h, ok := r.l0Cfg.MetaHandlers[canonical]; ok && h != nil {
			return h(ctx, rawArgs)
		}
		payload, _ := canonicalJSON(map[string]any{"status": "pending_user_response", "question_count": len(args.Questions)})
		return ToolResult{ToolName: canonical, Content: string(payload)}, nil

	case MetaDispatchSubagent:
		var args dispatchSubagentArgs
		if err := DecodeStrictJSON(rawArgs, &args, "prompt"); err != nil {
			return invalidResult(err)
		}
		if strings.TrimSpace(args.Prompt) == "" {
			return invalidResult(fmt.Errorf("%w: prompt must not be empty", ErrInvalidArguments))
		}
		if h, ok := r.l0Cfg.MetaHandlers[canonical]; ok && h != nil {
			return h(ctx, rawArgs)
		}
		payload, _ := canonicalJSON(map[string]any{"status": "dispatched"})
		return ToolResult{ToolName: canonical, Content: string(payload)}, nil

	case MetaQuerySubagents:
		var args querySubagentsArgs
		if err := DecodeStrictJSON(rawArgs, &args); err != nil {
			return invalidResult(err)
		}
		if h, ok := r.l0Cfg.MetaHandlers[canonical]; ok && h != nil {
			return h(ctx, rawArgs)
		}
		payload, _ := canonicalJSON(map[string]any{"subagents": []any{}})
		return ToolResult{ToolName: canonical, Content: string(payload)}, nil

	case MetaUpdateTaskList:
		var args updateTaskListArgs
		if err := DecodeStrictJSON(rawArgs, &args, "tasks"); err != nil {
			return invalidResult(err)
		}
		if h, ok := r.l0Cfg.MetaHandlers[canonical]; ok && h != nil {
			return h(ctx, rawArgs)
		}
		payload, _ := canonicalJSON(map[string]any{"task_count": len(args.Tasks)})
		return ToolResult{ToolName: canonical, Content: string(payload)}, nil
	}

	return ToolResult{ToolName: canonical, IsError: true, ErrorCode: ErrCodeUnknownTool}, ErrUnknownTool
}

func (r *Registry) executeStaticL0Tool(ctx context.Context, spec ToolSpec, rawArgs json.RawMessage) (ToolResult, error) {
	invalidResult := func(err error) (ToolResult, error) {
		return ToolResult{
			ToolName:  spec.Name,
			IsError:   true,
			ErrorCode: ErrCodeInvalidArguments,
			Content:   err.Error(),
		}, err
	}

	switch spec.Name {
	case GatewayToolSearch:
		var args toolSearchArgs
		if err := DecodeStrictJSON(rawArgs, &args, "query"); err != nil {
			return invalidResult(err)
		}
		if strings.TrimSpace(args.Query) == "" {
			return invalidResult(fmt.Errorf("%w: query must not be empty", ErrInvalidArguments))
		}
		if h, ok := r.l0Cfg.MetaHandlers[spec.Name]; ok && h != nil {
			return h(ctx, rawArgs)
		}
		return ToolResult{ToolName: spec.Name, Content: `{"matches":[]}`}, nil

	case GatewayToolCall:
		var args toolCallArgs
		if err := DecodeStrictJSON(rawArgs, &args, "name"); err != nil {
			return invalidResult(err)
		}
		if strings.TrimSpace(args.Name) == "" {
			return invalidResult(fmt.Errorf("%w: name must not be empty", ErrInvalidArguments))
		}
		if h, ok := r.l0Cfg.MetaHandlers[spec.Name]; ok && h != nil {
			return h(ctx, rawArgs)
		}
		return ToolResult{ToolName: spec.Name, Content: fmt.Sprintf(`{"tool":%q,"status":"ok"}`, args.Name)}, nil
	}

	if spec.Handler != nil {
		return spec.Handler(ctx, rawArgs)
	}
	return ToolResult{ToolName: spec.Name, Content: fmt.Sprintf(`{"tool":%q,"status":"ok"}`, spec.Name)}, nil
}

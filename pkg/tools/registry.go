package tools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"

	"github.com/peter061112/gag/pkg/events"
)

// DefaultEagerPrefixMaxTokens is the exact token prefix boundary below which Tier 3
// eager rebuild is permitted (< 2048 rebuilds; >= 2048 preserves prefix).
const DefaultEagerPrefixMaxTokens = 2048

// CachePolicy governs how mid-session tool mutations interact with Zone 1 KV-Cache.
type CachePolicy string

const (
	CachePolicyPreservePrefix CachePolicy = "preserve_prefix"
	CachePolicyEagerTools     CachePolicy = "eager_tools"
)

// Tier identifies the active dynamic tool synchronization tier (FUN-110 §2.3).
type Tier string

const (
	TierNativeDeferred Tier = "tier1_deferred"
	TierStaticGateway  Tier = "tier2_gateway"
	TierEagerRebuild   Tier = "tier3_eager"
)

// MutationSource classifies the origin of a mid-session tool registration or removal.
type MutationSource string

const (
	SourceSDK    MutationSource = "sdk"
	SourcePlugin MutationSource = "plugin"
	SourceMCP    MutationSource = "mcp"
)

// UpstreamProtocol selects provider-specific Tier 1 wire encoding when native deferral is enabled.
type UpstreamProtocol string

const (
	UpstreamOpenAIChat      UpstreamProtocol = "openai_chat"
	UpstreamOpenAIResponses UpstreamProtocol = "openai_responses"
	UpstreamAnthropic       UpstreamProtocol = "anthropic"
	UpstreamDeepSeek        UpstreamProtocol = "deepseek"
)

// RegistryConfig configures the thread-safe 3-tier KV-lossless dynamic tool Registry.
type RegistryConfig struct {
	CachePolicy           CachePolicy
	EagerPrefixMaxTokens  int
	UpstreamProtocol      UpstreamProtocol
	NativeDeferredEnabled bool
	EnableTier2Gateway    bool
	CoreMetaTools         []ToolSpec
	InitialCapabilities   []string
	EventEmitter          func(typ events.EventType, payload any)
	ToolMetrics           *ToolMetrics
}

// SearchResult represents one ranked dynamic tool returned by Registry.Search.
type SearchResult struct {
	Spec  ToolSpec `json:"spec"`
	Score float64  `json:"score"`
}

// EpochMaterialization summarizes a clean Stage 2 compaction epoch boundary rebuild.
type EpochMaterialization struct {
	Epoch            int      `json:"epoch"`
	ClearedTombstones int     `json:"cleared_tombstones"`
	VisibleTools     []string `json:"visible_tools"`
	Zone1SHA256      string   `json:"zone1_sha256"`
}

// DefaultCoreMetaToolSpecs returns the 8 canonical L0 Zone 1 core meta-tool specifications.
func DefaultCoreMetaToolSpecs() []ToolSpec {
	names := []struct {
		name string
		desc string
	}{
		{"activate_capabilities", "Activate on-demand L1 capability packs."},
		{"ask_user", "Ask the user a structured clarification question."},
		{"deactivate_capabilities", "Deactivate active L1 capability packs."},
		{"discover_env", "Inspect safe environment capabilities and toolchain availability."},
		{"dispatch_subagent", "Spawn a subagent for isolated subtask execution."},
		{"list_capabilities", "List available and active capability packs."},
		{"query_subagents", "Inspect running and finished subagent statuses."},
		{"update_task_list", "Synchronize the structured run task list."},
	}
	out := make([]ToolSpec, len(names))
	for i, n := range names {
		out[i] = ToolSpec{
			Name:        n.name,
			Group:       "meta",
			Description: n.desc,
			Parameters:  json.RawMessage(`{"type":"object","properties":{}}`),
			ReadOnly:    n.name == "discover_env" || n.name == "list_capabilities" || n.name == "query_subagents",
			TrustLevel:  TrustTrusted,
		}
	}
	return out
}

// ToolSearchSpec returns the static Tier-2 meta-gateway tool_search specification.
func ToolSearchSpec() ToolSpec {
	return ToolSpec{
		Name:        "tool_search",
		Group:       "gateway",
		Description: "Search dynamically registered or deferred tools by keyword and optional namespace.",
		Parameters:  json.RawMessage(`{"type":"object","properties":{"query":{"type":"string","description":"Search keywords"},"namespace":{"type":"string","description":"Optional namespace filter"},"top_k":{"type":"integer","minimum":1,"maximum":20}},"required":["query"]}`),
		ReadOnly:    true,
		TrustLevel:  TrustTrusted,
	}
}

// ToolCallSpec returns the static Tier-2 meta-gateway tool_call specification.
func ToolCallSpec() ToolSpec {
	return ToolSpec{
		Name:        "tool_call",
		Group:       "gateway",
		Description: "Invoke a dynamically registered or deferred tool by exact name and JSON arguments.",
		Parameters:  json.RawMessage(`{"type":"object","properties":{"name":{"type":"string","description":"Exact dynamic tool name"},"arguments":{"type":"object","description":"JSON arguments object"}},"required":["name","arguments"]}`),
		TrustLevel:  TrustTrusted,
	}
}

// RegistrySnapshot is an immutable per-step view captured atomically from Registry.
type RegistrySnapshot struct {
	Epoch        int
	Zone1SHA256  string
	VisibleSpecs []ToolSpec
	tools        map[string]Tool
	tombstones   map[string]struct{}
	capabilities map[string]struct{}
}

// GetTool looks up a non-tombstoned Tool by name in the snapshot.
func (s *RegistrySnapshot) GetTool(name string) (Tool, bool) {
	if s == nil {
		return nil, false
	}
	if _, dead := s.tombstones[name]; dead {
		return nil, false
	}
	t, ok := s.tools[name]
	return t, ok
}

// IsTombstoned reports whether name was tombstoned in this snapshot.
func (s *RegistrySnapshot) IsTombstoned(name string) bool {
	if s == nil {
		return false
	}
	_, dead := s.tombstones[name]
	return dead
}

// IsCapabilityActive reports whether capID is active in this snapshot.
func (s *RegistrySnapshot) IsCapabilityActive(capID string) bool {
	if s == nil || capID == "" {
		return true
	}
	_, ok := s.capabilities[capID]
	return ok
}

// Registry manages session-scoped dynamic tool registration, 3-tier KV-cache-safe hot-swapping,
// tombstones (Manus Mask, Don't Remove), deterministic BM25 search, and epoch compaction materialization.
type Registry struct {
	cfg RegistryConfig

	mu             sync.RWMutex
	epoch          int
	frozen         bool
	tools          map[string]Tool
	tombstones     map[string]struct{}
	activeCaps     map[string]struct{}
	zone1Specs     []ToolSpec
	zone1JSON      []byte
	zone1SHA256    string
	pendingAdded   map[string]struct{}
	pendingRemoved map[string]struct{}
	prefixChecks   int
	prefixStable   int
}

// NewRegistry creates a thread-safe Registry initialized with configured meta-tools and Tier-2 gateway slots.
func NewRegistry(cfg RegistryConfig) *Registry {
	if cfg.CachePolicy == "" {
		cfg.CachePolicy = CachePolicyPreservePrefix
	}
	if cfg.EagerPrefixMaxTokens <= 0 {
		cfg.EagerPrefixMaxTokens = DefaultEagerPrefixMaxTokens
	}
	if cfg.UpstreamProtocol == "" {
		cfg.UpstreamProtocol = UpstreamOpenAIChat
	}

	r := &Registry{
		cfg:            cfg,
		epoch:          1,
		tools:          make(map[string]Tool),
		tombstones:     make(map[string]struct{}),
		activeCaps:     make(map[string]struct{}),
		pendingAdded:   make(map[string]struct{}),
		pendingRemoved: make(map[string]struct{}),
	}
	for _, capID := range cfg.InitialCapabilities {
		if c := strings.TrimSpace(capID); c != "" {
			r.activeCaps[c] = struct{}{}
		}
	}
	r.rebuildZone1Locked(false)
	return r
}

// Register registers initial tools prior to FreezeEpoch (rejects invalid names and duplicates).
func (r *Registry) Register(tools ...Tool) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	for _, t := range tools {
		if t == nil {
			return fmt.Errorf("%w: nil tool", ErrInvalidToolName)
		}
		spec := t.Spec()
		if err := ValidateToolName(spec.Name); err != nil {
			return err
		}
		if _, exists := r.tools[spec.Name]; exists {
			return fmt.Errorf("%w: %s", ErrDuplicateTool, spec.Name)
		}
	}
	for _, t := range tools {
		spec := t.Spec()
		r.tools[spec.Name] = t
		delete(r.tombstones, spec.Name)
	}
	if !r.frozen {
		r.rebuildZone1Locked(false)
	}
	return nil
}

// ReplaceTool explicitly replaces an existing registered tool with the same name.
func (r *Registry) ReplaceTool(t Tool) error {
	if t == nil {
		return fmt.Errorf("%w: nil tool", ErrInvalidToolName)
	}
	spec := t.Spec()
	if err := ValidateToolName(spec.Name); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.tools[spec.Name] = t
	delete(r.tombstones, spec.Name)
	if !r.frozen {
		r.rebuildZone1Locked(false)
	}
	return nil
}

// FreezeEpoch locks Zone 1 top-level tools[] for the current compaction epoch.
func (r *Registry) FreezeEpoch() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rebuildZone1Locked(false)
	r.frozen = true
	return r.zone1SHA256
}

// ActivateCapabilities activates one or more L1 capability packs.
func (r *Registry) ActivateCapabilities(caps ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range caps {
		if trimmed := strings.TrimSpace(c); trimmed != "" {
			r.activeCaps[trimmed] = struct{}{}
		}
	}
}

// DeactivateCapabilities deactivates one or more L1 capability packs.
func (r *Registry) DeactivateCapabilities(caps ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range caps {
		delete(r.activeCaps, strings.TrimSpace(c))
	}
}

// IsTombstoned reports whether name is currently tombstoned.
func (r *Registry) IsTombstoned(name string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, ok := r.tombstones[name]
	return ok
}

// SelectTier returns the effective dynamic hot-swap tier for the current prefix token count.
func (r *Registry) SelectTier(prefixTokens int) Tier {
	if r.cfg.CachePolicy == CachePolicyEagerTools || prefixTokens < r.cfg.EagerPrefixMaxTokens {
		return TierEagerRebuild
	}
	if r.cfg.NativeDeferredEnabled && (r.cfg.UpstreamProtocol == UpstreamAnthropic || r.cfg.UpstreamProtocol == UpstreamOpenAIResponses) {
		return TierNativeDeferred
	}
	return TierStaticGateway
}

// AddTools adds tools mid-session using SourceSDK and a high prefix token count (preserving KV prefix by default).
func (r *Registry) AddTools(tools ...Tool) error {
	return r.AddToolsFrom(SourceSDK, r.cfg.EagerPrefixMaxTokens, tools...)
}

// AddToolsFrom adds tools mid-session from a specific source (sdk/plugin/mcp) with explicit prefixTokens.
func (r *Registry) AddToolsFrom(source MutationSource, prefixTokens int, tools ...Tool) error {
	r.mu.Lock()
	if len(tools) == 0 {
		r.mu.Unlock()
		return nil
	}

	// Validate entire batch atomically before mutating state.
	batchNames := make(map[string]struct{}, len(tools))
	for _, t := range tools {
		if t == nil {
			r.mu.Unlock()
			return fmt.Errorf("%w: nil tool", ErrInvalidToolName)
		}
		name := t.Spec().Name
		if err := ValidateToolName(name); err != nil {
			r.mu.Unlock()
			return err
		}
		if _, dup := batchNames[name]; dup {
			r.mu.Unlock()
			return fmt.Errorf("%w: %s", ErrDuplicateTool, name)
		}
		batchNames[name] = struct{}{}
		if _, exists := r.tools[name]; exists {
			if _, dead := r.tombstones[name]; !dead {
				r.mu.Unlock()
				return fmt.Errorf("%w: %s", ErrDuplicateTool, name)
			}
		}
	}

	tier := r.SelectTier(prefixTokens)
	prevHash := r.zone1SHA256
	addedNames := make([]string, 0, len(tools))

	for _, t := range tools {
		wrapped := ensureDynamicTrustDefault(source, t)
		name := wrapped.Spec().Name
		r.tools[name] = wrapped
		delete(r.tombstones, name)
		delete(r.pendingRemoved, name)
		addedNames = append(addedNames, name)
		if tier != TierEagerRebuild {
			r.pendingAdded[name] = struct{}{}
		}
	}
	sort.Strings(addedNames)

	if tier == TierEagerRebuild {
		r.rebuildZone1Locked(true)
	}
	newHash := r.zone1SHA256
	r.recordPrefixCheckLocked(prevHash == newHash)
	r.recordMutationMetric(source, tier, "add")
	emitter := r.cfg.EventEmitter
	r.mu.Unlock()

	emitRegistryEvents(emitter, source, tier, addedNames, nil, newHash, prevHash == newHash)
	return nil
}

// RemoveTools removes/tombstones tools mid-session using SourceSDK and prefix-preserving defaults.
func (r *Registry) RemoveTools(names ...string) error {
	return r.RemoveToolsFrom(SourceSDK, r.cfg.EagerPrefixMaxTokens, names...)
}

// RemoveToolsFrom removes or tombstones tools according to the active dynamic tier.
// Under Tier 2 (Manus Mask, Don't Remove), Zone 1 tools[] remains 100% byte-identical and
// removed tools receive tombstones so misdirected calls return "tool disabled; do not retry".
func (r *Registry) RemoveToolsFrom(source MutationSource, prefixTokens int, names ...string) error {
	r.mu.Lock()
	if len(names) == 0 {
		r.mu.Unlock()
		return nil
	}

	tier := r.SelectTier(prefixTokens)
	prevHash := r.zone1SHA256
	removed := make([]string, 0, len(names))

	for _, rawName := range names {
		name := strings.TrimSpace(rawName)
		if name == "" {
			continue
		}
		if _, exists := r.tools[name]; !exists {
			continue
		}
		if tier == TierEagerRebuild {
			delete(r.tools, name)
			delete(r.tombstones, name)
		} else {
			r.tombstones[name] = struct{}{}
			delete(r.pendingAdded, name)
			r.pendingRemoved[name] = struct{}{}
		}
		removed = append(removed, name)
	}
	sort.Strings(removed)

	if tier == TierEagerRebuild && len(removed) > 0 {
		r.rebuildZone1Locked(true)
	}
	newHash := r.zone1SHA256
	r.recordPrefixCheckLocked(prevHash == newHash)
	r.recordMutationMetric(source, tier, "remove")
	emitter := r.cfg.EventEmitter
	r.mu.Unlock()

	if len(removed) > 0 {
		emitRegistryEvents(emitter, source, tier, nil, removed, newHash, prevHash == newHash)
	}
	return nil
}

// SetActiveTools sets the exact active subset of registered tools mid-session (tombstoning others under Tier 2).
func (r *Registry) SetActiveTools(names []string) error {
	return r.SetActiveToolsFrom(SourceSDK, r.cfg.EagerPrefixMaxTokens, names)
}

// SetActiveToolsFrom sets the exact active subset of registered tools with source and prefixTokens.
func (r *Registry) SetActiveToolsFrom(source MutationSource, prefixTokens int, names []string) error {
	r.mu.Lock()
	want := make(map[string]struct{}, len(names))
	for _, n := range names {
		if _, exists := r.tools[n]; !exists {
			r.mu.Unlock()
			return fmt.Errorf("%w: %s", ErrToolNotFound, n)
		}
		want[n] = struct{}{}
	}

	tier := r.SelectTier(prefixTokens)
	prevHash := r.zone1SHA256
	var added, removed []string

	for name := range r.tools {
		_, shouldBeActive := want[name]
		_, isDead := r.tombstones[name]
		if shouldBeActive && isDead {
			delete(r.tombstones, name)
			delete(r.pendingRemoved, name)
			if tier != TierEagerRebuild {
				r.pendingAdded[name] = struct{}{}
			}
			added = append(added, name)
		} else if !shouldBeActive && !isDead {
			if tier == TierEagerRebuild {
				delete(r.tools, name)
			} else {
				r.tombstones[name] = struct{}{}
				delete(r.pendingAdded, name)
				r.pendingRemoved[name] = struct{}{}
			}
			removed = append(removed, name)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)

	if tier == TierEagerRebuild && (len(added) > 0 || len(removed) > 0) {
		r.rebuildZone1Locked(true)
	}
	newHash := r.zone1SHA256
	r.recordPrefixCheckLocked(prevHash == newHash)
	r.recordMutationMetric(source, tier, "set_active")
	emitter := r.cfg.EventEmitter
	r.mu.Unlock()

	if len(added) > 0 || len(removed) > 0 {
		emitRegistryEvents(emitter, source, tier, added, removed, newHash, prevHash == newHash)
	}
	return nil
}

// ApplyMCPListChanged reconciles a remote MCP notifications/tools/list_changed update for
// serverNamespace by computing added/removed deltas and applying them through the unified hot-swap path.
func (r *Registry) ApplyMCPListChanged(prefixTokens int, serverNamespace string, latest []Tool) error {
	nsPrefix := strings.Trim(strings.TrimSpace(serverNamespace), ".")
	if nsPrefix != "" {
		nsPrefix += "."
	}

	r.mu.RLock()
	existing := make(map[string]struct{})
	for name := range r.tools {
		if _, dead := r.tombstones[name]; dead {
			continue
		}
		if nsPrefix == "" || strings.HasPrefix(name, nsPrefix) {
			existing[name] = struct{}{}
		}
	}
	r.mu.RUnlock()

	latestSet := make(map[string]struct{}, len(latest))
	var toAdd []Tool
	for _, t := range latest {
		if t == nil {
			return fmt.Errorf("%w: nil MCP tool", ErrInvalidToolName)
		}
		name := t.Spec().Name
		latestSet[name] = struct{}{}
		if _, already := existing[name]; !already {
			toAdd = append(toAdd, t)
		}
	}

	var toRemove []string
	for name := range existing {
		if _, keep := latestSet[name]; !keep {
			toRemove = append(toRemove, name)
		}
	}

	if len(toAdd) > 0 {
		if err := r.AddToolsFrom(SourceMCP, prefixTokens, toAdd...); err != nil {
			return err
		}
	}
	if len(toRemove) > 0 {
		if err := r.RemoveToolsFrom(SourceMCP, prefixTokens, toRemove...); err != nil {
			return err
		}
	}
	return nil
}

// CompactEpochBoundary materializes the active tool set cleanly at a Stage 2 compaction epoch boundary:
// purges all tombstones, clears stale Zone 4 <tools_changed> notices, and rebuilds Zone 1 tools[]
// in deterministic lexicographical order.
func (r *Registry) CompactEpochBoundary() EpochMaterialization {
	r.mu.Lock()
	defer r.mu.Unlock()

	cleared := len(r.tombstones)
	for dead := range r.tombstones {
		delete(r.tools, dead)
	}
	r.tombstones = make(map[string]struct{})
	r.pendingAdded = make(map[string]struct{})
	r.pendingRemoved = make(map[string]struct{})
	r.epoch++

	r.rebuildZone1Locked(true)

	visible := make([]string, len(r.zone1Specs))
	for i, s := range r.zone1Specs {
		visible[i] = s.Name
	}
	return EpochMaterialization{
		Epoch:             r.epoch,
		ClearedTombstones: cleared,
		VisibleTools:      visible,
		Zone1SHA256:       r.zone1SHA256,
	}
}

// Snapshot returns an immutable point-in-time snapshot safe for lock-free reads across a Pass 3 step.
func (r *Registry) Snapshot() *RegistrySnapshot {
	r.mu.RLock()
	defer r.mu.RUnlock()

	toolsCopy := make(map[string]Tool, len(r.tools))
	for k, v := range r.tools {
		toolsCopy[k] = v
	}
	tombCopy := make(map[string]struct{}, len(r.tombstones))
	for k := range r.tombstones {
		tombCopy[k] = struct{}{}
	}
	capsCopy := make(map[string]struct{}, len(r.activeCaps))
	for k := range r.activeCaps {
		capsCopy[k] = struct{}{}
	}
	visCopy := make([]ToolSpec, len(r.zone1Specs))
	copy(visCopy, r.zone1Specs)

	return &RegistrySnapshot{
		Epoch:        r.epoch,
		Zone1SHA256:  r.zone1SHA256,
		VisibleSpecs: visCopy,
		tools:        toolsCopy,
		tombstones:   tombCopy,
		capabilities: capsCopy,
	}
}

// ListVisible returns the current Zone 1 visible ToolSpecs in deterministic lexicographical order.
func (r *Registry) ListVisible() []ToolSpec {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]ToolSpec, len(r.zone1Specs))
	copy(out, r.zone1Specs)
	return out
}

// Zone1ToolsJSON returns a defensive copy of the canonical Zone 1 top-level tools[] JSON bytes
// and its SHA-256 hex digest.
func (r *Registry) Zone1ToolsJSON() ([]byte, string) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]byte, len(r.zone1JSON))
	copy(out, r.zone1JSON)
	return out, r.zone1SHA256
}

// PrefixStabilityRatio returns the observed ratio of mid-session mutations that kept Zone 1 SHA-256 unchanged.
func (r *Registry) PrefixStabilityRatio() float64 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.prefixChecks == 0 {
		return 1.0
	}
	return float64(r.prefixStable) / float64(r.prefixChecks)
}

// ConsumeZone4Notice returns the one-shot Zone 4 <tools_changed added="[...]" removed="[...]"/>
// notification and clears pending delta state so it is never emitted twice.
func (r *Registry) ConsumeZone4Notice() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.pendingAdded) == 0 && len(r.pendingRemoved) == 0 {
		return ""
	}
	added := sortedMapKeys(r.pendingAdded)
	removed := sortedMapKeys(r.pendingRemoved)
	r.pendingAdded = make(map[string]struct{})
	r.pendingRemoved = make(map[string]struct{})

	addedJSON, _ := json.Marshal(added)
	removedJSON, _ := json.Marshal(removed)
	return fmt.Sprintf(`<tools_changed added='%s' removed='%s'/>`, string(addedJSON), string(removedJSON))
}

// Search performs deterministic BM25 + token-overlap search over all active (non-tombstoned) tools.
func (r *Registry) Search(query, namespace string, topK int) []SearchResult {
	if topK <= 0 {
		topK = 5
	}
	qTokens := tokenizeText(query)
	nsFilter := strings.Trim(strings.TrimSpace(namespace), ".")

	r.mu.RLock()
	type doc struct {
		spec   ToolSpec
		tokens []string
		tf     map[string]int
	}
	docs := make([]doc, 0, len(r.tools))
	df := make(map[string]int)
	totalLen := 0

	for name, t := range r.tools {
		if _, dead := r.tombstones[name]; dead {
			continue
		}
		spec := t.Spec()
		if nsFilter != "" && spec.Namespace != nsFilter && !strings.HasPrefix(spec.Name, nsFilter+".") {
			continue
		}
		toks := tokenizeText(spec.Name + " " + spec.Namespace + " " + spec.Description)
		tf := make(map[string]int, len(toks))
		for _, tok := range toks {
			tf[tok]++
		}
		for tok := range tf {
			df[tok]++
		}
		totalLen += len(toks)
		docs = append(docs, doc{spec: spec, tokens: toks, tf: tf})
	}
	r.mu.RUnlock()

	if len(docs) == 0 {
		return nil
	}

	avgDL := float64(totalLen) / float64(len(docs))
	if avgDL <= 0 {
		avgDL = 1
	}
	nDocs := float64(len(docs))
	const k1, b = 1.5, 0.75

	results := make([]SearchResult, 0, len(docs))
	for _, d := range docs {
		var score float64
		if len(qTokens) == 0 {
			score = 1.0
		} else {
			dl := float64(len(d.tokens))
			for _, qt := range qTokens {
				// Exact term BM25 score.
				if f := float64(d.tf[qt]); f > 0 {
					idf := math.Log(1.0 + (nDocs-float64(df[qt])+0.5)/(float64(df[qt])+0.5))
					score += idf * ((f * (k1 + 1.0)) / (f + k1*(1.0-b+b*(dl/avgDL))))
				} else {
					// Partial substring boost on tool name for prefix/partial queries.
					if strings.Contains(strings.ToLower(d.spec.Name), qt) {
						score += 0.35
					}
				}
			}
		}
		if score > 0 {
			results = append(results, SearchResult{Spec: d.spec, Score: score})
		}
	}

	sort.Slice(results, func(i, j int) bool {
		if results[i].Score != results[j].Score {
			return results[i].Score > results[j].Score
		}
		return results[i].Spec.Name < results[j].Spec.Name
	})
	if len(results) > topK {
		results = results[:topK]
	}
	return results
}

// BuildTier1AnthropicPayload encodes Zone 1 + deferred tools for Anthropic Messages API:
// deferred tools carry "defer_loading": true and NEVER carry "cache_control" (FUN-110 §2.3 G-03).
func (r *Registry) BuildTier1AnthropicPayload() ([]map[string]any, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	all := r.collectSortedActiveSpecsLocked()
	payload := make([]map[string]any, 0, len(all))
	for _, spec := range all {
		var schemaObj any
		if err := json.Unmarshal(spec.Parameters, &schemaObj); err != nil {
			schemaObj = map[string]any{"type": "object", "properties": map[string]any{}}
		}
		entry := map[string]any{
			"name":         spec.Name,
			"description":  spec.Description,
			"input_schema": schemaObj,
		}
		if spec.Deferred {
			entry["defer_loading"] = true
			// Invariant: NEVER attach cache_control to deferred tools.
		} else {
			entry["cache_control"] = map[string]any{"type": "ephemeral"}
		}
		payload = append(payload, entry)
	}
	return payload, nil
}

// BuildTier1ToolReference builds a Zone 4 Anthropic tool_reference block for an on-demand loaded tool.
func BuildTier1ToolReference(toolName string) map[string]any {
	return map[string]any{
		"type":      "tool_reference",
		"tool_name": toolName,
	}
}

// BuildTier1OpenAIResponsesPayload encodes native tool_search + namespace fields for OpenAI Responses API.
func (r *Registry) BuildTier1OpenAIResponsesPayload() ([]map[string]any, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	all := r.collectSortedActiveSpecsLocked()
	payload := make([]map[string]any, 0, len(all)+1)
	payload = append(payload, map[string]any{
		"type": "tool_search",
	})
	for _, spec := range all {
		var schemaObj any
		if err := json.Unmarshal(spec.Parameters, &schemaObj); err != nil {
			schemaObj = map[string]any{"type": "object", "properties": map[string]any{}}
		}
		entry := map[string]any{
			"type":        "function",
			"name":        spec.Name,
			"description": spec.Description,
			"parameters":  schemaObj,
		}
		if spec.Namespace != "" {
			entry["namespace"] = spec.Namespace
		}
		if spec.Deferred {
			entry["defer_loading"] = true
		}
		payload = append(payload, entry)
	}
	return payload, nil
}

// ExecuteGatewayToolSearch handles Tier-2 static meta-gateway `tool_search` invocations.
func (r *Registry) ExecuteGatewayToolSearch(_ context.Context, args json.RawMessage) (ToolResult, error) {
	var in struct {
		Query     string `json:"query"`
		Namespace string `json:"namespace"`
		TopK      int    `json:"top_k"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return ToolResult{IsError: true, ErrorCode: "invalid_arguments", Text: err.Error()}, fmt.Errorf("%w: %v", ErrInvalidArguments, err)
	}
	hits := r.Search(in.Query, in.Namespace, in.TopK)
	encoded, _ := json.Marshal(hits)
	return ToolResult{
		Text: string(encoded),
		Data: hits,
	}, nil
}

// ExecuteGatewayToolCall routes Tier-2 static meta-gateway `tool_call(name, arguments)`
// invocations through the full 5-layer middleware pipeline of exec.
func (r *Registry) ExecuteGatewayToolCall(
	ctx context.Context,
	exec *Executor,
	callID string,
	args json.RawMessage,
) (ToolResult, error) {
	var in struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(args, &in); err != nil || strings.TrimSpace(in.Name) == "" {
		err := fmt.Errorf("%w: tool_call requires name and arguments object", ErrInvalidArguments)
		return ToolResult{IsError: true, ErrorCode: "invalid_arguments", Text: err.Error()}, err
	}
	if exec == nil {
		exec = NewExecutor(ExecutorConfig{})
	}
	return exec.Execute(ctx, r, ToolCallRequest{
		CallID:   callID,
		ToolName: in.Name,
		Args:     in.Arguments,
	})
}

func (r *Registry) rebuildZone1Locked(countChange bool) {
	specsByName := make(map[string]ToolSpec)

	for _, meta := range r.cfg.CoreMetaTools {
		specsByName[meta.Name] = meta
	}
	if r.cfg.EnableTier2Gateway {
		ts := ToolSearchSpec()
		tc := ToolCallSpec()
		specsByName[ts.Name] = ts
		specsByName[tc.Name] = tc
	}
	for name, t := range r.tools {
		if _, dead := r.tombstones[name]; dead {
			continue
		}
		spec := t.Spec()
		if spec.Deferred && r.cfg.EnableTier2Gateway {
			// Deferred tools stay out of Zone 1 top-level tools[] and route via tool_search/tool_call.
			continue
		}
		specsByName[name] = spec
	}

	names := make([]string, 0, len(specsByName))
	for name := range specsByName {
		names = append(names, name)
	}
	sort.Strings(names)

	visible := make([]ToolSpec, len(names))
	for i, n := range names {
		visible[i] = specsByName[n]
	}

	raw, _ := json.Marshal(visible)
	sum := sha256.Sum256(raw)
	newHash := hex.EncodeToString(sum[:])

	if countChange && r.zone1SHA256 != "" && newHash != r.zone1SHA256 {
		if r.cfg.ToolMetrics != nil && r.cfg.ToolMetrics.SchemaHashChangesTotal != nil {
			r.cfg.ToolMetrics.SchemaHashChangesTotal.Inc()
		}
	}
	r.zone1Specs = visible
	r.zone1JSON = raw
	r.zone1SHA256 = newHash
}

func (r *Registry) collectSortedActiveSpecsLocked() []ToolSpec {
	specsByName := make(map[string]ToolSpec, len(r.cfg.CoreMetaTools)+len(r.tools))
	for _, m := range r.cfg.CoreMetaTools {
		specsByName[m.Name] = m
	}
	for name, t := range r.tools {
		if _, dead := r.tombstones[name]; dead {
			continue
		}
		specsByName[name] = t.Spec()
	}
	names := make([]string, 0, len(specsByName))
	for n := range specsByName {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]ToolSpec, len(names))
	for i, n := range names {
		out[i] = specsByName[n]
	}
	return out
}

func (r *Registry) recordPrefixCheckLocked(stable bool) {
	r.prefixChecks++
	if stable {
		r.prefixStable++
	}
}

func (r *Registry) recordMutationMetric(source MutationSource, tier Tier, op string) {
	if r.cfg.ToolMetrics != nil && r.cfg.ToolMetrics.RegistryMutationsTotal != nil {
		r.cfg.ToolMetrics.RegistryMutationsTotal.Inc(string(source), string(tier), op)
	}
}

func emitRegistryEvents(
	emitter func(events.EventType, any),
	source MutationSource,
	tier Tier,
	added, removed []string,
	zone1Hash string,
	prefixStable bool,
) {
	if emitter == nil {
		return
	}
	emitter(events.EventStepUpdate, events.StepUpdatePayload{
		Phase:         "tools.registry_updated",
		Status:        string(tier),
		ResultSummary: fmt.Sprintf("source=%s added=%d removed=%d zone1_sha256=%s prefix_stable=%v", source, len(added), len(removed), zone1Hash[:12], prefixStable),
	})
	emitter(events.EventNotice, events.NoticePayload{
		Level:   "info",
		Code:    "tools_changed",
		Message: fmt.Sprintf("dynamic tools updated via %s (%s): +%d -%d", source, tier, len(added), len(removed)),
		Details: map[string]any{
			"source":        string(source),
			"tier":          string(tier),
			"added":         added,
			"removed":       removed,
			"zone1_sha256":  zone1Hash,
			"prefix_stable": prefixStable,
		},
	})
}

type trustOverrideTool struct {
	Tool
	spec ToolSpec
}

func (t *trustOverrideTool) Spec() ToolSpec { return t.spec }

func ensureDynamicTrustDefault(source MutationSource, t Tool) Tool {
	spec := t.Spec()
	if spec.TrustLevel != "" || spec.UntrustedOutput {
		return t
	}
	// Per FUN-110 §2.1(2): undeclared third-party MCP and plugin tools default to TrustUntrusted.
	if source == SourceMCP || source == SourcePlugin {
		spec.TrustLevel = TrustUntrusted
		spec.UntrustedOutput = true
		return &trustOverrideTool{Tool: t, spec: spec}
	}
	return t
}

func sortedMapKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func tokenizeText(s string) []string {
	lower := strings.ToLower(s)
	parts := strings.FieldsFunc(lower, func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r > 127)
	})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

package resilience

import (
	"fmt"
	"sort"
	"strings"
)

// RouteHintType classifies the structured recovery hint returned for an unknown or misrouted tool call.
type RouteHintType string

const (
	HintTombstoned         RouteHintType = "tombstoned"
	HintInactiveCapability RouteHintType = "inactive_capability"
	HintDeferredTool       RouteHintType = "deferred_tool"
	HintSimilarTools       RouteHintType = "similar_tools"
	HintUnknown            RouteHintType = "unknown"
)

// ToolCatalog captures the current visibility, inactive L1 capability packs, Tier-2 deferred tools,
// and tombstoned tools used to compute fail-closed route hints.
type ToolCatalog struct {
	VisibleTools         []string
	InactiveCapabilities map[string][]string // capability_id -> []tool_name
	DeferredTools        []string            // Tier-2 dynamic / MCP tools reachable via tool_call
	TombstonedTools      []string
	Metrics              *Metrics
}

// RouteHint is the fail-closed diagnostic returned when the model calls an unknown or unactivated tool.
type RouteHint struct {
	HintType     RouteHintType `json:"hint_type"`
	ErrorCode    string        `json:"error_code"`
	ToolName     string        `json:"tool_name"`
	CapabilityID string        `json:"capability_id,omitempty"`
	Suggestions  []string      `json:"suggestions,omitempty"`
	Message      string        `json:"message"`
}

// SuggestToolRoute computes a fail-closed, deterministic routing hint for an unknown,
// tombstoned, unactivated L1 capability, or Tier-2 deferred tool name.
func SuggestToolRoute(unknownName string, catalog ToolCatalog) RouteHint {
	name := strings.TrimSpace(unknownName)
	recordHint := func(ht RouteHintType) {
		if catalog.Metrics != nil && catalog.Metrics.HallucinationHints != nil {
			catalog.Metrics.HallucinationHints.Inc(string(ht))
		}
	}

	// 1. Tombstoned tools (Manus Mask, Don't Remove).
	for _, t := range catalog.TombstonedTools {
		if t == name {
			recordHint(HintTombstoned)
			return RouteHint{
				HintType:  HintTombstoned,
				ErrorCode: "tool_disabled",
				ToolName:  name,
				Message:   "tool disabled; do not retry",
			}
		}
	}

	// 2. Exact match in an unactivated L1 capability pack.
	capIDs := make([]string, 0, len(catalog.InactiveCapabilities))
	for cid := range catalog.InactiveCapabilities {
		capIDs = append(capIDs, cid)
	}
	sort.Strings(capIDs)
	for _, cid := range capIDs {
		for _, tool := range catalog.InactiveCapabilities[cid] {
			if tool == name {
				recordHint(HintInactiveCapability)
				return RouteHint{
					HintType:     HintInactiveCapability,
					ErrorCode:    "capability_not_active",
					ToolName:     name,
					CapabilityID: cid,
					Message:      fmt.Sprintf("tool %q belongs to inactive capability %q; call activate_capabilities/enable_capabilities with %q first", name, cid, cid),
				}
			}
		}
	}

	// 3. Exact match in Tier-2 deferred / dynamic / MCP registry.
	for _, dt := range catalog.DeferredTools {
		if dt == name {
			recordHint(HintDeferredTool)
			return RouteHint{
				HintType:  HintDeferredTool,
				ErrorCode: "deferred_tool_route",
				ToolName:  name,
				Message:   fmt.Sprintf("tool %q is registered as a Tier-2 deferred tool; invoke it via tool_search and tool_call(name=%q, arguments={...}) instead of calling it directly", name, name),
			}
		}
	}

	// 4. Compute Top-3 closest matches across visible tools (Levenshtein + token overlap).
	suggestions := rankClosestTools(name, catalog.VisibleTools, 3)
	if len(suggestions) > 0 {
		recordHint(HintSimilarTools)
		return RouteHint{
			HintType:    HintSimilarTools,
			ErrorCode:   "unknown_tool",
			ToolName:    name,
			Suggestions: suggestions,
			Message:     fmt.Sprintf("unknown tool %q; closest available tools: %s", name, strings.Join(suggestions, ", ")),
		}
	}

	recordHint(HintUnknown)
	return RouteHint{
		HintType:  HintUnknown,
		ErrorCode: "unknown_tool",
		ToolName:  name,
		Message:   fmt.Sprintf("unknown tool %q; use tool_search or list_capabilities to inspect available tools", name),
	}
}

type scoredCandidate struct {
	name    string
	dist    int
	overlap float64
	score   float64
}

func rankClosestTools(query string, candidates []string, topK int) []string {
	if query == "" || len(candidates) == 0 || topK <= 0 {
		return nil
	}
	qLower := strings.ToLower(query)
	qTokens := splitToolTokens(qLower)

	seen := make(map[string]struct{}, len(candidates))
	scored := make([]scoredCandidate, 0, len(candidates))
	for _, cand := range candidates {
		if cand == "" {
			continue
		}
		if _, dup := seen[cand]; dup {
			continue
		}
		seen[cand] = struct{}{}

		cLower := strings.ToLower(cand)
		dist := levenshteinDistance(qLower, cLower)
		maxLen := len(qLower)
		if len(cLower) > maxLen {
			maxLen = len(cLower)
		}
		editSim := 0.0
		if maxLen > 0 {
			editSim = 1.0 - float64(dist)/float64(maxLen)
		}
		overlap := tokenOverlap(qTokens, splitToolTokens(cLower))
		combined := 0.65*editSim + 0.35*overlap

		// Filter out completely unrelated tool names.
		maxDistThreshold := maxLen/2 + 1
		if maxDistThreshold < 2 {
			maxDistThreshold = 2
		}
		if dist <= maxDistThreshold || overlap > 0 || combined >= 0.35 {
			scored = append(scored, scoredCandidate{
				name:    cand,
				dist:    dist,
				overlap: overlap,
				score:   combined,
			})
		}
	}

	sort.Slice(scored, func(i, j int) bool {
		if scored[i].score != scored[j].score {
			return scored[i].score > scored[j].score
		}
		if scored[i].dist != scored[j].dist {
			return scored[i].dist < scored[j].dist
		}
		return scored[i].name < scored[j].name
	})

	if len(scored) > topK {
		scored = scored[:topK]
	}
	out := make([]string, len(scored))
	for i, s := range scored {
		out[i] = s.name
	}
	return out
}

func splitToolTokens(s string) map[string]struct{} {
	parts := strings.FieldsFunc(s, func(r rune) bool {
		return r == '_' || r == '-' || r == '.' || r == '/' || r == ':' || r == ' '
	})
	m := make(map[string]struct{}, len(parts))
	for _, p := range parts {
		if p != "" {
			m[p] = struct{}{}
		}
	}
	return m
}

func tokenOverlap(a, b map[string]struct{}) float64 {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	inter := 0
	for k := range a {
		if _, ok := b[k]; ok {
			inter++
		}
	}
	union := len(a) + len(b) - inter
	if union == 0 {
		return 0
	}
	return float64(inter) / float64(union)
}

func levenshteinDistance(a, b string) int {
	ra := []rune(a)
	rb := []rune(b)
	la, lb := len(ra), len(rb)
	if la == 0 {
		return lb
	}
	if lb == 0 {
		return la
	}
	prev := make([]int, lb+1)
	curr := make([]int, lb+1)
	for j := 0; j <= lb; j++ {
		prev[j] = j
	}
	for i := 1; i <= la; i++ {
		curr[0] = i
		for j := 1; j <= lb; j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			del := prev[j] + 1
			ins := curr[j-1] + 1
			sub := prev[j-1] + cost
			m := del
			if ins < m {
				m = ins
			}
			if sub < m {
				m = sub
			}
			curr[j] = m
		}
		prev, curr = curr, prev
	}
	return prev[lb]
}

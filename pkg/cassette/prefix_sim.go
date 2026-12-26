package cassette

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"sync"

	"github.com/peter061112/gag/pkg/kv"
	"github.com/peter061112/gag/pkg/llm"
	"github.com/peter061112/gag/pkg/telemetry"
)

const (
	// AnthropicLookbackWindow is Anthropic's 20-block cache prefix lookback window.
	AnthropicLookbackWindow = 20

	// Stage labels reported in PrefixSimTurn.Stage.
	StageWarmup            = "warmup"
	StageSteady            = "steady"
	StageMultiTurn         = "multi_turn"
	StageCompactionSummary = "compaction_summary"
)

// PrefixSimTurn records the deterministic KV-Cache simulation result for a single LLM turn.
type PrefixSimTurn struct {
	TurnIndex           int          `json:"turn_index"`
	Protocol            llm.Protocol `json:"protocol"`
	Model               string       `json:"model"`
	PromptCacheKey      string       `json:"prompt_cache_key,omitempty"`
	Stage               string       `json:"stage"`
	TotalInputTokens    int64        `json:"total_input_tokens"`
	CacheReadTokens     int64        `json:"cache_read_tokens"`
	CacheCreationTokens int64        `json:"cache_creation_tokens"`
	UncachedTokens      int64        `json:"uncached_tokens"`
	HitRate             float64      `json:"hit_rate"`
	MatchedBlocks       int          `json:"matched_blocks"`
	TotalBlocks         int          `json:"total_blocks"`
	BreakpointsUsed     int          `json:"breakpoints_used"`
	LookbackDepth       int          `json:"lookback_depth"`
	PrefixStable        bool         `json:"prefix_stable"`
	PlannedReset        bool         `json:"planned_reset,omitempty"`
	DriftedTier         string       `json:"drifted_tier,omitempty"`
	DiffOffset          int          `json:"diff_offset,omitempty"`
	ZoneHashes          ZoneHashes   `json:"zone_hashes"`
}

// PrefixSimSummary aggregates offline KV-cache prefix simulation metrics across all turns.
type PrefixSimSummary struct {
	TotalTurns               int             `json:"total_turns"`
	WarmupTurns              int             `json:"warmup_turns"`
	SteadyHitRate            float64         `json:"steady_hit_rate"`
	MultiTurnHitRate         float64         `json:"multi_turn_hit_rate"`
	CompactionSummaryHitRate float64         `json:"compaction_summary_hit_rate"`
	OverallHitRate           float64         `json:"overall_hit_rate"`
	PrefixStableRate         float64         `json:"prefix_stable_rate"`
	AllPrefixStable          bool            `json:"all_prefix_stable"`
	TotalInputTokens         int64           `json:"total_input_tokens"`
	TotalCacheReadTokens     int64           `json:"total_cache_read_tokens"`
	TotalCacheCreationTokens int64           `json:"total_cache_creation_tokens"`
	Turns                    []PrefixSimTurn `json:"turns"`
}

type simBucketState struct {
	turnCount    int
	cachedHashes map[string]int64 // cumulative prefix hash -> cached token count
	zone1Bytes   []byte
	zone2Bytes   []byte
	zone3Msgs    [][]byte
}

// PrefixCacheSimulator deterministically simulates upstream LLM KV-cache behavior offline
// across Anthropic (4 breakpoints + 20-block lookback window) and OpenAI (prompt_cache_key
// routing + longest common prefix), while enforcing 4-Zone prefix stability.
type PrefixCacheSimulator struct {
	mu      sync.Mutex
	metrics *telemetry.StandardMetrics
	buckets map[string]*simBucketState
	turns   []PrefixSimTurn
}

// NewPrefixCacheSimulator constructs an offline deterministic KV-cache prefix simulator.
func NewPrefixCacheSimulator(metrics *telemetry.StandardMetrics) *PrefixCacheSimulator {
	return &PrefixCacheSimulator{
		metrics: metrics,
		buckets: make(map[string]*simBucketState),
	}
}

// EvaluateTurn simulates a single outbound LLM request body and records its cache hit rate
// and 4-Zone prefix stability.
func (s *PrefixCacheSimulator) EvaluateTurn(proto llm.Protocol, path string, body []byte, stageHint string, plannedReset bool, resetReason kv.ResetReason) PrefixSimTurn {
	parsed, _ := parseLLMRequest(proto, path, body)
	return s.evaluateParsed(parsed, stageHint, plannedReset, resetReason)
}

func (s *PrefixCacheSimulator) evaluateParsed(parsed *parsedRequest, stageHint string, plannedReset bool, resetReason kv.ResetReason) PrefixSimTurn {
	s.mu.Lock()
	defer s.mu.Unlock()

	bucketKey := s.bucketKeyFor(parsed)
	st, ok := s.buckets[bucketKey]
	if !ok {
		st = &simBucketState{
			cachedHashes: make(map[string]int64),
		}
		s.buckets[bucketKey] = st
	}

	st.turnCount++
	turnIdx := len(s.turns) + 1

	// Compute cumulative prefix hashes across all ordered blocks.
	nBlocks := len(parsed.Blocks)
	cumHashes := make([]string, nBlocks)
	cumTokens := make([]int64, nBlocks)
	var totalTokens int64
	h := sha256.New()
	for i, blk := range parsed.Blocks {
		h.Write([]byte(blk.Zone))
		h.Write([]byte{0})
		h.Write(blk.Bytes)
		h.Write([]byte{'\n'})
		var sum [sha256.Size]byte
		h.Sum(sum[:0])
		cumHashes[i] = hex.EncodeToString(sum[:])
		totalTokens += blk.Tokens
		cumTokens[i] = totalTokens
	}

	// Check 4-Zone prefix stability against prior turn in this bucket.
	prefixStable := true
	driftedTier := ""
	diffOff := 0
	if st.turnCount > 1 {
		if plannedReset && resetReason.Valid() {
			// Planned reset updates baseline cleanly without marking drift.
			st.zone1Bytes = bytes.Clone(parsed.Zone1ContentBytes)
			st.zone2Bytes = bytes.Clone(parsed.Zone2ContentBytes)
			st.zone3Msgs = cloneSlices(parsed.Zone3ContentMessages)
		} else {
			prefixStable, driftedTier, diffOff = checkZoneStability(st, parsed)
			if prefixStable {
				// Extend tracked Zone 3 messages if history grew append-only.
				if len(parsed.Zone3ContentMessages) > len(st.zone3Msgs) {
					st.zone3Msgs = cloneSlices(parsed.Zone3ContentMessages)
				}
			} else if s.metrics != nil && s.metrics.PrefixDriftTotal != nil {
				s.metrics.PrefixDriftTotal.Inc(driftedTier)
			}
		}
	} else {
		st.zone1Bytes = bytes.Clone(parsed.Zone1ContentBytes)
		st.zone2Bytes = bytes.Clone(parsed.Zone2ContentBytes)
		st.zone3Msgs = cloneSlices(parsed.Zone3ContentMessages)
	}

	var cacheRead, cacheCreate int64
	var matchedBlocks, bpUsed, lookbackDepth int

	if parsed.Protocol == llm.ProtocolAnthropic && parsed.HasBreakpoint {
		cacheRead, cacheCreate, matchedBlocks, bpUsed, lookbackDepth = simulateAnthropicBreakpoints(st, parsed.Blocks, cumHashes, cumTokens)
	} else {
		cacheRead, cacheCreate, matchedBlocks = simulateLongestCommonPrefix(st, parsed.Blocks, cumHashes, cumTokens)
	}

	uncached := totalTokens - cacheRead - cacheCreate
	if uncached < 0 {
		uncached = 0
	}
	hitRate, _ := kv.ComputePrefixHitRate(totalTokens, cacheRead, totalTokens > 0)

	stage := classifyStage(stageHint, st.turnCount, parsed)
	turn := PrefixSimTurn{
		TurnIndex:           turnIdx,
		Protocol:            parsed.Protocol,
		Model:               parsed.Model,
		PromptCacheKey:      parsed.PromptCacheKey,
		Stage:               stage,
		TotalInputTokens:    totalTokens,
		CacheReadTokens:     cacheRead,
		CacheCreationTokens: cacheCreate,
		UncachedTokens:      uncached,
		HitRate:             hitRate,
		MatchedBlocks:       matchedBlocks,
		TotalBlocks:         nBlocks,
		BreakpointsUsed:     bpUsed,
		LookbackDepth:       lookbackDepth,
		PrefixStable:        prefixStable,
		PlannedReset:        plannedReset,
		DriftedTier:         driftedTier,
		DiffOffset:          diffOff,
		ZoneHashes:          parsed.ZoneHashes,
	}
	s.turns = append(s.turns, turn)
	return turn
}

// Summary computes aggregated hit rates across warmup, steady, multi-turn, and
// Stage-2 compaction summary turns, plus aggregate prefix stability.
func (s *PrefixCacheSimulator) Summary() PrefixSimSummary {
	s.mu.Lock()
	turns := make([]PrefixSimTurn, len(s.turns))
	copy(turns, s.turns)
	s.mu.Unlock()

	sum := PrefixSimSummary{
		TotalTurns:      len(turns),
		AllPrefixStable: true,
		Turns:           turns,
	}
	if len(turns) == 0 {
		sum.PrefixStableRate = 1.0
		return sum
	}

	var (
		allIn, allRead, allCreate         int64
		postWarmupIn, postWarmupRead      int64
		steadyIn, steadyRead              int64
		multiTurnIn, multiTurnRead        int64
		compactionIn, compactionRead      int64
		stableCount                       int
	)

	for _, t := range turns {
		allIn += t.TotalInputTokens
		allRead += t.CacheReadTokens
		allCreate += t.CacheCreationTokens
		if t.PrefixStable {
			stableCount++
		} else {
			sum.AllPrefixStable = false
		}
		if t.Stage == StageWarmup {
			sum.WarmupTurns++
			continue
		}
		postWarmupIn += t.TotalInputTokens
		postWarmupRead += t.CacheReadTokens

		switch t.Stage {
		case StageCompactionSummary:
			compactionIn += t.TotalInputTokens
			compactionRead += t.CacheReadTokens
		case StageMultiTurn:
			multiTurnIn += t.TotalInputTokens
			multiTurnRead += t.CacheReadTokens
			steadyIn += t.TotalInputTokens
			steadyRead += t.CacheReadTokens
		default: // StageSteady
			steadyIn += t.TotalInputTokens
			steadyRead += t.CacheReadTokens
		}
	}

	sum.TotalInputTokens = allIn
	sum.TotalCacheReadTokens = allRead
	sum.TotalCacheCreationTokens = allCreate
	sum.PrefixStableRate = float64(stableCount) / float64(len(turns))

	if postWarmupIn > 0 {
		sum.OverallHitRate = float64(postWarmupRead) / float64(postWarmupIn)
	} else if allIn > 0 {
		sum.OverallHitRate = float64(allRead) / float64(allIn)
	}
	if steadyIn > 0 {
		sum.SteadyHitRate = float64(steadyRead) / float64(steadyIn)
	}
	if multiTurnIn > 0 {
		sum.MultiTurnHitRate = float64(multiTurnRead) / float64(multiTurnIn)
	}
	if compactionIn > 0 {
		sum.CompactionSummaryHitRate = float64(compactionRead) / float64(compactionIn)
	}
	return sum
}

func (s *PrefixCacheSimulator) bucketKeyFor(parsed *parsedRequest) string {
	switch parsed.Protocol {
	case llm.ProtocolAnthropic:
		// Anthropic prompt caching is keyed by model + exact prefix content (breakpoints).
		return string(parsed.Protocol) + "|" + parsed.Model
	default:
		// OpenAI prompt caching routes affinity via (model, prompt_cache_key).
		return string(parsed.Protocol) + "|" + parsed.Model + "|" + parsed.PromptCacheKey
	}
}

// simulateAnthropicBreakpoints implements Anthropic's 4-breakpoint & 20-block lookback semantics.
func simulateAnthropicBreakpoints(st *simBucketState, blocks []prefixBlock, cumHashes []string, cumTokens []int64) (cacheRead, cacheCreate int64, matchedBlocks, bpUsed, lookbackDepth int) {
	bpIndices := make([]int, 0, kv.MaxAnthropicBreakpoints)
	for i, blk := range blocks {
		if blk.HasBreakpoint {
			bpIndices = append(bpIndices, i)
			if len(bpIndices) == kv.MaxAnthropicBreakpoints {
				break
			}
		}
	}
	bpUsed = len(bpIndices)
	if bpUsed == 0 {
		cr, cc, mb := simulateLongestCommonPrefix(st, blocks, cumHashes, cumTokens)
		return cr, cc, mb, 0, 0
	}

	bestMatchIdx := -1
	bestLookback := 0
	// Evaluate breakpoints from furthest back to earliest, checking up to 20 blocks backward.
	for bi := len(bpIndices) - 1; bi >= 0; bi-- {
		bpIdx := bpIndices[bi]
		low := bpIdx - AnthropicLookbackWindow
		if low < 0 {
			low = 0
		}
		for j := bpIdx; j >= low; j-- {
			if _, hit := st.cachedHashes[cumHashes[j]]; hit {
				if j > bestMatchIdx {
					bestMatchIdx = j
					bestLookback = bpIdx - j
				}
				break
			}
		}
	}

	if bestMatchIdx >= 0 {
		cacheRead = cumTokens[bestMatchIdx]
		matchedBlocks = bestMatchIdx + 1
		lookbackDepth = bestLookback
	}

	furthestBP := bpIndices[len(bpIndices)-1]
	if cumTokens[furthestBP] > cacheRead {
		cacheCreate = cumTokens[furthestBP] - cacheRead
	}

	// Materialize all prefixes up to each placed breakpoint (and every intermediate block
	// up to the furthest breakpoint so the 20-block lookback window can resolve prior prefixes).
	for _, bpIdx := range bpIndices {
		st.cachedHashes[cumHashes[bpIdx]] = cumTokens[bpIdx]
	}
	for j := 0; j <= furthestBP; j++ {
		st.cachedHashes[cumHashes[j]] = cumTokens[j]
	}
	return cacheRead, cacheCreate, matchedBlocks, bpUsed, lookbackDepth
}

// simulateLongestCommonPrefix implements OpenAI prompt_cache_key longest-common-prefix caching.
func simulateLongestCommonPrefix(st *simBucketState, blocks []prefixBlock, cumHashes []string, cumTokens []int64) (cacheRead, cacheCreate int64, matchedBlocks int) {
	bestMatchIdx := -1
	for i := len(blocks) - 1; i >= 0; i-- {
		if _, hit := st.cachedHashes[cumHashes[i]]; hit {
			bestMatchIdx = i
			break
		}
	}
	if bestMatchIdx >= 0 {
		cacheRead = cumTokens[bestMatchIdx]
		matchedBlocks = bestMatchIdx + 1
	}
	// Cache every cumulative prefix block for subsequent turns (including Zone 4 becoming Zone 3).
	for i := 0; i < len(blocks); i++ {
		st.cachedHashes[cumHashes[i]] = cumTokens[i]
	}
	if len(blocks) > 0 && cumTokens[len(blocks)-1] > cacheRead {
		cacheCreate = cumTokens[len(blocks)-1] - cacheRead
	}
	return cacheRead, cacheCreate, matchedBlocks
}

func checkZoneStability(st *simBucketState, parsed *parsedRequest) (stable bool, tier string, offset int) {
	if !bytes.Equal(st.zone1Bytes, parsed.Zone1ContentBytes) {
		off, _, _ := diffSnippet(st.zone1Bytes, parsed.Zone1ContentBytes)
		return false, kv.TierTools, off
	}
	if !bytes.Equal(st.zone2Bytes, parsed.Zone2ContentBytes) {
		off, _, _ := diffSnippet(st.zone2Bytes, parsed.Zone2ContentBytes)
		return false, kv.TierSystem, off
	}
	if len(st.zone3Msgs) > 0 {
		if len(parsed.Zone3ContentMessages) < len(st.zone3Msgs) {
			off := 0
			for i := 0; i < len(parsed.Zone3ContentMessages); i++ {
				if !bytes.Equal(st.zone3Msgs[i], parsed.Zone3ContentMessages[i]) {
					d, _, _ := diffSnippet(st.zone3Msgs[i], parsed.Zone3ContentMessages[i])
					return false, kv.TierHistory, off + d
				}
				off += len(st.zone3Msgs[i]) + 1
			}
			return false, kv.TierHistory, off
		}
		off := 0
		for i := 0; i < len(st.zone3Msgs); i++ {
			if !bytes.Equal(st.zone3Msgs[i], parsed.Zone3ContentMessages[i]) {
				d, _, _ := diffSnippet(st.zone3Msgs[i], parsed.Zone3ContentMessages[i])
				return false, kv.TierHistory, off + d
			}
			off += len(st.zone3Msgs[i]) + 1
		}
	}
	return true, "", 0
}

func classifyStage(stageHint string, bucketTurn int, parsed *parsedRequest) string {
	if stageHint != "" {
		return stageHint
	}
	if bucketTurn <= 1 {
		return StageWarmup
	}
	z4Lower := strings.ToLower(string(parsed.Zone4Bytes))
	if strings.Contains(z4Lower, "compaction_summary") || strings.Contains(z4Lower, "summarize the conversation") || strings.Contains(z4Lower, "fork-prefix") {
		return StageCompactionSummary
	}
	if bucketTurn >= 3 {
		return StageMultiTurn
	}
	return StageSteady
}

func cloneSlices(src [][]byte) [][]byte {
	if len(src) == 0 {
		return nil
	}
	dst := make([][]byte, len(src))
	for i, b := range src {
		dst[i] = bytes.Clone(b)
	}
	return dst
}

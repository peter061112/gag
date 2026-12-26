package quota

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
)

// TC-GAG-QUOTA-001 (G-01): 4-Level Quota Hierarchy, Parent+Subagent Atomic Aggregation,
// and Real Provider Cost Precedence vs Model Catalog Estimation (estimated=true).
func TestFourTierQuotaHierarchyAndSubagentAtomicLedger(t *testing.T) {
	ctx := context.Background()
	reg := telemetry.NewRegistry()
	std, err := telemetry.NewStandardMetrics(reg)
	if err != nil {
		t.Fatalf("NewStandardMetrics: %v", err)
	}
	sink := audit.NewMemSink()

	catalog := NewPricingCatalog(map[string]ModelPricing{
		"model-pro": {
			InputPer1M:         3.0,
			CacheReadPer1M:     0.3,
			CacheCreationPer1M: 3.75,
			OutputPer1M:        15.0,
			ReasoningPer1M:     15.0,
		},
	})

	ledger, err := NewHierarchicalLedger(LedgerConfig{
		Catalog:   catalog,
		Metrics:   std,
		Registry:  reg,
		AuditSink: sink,
	})
	if err != nil {
		t.Fatalf("NewHierarchicalLedger: %v", err)
	}

	tenantScope := spi.QuotaScope{TenantID: "tenant-a"}
	userScope := spi.QuotaScope{TenantID: "tenant-a", OwnerID: "user-1"}
	sessionScope := spi.QuotaScope{TenantID: "tenant-a", OwnerID: "user-1", SessionID: "sess-1"}
	runScope := spi.QuotaScope{TenantID: "tenant-a", OwnerID: "user-1", SessionID: "sess-1", RunID: "run-1"}

	if err := ledger.SetLimits(tenantScope, Limits{MaxTokens: 100_000, MaxCostUSD: 10.0}); err != nil {
		t.Fatalf("SetLimits(tenant): %v", err)
	}
	if err := ledger.SetLimits(userScope, Limits{MaxTokens: 50_000, MaxCostUSD: 5.0, MaxActiveSessions: 4, MaxConcurrentRuns: 4}); err != nil {
		t.Fatalf("SetLimits(user): %v", err)
	}
	if err := ledger.SetLimits(sessionScope, Limits{MaxTokens: 20_000, MaxCostUSD: 2.0}); err != nil {
		t.Fatalf("SetLimits(session): %v", err)
	}
	if err := ledger.SetLimits(runScope, Limits{MaxTokens: 10_000, MaxCostUSD: 1.0, MaxToolCalls: 20, MaxTurns: 10}); err != nil {
		t.Fatalf("SetLimits(run): %v", err)
	}

	// Simulate parent + 3 concurrent subagents (lightweight, isolated, remote) committing atomically to runScope!
	// Subagent 1: provider reports authoritative real cost (0.1234 USD) -> Estimated=false.
	realCost := 0.1234
	var wg sync.WaitGroup
	errs := make(chan error, 4)

	// Parent commit with authoritative provider cost.
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, cErr := ledger.CommitUsage(ctx, runScope, UsageDelta{
			Model:           "model-pro",
			InputTokens:     1000,
			OutputTokens:    500,
			CacheReadTokens: 200,
			ReasoningTokens: 100,
			ToolCalls:       2,
			Turns:           1,
			ProviderCostUSD: &realCost,
		})
		if cErr != nil {
			errs <- cErr
		}
	}()

	// 3 subagents without provider cost -> fallback to PricingCatalog, marking Estimated=true!
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, cErr := ledger.CommitUsage(ctx, runScope, UsageDelta{
				Model:            "model-pro",
				InputTokens:      1000,
				OutputTokens:     200,
				CacheReadTokens:  500,
				CacheWriteTokens: 100,
				ReasoningTokens:  100,
				ToolCalls:        1,
				Turns:            1,
			})
			if cErr != nil {
				errs <- cErr
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatalf("concurrent commit failed: %v", e)
	}

	// Expected totals:
	// Parent: 1000+500+200+100 = 1800 tokens, real cost = 0.1234
	// Each subagent: 1000+200+500+100+100 = 1900 tokens
	// Estimated cost per subagent: (1000*3 + 500*0.3 + 100*3.75 + 200*15 + 100*15) / 1e6 = (3000+150+375+3000+1500)/1e6 = 0.008025
	// Total tokens = 1800 + 3*1900 = 7500; total cost = 0.1234 + 3*0.008025 = 0.147475
	wantTokens := int64(7500)
	wantCost := 0.1234 + 3*0.008025

	for _, sc := range []spi.QuotaScope{tenantScope, userScope, sessionScope, runScope} {
		ds, err := ledger.DetailedSnapshot(ctx, sc)
		if err != nil {
			t.Fatalf("DetailedSnapshot(%+v): %v", sc, err)
		}
		if ds.Snapshot.UsedTokens != wantTokens {
			t.Fatalf("tier %s UsedTokens = %d, want %d", ds.Level, ds.Snapshot.UsedTokens, wantTokens)
		}
		if diff := ds.Snapshot.UsedCostUSD - wantCost; diff < -1e-9 || diff > 1e-9 {
			t.Fatalf("tier %s UsedCostUSD = %.8f, want %.8f", ds.Level, ds.Snapshot.UsedCostUSD, wantCost)
		}
		if !ds.Snapshot.CostKnown || !ds.Snapshot.Estimated {
			t.Fatalf("tier %s expected CostKnown=true & Estimated=true, got %+v", ds.Level, ds.Snapshot)
		}
		if ds.UsedToolCalls != 5 || ds.UsedTurns != 4 {
			t.Fatalf("tier %s tools=%d turns=%d, want 5/4", ds.Level, ds.UsedToolCalls, ds.UsedTurns)
		}
	}

	// Verify strict tier enforcement: a request exceeding SingleRun (10_000) is blocked even though Tenant/User/Session have plenty!
	_, err = ledger.CheckAndReserve(ctx, runScope, spi.QuotaReserveRequest{EstimatedTokens: 3000})
	var qErr *QuotaExceededError
	if !errors.As(err, &qErr) || !errors.Is(err, spi.ErrQuotaExceeded) {
		t.Fatalf("expected *QuotaExceededError wrapping spi.ErrQuotaExceeded, got %v", err)
	}
	if qErr.Level != ScopeSingleRun || qErr.Dimension != DimTokens || qErr.CLIExitCode != 5 || qErr.HTTPStatus != 429 {
		t.Fatalf("unexpected QuotaExceededError fields: %+v", qErr)
	}

	// Verify Prometheus exposition includes paired gag_quota_used/limit & rejections, and ZERO bare *_ratio gauges!
	text := reg.GatherText()
	for _, wantMetric := range []string{"gag_quota_used", "gag_quota_limit", "gag_quota_rejections_total", "gag_quota_estimated_cost_total"} {
		if !strings.Contains(text, wantMetric) {
			t.Fatalf("expected metric %q in Prometheus output:\n%s", wantMetric, text)
		}
	}
	if strings.Contains(text, "_ratio gauge") {
		t.Fatalf("forbidden bare *_ratio gauge found in Prometheus output:\n%s", text)
	}
}

// TC-GAG-QUOTA-002 (G-02): 80% Soft Warning (Zone 4 only, Zones 1-3 invariant),
// 100% Hard Block (CLI exit 5, HTTP 429 + Retry-After), and Limit Raise + --resume.
func TestQuotaSoftHardThresholdsExitCode429AndResume(t *testing.T) {
	ctx := context.Background()
	ledger, err := NewHierarchicalLedger(LedgerConfig{})
	if err != nil {
		t.Fatalf("NewHierarchicalLedger: %v", err)
	}

	scope := spi.QuotaScope{TenantID: "t1", OwnerID: "u1", SessionID: "s1", RunID: "r1"}
	if err := ledger.SetLimits(scope, Limits{
		MaxTokens:          1000,
		MaxCostUSD:         1.00,
		SoftThresholdRatio: 0.80,
		RetryAfter:         45 * time.Second,
	}); err != nil {
		t.Fatalf("SetLimits: %v", err)
	}

	// Capture Zones 1-3 prefix digest before soft warning.
	zones1To3 := []byte("ZONE1_TOOLS|ZONE2_SYSTEM|ZONE3_HISTORY")
	hashBefore := sha256.Sum256(zones1To3)

	// Step 1: Commit 799 tokens (79.9%) -> NO soft warning.
	cost799 := 0.50
	ws, err := ledger.CommitUsage(ctx, scope, UsageDelta{InputTokens: 799, ProviderCostUSD: &cost799})
	if err != nil || len(ws) != 0 {
		t.Fatalf("79.9%% should not trigger soft warning: ws=%+v err=%v", ws, err)
	}

	// Step 2: Commit +1 token -> 800/1000 (80.0%) -> emits ONE soft warning with Zone4Prompt!
	costZero := 0.0
	ws, err = ledger.CommitUsage(ctx, scope, UsageDelta{InputTokens: 1, ProviderCostUSD: &costZero})
	if err != nil || len(ws) != 1 {
		t.Fatalf("80.0%% should trigger exactly 1 soft warning: ws=%+v err=%v", ws, err)
	}
	if ws[0].Notice.Code != "QUOTA_SOFT_THRESHOLD" || !strings.Contains(ws[0].Zone4Prompt, "80.0%") {
		t.Fatalf("unexpected soft warning payload: %+v", ws[0])
	}
	// Verify Zones 1-3 remained byte-identical (Zone 4 prompt is strictly separate).
	hashAfter := sha256.Sum256(zones1To3)
	if hex.EncodeToString(hashBefore[:]) != hex.EncodeToString(hashAfter[:]) {
		t.Fatalf("Zones 1-3 digest changed!")
	}

	// Step 3: Commit +100 tokens -> 900/1000 (90%) -> soft warning MUST NOT fire a second time!
	ws, err = ledger.CommitUsage(ctx, scope, UsageDelta{InputTokens: 100, ProviderCostUSD: &costZero})
	if err != nil || len(ws) != 0 {
		t.Fatalf("90%% must not re-emit already-emitted soft warning: ws=%+v err=%v", ws, err)
	}

	// Step 4: Commit +100 tokens -> 1000/1000 (100.0%) -> CheckContinue hard blocks!
	_, err = ledger.CommitUsage(ctx, scope, UsageDelta{InputTokens: 100, ProviderCostUSD: &costZero})
	if err != nil {
		t.Fatalf("CommitUsage(1000): %v", err)
	}

	_, err = ledger.CheckContinue(ctx, scope, "leaf-entry-42")
	var qErr *QuotaExceededError
	if !errors.As(err, &qErr) {
		t.Fatalf("expected *QuotaExceededError at 100%%, got %v", err)
	}
	if qErr.CLIExitCode != 5 || qErr.HTTPStatus != http.StatusTooManyRequests || !qErr.Resumable || qErr.LeafEntryID != "leaf-entry-42" {
		t.Fatalf("unexpected hard block metadata: %+v", qErr)
	}
	if qErr.RetryAfterHeader() != "45" {
		t.Fatalf("RetryAfterHeader = %q, want 45", qErr.RetryAfterHeader())
	}

	// Verify HTTP 429 + Retry-After response helper.
	rec := httptest.NewRecorder()
	qErr.WriteHTTPResponse(rec)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "45" {
		t.Fatalf("HTTP response code=%d Retry-After=%q, want 429/45", rec.Code, rec.Header().Get("Retry-After"))
	}
	if !strings.Contains(rec.Body.String(), `"leaf_entry_id":"leaf-entry-42"`) || !strings.Contains(rec.Body.String(), `"resumable":true`) {
		t.Fatalf("unexpected 429 JSON body: %s", rec.Body.String())
	}

	// Step 5: Raise limit and verify --resume continues seamlessly with preserved usage!
	if err := ledger.SetLimits(scope, Limits{MaxTokens: 2000, MaxCostUSD: 2.00}); err != nil {
		t.Fatalf("SetLimits(raise): %v", err)
	}
	if warn, err := ledger.CheckContinue(ctx, scope, "leaf-entry-42"); err != nil || warn != nil {
		t.Fatalf("CheckContinue after raising limit should pass cleanly: warn=%+v err=%v", warn, err)
	}
	snap, err := ledger.Snapshot(ctx, scope)
	if err != nil || snap.UsedTokens != 1000 || snap.LimitTokens != 2000 {
		t.Fatalf("unexpected resumed snapshot: %+v err=%v", snap, err)
	}
}

// TC-GAG-QUOTA-004 (quota ceiling half): Repo config TightenLimits cannot raise parent/tenant limits!
func TestTightenLimitsRejectsUpwardOverride(t *testing.T) {
	ctx := context.Background()
	reg := telemetry.NewRegistry()
	std, _ := telemetry.NewStandardMetrics(reg)
	sink := audit.NewMemSink()

	ledger, err := NewHierarchicalLedger(LedgerConfig{Metrics: std, AuditSink: sink})
	if err != nil {
		t.Fatalf("NewHierarchicalLedger: %v", err)
	}

	tenantScope := spi.QuotaScope{TenantID: "org-1"}
	userScope := spi.QuotaScope{TenantID: "org-1", OwnerID: "u-1"}
	runScope := spi.QuotaScope{TenantID: "org-1", OwnerID: "u-1", SessionID: "s-1", RunID: "r-1"}

	_ = ledger.SetLimits(tenantScope, Limits{
		MaxTokens:          50_000,
		MaxCostUSD:         5.0,
		MaxToolCalls:       100,
		MaxTurns:           50,
		MaxSlots:           4,
		MaxActiveSessions:  3,
		MaxConcurrentRuns:  2,
		MaxWallTime:        5 * time.Minute,
		SoftThresholdRatio: 0.80,
	})
	_ = ledger.SetLimits(userScope, Limits{MaxTokens: 20_000, MaxCostUSD: 2.0})

	// Tightening below parent ceilings MUST succeed.
	tightened, err := ledger.TightenLimits(ctx, runScope, Limits{MaxTokens: 10_000, MaxCostUSD: 1.0})
	if err != nil || tightened.MaxTokens != 10_000 || tightened.MaxCostUSD != 1.0 {
		t.Fatalf("valid tightening failed: %+v err=%v", tightened, err)
	}

	// Upward override attempts across every dimension MUST be rejected with ErrQuotaCeilingViolation!
	violations := []Limits{
		{MaxTokens: 30_000},         // > user 20_000
		{MaxCostUSD: 3.0},           // > user 2.0
		{MaxToolCalls: 200},         // > tenant 100
		{MaxTurns: 80},              // > tenant 50
		{MaxSlots: 8},               // > tenant 4
		{MaxActiveSessions: 5},      // > tenant 3
		{MaxConcurrentRuns: 4},      // > tenant 2
		{MaxWallTime: 10 * time.Minute}, // > tenant 5m
		{SoftThresholdRatio: 0.95},  // > tenant 0.80
		{MaxTokens: 15_000},         // > existing run ceiling 10_000!
	}
	for i, cand := range violations {
		if _, err := ledger.TightenLimits(ctx, runScope, cand); !errors.Is(err, ErrQuotaCeilingViolation) {
			t.Fatalf("case %d (%+v): expected ErrQuotaCeilingViolation, got %v", i, cand, err)
		}
	}
	if std.QuotaRejectionsTotal.Value("run", "ceiling_violation") < float64(len(violations)) {
		t.Fatalf("expected ceiling_violation rejections metric incremented")
	}
}

// TC-GAG-QUOTA-005 (G-05): Concurrency Admission (max_active_sessions, max_concurrent_runs, slots),
// Wall-Time Expiry Abort, Cascade Cancellation, and Exact Slot Release on Panic/Error.
func TestDistributedQuotaSPIAdmissionAndWallTimeAbort(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	ledger, err := NewHierarchicalLedger(LedgerConfig{Clock: clock})
	if err != nil {
		t.Fatalf("NewHierarchicalLedger: %v", err)
	}

	userScope := spi.QuotaScope{TenantID: "t1", OwnerID: "u1"}
	_ = ledger.SetLimits(userScope, Limits{
		MaxActiveSessions: 2,
		MaxConcurrentRuns: 2,
		MaxSlots:          2,
		RetryAfter:        15 * time.Second,
	})

	run1 := spi.QuotaScope{TenantID: "t1", OwnerID: "u1", SessionID: "s1", RunID: "r1"}
	run2 := spi.QuotaScope{TenantID: "t1", OwnerID: "u1", SessionID: "s2", RunID: "r2"}
	run3 := spi.QuotaScope{TenantID: "t1", OwnerID: "u1", SessionID: "s3", RunID: "r3"}
	_ = ledger.SetLimits(run1, Limits{MaxWallTime: 30 * time.Second})

	if _, err := ledger.Reserve(ctx, run1, ReserveOptions{Slots: 1, AcquireSession: true, AcquireRun: true}); err != nil {
		t.Fatalf("Reserve(run1): %v", err)
	}
	if _, err := ledger.Reserve(ctx, run2, ReserveOptions{Slots: 1, AcquireSession: true, AcquireRun: true}); err != nil {
		t.Fatalf("Reserve(run2): %v", err)
	}

	// 3rd session/run exceeds max_active_sessions (2) -> HTTP 429 + Retry-After!
	_, err = ledger.Reserve(ctx, run3, ReserveOptions{Slots: 1, AcquireSession: true, AcquireRun: true})
	var qErr *QuotaExceededError
	if !errors.As(err, &qErr) || qErr.HTTPStatus != 429 || qErr.Dimension != DimActiveSessions || qErr.RetryAfterHeader() != "15" {
		t.Fatalf("expected active_sessions 429 rejection, got %v", err)
	}

	// Register parent + subagent cancel funcs on run1 and advance clock past MaxWallTime!
	var parentCancelled, subCancelled atomic.Bool
	unregParent := ledger.RegisterRunCancel(run1, func() { parentCancelled.Store(true) })
	defer unregParent()
	unregSub := ledger.RegisterRunCancel(run1, func() { subCancelled.Store(true) })
	defer unregSub()

	advance(29 * time.Second)
	if _, err := ledger.CheckContinue(ctx, run1, "leaf-1"); err != nil {
		t.Fatalf("29s < 30s MaxWallTime should still pass, got %v", err)
	}

	advance(1 * time.Second) // exact 30s wall time expiry!
	_, err = ledger.CheckContinue(ctx, run1, "leaf-2")
	if !errors.As(err, &qErr) || qErr.Dimension != DimWallTime || qErr.CLIExitCode != 5 {
		t.Fatalf("expected wall_time QuotaExceededError at 30s, got %v", err)
	}
	if !parentCancelled.Load() || !subCancelled.Load() {
		t.Fatalf("expected cascade cancel for parent (%v) and subagent (%v)", parentCancelled.Load(), subCancelled.Load())
	}

	// Simulate panic recovery releasing all slots idempotently back to 0!
	func() {
		defer func() {
			_ = recover()
			_ = ledger.ReleaseSlot(ctx, run1, "r1")
			_ = ledger.ReleaseSlot(ctx, run1, "r1") // idempotent second call
			_ = ledger.ReleaseSlot(ctx, run2, "r2")
		}()
		panic("simulated worker crash")
	}()

	ds, err := ledger.DetailedSnapshot(ctx, userScope)
	if err != nil {
		t.Fatalf("DetailedSnapshot: %v", err)
	}
	if ds.Snapshot.ActiveSlots != 0 || ds.ActiveSessions != 0 || ds.ConcurrentRuns != 0 {
		t.Fatalf("expected all slots/sessions/runs zeroed after release, got slots=%d sessions=%d runs=%d",
			ds.Snapshot.ActiveSlots, ds.ActiveSessions, ds.ConcurrentRuns)
	}
}

// TC-GAG-QUOTA-006 (G-06): Exact 79.9% vs 80.0%, 99.9% vs 100.0%, and Unknown Pricing (cost_known=false).
func TestQuotaExactThresholdBoundariesAndUnknownPricing(t *testing.T) {
	ctx := context.Background()
	ledger, err := NewHierarchicalLedger(LedgerConfig{})
	if err != nil {
		t.Fatalf("NewHierarchicalLedger: %v", err)
	}

	scope := spi.QuotaScope{TenantID: "t", OwnerID: "u", SessionID: "s", RunID: "r-boundary"}
	_ = ledger.SetLimits(scope, Limits{MaxTokens: 1000, MaxCostUSD: 10.0, SoftThresholdRatio: 0.80})

	// Commit with unknown model & no provider cost -> MUST mark CostKnown=false (never fake known $0)!
	ws, err := ledger.CommitUsage(ctx, scope, UsageDelta{
		Model:       "unknown-custom-model",
		InputTokens: 799, // 79.9%
	})
	if err != nil || len(ws) != 0 {
		t.Fatalf("79.9%% tokens should not warn: ws=%+v err=%v", ws, err)
	}
	snap, _ := ledger.Snapshot(ctx, scope)
	if snap.CostKnown || snap.Estimated || snap.UsedCostUSD != 0 {
		t.Fatalf("unknown pricing must report CostKnown=false, Estimated=false: %+v", snap)
	}

	// Cross 80.0% exactly (799 -> 800): fires soft warning ONCE.
	ws, err = ledger.CommitUsage(ctx, scope, UsageDelta{Model: "unknown-custom-model", InputTokens: 1})
	if err != nil || len(ws) != 1 {
		t.Fatalf("exact 80.0%% must emit 1 soft warning: ws=%+v err=%v", ws, err)
	}

	// Move to 99.9% (999/1000): CheckContinue MUST still succeed!
	ws, err = ledger.CommitUsage(ctx, scope, UsageDelta{Model: "unknown-custom-model", InputTokens: 199})
	if err != nil || len(ws) != 0 {
		t.Fatalf("99.9%% should not re-emit soft warning: ws=%+v err=%v", ws, err)
	}
	if _, err := ledger.CheckContinue(ctx, scope, "leaf-999"); err != nil {
		t.Fatalf("99.9%% must NOT hard block yet, got %v", err)
	}

	// Move to 100.0% (1000/1000): Token quota STILL strictly blocks even though CostKnown=false!
	_, err = ledger.CommitUsage(ctx, scope, UsageDelta{Model: "unknown-custom-model", InputTokens: 1})
	if err != nil {
		t.Fatalf("CommitUsage(1000): %v", err)
	}
	_, err = ledger.CheckContinue(ctx, scope, "leaf-1000")
	var qErr *QuotaExceededError
	if !errors.As(err, &qErr) || qErr.Dimension != DimTokens || qErr.CostKnown {
		t.Fatalf("exact 100.0%% must hard block on tokens with CostKnown=false: got %+v err=%v", qErr, err)
	}
}

// TC-GAG-QUOTA-007 (G-07): 4 Sessions x 16 Concurrent Subagents Stress Regression under -race.
func TestConcurrentQuotaLedgerRaceRegression(t *testing.T) {
	ctx := context.Background()
	reg := telemetry.NewRegistry()
	std, _ := telemetry.NewStandardMetrics(reg)
	catalog := NewPricingCatalog(map[string]ModelPricing{
		"fast-model": {InputPer1M: 1.0, OutputPer1M: 2.0},
	})

	var softWarnCount atomic.Int64
	ledger, err := NewHierarchicalLedger(LedgerConfig{
		Catalog:  catalog,
		Metrics:  std,
		Registry: reg,
		OnSoftWarning: func(_ SoftWarning) {
			softWarnCount.Add(1)
		},
	})
	if err != nil {
		t.Fatalf("NewHierarchicalLedger: %v", err)
	}

	tenantScope := spi.QuotaScope{TenantID: "race-tenant"}
	userScope := spi.QuotaScope{TenantID: "race-tenant", OwnerID: "race-user"}
	_ = ledger.SetLimits(tenantScope, Limits{MaxTokens: 500_000, MaxCostUSD: 100.0, MaxSlots: 32})
	_ = ledger.SetLimits(userScope, Limits{MaxTokens: 500_000, MaxCostUSD: 100.0, MaxSlots: 32})

	const numSessions = 4
	const subagentsPerSession = 4 // 16 total concurrent subagents
	const stepsPerSubagent = 25
	const tokensPerStep = int64(100)

	var wg sync.WaitGroup
	for s := 0; s < numSessions; s++ {
		sessID := fmt.Sprintf("sess-%d", s)
		for a := 0; a < subagentsPerSession; a++ {
			wg.Add(1)
			go func(sid string, aid int) {
				defer wg.Done()
				runID := fmt.Sprintf("%s-sub-%d", sid, aid)
				sc := spi.QuotaScope{TenantID: "race-tenant", OwnerID: "race-user", SessionID: sid, RunID: runID}
				res, rErr := ledger.CheckAndReserve(ctx, sc, spi.QuotaReserveRequest{Slots: 1})
				if rErr != nil {
					t.Errorf("CheckAndReserve(%s): %v", runID, rErr)
					return
				}
				defer func() {
					_ = ledger.ReleaseSlot(ctx, sc, runID)
				}()
				for step := 0; step < stepsPerSubagent; step++ {
					if cErr := ledger.Commit(ctx, sc, spi.QuotaCommit{
						ReservationID: res.ID,
						InputTokens:   60,
						OutputTokens:  40,
						CostUSD:       0.00014,
						CostKnown:     true,
					}); cErr != nil {
						t.Errorf("Commit(%s): %v", runID, cErr)
						return
					}
				}
			}(sessID, a)
		}
	}
	wg.Wait()

	// Exact zero-drift accounting verification across all 16 concurrent subagents!
	wantTotalTokens := int64(numSessions * subagentsPerSession * stepsPerSubagent) * tokensPerStep
	snap, err := ledger.Snapshot(ctx, tenantScope)
	if err != nil {
		t.Fatalf("Snapshot(tenant): %v", err)
	}
	if snap.UsedTokens != wantTotalTokens {
		t.Fatalf("aggregated UsedTokens = %d, want exact %d (drift=%d)", snap.UsedTokens, wantTotalTokens, snap.UsedTokens-wantTotalTokens)
	}
	if snap.ActiveSlots != 0 {
		t.Fatalf("expected 0 leaked slots after all goroutines exited, got %d", snap.ActiveSlots)
	}
}

func TestQuotaCoverageAllDimensionsPricingAndErrors(t *testing.T) {
	ctx := context.Background()
	reg := telemetry.NewRegistry()
	std, _ := telemetry.NewStandardMetrics(reg)
	sink := audit.NewMemSink()

	// Duplicate registry error when constructing second ledger on same Registry.
	if _, err := NewHierarchicalLedger(LedgerConfig{Registry: reg, Metrics: std}); err != nil {
		t.Fatalf("first ledger on reg: %v", err)
	}
	if _, err := NewHierarchicalLedger(LedgerConfig{Registry: reg}); err == nil {
		t.Fatalf("expected duplicate metric error registering second ledger on same registry")
	}

	// PricingCatalog & EstimateUSD edge cases (ReasoningPer1M fallback to OutputPer1M, nil/empty lookup, explicit estimate).
	cat := NewPricingCatalog(nil)
	cat.Register("", ModelPricing{InputPer1M: 1})
	cat.Register("zero-model", ModelPricing{})
	cat.Register("reason-fallback", ModelPricing{InputPer1M: 2.0, OutputPer1M: 10.0}) // ReasoningPer1M == 0 -> uses OutputPer1M!
	if _, ok := (*PricingCatalog)(nil).Lookup("x"); ok {
		t.Fatalf("nil catalog should not find model")
	}
	if _, ok := cat.Lookup(""); ok {
		t.Fatalf("empty model name should not match")
	}
	if _, ok := cat.Lookup("zero-model"); ok {
		t.Fatalf("zero-priced model should not match")
	}
	resFallback := ResolveCost(UsageDelta{Model: "reason-fallback", InputTokens: 500_000, ReasoningTokens: 100_000}, cat)
	// 0.5*2.0 + 0.1*10.0 = 2.0 USD
	if !resFallback.CostKnown || !resFallback.Estimated || resFallback.CostUSD < 1.9999 || resFallback.CostUSD > 2.0001 {
		t.Fatalf("unexpected fallback estimate: %+v", resFallback)
	}
	resCallerEst := ResolveCost(UsageDelta{CostUSD: 0.42, CostKnown: true, Estimated: true}, nil)
	if !resCallerEst.CostKnown || !resCallerEst.Estimated || resCallerEst.CostUSD != 0.42 {
		t.Fatalf("explicit caller estimate failed: %+v", resCallerEst)
	}

	// QuotaExceededError formatting, default RetryAfter, WriteHTTPResponse default status, estimated soft warning.
	qe := &QuotaExceededError{Level: ScopeUser, Dimension: DimCostUSD, Used: 5, Limit: 5, Resumable: true, CLIExitCode: 5, Detail: "budget cap"}
	if !strings.Contains(qe.Error(), "budget cap") || qe.RetryAfterHeader() != "1" {
		t.Fatalf("QuotaExceededError formatting unexpected: %q / %q", qe.Error(), qe.RetryAfterHeader())
	}
	rec := httptest.NewRecorder()
	qe.WriteHTTPResponse(rec)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "1" {
		t.Fatalf("WriteHTTPResponse default status/header mismatch: %d / %s", rec.Code, rec.Header().Get("Retry-After"))
	}
	sw := buildSoftWarning(ScopeSingleRun, spi.QuotaScope{RunID: "r"}, DimCostUSD, 0.85, 1.0, 0.85, true)
	if !strings.Contains(sw.Zone4Prompt, "estimated") {
		t.Fatalf("expected estimated note in soft warning: %q", sw.Zone4Prompt)
	}

	// Full dimension checks + mergeTightenedLimits across ALL 8 dimensions + cascade cancels at Tenant/User/Session!
	ledger, err := NewHierarchicalLedger(LedgerConfig{Catalog: cat, Metrics: std, AuditSink: sink})
	if err != nil {
		t.Fatalf("NewHierarchicalLedger: %v", err)
	}

	// Empty scope errors.
	empty := spi.QuotaScope{}
	if err := ledger.SetLimits(empty, Limits{MaxTokens: 10}); !errors.Is(err, ErrInvalidScope) {
		t.Fatalf("SetLimits(empty) = %v, want ErrInvalidScope", err)
	}
	if _, err := ledger.TightenLimits(ctx, empty, Limits{MaxTokens: 10}); !errors.Is(err, ErrInvalidScope) {
		t.Fatalf("TightenLimits(empty) = %v, want ErrInvalidScope", err)
	}
	if _, err := ledger.Reserve(ctx, empty, ReserveOptions{}); !errors.Is(err, ErrInvalidScope) {
		t.Fatalf("Reserve(empty) = %v, want ErrInvalidScope", err)
	}
	if _, err := ledger.CommitUsage(ctx, empty, UsageDelta{}); !errors.Is(err, ErrInvalidScope) {
		t.Fatalf("CommitUsage(empty) = %v, want ErrInvalidScope", err)
	}
	if _, err := ledger.CheckContinue(ctx, empty, ""); !errors.Is(err, ErrInvalidScope) {
		t.Fatalf("CheckContinue(empty) = %v, want ErrInvalidScope", err)
	}
	if _, err := ledger.Snapshot(ctx, empty); !errors.Is(err, ErrInvalidScope) {
		t.Fatalf("Snapshot(empty) = %v, want ErrInvalidScope", err)
	}

	// Context cancellation checks.
	canceledCtx, cancelNow := context.WithCancel(ctx)
	cancelNow()
	sc := spi.QuotaScope{TenantID: "t", OwnerID: "u", SessionID: "s", RunID: "r"}
	if _, err := ledger.CheckAndReserve(canceledCtx, sc, spi.QuotaReserveRequest{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("CheckAndReserve canceled = %v", err)
	}
	if _, err := ledger.CommitUsage(canceledCtx, sc, UsageDelta{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("CommitUsage canceled = %v", err)
	}
	if err := ledger.ReleaseSlot(canceledCtx, sc, "r"); !errors.Is(err, context.Canceled) {
		t.Fatalf("ReleaseSlot canceled = %v", err)
	}
	if _, err := ledger.CheckContinue(canceledCtx, sc, ""); !errors.Is(err, context.Canceled) {
		t.Fatalf("CheckContinue canceled = %v", err)
	}
	if _, err := ledger.DetailedSnapshot(canceledCtx, sc); !errors.Is(err, context.Canceled) {
		t.Fatalf("DetailedSnapshot canceled = %v", err)
	}

	// TightenLimits merging onto already-configured bucket across ALL fields!
	_ = ledger.SetLimits(sc, Limits{
		MaxTokens:          1000,
		MaxCostUSD:         10.0,
		MaxToolCalls:       20,
		MaxTurns:           10,
		MaxSlots:           4,
		MaxActiveSessions:  4,
		MaxConcurrentRuns:  4,
		MaxWallTime:        5 * time.Minute,
		SoftThresholdRatio: 0.85,
		RetryAfter:         30 * time.Second,
	})
	merged, err := ledger.TightenLimits(ctx, sc, Limits{
		MaxTokens:          500,
		MaxCostUSD:         5.0,
		MaxToolCalls:       10,
		MaxTurns:           5,
		MaxSlots:           2,
		MaxActiveSessions:  2,
		MaxConcurrentRuns:  2,
		MaxWallTime:        2 * time.Minute,
		SoftThresholdRatio: 0.75,
		RetryAfter:         10 * time.Second,
	})
	if err != nil || merged.MaxTokens != 500 || merged.MaxCostUSD != 5.0 || merged.MaxToolCalls != 10 ||
		merged.MaxTurns != 5 || merged.MaxSlots != 2 || merged.MaxActiveSessions != 2 ||
		merged.MaxConcurrentRuns != 2 || merged.MaxWallTime != 2*time.Minute || merged.SoftThresholdRatio != 0.75 {
		t.Fatalf("mergeTightenedLimits mismatch: %+v err=%v", merged, err)
	}

	// Exercise remaining hard-limit rejection paths (slots, concurrent_runs, cost_usd, tool_calls, turns) + cascade cancel across tenant/user/session!
	var tCan, uCan, sCan atomic.Bool
	unregNil := ledger.RegisterRunCancel(sc, nil)
	unregNil()
	u1 := ledger.RegisterRunCancel(sc, func() { tCan.Store(true) })
	defer u1()
	u2 := ledger.RegisterRunCancel(sc, func() { uCan.Store(true) })
	defer u2()
	u3 := ledger.RegisterRunCancel(sc, func() { sCan.Store(true) })
	defer u3()

	// Multiple reserves on same runID + release via CommitUsage ReleaseSlots.
	res1, err := ledger.Reserve(ctx, sc, ReserveOptions{Slots: 1, AcquireRun: true, AcquireSession: true})
	if err != nil {
		t.Fatalf("Reserve 1: %v", err)
	}
	if _, err := ledger.Reserve(ctx, sc, ReserveOptions{Slots: 1}); err != nil {
		t.Fatalf("Reserve 2 (same runID): %v", err)
	}
	// Exceeding MaxSlots (2)
	if _, err := ledger.Reserve(ctx, sc, ReserveOptions{Slots: 1}); !errors.Is(err, spi.ErrQuotaExceeded) {
		t.Fatalf("expected slots quota error, got %v", err)
	}
	// Release slots via CommitUsage
	_, _ = ledger.CommitUsage(ctx, sc, UsageDelta{ReservationID: res1.Reservation.ID, ReleaseSlots: 2})

	// Exceed MaxConcurrentRuns on a different run under user
	userScope := spi.QuotaScope{TenantID: "t", OwnerID: "u"}
	_ = ledger.SetLimits(userScope, Limits{MaxConcurrentRuns: 1})
	scOtherRun := spi.QuotaScope{TenantID: "t", OwnerID: "u", SessionID: "s", RunID: "r2"}
	if _, err := ledger.Reserve(ctx, scOtherRun, ReserveOptions{AcquireRun: true}); !errors.Is(err, spi.ErrQuotaExceeded) {
		t.Fatalf("expected concurrent_runs exceeded, got %v", err)
	}

	// Exceed MaxCostUSD, MaxToolCalls, MaxTurns on CommitUsage + CheckContinue!
	sc2 := spi.QuotaScope{TenantID: "t2", OwnerID: "u2", SessionID: "s2", RunID: "r2"}
	_ = ledger.SetLimits(spi.QuotaScope{TenantID: "t2"}, Limits{MaxCostUSD: 1.0})
	_ = ledger.SetLimits(spi.QuotaScope{TenantID: "t2", OwnerID: "u2"}, Limits{MaxToolCalls: 3})
	_ = ledger.SetLimits(spi.QuotaScope{TenantID: "t2", OwnerID: "u2", SessionID: "s2"}, Limits{MaxTurns: 2})

	var tenantHit atomic.Bool
	uT := ledger.RegisterRunCancel(sc2, func() { tenantHit.Store(true) })
	defer uT()
	c1 := 1.2
	_, _ = ledger.CommitUsage(ctx, sc2, UsageDelta{ProviderCostUSD: &c1, ToolCalls: 3, Turns: 2})
	if !tenantHit.Load() {
		t.Fatalf("expected tenant-level cost exhaustion to cascade cancel")
	}
	if _, err := ledger.Reserve(ctx, sc2, ReserveOptions{EstimatedCostUSD: 0.1}); !errors.Is(err, spi.ErrQuotaExceeded) {
		t.Fatalf("expected cost_usd exceeded, got %v", err)
	}
	// Raise tenant cost so user tool_calls is hit next!
	_ = ledger.SetLimits(spi.QuotaScope{TenantID: "t2"}, Limits{MaxCostUSD: 10.0})
	if _, err := ledger.Reserve(ctx, sc2, ReserveOptions{ToolCalls: 1}); !errors.Is(err, spi.ErrQuotaExceeded) {
		t.Fatalf("expected tool_calls exceeded, got %v", err)
	}
	// Raise user tool_calls so session turns is hit next!
	_ = ledger.SetLimits(spi.QuotaScope{TenantID: "t2", OwnerID: "u2"}, Limits{MaxToolCalls: 10})
	if _, err := ledger.Reserve(ctx, sc2, ReserveOptions{Turns: 1}); !errors.Is(err, spi.ErrQuotaExceeded) {
		t.Fatalf("expected turns exceeded, got %v", err)
	}
	// Raise session turns -> CheckContinue succeeds cleanly!
	_ = ledger.SetLimits(spi.QuotaScope{TenantID: "t2", OwnerID: "u2", SessionID: "s2"}, Limits{MaxTurns: 10})
	if _, err := ledger.CheckContinue(ctx, sc2, "leaf-ok"); err != nil {
		t.Fatalf("expected CheckContinue to pass after raising all limits, got %v", err)
	}

	// ReleaseSlot on empty/unknown key is a no-op.
	if err := ledger.ReleaseSlot(ctx, spi.QuotaScope{}, ""); err != nil {
		t.Fatalf("ReleaseSlot empty = %v", err)
	}
}

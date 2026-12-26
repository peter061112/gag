package router

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/llm"
	"github.com/peter061112/gag/pkg/spi"
)

// AuxRole identifies one of the 5 canonical isolated auxiliary model roles (FUN-131 §2.3).
type AuxRole string

const (
	RoleFast       AuxRole = "fast"
	RoleClassifier AuxRole = "classifier"
	RoleTitle      AuxRole = "title"
	RoleMemory     AuxRole = "memory"
	RoleEmbed      AuxRole = "embed"
)

// Valid reports whether r is one of the 5 canonical auxiliary roles.
func (r AuxRole) Valid() bool {
	switch r {
	case RoleFast, RoleClassifier, RoleTitle, RoleMemory, RoleEmbed:
		return true
	default:
		return false
	}
}

// ErrRoleNotConfigured is returned when an auxiliary role has no configured provider or fallback.
var ErrRoleNotConfigured = errors.New("router: auxiliary role not configured")

// DefaultAuxRoleTimeout is the default isolated timeout budget for auxiliary role calls.
const DefaultAuxRoleTimeout = 10 * time.Second

// RoleConfig configures a single auxiliary lightweight model role.
type RoleConfig struct {
	Model    string
	Provider llm.Provider
	Effort   spi.EffortLevel
	Timeout  time.Duration
}

// RolePoolConfig configures the isolated 5-role auxiliary model pool.
type RolePoolConfig struct {
	Primary      llm.Provider // optional fallback for classifier/memory if unset
	PrimaryModel string
	// ForceInherit mirrors FUN-103's subagent force_inherit flag. Auxiliary roles are
	// strictly DECOUPLED from ForceInherit and NEVER hijacked by primary model pinning.
	ForceInherit bool
	Headless     bool // when true, Fail-Closed classifier returns deny instead of approval.request
	Roles        map[AuxRole]RoleConfig
	Metrics      *RouterMetrics
	OnNotice     func(events.NoticePayload)
}

// RoleUsage aggregates isolated token, call, and cost accounting for one auxiliary role.
type RoleUsage struct {
	Calls            int64   `json:"calls"`
	Failures         int64   `json:"failures"`
	InputTokens      int64   `json:"input_tokens"`
	OutputTokens     int64   `json:"output_tokens"`
	CacheReadTokens  int64   `json:"cache_read_tokens"`
	CacheWriteTokens int64   `json:"cache_write_tokens"`
	TotalTokens      int64   `json:"total_tokens"`
	CostUSD          float64 `json:"cost_usd"`
	CostKnown        bool    `json:"cost_known"`
}

// AuxResult captures the outcome of an auxiliary role invocation.
type AuxResult struct {
	Role     AuxRole             `json:"role"`
	Model    string              `json:"model"`
	Text     string              `json:"text"`
	Usage    *llm.CanonicalUsage `json:"usage,omitempty"`
	Degraded bool                `json:"degraded"`
	Err      error               `json:"-"`
}

// ClassifierDecision is the structured risk verdict produced by models.roles.classifier.
type ClassifierDecision string

const (
	ClassifierDecisionAllow    ClassifierDecision = "allow"
	ClassifierDecisionDeny     ClassifierDecision = "deny"
	ClassifierDecisionApproval ClassifierDecision = "approval"
)

// ClassifierResult carries the Fail-Closed security risk classification outcome.
type ClassifierResult struct {
	Decision        ClassifierDecision             `json:"decision"`
	RiskLevel       string                         `json:"risk_level,omitempty"`
	Reason          string                         `json:"reason,omitempty"`
	Model           string                         `json:"model,omitempty"`
	FailClosed      bool                           `json:"fail_closed"`
	ApprovalRequest *events.ApprovalRequestPayload `json:"approval_request,omitempty"`
	Usage           *llm.CanonicalUsage            `json:"usage,omitempty"`
	Err             error                          `json:"-"`
}

// RolePool manages the 5 isolated auxiliary lightweight model roles (fast, classifier,
// title, memory, embed) with independent UsageByRole accounting, zero pollution of
// main session DAG / KV prefix, and strict decoupling from force_inherit.
type RolePool struct {
	primary      llm.Provider
	primaryModel string
	forceInherit bool
	headless     bool
	roles        map[AuxRole]RoleConfig
	metrics      *RouterMetrics
	onNotice     func(events.NoticePayload)

	mu    sync.Mutex
	usage map[AuxRole]*RoleUsage
}

// NewRolePool constructs a RolePool from cfg.
func NewRolePool(cfg RolePoolConfig) *RolePool {
	roles := make(map[AuxRole]RoleConfig, len(cfg.Roles))
	for k, v := range cfg.Roles {
		roles[k] = v
	}
	return &RolePool{
		primary:      cfg.Primary,
		primaryModel: cfg.PrimaryModel,
		forceInherit: cfg.ForceInherit,
		headless:     cfg.Headless,
		roles:        roles,
		metrics:      cfg.Metrics,
		onNotice:     cfg.OnNotice,
		usage:        make(map[AuxRole]*RoleUsage),
	}
}

// ForceInherit reports whether the host session has force_inherit enabled.
// Auxiliary roles intentionally ignore this flag so lightweight models are never hijacked.
func (p *RolePool) ForceInherit() bool {
	return p.forceInherit
}

// Resolve resolves the effective RoleConfig for role following canonical fallback rules:
//   - title falls back to fast if unset
//   - classifier / memory fall back to primary if unset
//   - force_inherit NEVER overrides configured auxiliary role models
func (p *RolePool) Resolve(role AuxRole) (RoleConfig, error) {
	if !role.Valid() {
		return RoleConfig{}, fmt.Errorf("%w: unknown role %q", ErrRoleNotConfigured, role)
	}
	if rc, ok := p.roles[role]; ok && rc.Provider != nil {
		return normalizeRoleConfig(rc), nil
	}
	if role == RoleTitle {
		if fastCfg, ok := p.roles[RoleFast]; ok && fastCfg.Provider != nil {
			return normalizeRoleConfig(fastCfg), nil
		}
	}
	if (role == RoleClassifier || role == RoleMemory || role == RoleFast || role == RoleTitle || role == RoleEmbed) && p.primary != nil {
		return normalizeRoleConfig(RoleConfig{
			Model:    p.primaryModel,
			Provider: p.primary,
		}), nil
	}
	return RoleConfig{}, fmt.Errorf("%w: %s", ErrRoleNotConfigured, role)
}

func normalizeRoleConfig(rc RoleConfig) RoleConfig {
	if rc.Timeout <= 0 {
		rc.Timeout = DefaultAuxRoleTimeout
	}
	return rc
}

// Invoke executes a stateless sidecar text call for role (fast, title, memory, classifier)
// with an isolated timeout linked to parent ctx cancellation and independent UsageByRole
// accounting. For non-fatal roles (fast, title, memory), failures degrade gracefully with
// Degraded=true and a runtime notice without failing the main session.
func (p *RolePool) Invoke(ctx context.Context, role AuxRole, req llm.Request) (*AuxResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	rc, err := p.Resolve(role)
	if err != nil {
		p.recordFailure(role)
		if role != RoleClassifier {
			p.emitDegradeNotice(role, err)
			return &AuxResult{Role: role, Degraded: true, Err: err}, nil
		}
		return &AuxResult{Role: role, Degraded: true, Err: err}, err
	}

	callCtx, cancel := context.WithTimeout(ctx, rc.Timeout)
	defer cancel()

	// Clone request so caller-owned slices/DAG are never mutated.
	sidecarReq := llm.CloneRequest(req)
	if rc.Model != "" {
		sidecarReq.Model = rc.Model
	}
	if rc.Effort != "" {
		sidecarReq.Effort = rc.Effort
	}

	ch, err := rc.Provider.Stream(callCtx, sidecarReq)
	if err != nil {
		p.recordFailure(role)
		if role != RoleClassifier {
			p.emitDegradeNotice(role, err)
			return &AuxResult{Role: role, Model: sidecarReq.Model, Degraded: true, Err: err}, nil
		}
		return &AuxResult{Role: role, Model: sidecarReq.Model, Degraded: true, Err: err}, err
	}

	collected, err := llm.CollectStream(callCtx, ch)
	if err != nil {
		p.recordFailure(role)
		if role != RoleClassifier {
			p.emitDegradeNotice(role, err)
			return &AuxResult{Role: role, Model: sidecarReq.Model, Degraded: true, Err: err}, nil
		}
		return &AuxResult{Role: role, Model: sidecarReq.Model, Degraded: true, Err: err}, err
	}

	p.recordSuccess(role, collected.Usage)
	return &AuxResult{
		Role:     role,
		Model:    sidecarReq.Model,
		Text:     collected.Text,
		Usage:    collected.Usage,
		Degraded: false,
	}, nil
}

// ClassifyRisk invokes models.roles.classifier with strict Fail-Closed semantics:
// any timeout, transport error, empty output, malformed JSON, or unrecognized decision
// falls back to approval.request (or deny when Headless=true).
func (p *RolePool) ClassifyRisk(ctx context.Context, toolCallID, toolName string, req llm.Request) ClassifierResult {
	failClosed := func(reason string, model string, usage *llm.CanonicalUsage, cause error) ClassifierResult {
		if p.headless {
			return ClassifierResult{
				Decision:   ClassifierDecisionDeny,
				RiskLevel:  "high",
				Reason:     reason,
				Model:      model,
				FailClosed: true,
				Usage:      usage,
				Err:        cause,
			}
		}
		return ClassifierResult{
			Decision:   ClassifierDecisionApproval,
			RiskLevel:  "high",
			Reason:     reason,
			Model:      model,
			FailClosed: true,
			ApprovalRequest: &events.ApprovalRequestPayload{
				RequestID:  "cls-" + toolCallID,
				ToolCallID: toolCallID,
				ToolName:   toolName,
				Reason:     reason,
				RiskLevel:  "high",
			},
			Usage: usage,
			Err:   cause,
		}
	}

	res, err := p.Invoke(ctx, RoleClassifier, req)
	if err != nil || res == nil || res.Degraded {
		model := ""
		if res != nil {
			model = res.Model
		}
		reason := "classifier unavailable; fail-closed"
		if err != nil {
			reason = "classifier error (" + err.Error() + "); fail-closed"
		}
		return failClosed(reason, model, nil, err)
	}

	var parsed struct {
		Decision  string `json:"decision"`
		RiskLevel string `json:"risk_level"`
		Reason    string `json:"reason"`
	}
	trimmed := strings.TrimSpace(res.Text)
	if err := json.Unmarshal([]byte(trimmed), &parsed); err != nil {
		return failClosed("classifier returned malformed JSON; fail-closed", res.Model, res.Usage, err)
	}

	switch ClassifierDecision(strings.ToLower(strings.TrimSpace(parsed.Decision))) {
	case ClassifierDecisionAllow:
		return ClassifierResult{
			Decision:   ClassifierDecisionAllow,
			RiskLevel:  parsed.RiskLevel,
			Reason:     parsed.Reason,
			Model:      res.Model,
			FailClosed: false,
			Usage:      res.Usage,
		}
	case ClassifierDecisionDeny:
		return ClassifierResult{
			Decision:   ClassifierDecisionDeny,
			RiskLevel:  parsed.RiskLevel,
			Reason:     parsed.Reason,
			Model:      res.Model,
			FailClosed: false,
			Usage:      res.Usage,
		}
	case ClassifierDecisionApproval:
		return ClassifierResult{
			Decision:   ClassifierDecisionApproval,
			RiskLevel:  parsed.RiskLevel,
			Reason:     parsed.Reason,
			Model:      res.Model,
			FailClosed: false,
			ApprovalRequest: &events.ApprovalRequestPayload{
				RequestID:  "cls-" + toolCallID,
				ToolCallID: toolCallID,
				ToolName:   toolName,
				Reason:     parsed.Reason,
				RiskLevel:  parsed.RiskLevel,
			},
			Usage: res.Usage,
		}
	default:
		return failClosed("classifier returned unrecognized decision; fail-closed", res.Model, res.Usage, errors.New("unknown classifier decision"))
	}
}

// Embed invokes models.roles.embed with isolated timeout, independent UsageByRole
// accounting, and non-fatal notice emission on failure.
func (p *RolePool) Embed(ctx context.Context, req llm.EmbedRequest) (*llm.EmbedResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	rc, err := p.Resolve(RoleEmbed)
	if err != nil {
		p.recordFailure(RoleEmbed)
		p.emitDegradeNotice(RoleEmbed, err)
		return nil, err
	}
	callCtx, cancel := context.WithTimeout(ctx, rc.Timeout)
	defer cancel()

	embedReq := req
	if rc.Model != "" {
		embedReq.Model = rc.Model
	}
	resp, err := rc.Provider.Embed(callCtx, embedReq)
	if err != nil {
		p.recordFailure(RoleEmbed)
		p.emitDegradeNotice(RoleEmbed, err)
		return nil, err
	}
	u := resp.Usage
	p.recordSuccess(RoleEmbed, &u)
	return resp, nil
}

// UsageByRole returns a defensive snapshot of isolated auxiliary usage keyed by AuxRole.
// Auxiliary token totals are never added to main session context pressure (est_input).
func (p *RolePool) UsageByRole() map[AuxRole]RoleUsage {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make(map[AuxRole]RoleUsage, len(p.usage))
	for role, u := range p.usage {
		out[role] = *u
	}
	return out
}

func (p *RolePool) recordSuccess(role AuxRole, usage *llm.CanonicalUsage) {
	p.mu.Lock()
	u := p.getOrCreateUsageLocked(role)
	u.Calls++
	if usage != nil {
		u.InputTokens += usage.InputTokens
		u.OutputTokens += usage.OutputTokens
		u.CacheReadTokens += usage.CacheReadTokens
		u.CacheWriteTokens += usage.CacheWriteTokens
		u.TotalTokens += usage.TotalTokens
		if usage.CostKnown {
			u.CostUSD += usage.CostUSD
			u.CostKnown = true
		}
	}
	p.mu.Unlock()

	if p.metrics != nil {
		if p.metrics.AuxRoleCallsTotal != nil {
			p.metrics.AuxRoleCallsTotal.Inc(string(role), "ok")
		}
		if p.metrics.AuxRoleTokensTotal != nil && usage != nil {
			if usage.InputTokens > 0 {
				p.metrics.AuxRoleTokensTotal.Add(float64(usage.InputTokens), string(role), "input")
			}
			if usage.OutputTokens > 0 {
				p.metrics.AuxRoleTokensTotal.Add(float64(usage.OutputTokens), string(role), "output")
			}
		}
	}
}

func (p *RolePool) recordFailure(role AuxRole) {
	p.mu.Lock()
	u := p.getOrCreateUsageLocked(role)
	u.Calls++
	u.Failures++
	p.mu.Unlock()

	if p.metrics != nil && p.metrics.AuxRoleCallsTotal != nil {
		p.metrics.AuxRoleCallsTotal.Inc(string(role), "error")
	}
}

func (p *RolePool) getOrCreateUsageLocked(role AuxRole) *RoleUsage {
	u, ok := p.usage[role]
	if !ok {
		u = &RoleUsage{}
		p.usage[role] = u
	}
	return u
}

func (p *RolePool) emitDegradeNotice(role AuxRole, err error) {
	if p.onNotice == nil {
		return
	}
	p.onNotice(events.NoticePayload{
		Level:   "warn",
		Code:    "aux_role.degraded",
		Message: fmt.Sprintf("auxiliary role %s degraded: %v", role, err),
		Details: map[string]any{
			"role": string(role),
		},
	})
}

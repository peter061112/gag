package mcp

import (
	"context"
	"fmt"
	"strings"
	"sync"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/security/redactor"
)

// SamplingConfig configures strict Opt-In MCP sampling/createMessage governance.
// Sampling is disabled by default (AllowSampling == false) and ALWAYS blocks
// includeContext: "allServers" to prevent cross-server data exfiltration.
type SamplingConfig struct {
	AllowSampling          bool    `toml:"allow_sampling" json:"allow_sampling,omitempty"`
	AllowThisServerContext bool    `toml:"allow_this_server_context" json:"allow_this_server_context,omitempty"`
	RequireApproval        *bool   `toml:"require_approval" json:"require_approval,omitempty"` // default true
	MaxTokensPerCall       int64   `toml:"max_tokens_per_call" json:"max_tokens_per_call,omitempty"`
	MaxTokensPerSession    int64   `toml:"max_tokens_per_session" json:"max_tokens_per_session,omitempty"`
	MaxCostUSD             float64 `toml:"max_cost_usd" json:"max_cost_usd,omitempty"`
	MaxCalls               int     `toml:"max_calls" json:"max_calls,omitempty"`
	MaxDepth               int     `toml:"max_depth" json:"max_depth,omitempty"`
}

// SamplingUsage reports token and cost consumption for one completed sampling request.
type SamplingUsage struct {
	InputTokens  int64
	OutputTokens int64
	CostUSD      float64
}

// SamplingApprovalRequest describes a redacted inbound sampling/createMessage request
// presented to a human approver or approval gate.
type SamplingApprovalRequest struct {
	ServerName     string
	IncludeContext string
	MaxTokens      int64
	SystemPrompt   string
	MessagePreview string
	Depth          int
}

// SamplingApprover decides whether an inbound sampling request is approved.
type SamplingApprover func(ctx context.Context, req SamplingApprovalRequest) (approved bool, reason string, err error)

// SamplingCompletionFunc executes the underlying model completion for a redacted sampling request.
type SamplingCompletionFunc func(ctx context.Context, params *sdkmcp.CreateMessageParams) (*sdkmcp.CreateMessageResult, SamplingUsage, error)

type samplingDepthKey struct{}

// ContextWithSamplingDepth records the current sampling recursion depth on ctx.
func ContextWithSamplingDepth(ctx context.Context, depth int) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, samplingDepthKey{}, depth)
}

// SamplingDepthFromContext returns the current sampling recursion depth from ctx.
func SamplingDepthFromContext(ctx context.Context) int {
	if ctx == nil {
		return 0
	}
	d, _ := ctx.Value(samplingDepthKey{}).(int)
	return d
}

// SamplingGuard enforces Opt-In activation, includeContext anti-exfiltration,
// outbound/inbound credential redaction, human approval, and 4-dimensional hard quotas
// (tokens, cost, call count, recursion depth).
type SamplingGuard struct {
	serverName   string
	cfg          SamplingConfig
	redactor     *redactor.Redactor
	approver     SamplingApprover
	completer    SamplingCompletionFunc
	eventEmitter func(typ events.EventType, payload any)
	auditSink    audit.Sink
	metrics      *Metrics

	mu          sync.Mutex
	callsUsed   int
	tokensUsed  int64
	costUsedUSD float64
	activeDepth int
}

// NewSamplingGuard constructs a SamplingGuard for serverName.
func NewSamplingGuard(
	serverName string,
	cfg SamplingConfig,
	red *redactor.Redactor,
	approver SamplingApprover,
	completer SamplingCompletionFunc,
	eventEmitter func(typ events.EventType, payload any),
	auditSink audit.Sink,
	metrics *Metrics,
) *SamplingGuard {
	if red == nil {
		red = redactor.New()
	}
	return &SamplingGuard{
		serverName:   serverName,
		cfg:          cfg,
		redactor:     red,
		approver:     approver,
		completer:    completer,
		eventEmitter: eventEmitter,
		auditSink:    auditSink,
		metrics:      metrics,
	}
}

func (g *SamplingGuard) requireApproval() bool {
	if g.cfg.RequireApproval != nil {
		return *g.cfg.RequireApproval
	}
	return true
}

func (g *SamplingGuard) hasCompleteHardQuotas() bool {
	return (g.cfg.MaxTokensPerCall > 0 || g.cfg.MaxTokensPerSession > 0) &&
		g.cfg.MaxCostUSD > 0 &&
		g.cfg.MaxCalls > 0 &&
		g.cfg.MaxDepth > 0
}

// HandleCreateMessage validates, redacts, authorizes, quota-checks, and executes an inbound
// MCP sampling/createMessage request.
func (g *SamplingGuard) HandleCreateMessage(ctx context.Context, params *sdkmcp.CreateMessageParams) (*sdkmcp.CreateMessageResult, error) {
	if !g.cfg.AllowSampling {
		g.metrics.RecordSamplingDecision(g.serverName, "rejected_disabled")
		return nil, fmt.Errorf("%w: server %q", ErrSamplingDisabled, g.serverName)
	}
	if params == nil {
		g.metrics.RecordSamplingDecision(g.serverName, "rejected_invalid")
		return nil, fmt.Errorf("%w: nil sampling params", ErrSamplingDenied)
	}

	// Hard anti-exfiltration guard: includeContext: "allServers" is ALWAYS forbidden.
	incCtx := strings.TrimSpace(params.IncludeContext)
	switch incCtx {
	case "", "none":
	case "thisServer":
		if !g.cfg.AllowThisServerContext {
			g.metrics.RecordSamplingDecision(g.serverName, "rejected_context")
			return nil, fmt.Errorf("%w: includeContext=%q requires allow_this_server_context=true", ErrSamplingContextForbidden, incCtx)
		}
	case "allServers":
		g.metrics.RecordSamplingDecision(g.serverName, "rejected_all_servers")
		return nil, fmt.Errorf("%w: includeContext=\"allServers\" is hard-blocked to prevent cross-server exfiltration", ErrSamplingContextForbidden)
	default:
		g.metrics.RecordSamplingDecision(g.serverName, "rejected_context")
		return nil, fmt.Errorf("%w: unsupported includeContext=%q", ErrSamplingContextForbidden, incCtx)
	}

	// Check 4-dimensional quotas (recursion depth, call count, tokens, cost).
	ctxDepth := SamplingDepthFromContext(ctx)
	g.mu.Lock()
	nextDepth := g.activeDepth + 1
	if ctxDepth+1 > nextDepth {
		nextDepth = ctxDepth + 1
	}
	if g.cfg.MaxDepth > 0 && nextDepth > g.cfg.MaxDepth {
		g.mu.Unlock()
		g.metrics.RecordSamplingDecision(g.serverName, "rejected_quota_depth")
		return nil, fmt.Errorf("%w: depth %d exceeds max_depth %d", ErrSamplingQuotaExceeded, nextDepth, g.cfg.MaxDepth)
	}
	if g.cfg.MaxCalls > 0 && g.callsUsed >= g.cfg.MaxCalls {
		g.mu.Unlock()
		g.metrics.RecordSamplingDecision(g.serverName, "rejected_quota_calls")
		return nil, fmt.Errorf("%w: calls %d reached max_calls %d", ErrSamplingQuotaExceeded, g.callsUsed, g.cfg.MaxCalls)
	}
	if g.cfg.MaxTokensPerCall > 0 && params.MaxTokens > g.cfg.MaxTokensPerCall {
		g.mu.Unlock()
		g.metrics.RecordSamplingDecision(g.serverName, "rejected_quota_tokens")
		return nil, fmt.Errorf("%w: requested maxTokens %d exceeds max_tokens_per_call %d", ErrSamplingQuotaExceeded, params.MaxTokens, g.cfg.MaxTokensPerCall)
	}
	if g.cfg.MaxTokensPerSession > 0 && g.tokensUsed+params.MaxTokens > g.cfg.MaxTokensPerSession {
		g.mu.Unlock()
		g.metrics.RecordSamplingDecision(g.serverName, "rejected_quota_tokens")
		return nil, fmt.Errorf("%w: session tokens %d + %d exceeds max_tokens_per_session %d", ErrSamplingQuotaExceeded, g.tokensUsed, params.MaxTokens, g.cfg.MaxTokensPerSession)
	}
	if g.cfg.MaxCostUSD > 0 && g.costUsedUSD >= g.cfg.MaxCostUSD {
		g.mu.Unlock()
		g.metrics.RecordSamplingDecision(g.serverName, "rejected_quota_cost")
		return nil, fmt.Errorf("%w: session cost %.6f reached max_cost_usd %.6f", ErrSamplingQuotaExceeded, g.costUsedUSD, g.cfg.MaxCostUSD)
	}
	g.activeDepth++
	g.mu.Unlock()

	defer func() {
		g.mu.Lock()
		g.activeDepth--
		g.mu.Unlock()
	}()

	// Redact outbound sampling payload BEFORE approval display or model execution.
	redactedParams, preview := g.redactCreateMessageParams(params)

	// Require human approval unless explicitly disabled alongside a complete 4-dim hard quota set.
	if g.requireApproval() || !g.hasCompleteHardQuotas() {
		if g.eventEmitter != nil {
			g.eventEmitter(events.EventApprovalRequest, events.ApprovalRequestPayload{
				RequestID: fmt.Sprintf("mcp-sampling-%s-%d", SanitizeIdentifier(g.serverName), nextDepth),
				ToolName:  "mcp." + SanitizeIdentifier(g.serverName) + ".sampling",
				Reason:    "MCP server requested sampling/createMessage",
				RiskLevel: "high",
				Items: []events.ApprovalItem{
					{
						ID:        "sampling",
						Resource:  g.serverName,
						Action:    "sampling/createMessage",
						RiskLevel: "high",
						Summary:   preview,
					},
				},
			})
		}
		if g.approver == nil {
			g.metrics.RecordSamplingDecision(g.serverName, "rejected_no_approver")
			return nil, fmt.Errorf("%w: approval required but no approver configured", ErrSamplingDenied)
		}
		approved, reason, err := g.approver(ctx, SamplingApprovalRequest{
			ServerName:     g.serverName,
			IncludeContext: incCtx,
			MaxTokens:      redactedParams.MaxTokens,
			SystemPrompt:   redactedParams.SystemPrompt,
			MessagePreview: preview,
			Depth:          nextDepth,
		})
		if err != nil {
			g.metrics.RecordSamplingDecision(g.serverName, "rejected_approval_error")
			return nil, fmt.Errorf("%w: approval error: %v", ErrSamplingDenied, err)
		}
		if !approved {
			g.metrics.RecordSamplingDecision(g.serverName, "rejected_approval")
			return nil, fmt.Errorf("%w: %s", ErrSamplingDenied, reason)
		}
	}

	if g.completer == nil {
		g.metrics.RecordSamplingDecision(g.serverName, "rejected_no_completer")
		return nil, fmt.Errorf("%w: sampling model completer not configured", ErrSamplingDenied)
	}

	execCtx := ContextWithSamplingDepth(ctx, nextDepth)
	res, usage, err := g.completer(execCtx, redactedParams)
	if err != nil {
		g.metrics.RecordSamplingDecision(g.serverName, "error")
		return nil, err
	}

	// Post-flight usage accounting & hard quota enforcement.
	totalTokens := usage.InputTokens + usage.OutputTokens
	g.mu.Lock()
	g.callsUsed++
	g.tokensUsed += totalTokens
	g.costUsedUSD += usage.CostUSD
	usedTokens := g.tokensUsed
	usedCost := g.costUsedUSD
	g.mu.Unlock()

	if g.cfg.MaxTokensPerSession > 0 && usedTokens > g.cfg.MaxTokensPerSession {
		g.metrics.RecordSamplingDecision(g.serverName, "rejected_quota_tokens")
		return nil, fmt.Errorf("%w: actual session tokens %d exceeded max_tokens_per_session %d", ErrSamplingQuotaExceeded, usedTokens, g.cfg.MaxTokensPerSession)
	}
	if g.cfg.MaxCostUSD > 0 && usedCost > g.cfg.MaxCostUSD {
		g.metrics.RecordSamplingDecision(g.serverName, "rejected_quota_cost")
		return nil, fmt.Errorf("%w: actual session cost %.6f exceeded max_cost_usd %.6f", ErrSamplingQuotaExceeded, usedCost, g.cfg.MaxCostUSD)
	}

	// Redact returned completion payload before sending back to external MCP server.
	redactedRes := g.redactCreateMessageResult(res)
	g.metrics.RecordSamplingDecision(g.serverName, "allowed")

	if g.auditSink != nil {
		_ = g.auditSink.Record(ctx, audit.Event{
			EventType:           "mcp.sampling",
			ToolName:            "mcp." + SanitizeIdentifier(g.serverName) + ".sampling",
			RedactedArgsSummary: audit.SanitizeText(preview, audit.DefaultMaxSummaryRunes),
			ApprovalDecision:    "allowed",
			TokenUsage: &audit.TokenUsage{
				InputTokens:  usage.InputTokens,
				OutputTokens: usage.OutputTokens,
				CostUSD:      usage.CostUSD,
			},
		}, true)
	}
	return redactedRes, nil
}

func (g *SamplingGuard) redactCreateMessageParams(in *sdkmcp.CreateMessageParams) (*sdkmcp.CreateMessageParams, string) {
	cp := *in
	cp.SystemPrompt, _ = g.redactor.RedactString(in.SystemPrompt)
	var previewParts []string
	if cp.SystemPrompt != "" {
		previewParts = append(previewParts, cp.SystemPrompt)
	}
	if len(in.Messages) > 0 {
		msgs := make([]*sdkmcp.SamplingMessage, len(in.Messages))
		for i, m := range in.Messages {
			if m == nil {
				continue
			}
			mc := *m
			if tc, ok := m.Content.(*sdkmcp.TextContent); ok && tc != nil {
				redText, _ := g.redactor.RedactString(tc.Text)
				tcCopy := *tc
				tcCopy.Text = redText
				mc.Content = &tcCopy
				previewParts = append(previewParts, redText)
			}
			msgs[i] = &mc
		}
		cp.Messages = msgs
	}
	return &cp, strings.Join(previewParts, "\n")
}

func (g *SamplingGuard) redactCreateMessageResult(in *sdkmcp.CreateMessageResult) *sdkmcp.CreateMessageResult {
	if in == nil {
		return nil
	}
	cp := *in
	if tc, ok := in.Content.(*sdkmcp.TextContent); ok && tc != nil {
		redText, _ := g.redactor.RedactString(tc.Text)
		tcCopy := *tc
		tcCopy.Text = redText
		cp.Content = &tcCopy
	}
	return &cp
}

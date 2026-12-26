package roles

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/peter061112/gag/pkg/config"
	"github.com/peter061112/gag/pkg/kv"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/subagent/lightweight"
)

// ParentScope describes the parent session's effective privilege, budget, model, and
// workspace boundaries used to enforce monotonic non-escalation for child roles.
type ParentScope struct {
	SessionID      string
	WorkspaceRoot  string
	Model          string
	Effort         spi.EffortLevel
	UltraMode      bool
	PermissionMode spi.PermissionMode
	NetworkPolicy  spi.NetworkPolicy
	AllowedTools   []string
	DeniedTools    []string
	WritableDirs   []string
	MaxSteps       int
	MaxTurns       int
	MaxTokens      int64
	MaxDepth       int
	Timeout        time.Duration
}

// ResolvedRole is the validated, privilege-narrowed execution spec produced by
// ResolveRoleForParent, guaranteed never to escalate beyond parent privileges or budget.
type ResolvedRole struct {
	Spec                 RoleSpec              `json:"spec"`
	Model                string                `json:"model"`
	Effort               spi.EffortLevel       `json:"effort"`
	UltraMode            bool                  `json:"ultra_mode"`
	PermissionMode       spi.PermissionMode    `json:"permission_mode"`
	NetworkPolicy        spi.NetworkPolicy     `json:"network_policy"`
	AllowedTools         []string              `json:"allowed_tools,omitempty"`
	DeniedTools          []string              `json:"denied_tools,omitempty"`
	WritableDirs         []string              `json:"writable_dirs,omitempty"`
	MaxSteps             int                   `json:"max_steps,omitempty"`
	MaxTurns             int                   `json:"max_turns,omitempty"`
	MaxTokens            int64                 `json:"max_tokens,omitempty"`
	MaxDepth             int                   `json:"max_depth,omitempty"`
	Timeout              time.Duration         `json:"timeout,omitempty"`
	ForceInheritApplied  bool                  `json:"force_inherit_applied,omitempty"`
	ModelOverrideBlocked bool                  `json:"model_override_blocked,omitempty"`
	Zone4PromptBlock     string                `json:"zone4_prompt_block,omitempty"`
}

func permissionModeRank(m spi.PermissionMode) int {
	switch m {
	case spi.PermissionReadOnly:
		return 0
	case spi.PermissionPlan:
		return 1
	case spi.PermissionWorkspaceWrite:
		return 2
	case spi.PermissionAuto:
		return 3
	case spi.PermissionDangerFullAccess:
		return 4
	default:
		return 0
	}
}

func networkPolicyRank(p spi.NetworkPolicy) int {
	switch p {
	case spi.NetworkPolicyNone, "":
		return 0
	case spi.NetworkPolicyAllowlistProxy:
		return 1
	case spi.NetworkPolicyHost:
		return 2
	default:
		return 0
	}
}

// ResolveRoleForParent enforces FUN-136 §2.2 Monotonic Privilege Narrowing and
// FUN-103 subagent.force_inherit governance.
//
// Invariants enforced (Fail-Closed with ErrRolePrivilegeEscalation):
//   1. Role permission_mode can never exceed parent permission_mode, and project-sourced
//      roles can never escalate to danger-full-access.
//   2. Role network_policy can never relax beyond parent network_policy.
//   3. Role writable_dirs (resolved via filepath.EvalSymlinks with nearest-existing-ancestor
//      fallback) must fall strictly within parent's authorized writable_dirs subset.
//   4. Role allowed_tools cannot introduce tools unauthorized by parent; effective tools
//      strictly equal (parent.AllowedTools ∩ role.AllowedTools) \ (parent.DeniedTools ∪ role.DeniedTools).
//   5. Role max_steps, max_turns, max_tokens, max_depth, and timeout cannot exceed
//      parent hard ceilings.
//   6. When cfg.Subagent.ForceInherit is true, any role model/effort override is
//      intercepted and coerced back to parent model/effort.
//   7. Role system_prompt is formatted exclusively as a Zone 4 block (zero Zone 1/2 pollution).
func ResolveRoleForParent(
	ctx context.Context,
	cfg *config.Config,
	parent ParentScope,
	role RoleSpec,
	metrics *Metrics,
	auditLog *AuditLogger,
) (*ResolvedRole, error) {
	spec, err := normalizeAndValidateRole(role)
	if err != nil {
		if metrics != nil {
			metrics.IncRoleRejection("invalid_schema")
		}
		return nil, err
	}

	parentPerm := parent.PermissionMode
	if parentPerm == "" {
		parentPerm = spi.PermissionReadOnly
	}
	parentNet := parent.NetworkPolicy
	if parentNet == "" {
		parentNet = spi.NetworkPolicyNone
	}

	rejectEscalation := func(reason, msg string) (*ResolvedRole, error) {
		if metrics != nil {
			metrics.IncRoleRejection(reason)
		}
		auditLog.Record(ctx, "subagent.role.escalation_blocked", parent.SessionID, "",
			fmt.Sprintf("role=%s reason=%s detail=%s", spec.Name, reason, msg), true)
		return nil, &CodedError{
			Code:    CodeRolePrivilegeEscalation,
			Message: msg,
			Details: map[string]string{
				"role":   spec.Name,
				"reason": reason,
			},
		}
	}

	// 1. PermissionMode monotonic non-escalation + repo danger-full-access prohibition.
	effPerm := parentPerm
	if spec.PermissionMode != "" {
		if spec.PermissionMode == spi.PermissionDangerFullAccess && (spec.Source.IsProjectSourced() || parentPerm != spi.PermissionDangerFullAccess) {
			return rejectEscalation("permission_mode_danger_full_access",
				fmt.Sprintf("role %q cannot escalate permission_mode to %q (parent=%q)", spec.Name, spec.PermissionMode, parentPerm))
		}
		if permissionModeRank(spec.PermissionMode) > permissionModeRank(parentPerm) {
			return rejectEscalation("permission_mode_escalation",
				fmt.Sprintf("role %q permission_mode %q exceeds parent %q", spec.Name, spec.PermissionMode, parentPerm))
		}
		effPerm = spec.PermissionMode
	}

	// 2. NetworkPolicy monotonic non-escalation.
	effNet := parentNet
	if spec.NetworkPolicy != "" {
		if networkPolicyRank(spec.NetworkPolicy) > networkPolicyRank(parentNet) {
			return rejectEscalation("network_policy_escalation",
				fmt.Sprintf("role %q network_policy %q relaxes parent %q", spec.Name, spec.NetworkPolicy, parentNet))
		}
		effNet = spec.NetworkPolicy
	}

	// 3. WritableDirs canonical symlink resolution & strict subset enforcement.
	parentCanonWritable, err := canonicalizeDirList(parent.WorkspaceRoot, parent.WritableDirs)
	if err != nil {
		return nil, err
	}
	var effWritable []string
	if len(spec.WritableDirs) > 0 {
		if permissionModeRank(effPerm) < permissionModeRank(spi.PermissionWorkspaceWrite) {
			return rejectEscalation("writable_dirs_in_readonly_parent",
				fmt.Sprintf("role %q declares writable_dirs %v under non-writable mode %q", spec.Name, spec.WritableDirs, effPerm))
		}
		// Determine parent's authorized writable set: explicit parent.WritableDirs if provided,
		// otherwise parent.WorkspaceRoot when parent allows workspace writes.
		authorizedRoots := parentCanonWritable
		if len(authorizedRoots) == 0 && strings.TrimSpace(parent.WorkspaceRoot) != "" {
			wsCanon, _, wsErr := lightweight.CanonicalizeLeasePath("", parent.WorkspaceRoot)
			if wsErr == nil {
				authorizedRoots = []string{wsCanon}
			}
		}
		if len(authorizedRoots) == 0 {
			return rejectEscalation("writable_dirs_no_parent_grant",
				fmt.Sprintf("role %q declares writable_dirs %v but parent authorized no writable directories", spec.Name, spec.WritableDirs))
		}

		for _, rawDir := range spec.WritableDirs {
			canonDir, _, cErr := lightweight.CanonicalizeLeasePath(parent.WorkspaceRoot, rawDir)
			if cErr != nil {
				return rejectEscalation("writable_dir_invalid",
					fmt.Sprintf("role %q writable_dir %q cannot be canonicalized: %v", spec.Name, rawDir, cErr))
			}
			within := false
			for _, allowedRoot := range authorizedRoots {
				if isWithinDir(allowedRoot, canonDir) {
					within = true
					break
				}
			}
			if !within {
				return rejectEscalation("writable_dir_escape",
					fmt.Sprintf("role %q writable_dir %q (canonical %q) escapes parent authorized writable_dirs", spec.Name, rawDir, canonDir))
			}
			effWritable = append(effWritable, canonDir)
		}
		effWritable = cleanStringSlice(effWritable)
	} else if permissionModeRank(effPerm) >= permissionModeRank(spi.PermissionWorkspaceWrite) {
		effWritable = slices.Clone(parentCanonWritable)
	}

	// 4. AllowedTools / DeniedTools monotonic non-escalation and strict intersection.
	effDenied := mergeStringLists(parent.DeniedTools, spec.DeniedTools)
	deniedSet := toLowerSet(effDenied)

	var effAllowed []string
	if len(parent.AllowedTools) > 0 {
		parentAllowSet := toLowerSet(parent.AllowedTools)
		if len(spec.AllowedTools) > 0 {
			for _, reqTool := range spec.AllowedTools {
				norm := strings.ToLower(strings.TrimSpace(reqTool))
				if norm == "" {
					continue
				}
				if _, ok := parentAllowSet[norm]; !ok {
					return rejectEscalation("unauthorized_tool_escalation",
						fmt.Sprintf("role %q requests unauthorized tool %q not present in parent allowed_tools", spec.Name, reqTool))
				}
				if _, denied := deniedSet[norm]; !denied {
					effAllowed = append(effAllowed, reqTool)
				}
			}
		} else {
			for _, pt := range parent.AllowedTools {
				norm := strings.ToLower(strings.TrimSpace(pt))
				if _, denied := deniedSet[norm]; !denied {
					effAllowed = append(effAllowed, pt)
				}
			}
		}
	} else if len(spec.AllowedTools) > 0 {
		for _, reqTool := range spec.AllowedTools {
			norm := strings.ToLower(strings.TrimSpace(reqTool))
			if permissionModeRank(effPerm) < permissionModeRank(spi.PermissionWorkspaceWrite) && lightweight.IsMutatingToolName(norm) {
				return rejectEscalation("mutating_tool_in_readonly",
					fmt.Sprintf("role %q requests mutating tool %q under %q mode", spec.Name, reqTool, effPerm))
			}
			if _, denied := deniedSet[norm]; !denied {
				effAllowed = append(effAllowed, reqTool)
			}
		}
	}
	effAllowed = cleanStringSlice(effAllowed)

	// 5. Monotonic budget & recursion depth non-escalation.
	effMaxSteps := parent.MaxSteps
	if spec.MaxSteps > 0 {
		if parent.MaxSteps > 0 && spec.MaxSteps > parent.MaxSteps {
			return rejectEscalation("max_steps_escalation",
				fmt.Sprintf("role %q max_steps %d exceeds parent cap %d", spec.Name, spec.MaxSteps, parent.MaxSteps))
		}
		effMaxSteps = spec.MaxSteps
	}

	effMaxTurns := parent.MaxTurns
	if spec.MaxTurns > 0 {
		if parent.MaxTurns > 0 && spec.MaxTurns > parent.MaxTurns {
			return rejectEscalation("max_turns_escalation",
				fmt.Sprintf("role %q max_turns %d exceeds parent cap %d", spec.Name, spec.MaxTurns, parent.MaxTurns))
		}
		effMaxTurns = spec.MaxTurns
	}

	effMaxTokens := parent.MaxTokens
	if spec.MaxTokens > 0 {
		if parent.MaxTokens > 0 && spec.MaxTokens > parent.MaxTokens {
			return rejectEscalation("max_tokens_escalation",
				fmt.Sprintf("role %q max_tokens %d exceeds parent cap %d", spec.Name, spec.MaxTokens, parent.MaxTokens))
		}
		effMaxTokens = spec.MaxTokens
	}

	effMaxDepth := parent.MaxDepth
	if spec.MaxDepth > 0 {
		if parent.MaxDepth > 0 && spec.MaxDepth > parent.MaxDepth {
			return rejectEscalation("max_depth_escalation",
				fmt.Sprintf("role %q max_depth %d exceeds parent cap %d", spec.Name, spec.MaxDepth, parent.MaxDepth))
		}
		effMaxDepth = spec.MaxDepth
	}

	effTimeout := parent.Timeout
	if spec.Timeout > 0 {
		if parent.Timeout > 0 && spec.Timeout > parent.Timeout {
			return rejectEscalation("timeout_escalation",
				fmt.Sprintf("role %q timeout %s exceeds parent cap %s", spec.Name, spec.Timeout, parent.Timeout))
		}
		effTimeout = spec.Timeout
	}

	// 6. Enforce FUN-103 subagent.force_inherit via pkg/config.ResolveSubagentModel.
	resolvedModel := config.ResolveSubagentModel(cfg, config.SessionModelContext{
		Model:     parent.Model,
		Effort:    parent.Effort,
		UltraMode: parent.UltraMode,
	}, config.SubagentSpec{
		Name:   spec.Name,
		Role:   spec.Name,
		Model:  spec.Model,
		Effort: spec.Effort,
	})
	if resolvedModel.OverrideBlocked {
		if metrics != nil {
			metrics.IncRoleRejection("force_inherit_override_blocked")
		}
		auditLog.Record(ctx, "subagent.role.force_inherit_blocked", parent.SessionID, "",
			resolvedModel.Reason, false)
	}

	return &ResolvedRole{
		Spec:                 spec,
		Model:                resolvedModel.Model,
		Effort:               resolvedModel.Effort,
		UltraMode:            resolvedModel.UltraMode,
		PermissionMode:       effPerm,
		NetworkPolicy:        effNet,
		AllowedTools:         effAllowed,
		DeniedTools:          effDenied,
		WritableDirs:         effWritable,
		MaxSteps:             effMaxSteps,
		MaxTurns:             effMaxTurns,
		MaxTokens:            effMaxTokens,
		MaxDepth:             effMaxDepth,
		Timeout:              effTimeout,
		ForceInheritApplied:  resolvedModel.ForceInheritApplied,
		ModelOverrideBlocked: resolvedModel.OverrideBlocked,
		Zone4PromptBlock:     FormatZone4RolePrompt(spec),
	}, nil
}

// FormatZone4RolePrompt formats a role's system prompt deterministically for Zone 4
// injection so Zone 1 (tools) and Zone 2 (static system prompt) remain 100% immutable.
func FormatZone4RolePrompt(spec RoleSpec) string {
	prompt := strings.TrimSpace(spec.SystemPrompt)
	if prompt == "" {
		return ""
	}
	return fmt.Sprintf("<role_instructions name=%q>\n%s\n</role_instructions>", spec.Name, prompt)
}

// BuildRoleForkRequest constructs a KV-safe Turn 1 lightweight.ForkedRequest with the
// resolved role's prompt injected strictly into Zone 4 (0 Zone 1/2/3 prefix pollution).
func BuildRoleForkRequest(
	parent *lightweight.ParentPrefixSnapshot,
	resolved *ResolvedRole,
	currentToolCallID string,
	taskPrompt string,
	maxPrefixBytes int,
) (*lightweight.ForkedRequest, error) {
	if resolved == nil {
		return nil, fmt.Errorf("%w: resolved role is nil", ErrRoleInvalid)
	}
	return lightweight.BuildForkPrefix(parent, lightweight.ForkOptions{
		InheritPrefix:         resolved.Spec.InheritPrefix,
		InheritPrefixMaxBytes: maxPrefixBytes,
		CurrentToolCallID:     currentToolCallID,
		TaskPrompt:            taskPrompt,
		RolePrompt:            resolved.Zone4PromptBlock,
	})
}

// InjectRoleIntoFourZoneLayout injects the resolved role prompt exclusively into Zone 4
// (Tail.DynamicNotices) of a kv.FourZoneInput so Zone1Hash, Zone2Hash, BasePrefixHash,
// and Zone3Hash remain 100% identical to the parent session layout.
func InjectRoleIntoFourZoneLayout(in kv.FourZoneInput, resolved *ResolvedRole) (*kv.FourZoneLayout, error) {
	if resolved != nil && resolved.Zone4PromptBlock != "" {
		in.Tail.DynamicNotices = append(slices.Clone(in.Tail.DynamicNotices), resolved.Zone4PromptBlock)
	}
	return kv.BuildFourZoneLayout(in)
}

func canonicalizeDirList(workspaceRoot string, dirs []string) ([]string, error) {
	if len(dirs) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(dirs))
	for _, d := range dirs {
		trimmed := strings.TrimSpace(d)
		if trimmed == "" {
			continue
		}
		canon, _, err := lightweight.CanonicalizeLeasePath(workspaceRoot, trimmed)
		if err != nil {
			return nil, err
		}
		out = append(out, filepath.Clean(canon))
	}
	return cleanStringSlice(out), nil
}

func toLowerSet(items []string) map[string]struct{} {
	m := make(map[string]struct{}, len(items))
	for _, it := range items {
		if norm := strings.ToLower(strings.TrimSpace(it)); norm != "" {
			m[norm] = struct{}{}
		}
	}
	return m
}

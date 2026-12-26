package lightweight

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/peter061112/gag/pkg/tools"
)

// Default read-only tool allowlist for lightweight subagents (FUN-113 §2.4.1).
var defaultReadOnlyTools = map[string]struct{}{
	"read_file":       {},
	"glob":            {},
	"grep":            {},
	"rg":              {},
	"find":            {},
	"list_dir":        {},
	"list_files":      {},
	"query_subagents": {},
	"submit_summary":  {},
}

// Category 1: File write / edit / delete tools.
var fileWriteTools = map[string]struct{}{
	"write_file":  {},
	"edit_file":   {},
	"delete_file": {},
	"patch_file":  {},
	"apply_patch": {},
	"multi_edit":  {},
	"remove_file": {},
	"create_file": {},
	"mkdir":       {},
	"rename_file": {},
}

// Category 2: Mutating shell execution tools.
var shellExecTools = map[string]struct{}{
	"bash":        {},
	"shell":       {},
	"exec":        {},
	"run_command": {},
	"sh":          {},
	"zsh":         {},
	"powershell":  {},
	"terminal":    {},
}

// Category 3: User interactive clarification tools (unconditionally forbidden in subagents).
var interactiveUserTools = map[string]struct{}{
	"ask_user":           {},
	"grill_user":         {},
	"request_user_input": {},
}

// Category 4: Session capability mutation tools (including singular compatibility aliases).
var capabilityMutationTools = map[string]struct{}{
	"activate_capabilities":   {},
	"deactivate_capabilities": {},
	"activate_capability":     {},
	"deactivate_capability":   {},
}

// Category 5: Recursive subagent dispatch tool.
const toolDispatchSubagent = "dispatch_subagent"

// ToolGuardConfig configures runtime zero-cache-bust tool enforcement for a single subagent.
type ToolGuardConfig struct {
	SubagentID    string
	ReadOnly      bool
	AllowedTools  []string
	DeniedTools   []string
	CurrentDepth  int
	MaxDepth      int
	WriteLeases   *WriteLeaseManager
	HasWriteLease bool
	Metrics       *Metrics
}

// ToolGuard enforces subagent read-only and hard-forbidden tool boundaries strictly
// at runtime without ever pruning or mutating Zone 1 top-level tools[] definitions.
type ToolGuard struct {
	subagentID    string
	readOnly      bool
	allowed       map[string]struct{}
	hasAllowlist  bool
	denied        map[string]struct{}
	currentDepth  int
	maxDepth      int
	writeLeases   *WriteLeaseManager
	hasWriteLease bool
	metrics       *Metrics
}

// NewToolGuard constructs a ToolGuard for one subagent execution.
func NewToolGuard(cfg ToolGuardConfig) *ToolGuard {
	maxDepth := cfg.MaxDepth
	if maxDepth <= 0 {
		maxDepth = DefaultMaxDepth
	}
	curDepth := cfg.CurrentDepth
	if curDepth <= 0 {
		curDepth = 1
	}

	g := &ToolGuard{
		subagentID:    cfg.SubagentID,
		readOnly:      cfg.ReadOnly,
		allowed:       make(map[string]struct{}, len(cfg.AllowedTools)),
		hasAllowlist:  len(cfg.AllowedTools) > 0,
		denied:        make(map[string]struct{}, len(cfg.DeniedTools)),
		currentDepth:  curDepth,
		maxDepth:      maxDepth,
		writeLeases:   cfg.WriteLeases,
		hasWriteLease: cfg.HasWriteLease,
		metrics:       cfg.Metrics,
	}
	for _, t := range cfg.AllowedTools {
		if norm := strings.ToLower(strings.TrimSpace(t)); norm != "" {
			g.allowed[norm] = struct{}{}
		}
	}
	for _, t := range cfg.DeniedTools {
		if norm := strings.ToLower(strings.TrimSpace(t)); norm != "" {
			g.denied[norm] = struct{}{}
		}
	}
	return g
}

// IsMutatingToolName reports whether name is a known file-write or shell-execution tool.
func IsMutatingToolName(name string) bool {
	norm := strings.ToLower(strings.TrimSpace(name))
	if _, ok := fileWriteTools[norm]; ok {
		return true
	}
	if _, ok := shellExecTools[norm]; ok {
		return true
	}
	return false
}

// IsKnownReadOnlyTool reports whether name is in the default read-only allowlist.
func IsKnownReadOnlyTool(name string) bool {
	_, ok := defaultReadOnlyTools[strings.ToLower(strings.TrimSpace(name))]
	return ok
}

// CheckToolCall validates whether the subagent may invoke toolName with optional
// ToolSpec metadata and optional targetPath. All rejections fail closed with
// ErrPermissionDenied (PERMISSION_DENIED) or ErrMaxDepthExceeded (MAX_DEPTH_EXCEEDED).
func (g *ToolGuard) CheckToolCall(ctx context.Context, toolName string, spec *tools.ToolSpec, targetPath string) error {
	if g == nil {
		return nil
	}
	norm := strings.ToLower(strings.TrimSpace(toolName))
	if norm == "" {
		return g.deny("empty_tool_name", "empty tool name is not permitted")
	}

	// Explicit deny list always wins.
	if _, blocked := g.denied[norm]; blocked {
		return g.deny("denied_tool", fmt.Sprintf("tool %q is explicitly denied for subagent", toolName))
	}

	// Hard-forbidden Category 3: user interactive clarification tools.
	if _, blocked := interactiveUserTools[norm]; blocked {
		return g.deny("interactive_user_tool", fmt.Sprintf("tool %q is forbidden in subagent (user clarification belongs to parent)", toolName))
	}

	// Hard-forbidden Category 4: session capability mutation tools (+ singular aliases).
	if _, blocked := capabilityMutationTools[norm]; blocked {
		return g.deny("capability_mutation_tool", fmt.Sprintf("tool %q is forbidden in subagent (capability mutations belong to parent)", toolName))
	}

	// Hard-forbidden Category 5: recursive dispatch_subagent when currentDepth >= maxDepth.
	if norm == toolDispatchSubagent {
		if g.currentDepth >= g.maxDepth {
			return g.deny("recursive_dispatch_blocked",
				fmt.Sprintf("tool %q is forbidden at depth %d (max_depth=%d)", toolName, g.currentDepth, g.maxDepth))
		}
		return nil
	}

	// Classify mutating/write/shell tools.
	_, isFileWrite := fileWriteTools[norm]
	_, isShell := shellExecTools[norm]
	isMutating := isFileWrite || isShell
	if spec != nil && (spec.Mutating || spec.Destructive) {
		isMutating = true
	}

	// In read-only mode, unconditionally block all mutating/shell/write tools.
	if g.readOnly {
		if isMutating {
			return g.deny("read_only_mutating_blocked",
				fmt.Sprintf("tool %q is blocked: read-only subagent forbids mutating operations", toolName))
		}
		if g.hasAllowlist {
			if _, ok := g.allowed[norm]; !ok {
				return g.deny("not_in_allowlist",
					fmt.Sprintf("tool %q is not in subagent read-only allowlist", toolName))
			}
		} else {
			isRO := IsKnownReadOnlyTool(norm) || (spec != nil && spec.ReadOnly)
			if !isRO {
				return g.deny("not_read_only",
					fmt.Sprintf("tool %q is blocked: read-only subagent permits only read-only tools", toolName))
			}
		}
		// Enforce write-lease read isolation on read-only file reads when targetPath is provided.
		if targetPath != "" && g.writeLeases != nil {
			if _, _, err := g.writeLeases.CheckReadAccess(ctx, g.subagentID, targetPath); err != nil {
				return err
			}
		}
		return nil
	}

	// Controlled write mode (ReadOnly == false): still enforce explicit allowlist if provided,
	// block shell unless explicitly allowed, and verify WriteLease coverage on file writes.
	if g.hasAllowlist {
		if _, ok := g.allowed[norm]; !ok {
			return g.deny("not_in_allowlist",
				fmt.Sprintf("tool %q is not in subagent allowed_tools", toolName))
		}
	} else if isShell {
		return g.deny("shell_not_allowed",
			fmt.Sprintf("tool %q requires explicit shell permission in controlled write mode", toolName))
	}

	if isFileWrite && g.writeLeases != nil {
		if !g.hasWriteLease {
			return g.deny("missing_write_lease",
				fmt.Sprintf("tool %q requires an active write lease", toolName))
		}
		if strings.TrimSpace(targetPath) != "" {
			_, hasLease, err := g.writeLeases.OwnerHasLease(g.subagentID, targetPath)
			if err != nil {
				return err
			}
			if !hasLease {
				return g.deny("outside_write_lease",
					fmt.Sprintf("write target %q is outside subagent %q write lease", targetPath, g.subagentID))
			}
		}
	}

	return nil
}

// PermissionCheckFunc returns a callback compatible with pkg/tools.ExecutorConfig.PermissionCheck,
// plugging runtime subagent enforcement directly into Layer 1 Permission middleware.
func (g *ToolGuard) PermissionCheckFunc() func(ctx context.Context, call *tools.CallContext) error {
	return func(ctx context.Context, call *tools.CallContext) error {
		if call == nil {
			return nil
		}
		targetPath := extractPathFromArgs(call.Request.Args)
		spec := call.Spec
		return g.CheckToolCall(ctx, call.Request.ToolName, &spec, targetPath)
	}
}

func (g *ToolGuard) deny(reason, msg string) error {
	if g.metrics != nil {
		g.metrics.IncSecurityBlock(reason)
	}
	return &CodedError{
		Code:    CodePermissionDenied,
		Message: msg,
		Details: map[string]string{
			"subagent_id": g.subagentID,
			"reason":      reason,
		},
	}
}

func extractPathFromArgs(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return ""
	}
	for _, k := range []string{"path", "file_path", "target_path", "filename"} {
		if v, ok := obj[k].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

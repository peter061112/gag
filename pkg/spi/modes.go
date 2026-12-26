package spi

import (
	"fmt"
	"strings"
)

// EffortLevel is the canonical 7-tier reasoning effort enumeration.
type EffortLevel string

const (
	EffortNone   EffortLevel = "none"
	EffortLow    EffortLevel = "low"
	EffortMedium EffortLevel = "medium"
	EffortHigh   EffortLevel = "high"
	EffortXHigh  EffortLevel = "xhigh"
	EffortMax    EffortLevel = "max"
	EffortUltra  EffortLevel = "ultra"
)

// EffortLimits holds the 4-dimensional execution bounds bound to an EffortLevel
// and optional +ultra concurrency expansion modifier.
type EffortLimits struct {
	MaxTurns        int
	MaxToolCalls    int
	ToolConcurrency int
	SubagentPool    int
}

// Valid reports whether e is one of the 7 canonical EffortLevel values.
func (e EffortLevel) Valid() bool {
	switch e {
	case EffortNone, EffortLow, EffortMedium, EffortHigh, EffortXHigh, EffortMax, EffortUltra:
		return true
	default:
		return false
	}
}

// Limits returns the canonical ReAct turn, tool, read-only concurrency, and
// subagent pool bounds for e with optional +ultra concurrency expansion.
func (e EffortLevel) Limits(ultraConcurrent bool) EffortLimits {
	switch e {
	case EffortNone:
		return EffortLimits{MaxTurns: 60, MaxToolCalls: 96, ToolConcurrency: 2, SubagentPool: 1}
	case EffortLow:
		return EffortLimits{MaxTurns: 100, MaxToolCalls: 160, ToolConcurrency: 3, SubagentPool: 2}
	case EffortMedium:
		return EffortLimits{MaxTurns: 180, MaxToolCalls: 280, ToolConcurrency: 4, SubagentPool: 3}
	case EffortHigh:
		if ultraConcurrent {
			return EffortLimits{MaxTurns: 320, MaxToolCalls: 560, ToolConcurrency: 6, SubagentPool: 8}
		}
		return EffortLimits{MaxTurns: 240, MaxToolCalls: 400, ToolConcurrency: 4, SubagentPool: 4}
	case EffortXHigh:
		if ultraConcurrent {
			return EffortLimits{MaxTurns: 360, MaxToolCalls: 640, ToolConcurrency: 6, SubagentPool: 8}
		}
		return EffortLimits{MaxTurns: 280, MaxToolCalls: 480, ToolConcurrency: 4, SubagentPool: 5}
	case EffortMax:
		if ultraConcurrent {
			return EffortLimits{MaxTurns: 400, MaxToolCalls: 720, ToolConcurrency: 6, SubagentPool: 8}
		}
		return EffortLimits{MaxTurns: 320, MaxToolCalls: 560, ToolConcurrency: 4, SubagentPool: 6}
	case EffortUltra:
		return EffortLimits{MaxTurns: 500, MaxToolCalls: 900, ToolConcurrency: 8, SubagentPool: 8}
	default:
		return EffortLimits{}
	}
}

// ParseEffort parses a canonical effort level with an optional "+ultra"
// orthogonal concurrency modifier (e.g. "high+ultra", "xhigh+ultra", "max+ultra").
func ParseEffort(s string) (EffortLevel, bool, error) {
	norm := strings.ToLower(strings.TrimSpace(s))
	if norm == "" {
		return "", false, fmt.Errorf("%w: empty effort level", ErrInvalidArgument)
	}
	ultraConcurrent := false
	if strings.HasSuffix(norm, "+ultra") {
		ultraConcurrent = true
		norm = strings.TrimSuffix(norm, "+ultra")
	}
	level := EffortLevel(norm)
	if !level.Valid() {
		return "", false, fmt.Errorf("%w: unknown effort level %q", ErrInvalidArgument, s)
	}
	return level, ultraConcurrent, nil
}

// PermissionMode is the canonical 5-state permission governance mode.
type PermissionMode string

const (
	PermissionReadOnly         PermissionMode = "read-only"
	PermissionPlan             PermissionMode = "plan"
	PermissionWorkspaceWrite   PermissionMode = "workspace-write"
	PermissionAuto             PermissionMode = "auto"
	PermissionDangerFullAccess PermissionMode = "danger-full-access"
)

// Valid reports whether m is one of the 5 canonical PermissionMode values.
func (m PermissionMode) Valid() bool {
	switch m {
	case PermissionReadOnly, PermissionPlan, PermissionWorkspaceWrite, PermissionAuto, PermissionDangerFullAccess:
		return true
	default:
		return false
	}
}

// ParsePermissionMode normalizes the 5 canonical permission modes along with
// compatibility aliases ("bypassPermissions" -> "danger-full-access", and ACP
// aliases "ask" -> "read-only", "architect" -> "plan", "code" -> "workspace-write").
func ParsePermissionMode(s string) (PermissionMode, error) {
	norm := strings.ToLower(strings.TrimSpace(s))
	switch norm {
	case "read-only", "readonly", "ask":
		return PermissionReadOnly, nil
	case "plan", "architect":
		return PermissionPlan, nil
	case "workspace-write", "code":
		return PermissionWorkspaceWrite, nil
	case "auto":
		return PermissionAuto, nil
	case "danger-full-access", "bypasspermissions", "bypass-permissions":
		return PermissionDangerFullAccess, nil
	default:
		return "", fmt.Errorf("%w: unknown permission mode %q", ErrInvalidArgument, s)
	}
}

package scratch

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/peter061112/gag/pkg/spi"
)

// Frozen Subagent runtime hard guardrail constants (FUN-115 §3).
const (
	DefaultMaxTasks        = 8
	DefaultMaxSteps        = 12
	DefaultMaxToolCalls    = 32
	DefaultSubagentTimeout = 90 * time.Second
	DefaultRPCMaxLineBytes = 8 * 1024 * 1024 // 8 MiB NDJSON RPC line cap
)

// Frozen ephemeral scratch workspace quotas and permissions (FUN-115 §1).
const (
	ScratchDirPerm              = 0o700
	ScratchFilePerm             = 0o600
	DefaultMaxScratchFiles      = 32
	DefaultMaxScratchFileBytes  = 256 * 1024      // 256 KiB per file
	DefaultMaxScratchTotalBytes = 4 * 1024 * 1024 // 4 MiB total workspace
)

// Frozen embedded Pure-Go Python VM hard resource budgets (FUN-115 §2).
const (
	DefaultVMMaxSteps        = 500_000
	DefaultVMMaxStackDepth   = 64
	DefaultVMTimeout         = 10 * time.Second
	DefaultVMMaxOutputBytes  = 128 * 1024       // 128 KiB stdout/stderr cap
	DefaultVMMaxMemoryBytes  = 32 * 1024 * 1024 // 32 MiB heap allocation budget
	DefaultVMMaxStringBytes  = 2 * 1024 * 1024  // 2 MiB single string cap
	DefaultVMMaxContainerLen = 65_536           // 65,536 elements per container
	DefaultVMMaxRegexLen     = 4 * 1024         // 4 KiB regex pattern cap
	DefaultVMMaxRegexInput   = 2 * 1024 * 1024  // 2 MiB regex input cap
	DefaultRepoMaxScanFiles  = 2_000            // max files scanned per repo call
	DefaultRepoMaxScanBytes  = 16 * 1024 * 1024 // 16 MiB total bytes read per repo session
)

// Frozen submit_summary and DispatchSubagentOutput hard caps (FUN-115 §3).
const (
	MaxSummaryBytes           = 10_000
	MaxKeyFindings            = 16
	MaxEvidenceItems          = 24
	MaxMetricsBytes           = 16 * 1024 // 16 KiB serialized JSON
	MaxGaps                   = 12
	MaxAttachFiles            = 4
	MaxAttachFileBytes        = 12 * 1024 // 12 KiB per attached file snapshot
	MaxAggregatedSummaryBytes = 16 * 1024 // 16 KiB parent Markdown summary cap
)

// Canonical summary source and stop/termination reason strings.
const (
	SummarySourceSubmitted   = "submitted"
	SummarySourceSynthesized = "synthesized"

	StopReasonSummarySubmitted = "summary_submitted"
	StopReasonMaxSteps         = "max_steps"
	StopReasonMaxToolCalls     = "max_tool_calls"
	StopReasonTimeout          = "timeout"
	StopReasonCancelled        = "cancelled"
	StopReasonBudgetExhausted  = "budget_exhausted"
	StopReasonError            = "error"
)

// Sentinel errors returned by pkg/subagent/scratch guards and VM budgets.
var (
	ErrInvalidPath           = errors.New("scratch: invalid relative path")
	ErrReservedFilename      = errors.New("scratch: reserved or sensitive filename rejected")
	ErrSymlinkEscape         = fmt.Errorf("scratch: %w", spi.ErrSymlinkEscape)
	ErrUnsafeText            = errors.New("scratch: unsafe control or bidi text rejected")
	ErrScratchFileLimit      = fmt.Errorf("scratch: max file count exceeded (%w)", spi.ErrQuotaExceeded)
	ErrScratchFileTooLarge   = fmt.Errorf("scratch: single file size exceeded (%w)", spi.ErrQuotaExceeded)
	ErrScratchQuotaExceeded  = fmt.Errorf("scratch: total workspace bytes exceeded (%w)", spi.ErrQuotaExceeded)
	ErrScratchClosed         = errors.New("scratch: workspace closed or destroyed")
	ErrStepLimitExceeded     = errors.New("pyvm: execution step limit exceeded")
	ErrStackDepthExceeded    = errors.New("pyvm: call stack depth limit exceeded")
	ErrTimeoutExceeded       = errors.New("pyvm: execution timeout exceeded")
	ErrMemoryLimitExceeded   = errors.New("pyvm: heap memory budget exceeded")
	ErrVMMemoryLimitExceeded = ErrMemoryLimitExceeded // spec alias
	ErrRepoScanLimitExceeded = errors.New("pyvm: repo read-only scan budget exceeded")
	ErrRegexLimitExceeded    = errors.New("pyvm: regex pattern or input limit exceeded")
	ErrRPCLineTooLarge       = errors.New("scratch: rpc ndjson line exceeds 8 MiB limit")
	ErrPermissionDenied      = errors.New("PERMISSION_DENIED: read-only subagent cannot mutate parent repository state")
	ErrBatchLimitExceeded    = errors.New("scratch: subagent batch task count exceeds max_tasks limit")
	ErrToolNotVisible        = errors.New("scratch: tool is only visible to subagents")
	ErrSandboxUnavailable    = fmt.Errorf("scratch: %w", spi.ErrSandboxBackendUnavailable)
)

// ValidateRPCLine enforces the frozen 8 MiB NDJSON RPC single-line frame ceiling fail-closed.
func ValidateRPCLine(line []byte) error {
	if len(line) > DefaultRPCMaxLineBytes {
		return fmt.Errorf("%w: got %d bytes (max %d)", ErrRPCLineTooLarge, len(line), DefaultRPCMaxLineBytes)
	}
	return nil
}

// ReadBoundedRPCLine reads a single newline-delimited RPC line up to maxLineBytes
// (defaults to DefaultRPCMaxLineBytes = 8 MiB). Oversized lines fail closed with
// ErrRPCLineTooLarge before allocating unbounded buffers.
func ReadBoundedRPCLine(r *bufio.Reader, maxLineBytes int) ([]byte, error) {
	if maxLineBytes <= 0 {
		maxLineBytes = DefaultRPCMaxLineBytes
	}
	var buf bytes.Buffer
	for {
		chunk, isPrefix, err := r.ReadLine()
		if err != nil {
			if errors.Is(err, io.EOF) && buf.Len() > 0 {
				return buf.Bytes(), nil
			}
			return nil, err
		}
		if buf.Len()+len(chunk) > maxLineBytes {
			// Drain remainder of oversized line so stream stays framed if caller inspects error.
			for isPrefix {
				_, isPrefix, err = r.ReadLine()
				if err != nil {
					break
				}
			}
			return nil, fmt.Errorf("%w: line exceeded %d bytes", ErrRPCLineTooLarge, maxLineBytes)
		}
		buf.Write(chunk)
		if !isPrefix {
			return buf.Bytes(), nil
		}
	}
}

// ValidateDispatchBatchCount enforces DefaultMaxTasks (8) for subagent batch dispatches.
func ValidateDispatchBatchCount(count int) error {
	if count <= 0 {
		return fmt.Errorf("%w: task count must be positive", spi.ErrInvalidArgument)
	}
	if count > DefaultMaxTasks {
		return fmt.Errorf("%w: requested %d tasks (max %d)", ErrBatchLimitExceeded, count, DefaultMaxTasks)
	}
	return nil
}

// readOnlyBlockedTools lists repository version/state mutating tools forbidden in read-only subagents.
var readOnlyBlockedTools = map[string]struct{}{
	"sync_repo":    {},
	"git_checkout": {},
	"git_reset":    {},
	"git_pull":     {},
	"git_push":     {},
	"git_commit":   {},
	"git_merge":    {},
	"git_rebase":   {},
	"apply_patch":  {},
}

// CheckReadOnlyToolPermission denies parent-repo version/state mutating tools such as
// sync_repo when a subagent is running in read-only mode.
func CheckReadOnlyToolPermission(readOnly bool, toolName string) error {
	if !readOnly {
		return nil
	}
	normalized := strings.ToLower(strings.TrimSpace(toolName))
	if _, blocked := readOnlyBlockedTools[normalized]; blocked {
		return fmt.Errorf("%w: tool %q denied in read-only subagent", ErrPermissionDenied, toolName)
	}
	return nil
}

// TruncateUTF8 truncates s so its UTF-8 byte length is at most maxBytes without
// splitting a multi-byte UTF-8 rune. Returns the resulting string and whether
// truncation occurred.
func TruncateUTF8(s string, maxBytes int) (string, bool) {
	if maxBytes < 0 {
		maxBytes = 0
	}
	if len(s) <= maxBytes {
		return s, false
	}
	if maxBytes == 0 {
		return "", true
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut], true
}

// ValidateSafeText rejects NUL bytes, ANSI/terminal escape sequences (ESC),
// disallowed C0/C1 control characters, and Unicode BiDi override sequences
// (Trojan Source). Tab, LF, and CR are permitted.
func ValidateSafeText(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	s := string(data)
	for i := 0; i < len(s); {
		if i+8 <= len(s) {
			w := binary.LittleEndian.Uint64(data[i : i+8])
			if (w&0x8080808080808080) == 0 &&
				((w-0x2020202020202020)&0x8080808080808080) == 0 &&
				((w+0x0101010101010101)&0x8080808080808080) == 0 {
				i += 8
				continue
			}
		}
		b := s[i]
		if b < 0x80 {
			if b == 0 {
				return fmt.Errorf("%w: NUL byte not allowed", ErrUnsafeText)
			}
			if b == 0x1b {
				return fmt.Errorf("%w: ANSI/terminal escape sequence not allowed", ErrUnsafeText)
			}
			if (b < 0x20 && b != '\t' && b != '\n' && b != '\r') || b == 0x7f {
				return fmt.Errorf("%w: control character 0x%02X not allowed", ErrUnsafeText, b)
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			return fmt.Errorf("%w: invalid UTF-8 byte sequence", ErrUnsafeText)
		}
		i += size
		if r >= 0x80 && r <= 0x9f {
			return fmt.Errorf("%w: C1 control character U+%04X not allowed", ErrUnsafeText, r)
		}
		if isBiDiControl(r) {
			return fmt.Errorf("%w: BiDi override character U+%04X not allowed", ErrUnsafeText, r)
		}
	}
	return nil
}

func isBiDiControl(r rune) bool {
	return (r >= 0x202A && r <= 0x202E) ||
		(r >= 0x2066 && r <= 0x2069) ||
		r == 0x200E || r == 0x200F || r == 0x061C
}

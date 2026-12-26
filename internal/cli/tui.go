package cli

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/peter061112/gag/pkg/compaction"
	"github.com/peter061112/gag/pkg/config"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/gag"
	"github.com/peter061112/gag/pkg/hooks"
	"github.com/peter061112/gag/pkg/memory/local"
	"github.com/peter061112/gag/pkg/policy"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/spi"
)

// SlashCommandInfo describes a built-in interactive slash command.
type SlashCommandInfo struct {
	Name        string
	Category    string
	Description string
}

func builtinSlashCommands() []SlashCommandInfo {
	return []SlashCommandInfo{
		{Name: "help", Category: "general", Description: "Show keyboard shortcuts, slash commands, and active mode"},
		{Name: "clear", Category: "session", Description: "Reset terminal view and start a fresh blank session"},
		{Name: "compact", Category: "context", Description: "Trigger wall-proof context compaction"},
		{Name: "model", Category: "model", Description: "List or switch the active session model"},
		{Name: "effort", Category: "model", Description: "List or switch reasoning effort (7 tiers + optional +ultra)"},
		{Name: "mode", Category: "policy", Description: "View or switch permission mode"},
		{Name: "plan", Category: "policy", Description: "Toggle read-only planning mode"},
		{Name: "rewind", Category: "dag", Description: "Rewind session DAG to a prior node or checkpoint"},
		{Name: "undo", Category: "dag", Description: "Undo the most recent turn while preserving DAG history"},
		{Name: "redo", Category: "dag", Description: "Redo a previously undone DAG node"},
		{Name: "diff", Category: "workspace", Description: "Render aggregated unified diff preview"},
		{Name: "fork", Category: "dag", Description: "Create a lossless DAG branch from the current HEAD"},
		{Name: "tree", Category: "dag", Description: "Inspect or switch branches in the session DAG tree"},
		{Name: "sessions", Category: "session", Description: "List recent persisted sessions"},
		{Name: "mcp", Category: "tools", Description: "List configured and connected MCP servers"},
		{Name: "skill", Category: "tools", Description: "List discovered skills or inspect a skill"},
		{Name: "memory", Category: "context", Description: "Inspect local project/user memory state"},
		{Name: "tools", Category: "tools", Description: "List active core, capability, and MCP tools"},
		{Name: "cost", Category: "context", Description: "Show session token breakdown and estimated USD cost"},
		{Name: "copy", Category: "general", Description: "Copy latest assistant reply to clipboard (OSC 52 fallback)"},
		{Name: "status", Category: "general", Description: "Show session ID, model, effort, context/cache stats, and prefix hash"},
		{Name: "exit", Category: "general", Description: "Gracefully exit the interactive TUI"},
	}
}

// TUIOptions configures NewTUIModel for interactive or headless test execution.
type TUIOptions struct {
	Context         context.Context
	Runtime         *gag.Runtime
	Session         *gag.Session
	ResolvedCtx     *ResolvedCLIContext
	CommandRegistry *hooks.CommandRegistry
	SkillCatalog    *config.SkillCatalog
	EditorFunc      func(ctx context.Context, initial string) (string, error)
	ShellExecFunc   func(ctx context.Context, dir, command string) (string, int, error)
	ClipboardFunc   func(text string) error
	DiffProvider    func() string
	Out             io.Writer
	Width           int
	Height          int
	NoColor         bool
	DumbMode        bool
	FrameInterval   time.Duration
	Clock           func() time.Time
}

// BubbleTea messages for streaming events, throttled ticks, and async callbacks.
type (
	// TUIEventMsg delivers one canonical wire event frame into TUIModel.
	TUIEventMsg struct {
		Type    events.EventType
		Payload any
		RawJSON []byte
	}
	// TUIFrameTickMsg drives 30–60fps coalesced cell-diff rendering.
	TUIFrameTickMsg time.Time
	// TUIRunFinishedMsg signals run completion.
	TUIRunFinishedMsg struct {
		Snapshot gag.RunSnapshot
		Err      error
	}
	// TUIEditorResultMsg returns text edited via external $EDITOR (Ctrl+G).
	TUIEditorResultMsg struct {
		Text string
		Err  error
	}
	// TUIShellResultMsg returns local `! <cmd>` shell output.
	TUIShellResultMsg struct {
		Command  string
		Output   string
		ExitCode int
		Err      error
	}
)

// IncrementalMarkdown parses completed markdown blocks once and freezes them,
// only re-parsing the active trailing streaming block so high-rate streams stay < 16ms P99.
type IncrementalMarkdown struct {
	frozenBlocks   []string
	tail           strings.Builder
	fullRaw        strings.Builder
	inCodeFence    bool
	maxParseDur    time.Duration
	parseSamples   int
	lastRendered   string
	lastFrozenSize int
}

// Append ingests a streaming markdown delta and updates frozen blocks incrementally.
func (m *IncrementalMarkdown) Append(delta string) time.Duration {
	if delta == "" {
		return 0
	}
	start := time.Now()
	m.fullRaw.WriteString(delta)
	m.tail.WriteString(delta)
	m.flushCompletedBlocks()
	dur := time.Since(start)
	if dur > m.maxParseDur {
		m.maxParseDur = dur
	}
	m.parseSamples++
	return dur
}

func (m *IncrementalMarkdown) flushCompletedBlocks() {
	s := m.tail.String()
	for {
		idx := strings.Index(s, "\n\n")
		if idx < 0 {
			break
		}
		seg := s[:idx]
		// Count triple-backtick fences inside segment to know whether we're inside a fenced code block.
		fences := strings.Count(seg, "```")
		if fences%2 == 1 {
			m.inCodeFence = !m.inCodeFence
		}
		if m.inCodeFence {
			// Wait until code block closes before freezing.
			break
		}
		m.frozenBlocks = append(m.frozenBlocks, renderMarkdownBlock(seg))
		s = s[idx+2:]
	}
	if len(s) != m.tail.Len() {
		m.tail.Reset()
		m.tail.WriteString(s)
	}
}

// Render returns the incrementally composed view without re-parsing frozen blocks.
func (m *IncrementalMarkdown) Render() string {
	var b strings.Builder
	for i, blk := range m.frozenBlocks {
		if i > 0 {
			b.WriteString("\n\n")
		}
		b.WriteString(blk)
	}
	if m.tail.Len() > 0 {
		if len(m.frozenBlocks) > 0 {
			b.WriteString("\n\n")
		}
		b.WriteString(renderMarkdownBlock(m.tail.String()))
	}
	m.lastRendered = b.String()
	m.lastFrozenSize = len(m.frozenBlocks)
	return m.lastRendered
}

// RawText returns the exact lossless accumulated text.
func (m *IncrementalMarkdown) RawText() string { return m.fullRaw.String() }

// FrozenBlockCount returns how many completed blocks have been frozen.
func (m *IncrementalMarkdown) FrozenBlockCount() int { return len(m.frozenBlocks) }

// MaxParseDuration returns the worst-case incremental parse duration observed.
func (m *IncrementalMarkdown) MaxParseDuration() time.Duration { return m.maxParseDur }

// Reset clears the incremental markdown state.
func (m *IncrementalMarkdown) Reset() {
	m.frozenBlocks = nil
	m.tail.Reset()
	m.fullRaw.Reset()
	m.inCodeFence = false
	m.lastRendered = ""
	m.lastFrozenSize = 0
}

func renderMarkdownBlock(blk string) string {
	trimmed := strings.TrimRight(blk, " \t")
	if strings.HasPrefix(trimmed, "# ") {
		return "=== " + strings.TrimPrefix(trimmed, "# ") + " ==="
	}
	if strings.HasPrefix(trimmed, "## ") {
		return "-- " + strings.TrimPrefix(trimmed, "## ") + " --"
	}
	return trimmed
}

type chatEntry struct {
	Role    string
	Content string
}

type askUserCardState struct {
	Payload      events.AskUserRequestPayload
	Page         int
	Cursor       int
	Selected     map[string]map[string]bool // questionID -> optionID -> bool
	FreeTextMode bool
	FreeText     map[string]string // questionID -> custom text
	OnSummary    bool
}

// TUIModel implements tea.Model with 30–60fps diff-throttled rendering, incremental markdown,
// Pi dual-queue steer/follow-up/Esc interrupt, 22 built-in + custom slash commands,
// keyboard approval & paginated ask_user cards, multiline/$EDITOR/Ctrl+R history/! shell escape,
// and automatic NO_COLOR / TERM=dumb / narrow-width degradation.
type TUIModel struct {
	ctx    context.Context
	rt     *gag.Runtime
	sess   *gag.Session
	rc     *ResolvedCLIContext
	cmdReg *hooks.CommandRegistry
	skills *config.SkillCatalog
	red    *redactor.Redactor
	out    io.Writer
	clock  func() time.Time

	editorFunc    func(ctx context.Context, initial string) (string, error)
	shellExecFunc func(ctx context.Context, dir, command string) (string, int, error)
	clipboardFunc func(text string) error
	diffProvider  func() string

	// Terminal geometry & degradation flags.
	Width         int
	Height        int
	NoColor       bool
	DumbMode      bool
	FrameInterval time.Duration

	// Throttled cell-diff rendering telemetry.
	dirty           bool
	controlDirty    bool
	lastRenderAt    time.Time
	cachedView      string
	prevLines       []string
	RenderedFrames  int
	CoalescedDeltas int
	ChangedLines    int

	// Conversation & streaming state.
	Model             string
	Effort            spi.EffortLevel
	UltraMode         bool
	PermissionMode    spi.PermissionMode
	prevModeBeforePln spi.PermissionMode
	BasePrefixHash    string
	ContextUsed       int64
	ContextCompactT   int64
	ContextLimit      int64
	CacheHitRatio     float64
	CacheKnown        bool
	TotalInputTokens  int64
	TotalOutputTokens int64
	TotalCacheRead    int64
	TotalCacheWrite   int64
	TotalCostUSD      float64

	Entries            []chatEntry
	StreamMD           IncrementalMarkdown
	ThinkingBuf        strings.Builder
	ThinkingCollapsed  bool
	DiffPreview        string
	DiffCollapsed      bool
	ScrollOffset       int
	StatusNotice       string
	LastCommandOutput  string
	LastAssistantReply string

	// Live run & Pi dual-queue control.
	Running               bool
	ActiveRun             *gag.RunHandle
	SteerQueue            []string
	FollowUpQueue         []string
	LastInterruptDuration time.Duration

	// DAG undo/redo history stacks.
	undoStack []string
	redoStack []string

	// Interactive approval & ask_user cards.
	PendingApproval      *events.ApprovalRequestPayload
	LastApprovalDecision *gag.ApprovalDecision
	PendingAskUser       *askUserCardState
	LastAskUserAnswers   *gag.AskUserAnswers

	// Input buffer, history, Ctrl+R reverse search, and `!` shell output.
	Input           string
	History         []string
	historyIdx      int
	ReverseSearch   bool
	SearchQuery     string
	SearchMatches   []string
	SearchCursor    int
	LastShellOutput string
	LastShellCode   int
	PendingShellCtx string
	Quitting        bool
}

// NewTUIModel builds a fully initialized TUIModel ready for BubbleTea or direct unit testing.
func NewTUIModel(opts TUIOptions) *TUIModel {
	ctx := opts.Context
	if ctx == nil {
		ctx = context.Background()
	}
	width := opts.Width
	if width <= 0 {
		width = 100
	}
	height := opts.Height
	if height <= 0 {
		height = 30
	}
	frameInterval := opts.FrameInterval
	if frameInterval <= 0 {
		frameInterval = 16 * time.Millisecond // ~60fps cap
	}
	clk := opts.Clock
	if clk == nil {
		clk = func() time.Time { return time.Now().UTC() }
	}
	var red *redactor.Redactor
	if opts.ResolvedCtx != nil && opts.ResolvedCtx.Redactor != nil {
		red = opts.ResolvedCtx.Redactor
	} else {
		red = redactor.New()
	}

	modelName := "gpt-5"
	effort := spi.EffortMedium
	ultra := false
	permMode := spi.PermissionWorkspaceWrite
	var ctxLimit int64 = gag.DefaultContextWindowLimit

	if opts.ResolvedCtx != nil {
		if opts.ResolvedCtx.Config.Model != "" {
			modelName = opts.ResolvedCtx.Config.Model
		}
		if opts.ResolvedCtx.Config.Effort.Valid() {
			effort = opts.ResolvedCtx.Config.Effort
		}
		ultra = opts.ResolvedCtx.Config.UltraMode
		if opts.ResolvedCtx.Config.PermissionMode.Valid() {
			permMode = opts.ResolvedCtx.Config.PermissionMode
		}
		if opts.ResolvedCtx.Catalog != nil {
			if spec, ok := opts.ResolvedCtx.Catalog.Get(modelName); ok && spec.ContextWindow > 0 {
				ctxLimit = int64(spec.ContextWindow)
			}
		}
	}

	compactT := computeCompactThresholdForModel(opts.ResolvedCtx, modelName, effort, ctxLimit)
	prefixHash := ""
	if opts.Session != nil {
		res := opts.Session.Resources()
		_ = res
		if opts.Session.ActiveRun() != nil {
			prefixHash = opts.Session.ActiveRun().Snapshot().PrefixHash
		}
	}

	m := &TUIModel{
		ctx:               ctx,
		rt:                opts.Runtime,
		sess:              opts.Session,
		rc:                opts.ResolvedCtx,
		cmdReg:            opts.CommandRegistry,
		skills:            opts.SkillCatalog,
		red:               red,
		out:               opts.Out,
		clock:             clk,
		editorFunc:        opts.EditorFunc,
		shellExecFunc:     opts.ShellExecFunc,
		clipboardFunc:     opts.ClipboardFunc,
		diffProvider:      opts.DiffProvider,
		Width:             width,
		Height:            height,
		NoColor:           opts.NoColor,
		DumbMode:          opts.DumbMode,
		FrameInterval:     frameInterval,
		dirty:             true,
		Model:             modelName,
		Effort:            effort,
		UltraMode:         ultra,
		PermissionMode:    permMode,
		BasePrefixHash:    prefixHash,
		ContextLimit:      ctxLimit,
		ContextCompactT:   compactT,
		ThinkingCollapsed: true,
		DiffCollapsed:     true,
		historyIdx:        -1,
	}

	// Load persisted cross-session prompt history when not ephemeral.
	if opts.ResolvedCtx != nil && !opts.ResolvedCtx.Flags.Ephemeral && opts.ResolvedCtx.StateDir != "" {
		m.History = loadPromptHistory(filepath.Join(opts.ResolvedCtx.StateDir, "prompt_history.jsonl"))
	}

	return m
}

func computeCompactThreshold(ctxLimit int64) int64 {
	if ctxLimit <= 0 {
		ctxLimit = gag.DefaultContextWindowLimit
	}
	pol, err := compaction.ComputePolicy(ctxLimit, 16_384, compaction.PolicyOptions{})
	if err != nil || pol.TCompact <= 0 {
		return int64(float64(ctxLimit) * 0.78)
	}
	return pol.TCompact
}

func computeCompactThresholdForModel(rc *ResolvedCLIContext, modelName string, effort spi.EffortLevel, fallbackCtx int64) int64 {
	ctxLimit := fallbackCtx
	maxOut := int64(16_384)
	var override int64
	if rc != nil {
		override = int64(rc.Config.MaxOutputTokens)
	}
	var oCfg int64
	if rc != nil && rc.Catalog != nil {
		if spec, ok := rc.Catalog.Get(modelName); ok {
			if spec.ContextWindow > 0 {
				ctxLimit = int64(spec.ContextWindow)
			}
			if spec.MaxOutput > 0 {
				maxOut = int64(spec.MaxOutput)
			}
			oCfg = spec.EffectiveMaxOutputCap(effort, override)
		}
	}
	if oCfg <= 0 && override > 0 {
		oCfg = override
	}
	if ctxLimit <= 0 {
		ctxLimit = gag.DefaultContextWindowLimit
	}
	pol, err := compaction.ComputePolicy(ctxLimit, maxOut, compaction.PolicyOptions{MaxOutputCap: oCfg})
	if err != nil || pol.TCompact <= 0 {
		return computeCompactThreshold(ctxLimit)
	}
	return pol.TCompact
}

// Init implements tea.Model.
func (m *TUIModel) Init() tea.Cmd {
	if m.DumbMode {
		return nil
	}
	return tea.Tick(m.FrameInterval, func(t time.Time) tea.Msg {
		return TUIFrameTickMsg(t)
	})
}

// Update implements tea.Model.
func (m *TUIModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		if msg.Width > 0 {
			m.Width = msg.Width
		}
		if msg.Height > 0 {
			m.Height = msg.Height
		}
		m.markControlDirty()
		return m, nil

	case TUIFrameTickMsg:
		if m.dirty || m.controlDirty {
			m.renderFrameNow(time.Time(msg), false)
		}
		if m.Quitting || m.DumbMode {
			return m, nil
		}
		return m, tea.Tick(m.FrameInterval, func(t time.Time) tea.Msg {
			return TUIFrameTickMsg(t)
		})

	case TUIEventMsg:
		m.applyWireEvent(msg)
		return m, nil

	case TUIRunFinishedMsg:
		m.Running = false
		m.ActiveRun = nil
		if m.StreamMD.RawText() != "" {
			reply := m.StreamMD.RawText()
			m.Entries = append(m.Entries, chatEntry{Role: "assistant", Content: reply})
			m.LastAssistantReply = reply
			m.StreamMD.Reset()
		}
		if msg.Snapshot.PrefixHash != "" {
			m.BasePrefixHash = msg.Snapshot.PrefixHash
		}
		if msg.Err != nil {
			m.StatusNotice = "Run ended: " + m.redactStr(msg.Err.Error())
		}
		m.dirty = true
		return m, nil

	case TUIEditorResultMsg:
		if msg.Err != nil {
			m.StatusNotice = "Editor failed: " + m.redactStr(msg.Err.Error())
		} else {
			m.Input = msg.Text
			m.StatusNotice = "Loaded draft from external editor"
		}
		m.dirty = true
		return m, nil

	case TUIShellResultMsg:
		m.LastShellCode = msg.ExitCode
		m.LastShellOutput = m.redactStr(msg.Output)
		if msg.Err != nil && m.LastShellOutput == "" {
			m.LastShellOutput = m.redactStr(msg.Err.Error())
		}
		m.PendingShellCtx = fmt.Sprintf("$ %s (exit=%d)\n%s", msg.Command, msg.ExitCode, m.LastShellOutput)
		m.Entries = append(m.Entries, chatEntry{Role: "shell", Content: m.PendingShellCtx})
		m.StatusNotice = fmt.Sprintf("shell `%s` exited with %d", msg.Command, msg.ExitCode)
		m.dirty = true
		return m, nil

	case tea.KeyMsg:
		return m.handleKeyMsg(msg)
	}
	return m, nil
}

func (m *TUIModel) applyWireEvent(ev TUIEventMsg) {
	switch ev.Type {
	case events.EventContentDelta:
		var delta string
		switch p := ev.Payload.(type) {
		case events.ContentDeltaPayload:
			delta = p.Delta
		case *events.ContentDeltaPayload:
			if p != nil {
				delta = p.Delta
			}
		default:
			var parsed events.ContentDeltaPayload
			if len(ev.RawJSON) > 0 && json.Unmarshal(ev.RawJSON, &parsed) == nil {
				delta = parsed.Delta
			}
		}
		if delta != "" {
			m.StreamMD.Append(m.redactStr(delta))
			m.markDeltaDirty()
		}

	case events.EventThinkDelta:
		var delta string
		switch p := ev.Payload.(type) {
		case events.ThinkDeltaPayload:
			delta = p.Delta
		case *events.ThinkDeltaPayload:
			if p != nil {
				delta = p.Delta
			}
		default:
			var parsed events.ThinkDeltaPayload
			if len(ev.RawJSON) > 0 && json.Unmarshal(ev.RawJSON, &parsed) == nil {
				delta = parsed.Delta
			}
		}
		if delta != "" {
			m.ThinkingBuf.WriteString(m.redactStr(delta))
			m.markDeltaDirty()
		}

	case events.EventUsageUpdate:
		var u events.UsageUpdatePayload
		switch p := ev.Payload.(type) {
		case events.UsageUpdatePayload:
			u = p
		case *events.UsageUpdatePayload:
			if p != nil {
				u = *p
			}
		default:
			if len(ev.RawJSON) > 0 {
				_ = json.Unmarshal(ev.RawJSON, &u)
			}
		}
		if u.Used > 0 {
			m.ContextUsed = u.Used
		}
		if u.PhysicalLimit > 0 {
			m.ContextLimit = u.PhysicalLimit
		} else if u.Limit > 0 {
			m.ContextLimit = u.Limit
		}
		if u.CompactThreshold > 0 {
			m.ContextCompactT = u.CompactThreshold
		} else if m.ContextLimit > 0 {
			m.ContextCompactT = computeCompactThresholdForModel(m.rc, m.Model, m.Effort, m.ContextLimit)
		}
		m.CacheKnown = u.CacheKnown
		m.CacheHitRatio = u.CacheHitRatio
		m.TotalInputTokens += u.InputTokens
		m.TotalOutputTokens += u.OutputTokens
		m.TotalCacheRead += u.CacheReadTokens
		m.TotalCacheWrite += u.CacheWriteTokens
		m.TotalCostUSD += u.CostUSD
		m.dirty = true

	case events.EventApprovalRequest:
		var req events.ApprovalRequestPayload
		switch p := ev.Payload.(type) {
		case events.ApprovalRequestPayload:
			req = p
		case *events.ApprovalRequestPayload:
			if p != nil {
				req = *p
			}
		default:
			if len(ev.RawJSON) > 0 {
				_ = json.Unmarshal(ev.RawJSON, &req)
			}
		}
		m.PendingApproval = &req
		m.dirty = true

	case events.EventAskUserRequest:
		var req events.AskUserRequestPayload
		switch p := ev.Payload.(type) {
		case events.AskUserRequestPayload:
			req = p
		case *events.AskUserRequestPayload:
			if p != nil {
				req = *p
			}
		default:
			if len(ev.RawJSON) > 0 {
				_ = json.Unmarshal(ev.RawJSON, &req)
			}
		}
		m.PendingAskUser = &askUserCardState{
			Payload:  req,
			Selected: make(map[string]map[string]bool),
			FreeText: make(map[string]string),
		}
		m.dirty = true

	case events.EventSteerEvent:
		var sp events.SteerEventPayload
		if p, ok := ev.Payload.(events.SteerEventPayload); ok {
			sp = p
		} else if len(ev.RawJSON) > 0 {
			_ = json.Unmarshal(ev.RawJSON, &sp)
		}
		m.StatusNotice = fmt.Sprintf("steer [%s]: %s", sp.Phase, m.redactStr(sp.Summary))
		m.dirty = true

	case events.EventRunStart:
		m.Running = true
		m.dirty = true

	case events.EventRunDone, events.EventRunError:
		m.Running = false
		if m.StreamMD.RawText() != "" {
			reply := m.StreamMD.RawText()
			m.Entries = append(m.Entries, chatEntry{Role: "assistant", Content: reply})
			m.LastAssistantReply = reply
			m.StreamMD.Reset()
		}
		m.dirty = true
	}
}

func (m *TUIModel) markControlDirty() {
	m.dirty = true
	m.controlDirty = true
}

func (m *TUIModel) markDeltaDirty() {
	now := m.clock()
	if !m.lastRenderAt.IsZero() && now.Sub(m.lastRenderAt) < m.FrameInterval {
		m.CoalescedDeltas++
		m.dirty = true
		return
	}
	m.dirty = true
	m.renderFrameNow(now, false)
}

func (m *TUIModel) renderFrameNow(now time.Time, force bool) {
	if !force && !m.controlDirty && !m.lastRenderAt.IsZero() && now.Sub(m.lastRenderAt) < m.FrameInterval && m.cachedView != "" {
		return
	}
	rendered := m.buildViewString()
	newLines := strings.Split(rendered, "\n")
	changed := 0
	maxLen := max(len(newLines), len(m.prevLines))
	for i := 0; i < maxLen; i++ {
		var a, b string
		if i < len(m.prevLines) {
			a = m.prevLines[i]
		}
		if i < len(newLines) {
			b = newLines[i]
		}
		if a != b {
			changed++
		}
	}
	m.ChangedLines += changed
	m.prevLines = newLines
	m.cachedView = rendered
	m.lastRenderAt = now
	m.dirty = false
	m.controlDirty = false
	m.RenderedFrames++
}

func (m *TUIModel) handleKeyMsg(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	// 1. Active approval.request card intercepts single-key decisions [y]/[s]/[n].
	if m.PendingApproval != nil {
		return m.handleApprovalKey(msg)
	}

	// 2. Active paginated ask_user.request card intercepts navigation/selection keys.
	if m.PendingAskUser != nil {
		return m.handleAskUserKey(msg)
	}

	// 3. Ctrl+R reverse prompt history search mode.
	if m.ReverseSearch {
		return m.handleReverseSearchKey(msg)
	}

	switch msg.Type {
	case tea.KeyCtrlC:
		m.Quitting = true
		if m.ActiveRun != nil {
			m.ActiveRun.Cancel()
		}
		return m, tea.Quit

	case tea.KeyEsc:
		if m.Running {
			start := time.Now()
			if m.ActiveRun != nil {
				m.ActiveRun.Cancel()
			}
			m.Running = false
			m.LastInterruptDuration = time.Since(start)
			m.StatusNotice = "Interrupted active run; session remains ready"
			m.dirty = true
			return m, nil
		}
		m.Input = ""
		m.dirty = true
		return m, nil

	case tea.KeyCtrlT:
		m.ThinkingCollapsed = !m.ThinkingCollapsed
		m.dirty = true
		return m, nil

	case tea.KeyCtrlD:
		m.DiffCollapsed = !m.DiffCollapsed
		m.dirty = true
		return m, nil

	case tea.KeyCtrlJ:
		// Multiline newline insertion without submitting.
		m.Input += "\n"
		m.dirty = true
		return m, nil

	case tea.KeyCtrlG:
		// Launch external $EDITOR with 0600 temp file and backfill draft.
		return m, m.launchExternalEditorCmd()

	case tea.KeyCtrlR:
		m.ReverseSearch = true
		m.SearchQuery = ""
		m.SearchCursor = 0
		m.recomputeHistoryMatches()
		m.dirty = true
		return m, nil

	case tea.KeyUp:
		if len(m.History) > 0 {
			if m.historyIdx < 0 {
				m.historyIdx = len(m.History) - 1
			} else if m.historyIdx > 0 {
				m.historyIdx--
			}
			m.Input = m.History[m.historyIdx]
			m.dirty = true
		}
		return m, nil

	case tea.KeyDown:
		if m.historyIdx >= 0 {
			if m.historyIdx < len(m.History)-1 {
				m.historyIdx++
				m.Input = m.History[m.historyIdx]
			} else {
				m.historyIdx = -1
				m.Input = ""
			}
			m.dirty = true
		}
		return m, nil

	case tea.KeyBackspace:
		if len(m.Input) > 0 {
			_, sz := utf8.DecodeLastRuneInString(m.Input)
			m.Input = m.Input[:len(m.Input)-sz]
			m.dirty = true
		}
		return m, nil

	case tea.KeyEnter:
		// Alt+Enter while running -> Follow-Up queue!
		if msg.Alt && m.Running {
			text := strings.TrimSpace(m.Input)
			m.Input = ""
			if text != "" {
				m.FollowUpQueue = append(m.FollowUpQueue, text)
				if m.ActiveRun != nil {
					_ = m.ActiveRun.FollowUp(m.ctx, text)
				} else if m.sess != nil {
					_ = m.sess.FollowUp(m.ctx, text)
				}
				m.StatusNotice = fmt.Sprintf("Queued follow-up (%d pending)", len(m.FollowUpQueue))
				m.dirty = true
			}
			return m, nil
		}
		// Shift+Enter string representation or newline modifier.
		if msg.String() == "shift+enter" {
			m.Input += "\n"
			m.dirty = true
			return m, nil
		}
		return m.submitInput()

	default:
		if msg.String() == "shift+enter" {
			m.Input += "\n"
			m.dirty = true
			return m, nil
		}
		if len(msg.Runes) > 0 {
			m.Input += string(msg.Runes)
			m.dirty = true
		}
		return m, nil
	}
}

func (m *TUIModel) handleApprovalKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	req := m.PendingApproval
	var dec *gag.ApprovalDecision

	switch strings.ToLower(msg.String()) {
	case "y":
		dec = &gag.ApprovalDecision{
			Decision: policy.ApprovalAllowOnce,
			Scope:    policy.ScopeOnce,
			Surface:  "tui",
		}
	case "s":
		dec = &gag.ApprovalDecision{
			Decision: policy.ApprovalAllowSession,
			Scope:    policy.ScopeSession,
			Surface:  "tui",
		}
	case "n", "esc":
		dec = &gag.ApprovalDecision{
			Decision: policy.ApprovalDeny,
			Feedback: strings.TrimSpace(m.Input),
			Surface:  "tui",
		}
		m.Input = ""
	default:
		if len(msg.Runes) > 0 {
			m.Input += string(msg.Runes)
			m.dirty = true
		}
		return m, nil
	}

	m.LastApprovalDecision = dec
	m.PendingApproval = nil
	if m.ActiveRun != nil {
		_ = m.ActiveRun.ResolveApproval(m.ctx, req.RequestID, *dec)
	} else if m.sess != nil {
		_ = m.sess.ResolveApproval(m.ctx, req.RequestID, *dec)
	}
	m.StatusNotice = fmt.Sprintf("Approval %s -> %s", req.ToolName, dec.Decision)
	m.dirty = true
	return m, nil
}

func (m *TUIModel) handleAskUserKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	st := m.PendingAskUser
	questions := st.Payload.Questions
	if len(questions) == 0 {
		m.PendingAskUser = nil
		return m, nil
	}

	if st.FreeTextMode {
		switch msg.Type {
		case tea.KeyEsc, tea.KeyEnter:
			st.FreeTextMode = false
		case tea.KeyBackspace:
			qid := questions[st.Page].ID
			cur := st.FreeText[qid]
			if len(cur) > 0 {
				_, sz := utf8.DecodeLastRuneInString(cur)
				st.FreeText[qid] = cur[:len(cur)-sz]
			}
		default:
			if len(msg.Runes) > 0 {
				qid := questions[st.Page].ID
				st.FreeText[qid] += string(msg.Runes)
			}
		}
		m.dirty = true
		return m, nil
	}

	if st.OnSummary {
		switch msg.Type {
		case tea.KeyEnter:
			answers := m.buildAskUserAnswers(st)
			m.LastAskUserAnswers = &answers
			reqID := st.Payload.RequestID
			m.PendingAskUser = nil
			if m.ActiveRun != nil {
				_ = m.ActiveRun.ResolveAskUser(m.ctx, reqID, answers)
			} else if m.sess != nil {
				_ = m.sess.ResolveAskUser(m.ctx, reqID, answers)
			}
			m.StatusNotice = fmt.Sprintf("Submitted %d clarification answer(s)", len(answers.Answers))
			m.dirty = true
			return m, nil
		case tea.KeyLeft, tea.KeyShiftTab, tea.KeyEsc:
			st.OnSummary = false
			m.dirty = true
			return m, nil
		}
		return m, nil
	}

	q := questions[st.Page]
	switch msg.String() {
	case "up", "k":
		if st.Cursor > 0 {
			st.Cursor--
		}
	case "down", "j":
		if st.Cursor < len(q.Options)-1 {
			st.Cursor++
		}
	case " ":
		if st.Cursor >= 0 && st.Cursor < len(q.Options) {
			if st.Selected[q.ID] == nil {
				st.Selected[q.ID] = make(map[string]bool)
			}
			optID := q.Options[st.Cursor].ID
			if !q.MultiSelect {
				clear(st.Selected[q.ID])
			}
			st.Selected[q.ID][optID] = !st.Selected[q.ID][optID]
		}
	case "t":
		st.FreeTextMode = true
	case "tab", "right":
		if st.Page < len(questions)-1 {
			st.Page++
			st.Cursor = 0
		} else {
			st.OnSummary = true
		}
	case "shift+tab", "left":
		if st.Page > 0 {
			st.Page--
			st.Cursor = 0
		}
	case "enter":
		if st.Selected[q.ID] == nil || len(st.Selected[q.ID]) == 0 {
			if st.Cursor >= 0 && st.Cursor < len(q.Options) {
				st.Selected[q.ID] = map[string]bool{q.Options[st.Cursor].ID: true}
			}
		}
		if st.Page < len(questions)-1 {
			st.Page++
			st.Cursor = 0
		} else {
			st.OnSummary = true
		}
	}
	m.dirty = true
	return m, nil
}

func (m *TUIModel) buildAskUserAnswers(st *askUserCardState) gag.AskUserAnswers {
	ans := gag.AskUserAnswers{
		Answers: make(map[string][]string, len(st.Payload.Questions)),
	}
	var freeNotes []string
	for _, q := range st.Payload.Questions {
		var chosen []string
		for _, opt := range q.Options {
			if st.Selected[q.ID][opt.ID] {
				chosen = append(chosen, opt.ID)
			}
		}
		if ft := strings.TrimSpace(st.FreeText[q.ID]); ft != "" {
			chosen = append(chosen, ft)
			freeNotes = append(freeNotes, q.ID+": "+ft)
		}
		ans.Answers[q.ID] = chosen
	}
	ans.Text = strings.Join(freeNotes, "; ")
	return ans
}

func (m *TUIModel) handleReverseSearchKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.Type {
	case tea.KeyEsc:
		m.ReverseSearch = false
		m.dirty = true
		return m, nil
	case tea.KeyEnter:
		if len(m.SearchMatches) > 0 && m.SearchCursor < len(m.SearchMatches) {
			m.Input = m.SearchMatches[m.SearchCursor]
		}
		m.ReverseSearch = false
		m.dirty = true
		return m, nil
	case tea.KeyCtrlR, tea.KeyDown:
		if len(m.SearchMatches) > 0 {
			m.SearchCursor = (m.SearchCursor + 1) % len(m.SearchMatches)
		}
		m.dirty = true
		return m, nil
	case tea.KeyUp:
		if len(m.SearchMatches) > 0 {
			m.SearchCursor = (m.SearchCursor - 1 + len(m.SearchMatches)) % len(m.SearchMatches)
		}
		m.dirty = true
		return m, nil
	case tea.KeyBackspace:
		if len(m.SearchQuery) > 0 {
			_, sz := utf8.DecodeLastRuneInString(m.SearchQuery)
			m.SearchQuery = m.SearchQuery[:len(m.SearchQuery)-sz]
			m.recomputeHistoryMatches()
		}
		m.dirty = true
		return m, nil
	default:
		if len(msg.Runes) > 0 {
			m.SearchQuery += string(msg.Runes)
			m.recomputeHistoryMatches()
			m.dirty = true
		}
		return m, nil
	}
}

func (m *TUIModel) recomputeHistoryMatches() {
	q := strings.ToLower(strings.TrimSpace(m.SearchQuery))
	m.SearchMatches = m.SearchMatches[:0]
	for i := len(m.History) - 1; i >= 0; i-- {
		h := m.History[i]
		if q == "" || fuzzyContains(strings.ToLower(h), q) {
			m.SearchMatches = append(m.SearchMatches, h)
		}
	}
	m.SearchCursor = 0
}

func fuzzyContains(haystack, needle string) bool {
	if strings.Contains(haystack, needle) {
		return true
	}
	ni := 0
	nr := []rune(needle)
	for _, r := range haystack {
		if ni < len(nr) && r == nr[ni] {
			ni++
		}
	}
	return ni == len(nr)
}

func (m *TUIModel) submitInput() (tea.Model, tea.Cmd) {
	raw := strings.TrimSpace(m.Input)
	m.Input = ""
	m.historyIdx = -1
	if raw == "" {
		return m, nil
	}

	// Pi Steer: Enter while running injects steering into active turn!
	if m.Running && !strings.HasPrefix(raw, "/") {
		m.SteerQueue = append(m.SteerQueue, raw)
		if m.ActiveRun != nil {
			_ = m.ActiveRun.Steer(m.ctx, raw)
		}
		m.StatusNotice = fmt.Sprintf("Steer injected (%d)", len(m.SteerQueue))
		m.dirty = true
		return m, nil
	}

	// Persist redacted prompt into cross-session history.
	m.recordPromptHistory(raw)

	// Local shell escape: `! <cmd>`
	if strings.HasPrefix(raw, "! ") || raw == "!" {
		shellCmd := strings.TrimSpace(strings.TrimPrefix(raw, "!"))
		return m.executeShellEscape(shellCmd)
	}

	// Built-in or custom `/command` slash commands.
	if strings.HasPrefix(raw, "/") {
		cmdOut, expandedPrompt, quit := m.ExecuteSlashCommand(raw)
		if cmdOut != "" {
			m.LastCommandOutput = cmdOut
			m.Entries = append(m.Entries, chatEntry{Role: "system", Content: cmdOut})
		}
		m.dirty = true
		if quit {
			m.Quitting = true
			return m, tea.Quit
		}
		if expandedPrompt == "" {
			return m, nil
		}
		raw = expandedPrompt
	}

	// Regular user prompt submission.
	if m.PendingShellCtx != "" {
		raw = raw + "\n\n<local_shell>\n" + m.PendingShellCtx + "\n</local_shell>"
		m.PendingShellCtx = ""
	}
	m.Entries = append(m.Entries, chatEntry{Role: "user", Content: raw})
	m.dirty = true

	if m.sess == nil {
		return m, nil
	}

	rh, err := m.sess.StartRun(m.ctx, gag.PromptInput{
		Text:            raw,
		Model:           m.Model,
		Effort:          m.Effort,
		UltraConcurrent: m.UltraMode,
	})
	if err != nil {
		m.StatusNotice = "StartRun failed: " + m.redactStr(err.Error())
		return m, nil
	}
	m.Running = true
	m.ActiveRun = rh
	return m, m.waitRunCmd(rh)
}

func (m *TUIModel) waitRunCmd(rh *gag.RunHandle) tea.Cmd {
	return func() tea.Msg {
		snap, err := rh.Wait(m.ctx)
		return TUIRunFinishedMsg{Snapshot: snap, Err: err}
	}
}

func (m *TUIModel) executeShellEscape(shellCmd string) (tea.Model, tea.Cmd) {
	if shellCmd == "" {
		m.StatusNotice = "Usage: ! <shell command>"
		m.dirty = true
		return m, nil
	}
	// Honor current permission mode: block shell execution in read-only or plan modes.
	if m.PermissionMode == spi.PermissionReadOnly || m.PermissionMode == spi.PermissionPlan {
		msg := fmt.Sprintf("local shell escape blocked in %s permission mode", m.PermissionMode)
		m.StatusNotice = msg
		m.LastShellCode = 1
		m.LastShellOutput = msg
		m.dirty = true
		return m, nil
	}

	workDir := ""
	if m.rc != nil {
		workDir = m.rc.WorkDir
	}
	var out string
	var code int
	var err error
	if m.shellExecFunc != nil {
		out, code, err = m.shellExecFunc(m.ctx, workDir, shellCmd)
	} else {
		cmd := exec.CommandContext(m.ctx, "sh", "-c", shellCmd)
		if workDir != "" {
			cmd.Dir = workDir
		}
		rawOut, runErr := cmd.CombinedOutput()
		out = string(rawOut)
		if len(out) > 8192 {
			out = out[:8192] + "\n...[truncated]"
		}
		if runErr != nil {
			err = runErr
			if ee, ok := runErr.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else {
				code = 1
			}
		}
	}

	resMsg := TUIShellResultMsg{Command: shellCmd, Output: out, ExitCode: code, Err: err}
	return m.Update(resMsg)
}

func (m *TUIModel) launchExternalEditorCmd() tea.Cmd {
	initial := m.Input
	return func() tea.Msg {
		if m.editorFunc != nil {
			txt, err := m.editorFunc(m.ctx, initial)
			return TUIEditorResultMsg{Text: txt, Err: err}
		}
		txt, err := editViaExternalEditor(m.ctx, initial)
		return TUIEditorResultMsg{Text: txt, Err: err}
	}
}

func editViaExternalEditor(ctx context.Context, initial string) (string, error) {
	editor := strings.TrimSpace(os.Getenv("VISUAL"))
	if editor == "" {
		editor = strings.TrimSpace(os.Getenv("EDITOR"))
	}
	if editor == "" {
		return "", fmt.Errorf("neither VISUAL nor EDITOR is set")
	}
	tmp, err := os.CreateTemp("", "gag-draft-*.md")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if _, err := tmp.WriteString(initial); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	parts := strings.Fields(editor)
	args := append(parts[1:], tmpPath)
	cmd := exec.CommandContext(ctx, parts[0], args...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return "", err
	}
	edited, err := os.ReadFile(tmpPath)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(edited), "\r\n"), nil
}

// ExecuteSlashCommand executes any of the 22 built-in slash commands or expands a custom
// `/command` via pkg/hooks.CommandRegistry. Returns (displayOutput, expandedPrompt, shouldQuit).
func (m *TUIModel) ExecuteSlashCommand(raw string) (string, string, bool) {
	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(trimmed, "/") {
		return "", raw, false
	}
	body := strings.TrimPrefix(trimmed, "/")
	name, argStr, _ := strings.Cut(body, " ")
	name = strings.ToLower(strings.TrimSpace(name))
	argStr = strings.TrimSpace(argStr)

	switch name {
	case "help":
		var b strings.Builder
		b.WriteString("Slash Commands:\n")
		for _, c := range builtinSlashCommands() {
			fmt.Fprintf(&b, "  /%-10s [%s] %s\n", c.Name, c.Category, c.Description)
		}
		fmt.Fprintf(&b, "Shortcuts: Enter=send/steer, Alt+Enter=follow-up, Esc=interrupt, Ctrl+T=thinking, Ctrl+D=diff, Ctrl+J=newline, Ctrl+G=$EDITOR, Ctrl+R=history, ! <cmd>=shell\n")
		fmt.Fprintf(&b, "Active Mode: %s | Model: %s | Effort: %s\n", m.PermissionMode, m.Model, m.effortLabel())
		return b.String(), "", false

	case "clear":
		m.Entries = nil
		m.StreamMD.Reset()
		m.ThinkingBuf.Reset()
		m.StatusNotice = "Cleared view and started fresh blank session context"
		if m.rt != nil {
			if newSess, err := m.rt.CreateSession(m.ctx, gag.SessionSpec{Model: m.Model}); err == nil {
				m.sess = newSess
			}
		}
		return "session cleared (persisted history preserved)", "", false

	case "compact":
		if m.sess == nil {
			return "compaction skipped: no active session", "", false
		}
		stats, err := m.sess.Compact(m.ctx, argStr)
		if err != nil {
			return fmt.Sprintf("compact failed: %v", err), "", false
		}
		return fmt.Sprintf("compacted (epoch=%d, reclaimed=%d tokens, stage=%s)",
			stats.CompactionEpoch, stats.TokensReclaimed, stats.LastStage), "", false

	case "model":
		if argStr == "" {
			var ids []string
			if m.rc != nil && m.rc.Catalog != nil {
				ids = m.rc.Catalog.ListIDs()
			}
			return fmt.Sprintf("current model: %s | available: %s", m.Model, strings.Join(ids, ", ")), "", false
		}
		if m.rc != nil && m.rc.Catalog != nil {
			if canon, ok := m.rc.Catalog.ResolveCanonicalID(argStr); ok {
				m.Model = canon
				if spec, ok2 := m.rc.Catalog.Get(canon); ok2 && spec.ContextWindow > 0 {
					m.ContextLimit = int64(spec.ContextWindow)
					m.ContextCompactT = computeCompactThresholdForModel(m.rc, canon, m.Effort, m.ContextLimit)
				}
				return fmt.Sprintf("switched model to %s", m.Model), "", false
			}
		}
		m.Model = argStr
		return fmt.Sprintf("switched model to %s", m.Model), "", false

	case "effort":
		if argStr == "" {
			supported := []string{"none", "low", "medium", "high", "xhigh", "max", "ultra"}
			if m.rc != nil && m.rc.Catalog != nil {
				if spec, ok := m.rc.Catalog.Get(m.Model); ok && len(spec.EffortLevels) > 0 {
					supported = make([]string, len(spec.EffortLevels))
					for i, l := range spec.EffortLevels {
						supported[i] = string(l)
					}
				}
			}
			return fmt.Sprintf("current effort: %s | supported: %s (+ultra orthogonal)", m.effortLabel(), strings.Join(supported, ", ")), "", false
		}
		lvl, ultra, err := spi.ParseEffort(argStr)
		if err != nil {
			return fmt.Sprintf("invalid effort %q: %v", argStr, err), "", false
		}
		m.Effort = lvl
		m.UltraMode = ultra
		m.ContextCompactT = computeCompactThresholdForModel(m.rc, m.Model, m.Effort, m.ContextLimit)
		return fmt.Sprintf("effort set to %s", m.effortLabel()), "", false

	case "mode":
		if argStr == "" {
			return fmt.Sprintf("current permission mode: %s (choices: read-only, plan, workspace-write, auto, danger-full-access)", m.PermissionMode), "", false
		}
		parsed, err := spi.ParsePermissionMode(argStr)
		if err != nil {
			return fmt.Sprintf("invalid mode %q: %v", argStr, err), "", false
		}
		m.PermissionMode = parsed
		return fmt.Sprintf("permission mode set to %s", m.PermissionMode), "", false

	case "plan":
		if m.PermissionMode == spi.PermissionPlan || strings.EqualFold(argStr, "off") {
			restore := m.prevModeBeforePln
			if !restore.Valid() {
				restore = spi.PermissionWorkspaceWrite
			}
			m.PermissionMode = restore
			return fmt.Sprintf("plan mode off (restored %s)", m.PermissionMode), "", false
		}
		m.prevModeBeforePln = m.PermissionMode
		m.PermissionMode = spi.PermissionPlan
		return "plan mode enabled (read-only planning)", "", false

	case "rewind":
		if m.sess == nil {
			return "rewind skipped: no active session", "", false
		}
		dag := m.sess.DAGTree()
		target := argStr
		if target == "" {
			for _, n := range dag.Nodes {
				if n.ID == dag.HeadID {
					target = n.ParentID
					break
				}
			}
		}
		if target == "" {
			return "rewind: already at root node", "", false
		}
		m.undoStack = append(m.undoStack, dag.HeadID)
		if err := m.sess.SwitchBranch(m.ctx, target, "rewound via /rewind"); err != nil {
			return fmt.Sprintf("rewind failed: %v", err), "", false
		}
		return fmt.Sprintf("rewound HEAD to %s", target), "", false

	case "undo":
		if m.sess == nil {
			if len(m.Entries) > 0 {
				m.Entries = m.Entries[:len(m.Entries)-1]
				return "undid last entry", "", false
			}
			return "nothing to undo", "", false
		}
		dag := m.sess.DAGTree()
		var parentID string
		for _, n := range dag.Nodes {
			if n.ID == dag.HeadID {
				parentID = n.ParentID
				break
			}
		}
		if parentID == "" {
			return "nothing to undo (at root)", "", false
		}
		m.redoStack = append(m.redoStack, dag.HeadID)
		if err := m.sess.SwitchBranch(m.ctx, parentID, "undo checkpoint"); err != nil {
			return fmt.Sprintf("undo failed: %v", err), "", false
		}
		return fmt.Sprintf("undid %s -> HEAD now %s", dag.HeadID, parentID), "", false

	case "redo":
		if m.sess == nil || len(m.redoStack) == 0 {
			return "nothing to redo", "", false
		}
		target := m.redoStack[len(m.redoStack)-1]
		m.redoStack = m.redoStack[:len(m.redoStack)-1]
		if err := m.sess.SwitchBranch(m.ctx, target, "redo checkpoint"); err != nil {
			return fmt.Sprintf("redo failed: %v", err), "", false
		}
		return fmt.Sprintf("redid HEAD -> %s", target), "", false

	case "diff":
		if m.diffProvider != nil {
			m.DiffPreview = m.diffProvider()
		} else if m.rc != nil && m.rc.WorkDir != "" {
			out, _ := exec.CommandContext(m.ctx, "git", "-C", m.rc.WorkDir, "diff").CombinedOutput()
			m.DiffPreview = string(out)
		}
		m.DiffCollapsed = false
		if strings.TrimSpace(m.DiffPreview) == "" {
			return "diff: working tree clean", "", false
		}
		return m.redactStr(m.DiffPreview), "", false

	case "fork":
		if m.sess == nil {
			return "fork skipped: no active session", "", false
		}
		dag := m.sess.DAGTree()
		res, err := m.sess.Fork(m.ctx, dag.HeadID, gag.WithForkBranchLabel(argStr))
		if err != nil {
			return fmt.Sprintf("fork failed: %v", err), "", false
		}
		return fmt.Sprintf("forked session %s at %s (branch=%s)", res.SessionID, res.HeadEntryID, res.BranchLabel), "", false

	case "tree":
		if m.sess == nil {
			return "(no active session)", "", false
		}
		if argStr != "" {
			if err := m.sess.SwitchBranch(m.ctx, argStr, "branch switch via /tree"); err != nil {
				return fmt.Sprintf("switch branch failed: %v", err), "", false
			}
			return fmt.Sprintf("switched DAG HEAD to %s", argStr), "", false
		}
		dag := m.sess.DAGTree()
		return renderSessionDAGTree(dag.HeadID, dag.Nodes), "", false

	case "sessions":
		if m.rt == nil {
			return "no runtime store attached", "", false
		}
		metas, err := m.rt.ListSessions(m.ctx, gag.SessionFilter{Query: argStr, Limit: 10})
		if err != nil {
			return fmt.Sprintf("list sessions failed: %v", err), "", false
		}
		if len(metas) == 0 {
			return "no persisted sessions", "", false
		}
		var b strings.Builder
		for _, sm := range metas {
			fmt.Fprintf(&b, "- %s (%s)\n", sm.ID, sm.Title)
		}
		return b.String(), "", false

	case "mcp":
		var lines []string
		if m.sess != nil {
			for _, srv := range m.sess.Resources().MCPServers {
				lines = append(lines, fmt.Sprintf("%s [%s] tools=%d", srv.Name, srv.Status, srv.ToolCount))
			}
		}
		if len(lines) == 0 && m.rc != nil {
			names := make([]string, 0, len(m.rc.Config.MCP.Servers))
			for n := range m.rc.Config.MCP.Servers {
				names = append(names, n)
			}
			slices.Sort(names)
			for _, n := range names {
				lines = append(lines, fmt.Sprintf("%s [configured]", n))
			}
		}
		if len(lines) == 0 {
			return "no MCP servers configured", "", false
		}
		return "MCP servers:\n- " + strings.Join(lines, "\n- "), "", false

	case "skill":
		if m.skills == nil {
			return "no skills discovered", "", false
		}
		if argStr == "" {
			entries := m.skills.IndexEntries()
			if len(entries) == 0 {
				return "no skills discovered", "", false
			}
			var b strings.Builder
			for _, sk := range entries {
				fmt.Fprintf(&b, "- %s: %s\n", sk.Name, sk.Description)
			}
			return b.String(), "", false
		}
		sk, ok := m.skills.Lookup(argStr)
		if !ok {
			return fmt.Sprintf("skill %q not found", argStr), "", false
		}
		return fmt.Sprintf("skill %s (%s): %s", sk.Name, sk.Scope, sk.Description), "", false

	case "memory":
		if m.rc == nil {
			return "memory: unavailable", "", false
		}
		memCfg := local.DefaultConfig(m.rc.XDGConfigHome, m.rc.RepoRoot)
		memCfg.Redactor = m.red
		memCfg.Ephemeral = m.rc.Flags.Ephemeral
		eng, err := local.NewEngine(memCfg)
		if err != nil {
			return fmt.Sprintf("memory: %v", err), "", false
		}
		defer eng.Close()
		snap, err := eng.FreezeSessionSnapshot(m.ctx)
		if err != nil {
			return fmt.Sprintf("memory: %v", err), "", false
		}
		formatted, err := eng.FormatSlashMemory(m.ctx, snap, argStr)
		if err != nil {
			return fmt.Sprintf("memory frozen (tokens=%d, digest=%s)", snap.EstimatedTokens, snap.PrefixHash()), "", false
		}
		return formatted, "", false

	case "tools":
		if m.sess == nil {
			return "no active session tools", "", false
		}
		mounted := m.sess.Resources().MountedTools
		if len(mounted) == 0 {
			return "no tools mounted", "", false
		}
		var names []string
		for _, t := range mounted {
			names = append(names, fmt.Sprintf("%s(%s)", t.Name, t.Source))
		}
		return "Tools: " + strings.Join(names, ", "), "", false

	case "cost":
		return fmt.Sprintf("Usage: input=%d output=%d cache_read=%d cache_write=%d est_cost=$%.4f",
			m.TotalInputTokens, m.TotalOutputTokens, m.TotalCacheRead, m.TotalCacheWrite, m.TotalCostUSD), "", false

	case "copy":
		if strings.TrimSpace(m.LastAssistantReply) == "" {
			return "copy: no assistant reply yet", "", false
		}
		var err error
		if m.clipboardFunc != nil {
			err = m.clipboardFunc(m.LastAssistantReply)
		} else {
			err = defaultClipboardCopy(m.out, m.LastAssistantReply)
		}
		if err != nil {
			return fmt.Sprintf("copy failed: %v", err), "", false
		}
		return fmt.Sprintf("copied %d bytes to clipboard", len(m.LastAssistantReply)), "", false

	case "status":
		sid := "(ephemeral)"
		if m.sess != nil {
			sid = m.sess.ID()
		}
		profile := "(default)"
		if m.rc != nil && m.rc.Config.Profile != "" {
			profile = m.rc.Config.Profile
		}
		return fmt.Sprintf("session=%s profile=%s model=%s effort=%s mode=%s ctx=%s cache_hit=%s prefix_hash=%s",
			sid, profile, m.Model, m.effortLabel(), m.PermissionMode, m.contextGauge(), m.cacheHitLabel(), m.BasePrefixHash), "", false

	case "exit", "quit":
		return "bye", "", true
	}

	// Custom /command template expansion via pkg/hooks.CommandRegistry!
	if m.cmdReg != nil {
		rendered, err := m.cmdReg.Render(name, argStr, nil)
		if err == nil {
			return fmt.Sprintf("expanded /%s", name), rendered.Prompt, false
		}
	}

	return fmt.Sprintf("unknown slash command /%s (type /help)", name), "", false
}

func (m *TUIModel) effortLabel() string {
	if m.UltraMode {
		return string(m.Effort) + "+ultra"
	}
	return string(m.Effort)
}

func (m *TUIModel) contextGauge() string {
	return fmt.Sprintf("%d/%d/%d", m.ContextUsed, m.ContextCompactT, m.ContextLimit)
}

func (m *TUIModel) cacheHitLabel() string {
	if !m.CacheKnown {
		return "n/a"
	}
	return fmt.Sprintf("%.1f%%", m.CacheHitRatio*100)
}

func (m *TUIModel) redactStr(s string) string {
	if m.red == nil || s == "" {
		return s
	}
	out, _ := m.red.RedactString(s)
	return out
}

func (m *TUIModel) recordPromptHistory(prompt string) {
	clean := m.redactStr(prompt)
	m.History = append(m.History, clean)
	if m.rc == nil || m.rc.Flags.Ephemeral || m.rc.StateDir == "" {
		return
	}
	histPath := filepath.Join(m.rc.StateDir, "prompt_history.jsonl")
	_ = ensureSecureDir(m.rc.StateDir)
	f, err := os.OpenFile(histPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	rec, _ := json.Marshal(map[string]any{"ts": m.clock().UTC(), "prompt": clean})
	_, _ = f.Write(append(rec, '\n'))
}

func loadPromptHistory(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var rec struct {
			Prompt string `json:"prompt"`
		}
		if json.Unmarshal(sc.Bytes(), &rec) == nil && rec.Prompt != "" {
			out = append(out, rec.Prompt)
		}
	}
	return out
}

// View implements tea.Model with automatic NO_COLOR, TERM=dumb, and narrow (< 60 cols) degradation.
func (m *TUIModel) View() string {
	if m.dirty || m.controlDirty || m.cachedView == "" {
		m.renderFrameNow(m.clock(), true)
	}
	return m.cachedView
}

func (m *TUIModel) buildViewString() string {
	width := m.Width
	if width <= 0 {
		width = 80
	}
	narrow := width < 60
	plain := m.NoColor || m.DumbMode

	var b strings.Builder

	// Status dashboard line (folded gracefully on narrow terminals < 60 cols).
	var statusLine string
	if narrow {
		statusLine = fmt.Sprintf("gag | %s | ctx:%s | hit:%s", m.Model, m.contextGauge(), m.cacheHitLabel())
	} else {
		statusLine = fmt.Sprintf("gag | model=%s effort=%s mode=%s | ctx=%s | cache_hit=%s",
			m.Model, m.effortLabel(), m.PermissionMode, m.contextGauge(), m.cacheHitLabel())
		if m.BasePrefixHash != "" {
			statusLine += " | prefix=" + m.BasePrefixHash
		}
	}
	statusLine = wrapWidthSafe(statusLine, width)
	if !plain {
		style := lipgloss.NewStyle().Bold(true)
		statusLine = style.Render(statusLine)
	}
	b.WriteString(statusLine)
	b.WriteByte('\n')

	// Collapsible thinking block.
	if m.ThinkingBuf.Len() > 0 {
		if m.ThinkingCollapsed {
			b.WriteString(wrapWidthSafe(fmt.Sprintf("[+] Thinking (%d bytes; Ctrl+T to expand)", m.ThinkingBuf.Len()), width))
		} else {
			b.WriteString("[-] Thinking:\n")
			b.WriteString(wrapWidthSafe(m.ThinkingBuf.String(), width))
		}
		b.WriteByte('\n')
	}

	// Collapsible unified diff card.
	if strings.TrimSpace(m.DiffPreview) != "" {
		if m.DiffCollapsed {
			b.WriteString(wrapWidthSafe(fmt.Sprintf("[+] Diff (%d bytes; Ctrl+D to expand)", len(m.DiffPreview)), width))
		} else {
			b.WriteString("[-] Diff:\n")
			b.WriteString(wrapWidthSafe(m.DiffPreview, width))
		}
		b.WriteByte('\n')
	}

	// Conversation history entries.
	for _, ent := range m.Entries {
		line := fmt.Sprintf("[%s] %s", ent.Role, ent.Content)
		b.WriteString(wrapWidthSafe(line, width))
		b.WriteByte('\n')
	}

	// Live incremental streaming markdown output.
	if live := m.StreamMD.Render(); live != "" {
		b.WriteString(wrapWidthSafe(live, width))
		b.WriteByte('\n')
	}

	// Interactive approval.request card.
	if m.PendingApproval != nil {
		b.WriteString(m.renderApprovalCard(width, plain))
		b.WriteByte('\n')
	}

	// Interactive paginated ask_user.request card.
	if m.PendingAskUser != nil {
		b.WriteString(m.renderAskUserCard(width))
		b.WriteByte('\n')
	}

	// Reverse history search bar.
	if m.ReverseSearch {
		best := "(no match)"
		if len(m.SearchMatches) > 0 && m.SearchCursor < len(m.SearchMatches) {
			best = m.SearchMatches[m.SearchCursor]
		}
		b.WriteString(wrapWidthSafe(fmt.Sprintf("(reverse-i-search)`%s': %s", m.SearchQuery, best), width))
		b.WriteByte('\n')
	}

	if m.StatusNotice != "" {
		b.WriteString(wrapWidthSafe("notice: "+m.StatusNotice, width))
		b.WriteByte('\n')
	}

	// Input prompt line.
	promptPrefix := "> "
	if m.Running {
		promptPrefix = "[running Enter=steer Alt+Enter=follow-up Esc=stop] > "
		if narrow {
			promptPrefix = "[run] > "
		}
	}
	b.WriteString(wrapWidthSafe(promptPrefix+m.Input, width))
	return b.String()
}

func (m *TUIModel) renderApprovalCard(width int, plain bool) string {
	req := m.PendingApproval
	var b strings.Builder
	b.WriteString("=== APPROVAL REQUIRED ===\n")
	fmt.Fprintf(&b, "Tool: %s | Risk: %s\n", req.ToolName, req.RiskLevel)
	if req.Reason != "" {
		fmt.Fprintf(&b, "Reason: %s\n", m.redactStr(req.Reason))
	}
	for _, item := range req.Items {
		if item.Resource != "" {
			fmt.Fprintf(&b, "Target: %s (%s)\n", m.redactStr(item.Resource), item.Action)
		}
		if item.Summary != "" {
			fmt.Fprintf(&b, "Args: %s\n", m.redactStr(item.Summary))
		}
	}
	b.WriteString("[y] Allow Once  [s] Allow Session  [n] Deny")
	out := wrapWidthSafe(b.String(), width)
	if !plain {
		return lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).Render(out)
	}
	return out
}

func (m *TUIModel) renderAskUserCard(width int) string {
	st := m.PendingAskUser
	questions := st.Payload.Questions
	var b strings.Builder
	if st.OnSummary {
		fmt.Fprintf(&b, "=== CLARIFICATION SUMMARY (%d questions) ===\n", len(questions))
		for _, q := range questions {
			var vals []string
			for _, opt := range q.Options {
				if st.Selected[q.ID][opt.ID] {
					vals = append(vals, opt.Label)
				}
			}
			if ft := strings.TrimSpace(st.FreeText[q.ID]); ft != "" {
				vals = append(vals, ft)
			}
			fmt.Fprintf(&b, "- %s: %s\n", q.Prompt, strings.Join(vals, ", "))
		}
		b.WriteString("[Enter] Submit  [Left/Shift+Tab] Back")
		return wrapWidthSafe(b.String(), width)
	}

	q := questions[st.Page]
	fmt.Fprintf(&b, "=== QUESTION %d/%d ===\n%s\n", st.Page+1, len(questions), q.Prompt)
	for i, opt := range q.Options {
		cursor := " "
		if i == st.Cursor {
			cursor = ">"
		}
		mark := "[ ]"
		if st.Selected[q.ID][opt.ID] {
			mark = "[x]"
		}
		fmt.Fprintf(&b, "%s %s %s\n", cursor, mark, opt.Label)
	}
	if st.FreeTextMode {
		fmt.Fprintf(&b, "Note: %s_\n", st.FreeText[q.ID])
	}
	b.WriteString("[j/k] Move  [Space] Select  [t] Note  [Tab/Enter] Next")
	return wrapWidthSafe(b.String(), width)
}

// wrapWidthSafe wraps text by rune count to maxWidth columns without ever panicking on narrow terminals.
func wrapWidthSafe(s string, maxWidth int) string {
	if maxWidth < 8 {
		maxWidth = 8
	}
	lines := strings.Split(s, "\n")
	var out []string
	for _, line := range lines {
		runes := []rune(line)
		if len(runes) <= maxWidth {
			out = append(out, line)
			continue
		}
		for len(runes) > maxWidth {
			out = append(out, string(runes[:maxWidth]))
			runes = runes[maxWidth:]
		}
		if len(runes) > 0 {
			out = append(out, string(runes))
		}
	}
	return strings.Join(out, "\n")
}

func (a *cliApp) runInteractiveTUI(rc *ResolvedCLIContext) error {
	noColor := false
	if v, ok := a.lookupEnv("NO_COLOR"); ok && strings.TrimSpace(v) != "" {
		noColor = true
	}
	dumbMode := false
	if v, ok := a.lookupEnv("TERM"); ok && strings.EqualFold(strings.TrimSpace(v), "dumb") {
		dumbMode = true
	}

	var rt *gag.Runtime
	var sess *gag.Session
	if a.deps.RuntimeFactory != nil || strings.TrimSpace(rc.Config.BaseURL) != "" {
		var err error
		rt, err = a.createRuntime(a.ctx, rc, rc.Flags.Ephemeral)
		if err != nil {
			return err
		}
		defer func() {
			shCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = rt.Shutdown(shCtx)
		}()
		sess, err = a.openOrCreateSession(a.ctx, rt, rc)
		if err != nil {
			return err
		}
	}

	cmdReg, _ := hooks.NewCommandRegistry(hooks.CommandRegistryConfig{
		WorkspaceRoot: rc.RepoRoot,
		UserConfigDir: rc.ConfigDir,
		Redactor:      rc.Redactor,
	})
	if cmdReg != nil {
		_ = cmdReg.Discover()
	}
	skillCat, _ := a.discoverSkillCatalog()

	model := NewTUIModel(TUIOptions{
		Context:         a.ctx,
		Runtime:         rt,
		Session:         sess,
		ResolvedCtx:     rc,
		CommandRegistry: cmdReg,
		SkillCatalog:    skillCat,
		EditorFunc:      a.deps.EditorFunc,
		ShellExecFunc:   a.deps.ShellExecFunc,
		ClipboardFunc:   a.deps.ClipboardFunc,
		Out:             a.io.Out,
		NoColor:         noColor,
		DumbMode:        dumbMode,
		Clock:           a.deps.Clock,
	})

	// Linear plain-text loop when TERM=dumb (no Alt-Screen, no ANSI cursor control).
	if dumbMode {
		return runDumbInteractiveLoop(model, a.io.In, a.io.Out)
	}

	progOpts := []tea.ProgramOption{
		tea.WithContext(a.ctx),
		tea.WithInput(a.io.In),
		tea.WithOutput(a.io.Out),
	}
	if !noColor {
		progOpts = append(progOpts, tea.WithAltScreen())
	}
	prog := tea.NewProgram(model, progOpts...)
	_, err := prog.Run()
	return err
}

func runDumbInteractiveLoop(m *TUIModel, in io.Reader, out io.Writer) error {
	_, _ = fmt.Fprintln(out, m.View())
	sc := bufio.NewScanner(in)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		m.Input = line
		_, cmd := m.submitInput()
		if cmd != nil {
			msg := cmd()
			if msg != nil {
				m.Update(msg)
			}
		}
		_, _ = fmt.Fprintln(out, m.View())
		if m.Quitting {
			return nil
		}
	}
	return sc.Err()
}

func encodeBase64Std(s string) string {
	return base64.StdEncoding.EncodeToString([]byte(s))
}

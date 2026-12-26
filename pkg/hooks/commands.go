package hooks

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	"github.com/peter061112/gag/pkg/security/redactor"
)

// DefaultMaxFileRefBytes caps each expanded @file inline reference (24 KiB).
const DefaultMaxFileRefBytes = 24 * 1024

// Protected builtin slash commands that custom templates cannot silently override (FUN-128 §2.4).
var builtinCommands = map[string]struct{}{
	"status":  {},
	"model":   {},
	"effort":  {},
	"tools":   {},
	"tree":    {},
	"fork":    {},
	"compact": {},
	"rewind":  {},
	"help":    {},
	"clear":   {},
	"exit":    {},
}

// CommandMeta holds the YAML frontmatter metadata indexed at startup (zero body preloading).
type CommandMeta struct {
	Name         string   `yaml:"-" json:"name"`
	Source       string   `yaml:"-" json:"source"` // "repo" or "user"
	FilePath     string   `yaml:"-" json:"file_path"`
	Description  string   `yaml:"description" json:"description,omitempty"`
	ArgumentHint string   `yaml:"argument_hint" json:"argument_hint,omitempty"`
	Model        string   `yaml:"model" json:"model,omitempty"`
	Effort       string   `yaml:"effort" json:"effort,omitempty"`
	Profile      string   `yaml:"profile" json:"profile,omitempty"`
	AllowedTools []string `yaml:"allowed_tools" json:"allowed_tools,omitempty"`
}

// CommandDiagnostic records non-fatal discovery warnings (e.g. collision with builtin command).
type CommandDiagnostic struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// SlashCommandItem is the UI menu representation shared across TUI and @gag/ui <SlashCommandMenu>.
type SlashCommandItem struct {
	SlashName    string `json:"slash_name"`
	Name         string `json:"name"`
	Description  string `json:"description,omitempty"`
	ArgumentHint string `json:"argument_hint,omitempty"`
	Source       string `json:"source"`
}

// ACPCommandUpdate mirrors the ACP available_commands_update payload schema.
type ACPCommandUpdate struct {
	Name         string `json:"name"`
	Description  string `json:"description,omitempty"`
	ArgumentHint string `json:"argument_hint,omitempty"`
}

// CommandSyncSnapshot delivers consistent synchronized command lists across all 4 surfaces
// (TUI menu, Shell autocomplete, ACP available_commands_update, Web UI <SlashCommandMenu>).
type CommandSyncSnapshot struct {
	TUIMenu          []SlashCommandItem `json:"tui_menu"`
	ShellCompletions []string           `json:"shell_completions"`
	ACPCommands      []ACPCommandUpdate `json:"acp_commands"`
	WebUIMenu        []SlashCommandItem `json:"web_ui_menu"`
}

// RenderedCommand is the expanded result of invoking a custom parameterized /command template.
type RenderedCommand struct {
	Meta                  CommandMeta `json:"meta"`
	Prompt                string      `json:"prompt"`
	EffectiveAllowedTools []string    `json:"effective_allowed_tools,omitempty"`
}

type commandEntry struct {
	meta       CommandMeta
	bodyLoaded bool
	body       string
}

// CommandRegistryConfig configures dual-domain custom /command discovery and @file expansion.
type CommandRegistryConfig struct {
	WorkspaceRoot   string
	UserConfigDir   string // defaults to ~/.config/gag when empty
	MaxFileRefBytes int
	Redactor        *redactor.Redactor
}

// CommandRegistry discovers, indexes (frontmatter-only, lazy body), syncs across 4 surfaces,
// and renders parameterized /command templates with controlled @file references and empty-value
// Chinese dangling punctuation cleanup.
type CommandRegistry struct {
	cfg       CommandRegistryConfig
	canonRoot string
	redactor  *redactor.Redactor

	mu          sync.RWMutex
	commands    map[string]*commandEntry
	diagnostics []CommandDiagnostic
}

// NewCommandRegistry constructs a CommandRegistry for WorkspaceRoot and UserConfigDir.
func NewCommandRegistry(cfg CommandRegistryConfig) (*CommandRegistry, error) {
	if cfg.MaxFileRefBytes <= 0 {
		cfg.MaxFileRefBytes = DefaultMaxFileRefBytes
	}
	red := cfg.Redactor
	if red == nil {
		red = redactor.New()
	}
	var canonRoot string
	if strings.TrimSpace(cfg.WorkspaceRoot) != "" {
		abs, err := filepath.Abs(cfg.WorkspaceRoot)
		if err != nil {
			return nil, fmt.Errorf("hooks: resolve workspace root: %w", err)
		}
		if resolved, err := filepath.EvalSymlinks(abs); err == nil {
			canonRoot = resolved
		} else {
			canonRoot = abs
		}
	}
	return &CommandRegistry{
		cfg:       cfg,
		canonRoot: canonRoot,
		redactor:  red,
		commands:  make(map[string]*commandEntry),
	}, nil
}

// Discover scans user-level (<UserConfigDir>/commands/**/*.md) then repo-level
// (<WorkspaceRoot>/.gag/commands/**/*.md), indexing ONLY YAML frontmatter (lazy body loading
// for 0 Zone 2 startup token overhead). Repo-level commands override user-level commands;
// builtin command names are protected with diagnostic warnings.
func (r *CommandRegistry) Discover() error {
	discovered := make(map[string]*commandEntry)
	var diags []CommandDiagnostic

	userDir := strings.TrimSpace(r.cfg.UserConfigDir)
	if userDir == "" {
		if home, err := os.UserHomeDir(); err == nil {
			userDir = filepath.Join(home, ".config", "gag")
		}
	}
	if userDir != "" {
		if err := r.scanCommandsDir(filepath.Join(userDir, "commands"), "user", discovered, &diags); err != nil {
			return err
		}
	}
	if strings.TrimSpace(r.cfg.WorkspaceRoot) != "" {
		if err := r.scanCommandsDir(filepath.Join(r.cfg.WorkspaceRoot, ".gag", "commands"), "repo", discovered, &diags); err != nil {
			return err
		}
	}

	r.mu.Lock()
	r.commands = discovered
	r.diagnostics = diags
	r.mu.Unlock()
	return nil
}

func (r *CommandRegistry) scanCommandsDir(rootDir, source string, out map[string]*commandEntry, diags *[]CommandDiagnostic) error {
	info, err := os.Stat(rootDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if !info.IsDir() {
		return nil
	}

	return filepath.WalkDir(rootDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !strings.HasSuffix(strings.ToLower(d.Name()), ".md") {
			return nil
		}
		rel, err := filepath.Rel(rootDir, path)
		if err != nil {
			return err
		}
		cmdName := commandNameFromRelPath(rel)
		if cmdName == "" {
			return nil
		}

		if _, isBuiltin := builtinCommands[cmdName]; isBuiltin {
			*diags = append(*diags, CommandDiagnostic{
				Name:    cmdName,
				Path:    path,
				Code:    "builtin_collision",
				Message: fmt.Sprintf("custom command /%s conflicts with protected builtin command and was ignored", cmdName),
			})
			return nil
		}

		meta, err := parseFrontmatterOnly(path)
		if err != nil {
			*diags = append(*diags, CommandDiagnostic{
				Name:    cmdName,
				Path:    path,
				Code:    "invalid_frontmatter",
				Message: err.Error(),
			})
			return nil
		}
		meta.Name = cmdName
		meta.Source = source
		meta.FilePath = path

		out[cmdName] = &commandEntry{
			meta:       meta,
			bodyLoaded: false,
		}
		return nil
	})
}

func commandNameFromRelPath(rel string) string {
	noExt := strings.TrimSuffix(filepath.ToSlash(rel), filepath.Ext(rel))
	parts := strings.Split(noExt, "/")
	clean := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" && p != "." {
			clean = append(clean, p)
		}
	}
	return strings.Join(clean, ":")
}

// parseFrontmatterOnly reads ONLY the leading YAML frontmatter block without storing body text.
func parseFrontmatterOnly(path string) (CommandMeta, error) {
	f, err := os.Open(path)
	if err != nil {
		return CommandMeta{}, err
	}
	defer f.Close()

	// Bounded frontmatter prefix read (8 KiB max for metadata header).
	buf := make([]byte, 8192)
	n, _ := f.Read(buf)
	prefix := string(buf[:n])
	fmText, _, hasFM := splitFrontmatter(prefix)
	if !hasFM {
		return CommandMeta{}, nil
	}
	var meta CommandMeta
	if err := yaml.Unmarshal([]byte(fmText), &meta); err != nil {
		return CommandMeta{}, fmt.Errorf("parse frontmatter in %s: %w", path, err)
	}
	return meta, nil
}

func splitFrontmatter(content string) (frontmatter string, body string, hasFrontmatter bool) {
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	if !strings.HasPrefix(normalized, "---\n") {
		return "", normalized, false
	}
	rest := normalized[len("---\n"):]
	idx := strings.Index(rest, "\n---")
	if idx < 0 {
		return "", normalized, false
	}
	fm := rest[:idx]
	after := rest[idx+len("\n---"):]
	after = strings.TrimPrefix(after, "\n")
	return fm, after, true
}

// List returns all discovered command metadata sorted deterministically by name.
func (r *CommandRegistry) List() []CommandMeta {
	r.mu.RLock()
	defer r.mu.RUnlock()
	names := make([]string, 0, len(r.commands))
	for n := range r.commands {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]CommandMeta, len(names))
	for i, n := range names {
		out[i] = r.commands[n].meta
	}
	return out
}

// Diagnostics returns non-fatal warnings collected during the last Discover call.
func (r *CommandRegistry) Diagnostics() []CommandDiagnostic {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]CommandDiagnostic, len(r.diagnostics))
	copy(out, r.diagnostics)
	return out
}

// IsBodyLoaded reports whether the markdown body for command name has been lazily read yet.
func (r *CommandRegistry) IsBodyLoaded(name string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if e, ok := r.commands[strings.TrimPrefix(name, "/")]; ok {
		return e.bodyLoaded
	}
	return false
}

// SyncExports produces identical, deterministic command snapshots across all 4 surfaces:
// TUI menu, Shell autocomplete, ACP available_commands_update, and Web UI <SlashCommandMenu>.
func (r *CommandRegistry) SyncExports() CommandSyncSnapshot {
	metas := r.List()
	snap := CommandSyncSnapshot{
		TUIMenu:          make([]SlashCommandItem, len(metas)),
		ShellCompletions: make([]string, len(metas)),
		ACPCommands:      make([]ACPCommandUpdate, len(metas)),
		WebUIMenu:        make([]SlashCommandItem, len(metas)),
	}
	for i, m := range metas {
		item := SlashCommandItem{
			SlashName:    "/" + m.Name,
			Name:         m.Name,
			Description:  m.Description,
			ArgumentHint: m.ArgumentHint,
			Source:       m.Source,
		}
		snap.TUIMenu[i] = item
		snap.WebUIMenu[i] = item
		snap.ShellCompletions[i] = "/" + m.Name
		snap.ACPCommands[i] = ACPCommandUpdate{
			Name:         m.Name,
			Description:  m.Description,
			ArgumentHint: m.ArgumentHint,
		}
	}
	return snap
}

// NarrowAllowedTools intersects a custom command's allowed_tools with the active effective policy
// tool list so a /command template can ONLY narrow permissions and NEVER widen policy deny rules.
func NarrowAllowedTools(effectivePolicy []string, cmdAllowed []string) []string {
	if len(cmdAllowed) == 0 {
		out := make([]string, len(effectivePolicy))
		copy(out, effectivePolicy)
		return out
	}
	allowedSet := make(map[string]struct{}, len(cmdAllowed))
	for _, t := range cmdAllowed {
		allowedSet[strings.TrimSpace(t)] = struct{}{}
	}
	var narrowed []string
	for _, t := range effectivePolicy {
		if _, ok := allowedSet[t]; ok {
			narrowed = append(narrowed, t)
		}
	}
	return narrowed
}

// Render lazily loads the template body for name, interpolates $ARGUMENTS, $1..$9, {{var}},
// cleans dangling Chinese/English punctuation left by empty placeholders, and expands
// workspace-contained @file / @file#L10-L50 references with secret redaction.
func (r *CommandRegistry) Render(name, rawArgs string, effectivePolicyTools []string) (RenderedCommand, error) {
	key := strings.TrimPrefix(strings.TrimSpace(name), "/")
	r.mu.Lock()
	entry, ok := r.commands[key]
	if !ok {
		r.mu.Unlock()
		return RenderedCommand{}, fmt.Errorf("%w: /%s", ErrCommandNotFound, key)
	}
	if !entry.bodyLoaded {
		rawBytes, err := os.ReadFile(entry.meta.FilePath)
		if err != nil {
			r.mu.Unlock()
			return RenderedCommand{}, fmt.Errorf("hooks: load template %s: %w", entry.meta.FilePath, err)
		}
		_, body, _ := splitFrontmatter(string(rawBytes))
		entry.body = body
		entry.bodyLoaded = true
	}
	meta := entry.meta
	body := entry.body
	r.mu.Unlock()

	posArgs, namedArgs := parseCommandArgs(rawArgs)
	interpolated := interpolateTemplate(body, rawArgs, posArgs, namedArgs)
	expanded, err := r.expandFileReferences(interpolated)
	if err != nil {
		return RenderedCommand{}, err
	}

	return RenderedCommand{
		Meta:                  meta,
		Prompt:                strings.TrimSpace(expanded),
		EffectiveAllowedTools: NarrowAllowedTools(effectivePolicyTools, meta.AllowedTools),
	}, nil
}

// parseCommandArgs splits rawArgs respecting quotes ("...", '...') and extracts named k=v / --var k=v.
func parseCommandArgs(rawArgs string) (positional []string, named map[string]string) {
	named = make(map[string]string)
	tokens := splitShellWords(rawArgs)
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if tok == "--var" && i+1 < len(tokens) {
			i++
			if k, v, ok := strings.Cut(tokens[i], "="); ok && k != "" {
				named[k] = v
				continue
			}
		}
		if k, v, ok := strings.Cut(tok, "="); ok && isValidVarName(k) {
			named[k] = v
			continue
		}
		positional = append(positional, tok)
	}
	return positional, named
}

func splitShellWords(s string) []string {
	var out []string
	var cur strings.Builder
	inSingle, inDouble := false, false
	hasToken := false

	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case inSingle:
			if c == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(c)
			}
		case inDouble:
			if c == '\\' && i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
			} else if c == '"' {
				inDouble = false
			} else {
				cur.WriteByte(c)
			}
		default:
			switch c {
			case '\'':
				inSingle = true
				hasToken = true
			case '"':
				inDouble = true
				hasToken = true
			case ' ', '\t', '\r', '\n':
				if hasToken {
					out = append(out, cur.String())
					cur.Reset()
					hasToken = false
				}
			default:
				cur.WriteByte(c)
				hasToken = true
			}
		}
	}
	if hasToken {
		out = append(out, cur.String())
	}
	return out
}

func isValidVarName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || (i > 0 && ((c >= '0' && c <= '9') || c == '-'))
		if !ok {
			return false
		}
	}
	return true
}

const emptyPlaceholderSentinel = "\uE000"

var (
	reNamedVar   = regexp.MustCompile(`\{\{\s*([a-zA-Z_][a-zA-Z0-9_-]*)\s*\}\}`)
	rePositional = regexp.MustCompile(`\$([1-9])\b`)
)

// interpolateTemplate substitutes $ARGUMENTS, $1..$9, and {{var}}, marking empty substitutions
// with a private-use sentinel so ONLY dangling punctuation adjacent to empty values is cleaned.
func interpolateTemplate(tmpl, rawArgs string, posArgs []string, named map[string]string) string {
	rep := func(val string) string {
		if strings.TrimSpace(val) == "" {
			return emptyPlaceholderSentinel
		}
		return val
	}

	out := strings.ReplaceAll(tmpl, "$ARGUMENTS", rep(strings.TrimSpace(rawArgs)))
	out = rePositional.ReplaceAllStringFunc(out, func(m string) string {
		idx := int(m[1] - '1')
		if idx >= 0 && idx < len(posArgs) {
			return rep(posArgs[idx])
		}
		return emptyPlaceholderSentinel
	})
	out = reNamedVar.ReplaceAllStringFunc(out, func(m string) string {
		sub := reNamedVar.FindStringSubmatch(m)
		if len(sub) == 2 {
			return rep(named[sub[1]])
		}
		return emptyPlaceholderSentinel
	})

	return cleanEmptyPlaceholderPunctuation(out)
}

var (
	// Empty paired Chinese & English brackets enclosing only whitespace + sentinel.
	reEmptyBrackets = regexp.MustCompile(`(?:（[ \t]*\x{E000}[ \t]*）|\([ \t]*\x{E000}[ \t]*\)|【[ \t]*\x{E000}[ \t]*】|\[[ \t]*\x{E000}[ \t]*\]|「[ \t]*\x{E000}[ \t]*」|『[ \t]*\x{E000}[ \t]*』|《[ \t]*\x{E000}[ \t]*》)`)
	// Dangling colon/comma/semicolon immediately before sentinel followed by terminal punctuation or end of line.
	reDanglingBeforeTerminal = regexp.MustCompile(`[：:，,、；;][ \t]*\x{E000}+([ \t]*(?:[。！？.!?]|$|\n))`)
	// Duplicate adjacent Chinese/English punctuation bridged by sentinel (e.g. "，\uE000，" -> "，").
	reDuplicateCommaCN = regexp.MustCompile(`，[ \t]*\x{E000}+[ \t]*，`)
	reDuplicateStopCN  = regexp.MustCompile(`。[ \t]*\x{E000}+[ \t]*。`)
	reDuplicatePauseCN = regexp.MustCompile(`、[ \t]*\x{E000}+[ \t]*、`)
	reDuplicateCommaEN = regexp.MustCompile(`,[ \t]*\x{E000}+[ \t]*,`)
	// Collapsing double horizontal spaces bridged by sentinel.
	reDoubleSpaceSentinel = regexp.MustCompile(` [ \t]*\x{E000}+[ \t]* `)
)

func cleanEmptyPlaceholderPunctuation(s string) string {
	if !strings.Contains(s, emptyPlaceholderSentinel) {
		return s
	}
	prev := ""
	cur := s
	for i := 0; i < 4 && cur != prev; i++ {
		prev = cur
		cur = reEmptyBrackets.ReplaceAllString(cur, emptyPlaceholderSentinel)
		cur = reDuplicateCommaCN.ReplaceAllString(cur, "，")
		cur = reDuplicateStopCN.ReplaceAllString(cur, "。")
		cur = reDuplicatePauseCN.ReplaceAllString(cur, "、")
		cur = reDuplicateCommaEN.ReplaceAllString(cur, ",")
		cur = reDanglingBeforeTerminal.ReplaceAllString(cur, "$1")
		cur = reDoubleSpaceSentinel.ReplaceAllString(cur, " ")
	}
	return strings.ReplaceAll(cur, emptyPlaceholderSentinel, "")
}

// Matches @path/to/file or @path/to/file#L10-L50 at start of string or after whitespace/punctuation (never mid-email).
var reFileRef = regexp.MustCompile(`(^|[\s(（\[【：:,，;；])@([a-zA-Z0-9._/~-]+(?:#L\d+(?:-L?\d+)?)?)`)

func (r *CommandRegistry) expandFileReferences(text string) (string, error) {
	if !strings.ContainsRune(text, '@') {
		return text, nil
	}
	matches := reFileRef.FindAllStringSubmatchIndex(text, -1)
	if len(matches) == 0 {
		return text, nil
	}

	var b strings.Builder
	cursor := 0
	for _, loc := range matches {
		prefixEnd := loc[3]
		refRaw := text[loc[4]:loc[5]]
		b.WriteString(text[cursor:prefixEnd])

		snippet, err := r.loadFileRef(refRaw)
		if err != nil {
			return "", err
		}
		b.WriteString(snippet)
		cursor = loc[5]
	}
	b.WriteString(text[cursor:])
	return b.String(), nil
}

func (r *CommandRegistry) loadFileRef(refRaw string) (string, error) {
	pathPart := refRaw
	startLine, endLine := 0, 0
	if hashIdx := strings.Index(refRaw, "#L"); hashIdx > 0 {
		pathPart = refRaw[:hashIdx]
		rangeSpec := refRaw[hashIdx+2:]
		if dashIdx := strings.IndexByte(rangeSpec, '-'); dashIdx >= 0 {
			s, err1 := strconv.Atoi(rangeSpec[:dashIdx])
			eStr := strings.TrimPrefix(rangeSpec[dashIdx+1:], "L")
			e, err2 := strconv.Atoi(eStr)
			if err1 == nil && err2 == nil && s > 0 && e >= s {
				startLine, endLine = s, e
			}
		} else if s, err := strconv.Atoi(rangeSpec); err == nil && s > 0 {
			startLine, endLine = s, s
		}
	}

	if r.canonRoot == "" {
		return "", fmt.Errorf("%w: workspace root not configured for @%s", ErrSecurityBlocked, refRaw)
	}
	if strings.HasPrefix(pathPart, "/") || strings.HasPrefix(pathPart, "~") || strings.ContainsRune(pathPart, '\x00') {
		return "", fmt.Errorf("%w: absolute or invalid path @%s forbidden", ErrSecurityBlocked, refRaw)
	}
	if isSensitiveFileRef(pathPart) {
		return "", fmt.Errorf("%w: sensitive file @%s is blacklisted", ErrSecurityBlocked, refRaw)
	}

	joined := filepath.Join(r.canonRoot, filepath.Clean(pathPart))
	resolved, err := filepath.EvalSymlinks(joined)
	if err != nil {
		if os.IsNotExist(err) {
			// Check lexical escape before returning not-exist.
			if !isStrictlyInsideRoot(r.canonRoot, joined) {
				return "", fmt.Errorf("%w: path escape @%s forbidden", ErrSecurityBlocked, refRaw)
			}
			return "", fmt.Errorf("hooks: referenced file @%s not found: %w", refRaw, err)
		}
		return "", fmt.Errorf("%w: cannot resolve @%s: %v", ErrSecurityBlocked, refRaw, err)
	}

	if !isStrictlyInsideRoot(r.canonRoot, resolved) {
		return "", fmt.Errorf("%w: @%s escapes workspace root", ErrSecurityBlocked, refRaw)
	}
	if isSensitiveFileRef(resolved) {
		return "", fmt.Errorf("%w: sensitive file target @%s is blacklisted", ErrSecurityBlocked, refRaw)
	}

	data, err := os.ReadFile(resolved)
	if err != nil {
		return "", err
	}
	// Reject binary files containing NUL bytes in the first 8 KiB.
	sampleLen := len(data)
	if sampleLen > 8192 {
		sampleLen = 8192
	}
	if bytes.IndexByte(data[:sampleLen], 0) >= 0 {
		return "", fmt.Errorf("%w: @%s contains binary NUL bytes", ErrBinaryFile, refRaw)
	}

	content := string(data)
	if startLine > 0 {
		lines := strings.Split(strings.TrimSuffix(strings.ReplaceAll(content, "\r\n", "\n"), "\n"), "\n")
		if startLine <= len(lines) {
			hi := endLine
			if hi > len(lines) {
				hi = len(lines)
			}
			content = strings.Join(lines[startLine-1:hi], "\n")
		} else {
			content = ""
		}
	}

	safeContent := TruncateAndRedactOutput(r.redactor, content, r.cfg.MaxFileRefBytes)
	return fmt.Sprintf("```%s\n%s\n```", refRaw, safeContent), nil
}

func isStrictlyInsideRoot(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	return rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func isSensitiveFileRef(path string) bool {
	slash := strings.ToLower(filepath.ToSlash(path))
	base := strings.ToLower(filepath.Base(slash))
	switch {
	case base == ".env" || strings.HasPrefix(base, ".env."):
		return true
	case strings.HasSuffix(base, ".pem") || strings.HasSuffix(base, ".key") || strings.HasSuffix(base, ".p12") || strings.HasSuffix(base, ".pfx"):
		return true
	case base == "id_rsa" || base == "id_ed25519" || base == "id_ecdsa" || base == "credentials.json" || base == ".netrc" || base == ".npmrc":
		return true
	case strings.HasPrefix(base, "secrets.") || strings.HasPrefix(base, "secret."):
		return true
	case strings.HasSuffix(slash, "/.git/config") || slash == ".git/config":
		return true
	case strings.Contains(slash, "/etc/passwd") || strings.Contains(slash, "/etc/shadow"):
		return true
	default:
		return false
	}
}

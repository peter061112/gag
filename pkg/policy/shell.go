package policy

import (
	"errors"
	"fmt"
	"strings"
)

// Sentinel errors returned by ParseShellCommands for malformed or unsafe shell syntax.
var (
	ErrEmptyShellCommand = errors.New("policy/shell: empty command")
	ErrUnclosedQuote     = errors.New("policy/shell: unclosed quote")
	ErrUnclosedGroup     = errors.New("policy/shell: unclosed subshell or group")
	ErrUnclosedSubst     = errors.New("policy/shell: unclosed command substitution")
	ErrUnexpectedToken   = errors.New("policy/shell: unexpected operator or token")
	ErrMissingRedirect   = errors.New("policy/shell: missing redirection target")
	ErrMaxNestingDepth   = errors.New("policy/shell: maximum nesting depth exceeded")
)

const maxShellNestingDepth = 16

// Redirection represents a parsed POSIX I/O redirection attached to a shell command.
type Redirection struct {
	FD       string `json:"fd,omitempty"`
	Operator string `json:"operator"`
	Target   string `json:"target"`
	IsWrite  bool   `json:"is_write"`
}

// ParsedCommand represents a single atomic command extracted from a compound shell line.
type ParsedCommand struct {
	Raw            string        `json:"raw"`
	EnvAssignments []string      `json:"env_assignments,omitempty"`
	Name           string        `json:"name"`
	Args           []string      `json:"args,omitempty"`
	Redirections   []Redirection `json:"redirections,omitempty"`
	Subshell       bool          `json:"subshell,omitempty"`
	CommandSubst   bool          `json:"command_subst,omitempty"`
}

// CanonicalString returns the normalized "<name> <arg1> <arg2>..." representation.
func (c ParsedCommand) CanonicalString() string {
	if len(c.Args) == 0 {
		return c.Name
	}
	return c.Name + " " + strings.Join(c.Args, " ")
}

// ShellParseResult captures all extracted atomic sub-commands, redirections,
// and Fail-Closed dynamic execution indicators from a POSIX shell command string.
type ShellParseResult struct {
	Commands     []ParsedCommand `json:"commands"`
	Redirections []Redirection   `json:"redirections,omitempty"`
	Warnings     []string        `json:"warnings,omitempty"`
	DynamicExec  bool            `json:"dynamic_exec,omitempty"`
}

type shellTokenKind int

const (
	tokWord shellTokenKind = iota
	tokOp
	tokRedir
	tokSubshell
	tokBraceGroup
)

type shellToken struct {
	kind          shellTokenKind
	text          string
	fd            string
	embeddedCmds  []string // command/process substitutions extracted inside this word
	hasVarHeading bool     // true when unquoted variable expansion starts this word
}

type shellParser struct {
	depth        int
	commands     []ParsedCommand
	redirections []Redirection
	warnings     []string
	dynamicExec  bool
}

// ParseShellCommands lexes and recursively decomposes a POSIX shell command line
// across &&, ||, ;, |, |&, &, newlines, subshells (...), brace groups {...},
// command substitutions $(...) and backticks `...`, process substitutions <(...)/(...),
// I/O redirections, environment assignments, and quoted strings.
//
// Any malformed/unclosed syntax returns a non-nil error so callers Fail-Closed.
func ParseShellCommands(input string) (*ShellParseResult, error) {
	p := &shellParser{}
	if err := p.parse(input, false, false); err != nil {
		return nil, err
	}
	if len(p.commands) == 0 && !p.dynamicExec {
		return nil, ErrEmptyShellCommand
	}
	return &ShellParseResult{
		Commands:     p.commands,
		Redirections: p.redirections,
		Warnings:     p.warnings,
		DynamicExec:  p.dynamicExec,
	}, nil
}

func (p *shellParser) addWarning(msg string) {
	p.warnings = append(p.warnings, msg)
}

func (p *shellParser) parse(src string, inSubshell, inSubst bool) error {
	p.depth++
	if p.depth > maxShellNestingDepth {
		return ErrMaxNestingDepth
	}
	defer func() { p.depth-- }()

	tokens, err := tokenizeShell(src)
	if err != nil {
		return err
	}
	if len(tokens) == 0 {
		return nil
	}

	var curWords []shellToken
	var curRedirs []Redirection
	prevWasPipe := false
	expectCmdAfterOp := false

	flushCommand := func(followedByPipe bool) error {
		if len(curWords) == 0 && len(curRedirs) == 0 {
			return nil
		}

		// Collect embedded substitutions from all words in this command.
		for _, w := range curWords {
			for _, sub := range w.embeddedCmds {
				if err := p.parse(sub, false, true); err != nil {
					return err
				}
			}
		}

		var envAssigns []string
		cmdIdx := 0
		for cmdIdx < len(curWords) && isEnvAssignment(curWords[cmdIdx].text) {
			envAssigns = append(envAssigns, curWords[cmdIdx].text)
			cmdIdx++
		}

		if cmdIdx >= len(curWords) {
			// Pure env assignments or standalone redirections.
			if len(curRedirs) > 0 {
				cmd := ParsedCommand{
					Raw:            strings.Join(envAssigns, " "),
					EnvAssignments: envAssigns,
					Redirections:   curRedirs,
					Subshell:       inSubshell,
					CommandSubst:   inSubst,
				}
				p.commands = append(p.commands, cmd)
			}
			curWords = nil
			curRedirs = nil
			prevWasPipe = followedByPipe
			return nil
		}

		headTok := curWords[cmdIdx]
		name := headTok.text
		args := make([]string, 0, len(curWords)-cmdIdx-1)
		for i := cmdIdx + 1; i < len(curWords); i++ {
			args = append(args, curWords[i].text)
		}

		cmd := ParsedCommand{
			Raw:            buildRawCommand(envAssigns, name, args),
			EnvAssignments: envAssigns,
			Name:           name,
			Args:           args,
			Redirections:   curRedirs,
			Subshell:       inSubshell,
			CommandSubst:   inSubst,
		}
		p.commands = append(p.commands, cmd)

		// Detect dynamic/indirect execution patterns for Fail-Closed escalation.
		baseName := baseCommandName(name)
		if headTok.hasVarHeading || strings.HasPrefix(name, "$") {
			p.dynamicExec = true
			p.addWarning(fmt.Sprintf("variable expansion used as command head: %q", name))
		}
		switch baseName {
		case "eval":
			p.dynamicExec = true
			p.addWarning("dynamic indirect execution via eval")
		case "source", ".":
			p.dynamicExec = true
			p.addWarning("indirect script sourcing via " + baseName)
		}
		if prevWasPipe && isShellOrInterpreter(baseName) {
			p.dynamicExec = true
			p.addWarning(fmt.Sprintf("piped input executed by interpreter %q", baseName))
		}

		// Inspect shell -c "inner command" wrappers (e.g., sh -c "ls && rm -rf /").
		if isPOSIXShell(baseName) {
			for i := 0; i < len(args); i++ {
				if args[i] == "-c" || args[i] == "-lc" || args[i] == "-ec" {
					if i+1 < len(args) && strings.TrimSpace(args[i+1]) != "" {
						if err := p.parse(args[i+1], true, false); err != nil {
							return err
						}
					} else {
						p.dynamicExec = true
						p.addWarning(fmt.Sprintf("%s %s missing inline script", baseName, args[i]))
					}
					break
				}
			}
		}

		// Inspect transparent command wrappers such as `env VAR=val cmd ...` or `command cmd ...`.
		if baseName == "env" || baseName == "command" || baseName == "nohup" {
			if inner := extractWrappedCommand(baseName, args); inner != "" {
				if err := p.parse(inner, inSubshell, inSubst); err != nil {
					return err
				}
			}
		}

		curWords = nil
		curRedirs = nil
		prevWasPipe = followedByPipe
		return nil
	}

	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		switch tok.kind {
		case tokOp:
			if tok.text == "\n" || tok.text == ";" || tok.text == "&" {
				if len(curWords) == 0 && len(curRedirs) == 0 {
					if tok.text == ";" || tok.text == "&" {
						return fmt.Errorf("%w: leading or duplicate %q", ErrUnexpectedToken, tok.text)
					}
					continue
				}
				if err := flushCommand(false); err != nil {
					return err
				}
				expectCmdAfterOp = false
				continue
			}

			// Binary operators (&&, ||, |, |&) require a left-hand command and a right-hand command.
			if len(curWords) == 0 && len(curRedirs) == 0 && !expectCmdAfterOp && len(p.commands) == 0 {
				return fmt.Errorf("%w: operator %q without left-hand command", ErrUnexpectedToken, tok.text)
			}
			isPipe := tok.text == "|" || tok.text == "|&"
			if err := flushCommand(isPipe); err != nil {
				return err
			}
			expectCmdAfterOp = true

		case tokRedir:
			if i+1 >= len(tokens) || tokens[i+1].kind != tokWord {
				return fmt.Errorf("%w: after %q", ErrMissingRedirect, tok.text)
			}
			targetTok := tokens[i+1]
			i++
			for _, sub := range targetTok.embeddedCmds {
				if err := p.parse(sub, false, true); err != nil {
					return err
				}
			}
			isWrite := isWriteRedirection(tok.text, targetTok.text)
			r := Redirection{
				FD:       tok.fd,
				Operator: tok.text,
				Target:   targetTok.text,
				IsWrite:  isWrite,
			}
			curRedirs = append(curRedirs, r)
			p.redirections = append(p.redirections, r)
			expectCmdAfterOp = false

		case tokSubshell:
			if len(curWords) > 0 || len(curRedirs) > 0 {
				return fmt.Errorf("%w: unexpected subshell group", ErrUnexpectedToken)
			}
			if strings.TrimSpace(tok.text) == "" {
				return fmt.Errorf("%w: empty subshell", ErrUnexpectedToken)
			}
			if err := p.parse(tok.text, true, false); err != nil {
				return err
			}
			expectCmdAfterOp = false

		case tokBraceGroup:
			if len(curWords) > 0 || len(curRedirs) > 0 {
				return fmt.Errorf("%w: unexpected brace group", ErrUnexpectedToken)
			}
			if strings.TrimSpace(tok.text) == "" {
				return fmt.Errorf("%w: empty brace group", ErrUnexpectedToken)
			}
			if err := p.parse(tok.text, inSubshell, inSubst); err != nil {
				return err
			}
			expectCmdAfterOp = false

		case tokWord:
			curWords = append(curWords, tok)
			expectCmdAfterOp = false
		}
	}

	if expectCmdAfterOp && len(curWords) == 0 && len(curRedirs) == 0 {
		return fmt.Errorf("%w: trailing compound operator", ErrUnexpectedToken)
	}
	return flushCommand(false)
}

func tokenizeShell(src string) ([]shellToken, error) {
	var tokens []shellToken
	n := len(src)
	i := 0

	for i < n {
		c := src[i]

		// Horizontal whitespace.
		if c == ' ' || c == '\t' || c == '\r' {
			i++
			continue
		}

		// Newline separator.
		if c == '\n' {
			tokens = append(tokens, shellToken{kind: tokOp, text: "\n"})
			i++
			continue
		}

		// Line comment outside words/quotes.
		if c == '#' {
			for i < n && src[i] != '\n' {
				i++
			}
			continue
		}

		// Subshell group: (...) when starting a command slot.
		if c == '(' {
			inner, next, err := scanBalancedParen(src, i)
			if err != nil {
				return nil, err
			}
			tokens = append(tokens, shellToken{kind: tokSubshell, text: inner})
			i = next
			continue
		}
		if c == ')' {
			return nil, fmt.Errorf("%w: unmatched ')'", ErrUnclosedGroup)
		}

		// Brace group: { ...; } when `{` is a standalone word delimiter.
		if c == '{' && (i+1 == n || src[i+1] == ' ' || src[i+1] == '\t' || src[i+1] == '\n') {
			inner, next, err := scanBalancedBrace(src, i)
			if err != nil {
				return nil, err
			}
			tokens = append(tokens, shellToken{kind: tokBraceGroup, text: inner})
			i = next
			continue
		}
		if c == '}' && (i+1 == n || src[i+1] == ' ' || src[i+1] == '\t' || src[i+1] == '\n' || src[i+1] == ';') {
			return nil, fmt.Errorf("%w: unmatched '}'", ErrUnclosedGroup)
		}

		// Compound operators and redirections.
		if op, adv, isRedir := matchOperatorOrRedir(src, i); adv > 0 {
			if isRedir {
				tokens = append(tokens, shellToken{kind: tokRedir, text: op})
			} else {
				tokens = append(tokens, shellToken{kind: tokOp, text: op})
			}
			i += adv
			continue
		}

		// FD-prefixed redirection (e.g., 2>, 2>>, 1>&2).
		if fd, op, adv := matchFDRedir(src, i); adv > 0 {
			tokens = append(tokens, shellToken{kind: tokRedir, fd: fd, text: op})
			i += adv
			continue
		}

		// Word (may combine unquoted, single-quoted, double-quoted, $(...), `...`, <(...), >(...)).
		tok, next, err := scanWord(src, i)
		if err != nil {
			return nil, err
		}
		tokens = append(tokens, tok)
		i = next
	}

	return tokens, nil
}

func matchOperatorOrRedir(src string, i int) (op string, adv int, isRedir bool) {
	rem := src[i:]
	switch {
	case strings.HasPrefix(rem, "&&"):
		return "&&", 2, false
	case strings.HasPrefix(rem, "||"):
		return "||", 2, false
	case strings.HasPrefix(rem, "|&"):
		return "|&", 2, false
	case strings.HasPrefix(rem, ";;"):
		return ";;", 2, false
	case strings.HasPrefix(rem, "&>>"):
		return "&>>", 3, true
	case strings.HasPrefix(rem, "&>"):
		return "&>", 2, true
	case strings.HasPrefix(rem, "<<<"):
		return "<<<", 3, true
	case strings.HasPrefix(rem, "<<-"):
		return "<<-", 3, true
	case strings.HasPrefix(rem, "<<"):
		return "<<", 2, true
	case strings.HasPrefix(rem, ">>"):
		return ">>", 2, true
	case strings.HasPrefix(rem, ">|"):
		return ">|", 2, true
	case strings.HasPrefix(rem, ">&"):
		return ">&", 2, true
	case strings.HasPrefix(rem, "<&"):
		return "<&", 2, true
	case strings.HasPrefix(rem, "<>"):
		return "<>", 2, true
	case strings.HasPrefix(rem, "<(") || strings.HasPrefix(rem, ">("):
		// Process substitution is scanned as part of a word.
		return "", 0, false
	case rem[0] == '>':
		return ">", 1, true
	case rem[0] == '<':
		return "<", 1, true
	case rem[0] == '|':
		return "|", 1, false
	case rem[0] == ';':
		return ";", 1, false
	case rem[0] == '&':
		return "&", 1, false
	default:
		return "", 0, false
	}
}

func matchFDRedir(src string, i int) (fd, op string, adv int) {
	j := i
	for j < len(src) && src[j] >= '0' && src[j] <= '9' {
		j++
	}
	if j == i || j >= len(src) {
		return "", "", 0
	}
	if src[j] != '>' && src[j] != '<' {
		return "", "", 0
	}
	rOp, rAdv, isRedir := matchOperatorOrRedir(src, j)
	if !isRedir || rAdv == 0 {
		return "", "", 0
	}
	return src[i:j], rOp, (j - i) + rAdv
}

func scanWord(src string, start int) (shellToken, int, error) {
	var b strings.Builder
	var embedded []string
	n := len(src)
	i := start
	hasVarHeading := false
	firstSegment := true

	for i < n {
		c := src[i]
		// Word terminators outside quotes.
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' ||
			c == '|' || c == '&' || c == ';' || c == '(' || c == ')' {
			break
		}
		if (c == '<' || c == '>') && !(i+1 < n && src[i+1] == '(') {
			break
		}

		// Process substitution <(...) or >(...).
		if (c == '<' || c == '>') && i+1 < n && src[i+1] == '(' {
			inner, next, err := scanBalancedParen(src, i+1)
			if err != nil {
				return shellToken{}, 0, fmt.Errorf("%w: process substitution", ErrUnclosedSubst)
			}
			embedded = append(embedded, inner)
			b.WriteString(src[i:next])
			i = next
			firstSegment = false
			continue
		}

		// Backslash escape outside quotes.
		if c == '\\' {
			if i+1 >= n {
				return shellToken{}, 0, fmt.Errorf("%w: trailing backslash", ErrUnclosedQuote)
			}
			if src[i+1] == '\n' {
				i += 2
				continue
			}
			b.WriteByte(src[i+1])
			i += 2
			firstSegment = false
			continue
		}

		// Single-quoted literal segment.
		if c == '\'' {
			i++
			closed := false
			for i < n {
				if src[i] == '\'' {
					i++
					closed = true
					break
				}
				b.WriteByte(src[i])
				i++
			}
			if !closed {
				return shellToken{}, 0, fmt.Errorf("%w: unclosed single quote", ErrUnclosedQuote)
			}
			firstSegment = false
			continue
		}

		// Double-quoted segment (extracts $(...) and `...` inside!).
		if c == '"' {
			i++
			closed := false
			for i < n {
				ch := src[i]
				if ch == '"' {
					i++
					closed = true
					break
				}
				if ch == '\\' {
					if i+1 >= n {
						return shellToken{}, 0, fmt.Errorf("%w: unclosed double quote", ErrUnclosedQuote)
					}
					nextCh := src[i+1]
					if nextCh == '"' || nextCh == '\\' || nextCh == '$' || nextCh == '`' || nextCh == '\n' {
						if nextCh != '\n' {
							b.WriteByte(nextCh)
						}
						i += 2
						continue
					}
					b.WriteByte('\\')
					i++
					continue
				}
				if ch == '$' && i+1 < n && src[i+1] == '(' {
					sub, next, isArith, err := scanDollarParen(src, i)
					if err != nil {
						return shellToken{}, 0, err
					}
					if !isArith {
						embedded = append(embedded, sub)
					} else {
						// Scan arithmetic expression for any nested command substitutions.
						nested, err := extractNestedSubstitutions(sub)
						if err != nil {
							return shellToken{}, 0, err
						}
						embedded = append(embedded, nested...)
					}
					b.WriteString(src[i:next])
					i = next
					continue
				}
				if ch == '`' {
					sub, next, err := scanBacktick(src, i)
					if err != nil {
						return shellToken{}, 0, err
					}
					embedded = append(embedded, sub)
					b.WriteString(src[i:next])
					i = next
					continue
				}
				b.WriteByte(ch)
				i++
			}
			if !closed {
				return shellToken{}, 0, fmt.Errorf("%w: unclosed double quote", ErrUnclosedQuote)
			}
			firstSegment = false
			continue
		}

		// Command substitution $(...) or arithmetic expansion $((...)).
		if c == '$' && i+1 < n && src[i+1] == '(' {
			sub, next, isArith, err := scanDollarParen(src, i)
			if err != nil {
				return shellToken{}, 0, err
			}
			if !isArith {
				embedded = append(embedded, sub)
			} else {
				nested, err := extractNestedSubstitutions(sub)
				if err != nil {
					return shellToken{}, 0, err
				}
				embedded = append(embedded, nested...)
			}
			b.WriteString(src[i:next])
			i = next
			firstSegment = false
			continue
		}

		// Variable expansion at start of unquoted word ($CMD or ${CMD}).
		if c == '$' && firstSegment && i+1 < n && (isVarStart(src[i+1]) || src[i+1] == '{') {
			hasVarHeading = true
		}

		// Backtick substitution `...`.
		if c == '`' {
			sub, next, err := scanBacktick(src, i)
			if err != nil {
				return shellToken{}, 0, err
			}
			embedded = append(embedded, sub)
			b.WriteString(src[i:next])
			i = next
			firstSegment = false
			continue
		}

		b.WriteByte(c)
		i++
		firstSegment = false
	}

	return shellToken{
		kind:          tokWord,
		text:          b.String(),
		embeddedCmds:  embedded,
		hasVarHeading: hasVarHeading,
	}, i, nil
}

func scanDollarParen(src string, start int) (inner string, next int, isArith bool, err error) {
	// Arithmetic expansion $(( ... ))
	if start+2 < len(src) && src[start+2] == '(' {
		depth := 2
		i := start + 3
		for i < len(src) {
			if src[i] == '\\' && i+1 < len(src) {
				i += 2
				continue
			}
			if src[i] == '(' {
				depth++
			} else if src[i] == ')' {
				depth--
				if depth == 0 {
					return src[start+3 : i-1], i + 1, true, nil
				}
			}
			i++
		}
		return "", 0, true, fmt.Errorf("%w: unclosed $((...))", ErrUnclosedSubst)
	}

	sub, endIdx, err := scanBalancedParen(src, start+1)
	if err != nil {
		return "", 0, false, fmt.Errorf("%w: unclosed $(...)", ErrUnclosedSubst)
	}
	return sub, endIdx, false, nil
}

func scanBalancedParen(src string, openIdx int) (string, int, error) {
	depth := 1
	i := openIdx + 1
	inSingle := false
	inDouble := false

	for i < len(src) {
		c := src[i]
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			i++
			continue
		}
		if c == '\\' && i+1 < len(src) {
			i += 2
			continue
		}
		if inDouble {
			if c == '"' {
				inDouble = false
			} else if c == '$' && i+1 < len(src) && src[i+1] == '(' {
				_, next, _, err := scanDollarParen(src, i)
				if err != nil {
					return "", 0, err
				}
				i = next
				continue
			}
			i++
			continue
		}
		switch c {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return src[openIdx+1 : i], i + 1, nil
			}
		}
		i++
	}
	return "", 0, fmt.Errorf("%w: missing ')'", ErrUnclosedGroup)
}

func scanBalancedBrace(src string, openIdx int) (string, int, error) {
	depth := 1
	i := openIdx + 1
	inSingle := false
	inDouble := false

	for i < len(src) {
		c := src[i]
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			i++
			continue
		}
		if c == '\\' && i+1 < len(src) {
			i += 2
			continue
		}
		if inDouble {
			if c == '"' {
				inDouble = false
			}
			i++
			continue
		}
		switch c {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return src[openIdx+1 : i], i + 1, nil
			}
		}
		i++
	}
	return "", 0, fmt.Errorf("%w: missing '}'", ErrUnclosedGroup)
}

func scanBacktick(src string, openIdx int) (string, int, error) {
	var b strings.Builder
	i := openIdx + 1
	for i < len(src) {
		c := src[i]
		if c == '\\' && i+1 < len(src) {
			nextCh := src[i+1]
			if nextCh == '`' || nextCh == '\\' || nextCh == '$' {
				b.WriteByte(nextCh)
				i += 2
				continue
			}
		}
		if c == '`' {
			return b.String(), i + 1, nil
		}
		b.WriteByte(c)
		i++
	}
	return "", 0, fmt.Errorf("%w: unclosed backtick", ErrUnclosedSubst)
}

func extractNestedSubstitutions(expr string) ([]string, error) {
	var out []string
	for i := 0; i < len(expr); i++ {
		if expr[i] == '$' && i+1 < len(expr) && expr[i+1] == '(' {
			sub, next, isArith, err := scanDollarParen(expr, i)
			if err != nil {
				return nil, err
			}
			if !isArith {
				out = append(out, sub)
			}
			i = next - 1
		} else if expr[i] == '`' {
			sub, next, err := scanBacktick(expr, i)
			if err != nil {
				return nil, err
			}
			out = append(out, sub)
			i = next - 1
		}
	}
	return out, nil
}

func isEnvAssignment(word string) bool {
	eq := strings.IndexByte(word, '=')
	if eq <= 0 {
		return false
	}
	name := word[:eq]
	if !isVarStart(name[0]) {
		return false
	}
	for i := 1; i < len(name); i++ {
		c := name[i]
		if !(isVarStart(c) || (c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

func isVarStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
}

func isWriteRedirection(op, target string) bool {
	switch op {
	case ">", ">>", ">|", "&>", "&>>", "<>":
		return true
	case ">&":
		// >&2 or >&- is an FD dup/close; >&file writes to file.
		if target == "-" || isAllDigits(target) {
			return false
		}
		return true
	default:
		return false
	}
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func baseCommandName(name string) string {
	idx := strings.LastIndexByte(name, '/')
	if idx >= 0 {
		return name[idx+1:]
	}
	return name
}

func isPOSIXShell(base string) bool {
	switch base {
	case "sh", "bash", "zsh", "dash", "ash", "ksh":
		return true
	default:
		return false
	}
}

func isShellOrInterpreter(base string) bool {
	if isPOSIXShell(base) {
		return true
	}
	switch base {
	case "fish", "python", "python3", "perl", "ruby", "node", "awk", "lua":
		return true
	default:
		return false
	}
}

func extractWrappedCommand(wrapper string, args []string) string {
	i := 0
	for i < len(args) {
		a := args[i]
		if a == "--" {
			i++
			break
		}
		if wrapper == "env" && (isEnvAssignment(a) || strings.HasPrefix(a, "-")) {
			if a == "-u" && i+1 < len(args) {
				i += 2
				continue
			}
			i++
			continue
		}
		if (wrapper == "command" || wrapper == "nohup") && strings.HasPrefix(a, "-") {
			i++
			continue
		}
		break
	}
	if i >= len(args) {
		return ""
	}
	// Quote args with spaces when re-joining for recursive parse.
	parts := make([]string, 0, len(args)-i)
	for _, a := range args[i:] {
		if strings.ContainsAny(a, " \t'\"&|;<>()$") {
			parts = append(parts, "'"+strings.ReplaceAll(a, "'", `'\''`)+"'")
		} else {
			parts = append(parts, a)
		}
	}
	return strings.Join(parts, " ")
}

func buildRawCommand(envAssigns []string, name string, args []string) string {
	parts := make([]string, 0, len(envAssigns)+1+len(args))
	parts = append(parts, envAssigns...)
	if name != "" {
		parts = append(parts, name)
	}
	parts = append(parts, args...)
	return strings.Join(parts, " ")
}

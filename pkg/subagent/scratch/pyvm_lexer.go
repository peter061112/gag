package scratch

import (
	"fmt"
	"strings"
)

type tokenKind int

const (
	tokEOF tokenKind = iota
	tokNewline
	tokIndent
	tokDedent
	tokIdent
	tokInt
	tokFloat
	tokString
	tokFString
	// Keywords
	tokFalse
	tokNone
	tokTrue
	tokAnd
	tokAs
	tokBreak
	tokContinue
	tokDef
	tokDel
	tokElif
	tokElse
	tokExcept
	tokFinally
	tokFor
	tokFrom
	tokIf
	tokImport
	tokIn
	tokIs
	tokLambda
	tokNot
	tokOr
	tokPass
	tokRaise
	tokReturn
	tokTry
	tokWhile
	tokWith
	// Operators & Delimiters
	tokPlus
	tokMinus
	tokStar
	tokStarStar
	tokSlash
	tokSlashSlash
	tokPercent
	tokLShift
	tokRShift
	tokAmp
	tokPipe
	tokCaret
	tokEq
	tokNeq
	tokLt
	tokLte
	tokGt
	tokGte
	tokAssign
	tokPlusAssign
	tokMinusAssign
	tokStarAssign
	tokSlashAssign
	tokSlashSlashAssign
	tokPercentAssign
	tokLParen
	tokRParen
	tokLBracket
	tokRBracket
	tokLBrace
	tokRBrace
	tokComma
	tokColon
	tokDot
	tokSemicolon
)

type token struct {
	kind tokenKind
	lit  string
	line int
}

var pyKeywords = map[string]tokenKind{
	"False":    tokFalse,
	"None":     tokNone,
	"True":     tokTrue,
	"and":      tokAnd,
	"as":       tokAs,
	"break":    tokBreak,
	"continue": tokContinue,
	"def":      tokDef,
	"del":      tokDel,
	"elif":     tokElif,
	"else":     tokElse,
	"except":   tokExcept,
	"finally":  tokFinally,
	"for":      tokFor,
	"from":     tokFrom,
	"if":       tokIf,
	"import":   tokImport,
	"in":       tokIn,
	"is":       tokIs,
	"lambda":   tokLambda,
	"not":      tokNot,
	"or":       tokOr,
	"pass":     tokPass,
	"raise":    tokRaise,
	"return":   tokReturn,
	"try":      tokTry,
	"while":    tokWhile,
	"with":     tokWith,
}

func lexPython(src string, budget *memBudget) ([]token, error) {
	if budget != nil {
		if err := budget.charge(int64(len(src)) * 2); err != nil {
			return nil, err
		}
	}
	src = strings.ReplaceAll(src, "\r\n", "\n")
	src = strings.ReplaceAll(src, "\r", "\n")

	var tokens []token
	indents := []int{0}
	parenDepth := 0
	line := 1
	pos := 0
	n := len(src)
	atLineStart := true

	emit := func(t token) error {
		if budget != nil && len(tokens)%256 == 0 {
			if err := budget.charge(4096); err != nil {
				return err
			}
		}
		tokens = append(tokens, t)
		return nil
	}

	for pos < n {
		if atLineStart && parenDepth == 0 {
			col := 0
			p := pos
			for p < n && (src[p] == ' ' || src[p] == '\t') {
				if src[p] == '\t' {
					col += 4
				} else {
					col++
				}
				p++
			}
			// Blank line or comment-only line
			if p >= n || src[p] == '\n' || src[p] == '#' {
				for p < n && src[p] != '\n' {
					p++
				}
				if p < n && src[p] == '\n' {
					p++
					line++
				}
				pos = p
				continue
			}
			pos = p
			atLineStart = false
			top := indents[len(indents)-1]
			if col > top {
				indents = append(indents, col)
				if err := emit(token{kind: tokIndent, line: line}); err != nil {
					return nil, err
				}
			} else if col < top {
				for len(indents) > 1 && indents[len(indents)-1] > col {
					indents = indents[:len(indents)-1]
					if err := emit(token{kind: tokDedent, line: line}); err != nil {
						return nil, err
					}
				}
				if indents[len(indents)-1] != col {
					return nil, fmt.Errorf("IndentationError: unindent does not match outer level at line %d", line)
				}
			}
		}

		ch := src[pos]
		// Skip spaces/tabs
		if ch == ' ' || ch == '\t' {
			pos++
			continue
		}
		// Line continuation backslash
		if ch == '\\' && pos+1 < n && src[pos+1] == '\n' {
			pos += 2
			line++
			continue
		}
		// Comment
		if ch == '#' {
			for pos < n && src[pos] != '\n' {
				pos++
			}
			continue
		}
		// Newline
		if ch == '\n' {
			pos++
			if parenDepth == 0 {
				if len(tokens) > 0 && tokens[len(tokens)-1].kind != tokNewline && tokens[len(tokens)-1].kind != tokIndent {
					if err := emit(token{kind: tokNewline, line: line}); err != nil {
						return nil, err
					}
				}
				atLineStart = true
			}
			line++
			continue
		}

		// String literals (including raw r"...", f-strings f"...", fr"...", rf"...")
		if isStringStart(src, pos) {
			tok, nextPos, nextLine, err := scanString(src, pos, line)
			if err != nil {
				return nil, err
			}
			if err := emit(tok); err != nil {
				return nil, err
			}
			pos = nextPos
			line = nextLine
			continue
		}

		// Numbers
		if isDigit(ch) || (ch == '.' && pos+1 < n && isDigit(src[pos+1])) {
			tok, nextPos := scanNumber(src, pos, line)
			if err := emit(tok); err != nil {
				return nil, err
			}
			pos = nextPos
			continue
		}

		// Identifiers & keywords
		if isIdentStart(ch) {
			start := pos
			pos++
			for pos < n && isIdentCont(src[pos]) {
				pos++
			}
			lit := src[start:pos]
			kind := tokIdent
			if kw, ok := pyKeywords[lit]; ok {
				kind = kw
			}
			if err := emit(token{kind: kind, lit: lit, line: line}); err != nil {
				return nil, err
			}
			continue
		}

		// Multi-char operators
		if pos+2 < n && src[pos:pos+3] == "//=" {
			if err := emit(token{kind: tokSlashSlashAssign, lit: "//=", line: line}); err != nil {
				return nil, err
			}
			pos += 3
			continue
		}
		if pos+1 < n {
			two := src[pos : pos+2]
			var k tokenKind
			switch two {
			case "**":
				k = tokStarStar
			case "//":
				k = tokSlashSlash
			case "<<":
				k = tokLShift
			case ">>":
				k = tokRShift
			case "==":
				k = tokEq
			case "!=":
				k = tokNeq
			case "<=":
				k = tokLte
			case ">=":
				k = tokGte
			case "+=":
				k = tokPlusAssign
			case "-=":
				k = tokMinusAssign
			case "*=":
				k = tokStarAssign
			case "/=":
				k = tokSlashAssign
			case "%=":
				k = tokPercentAssign
			}
			if k != 0 {
				if err := emit(token{kind: k, lit: two, line: line}); err != nil {
					return nil, err
				}
				pos += 2
				continue
			}
		}

		// Single-char operators & delimiters
		var single tokenKind
		switch ch {
		case '+':
			single = tokPlus
		case '-':
			single = tokMinus
		case '*':
			single = tokStar
		case '/':
			single = tokSlash
		case '%':
			single = tokPercent
		case '&':
			single = tokAmp
		case '|':
			single = tokPipe
		case '^':
			single = tokCaret
		case '<':
			single = tokLt
		case '>':
			single = tokGt
		case '=':
			single = tokAssign
		case '(':
			single = tokLParen
			parenDepth++
		case ')':
			single = tokRParen
			if parenDepth > 0 {
				parenDepth--
			}
		case '[':
			single = tokLBracket
			parenDepth++
		case ']':
			single = tokRBracket
			if parenDepth > 0 {
				parenDepth--
			}
		case '{':
			single = tokLBrace
			parenDepth++
		case '}':
			single = tokRBrace
			if parenDepth > 0 {
				parenDepth--
			}
		case ',':
			single = tokComma
		case ':':
			single = tokColon
		case '.':
			single = tokDot
		case ';':
			single = tokSemicolon
		default:
			return nil, fmt.Errorf("SyntaxError: unexpected character %q at line %d", ch, line)
		}
		if err := emit(token{kind: single, lit: string(ch), line: line}); err != nil {
			return nil, err
		}
		pos++
	}

	if len(tokens) > 0 && tokens[len(tokens)-1].kind != tokNewline && tokens[len(tokens)-1].kind != tokDedent {
		if err := emit(token{kind: tokNewline, line: line}); err != nil {
			return nil, err
		}
	}
	for len(indents) > 1 {
		indents = indents[:len(indents)-1]
		if err := emit(token{kind: tokDedent, line: line}); err != nil {
			return nil, err
		}
	}
	tokens = append(tokens, token{kind: tokEOF, line: line})
	return tokens, nil
}

func isDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

func isHexDigit(b byte) bool {
	return isDigit(b) || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func isIdentStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
}

func isIdentCont(b byte) bool {
	return isIdentStart(b) || isDigit(b)
}

func isStringStart(src string, pos int) bool {
	if src[pos] == '\'' || src[pos] == '"' {
		return true
	}
	// Prefix of 1 or 2 chars from {r, R, f, F} followed by quote
	for pLen := 1; pLen <= 2 && pos+pLen < len(src); pLen++ {
		if src[pos+pLen] == '\'' || src[pos+pLen] == '"' {
			ok := true
			for i := 0; i < pLen; i++ {
				c := src[pos+i]
				if c != 'r' && c != 'R' && c != 'f' && c != 'F' {
					ok = false
					break
				}
			}
			if ok {
				return true
			}
		}
	}
	return false
}

func scanString(src string, pos, line int) (token, int, int, error) {
	isRaw := false
	isFStr := false
	for pos < len(src) && src[pos] != '\'' && src[pos] != '"' {
		switch src[pos] {
		case 'r', 'R':
			isRaw = true
		case 'f', 'F':
			isFStr = true
		}
		pos++
	}
	quote := src[pos]
	triple := false
	if pos+2 < len(src) && src[pos+1] == quote && src[pos+2] == quote {
		triple = true
		pos += 3
	} else {
		pos++
	}

	var b strings.Builder
	startLine := line
	for pos < len(src) {
		ch := src[pos]
		if triple {
			if ch == quote && pos+2 < len(src) && src[pos+1] == quote && src[pos+2] == quote {
				pos += 3
				kind := tokString
				if isFStr {
					kind = tokFString
				}
				return token{kind: kind, lit: b.String(), line: startLine}, pos, line, nil
			}
		} else {
			if ch == quote {
				pos++
				kind := tokString
				if isFStr {
					kind = tokFString
				}
				return token{kind: kind, lit: b.String(), line: startLine}, pos, line, nil
			}
			if ch == '\n' {
				return token{}, pos, line, fmt.Errorf("SyntaxError: unterminated string literal at line %d", startLine)
			}
		}
		if ch == '\n' {
			line++
			b.WriteByte('\n')
			pos++
			continue
		}
		if ch == '\\' && !isRaw && pos+1 < len(src) {
			pos++
			esc := src[pos]
			pos++
			switch esc {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case 'r':
				b.WriteByte('\r')
			case '\\':
				b.WriteByte('\\')
			case '\'':
				b.WriteByte('\'')
			case '"':
				b.WriteByte('"')
			case '0':
				b.WriteByte(0)
			case '\n':
				line++
			default:
				b.WriteByte('\\')
				b.WriteByte(esc)
			}
			continue
		}
		if ch == '\\' && isRaw && pos+1 < len(src) && src[pos+1] == quote {
			b.WriteByte('\\')
			b.WriteByte(quote)
			pos += 2
			continue
		}
		b.WriteByte(ch)
		pos++
	}
	return token{}, pos, line, fmt.Errorf("SyntaxError: unterminated string literal at line %d", startLine)
}

func scanNumber(src string, pos, line int) (token, int) {
	start := pos
	n := len(src)
	isFloat := false

	// Hex / binary prefix
	if src[pos] == '0' && pos+1 < n && (src[pos+1] == 'x' || src[pos+1] == 'X' || src[pos+1] == 'b' || src[pos+1] == 'B') {
		pos += 2
		for pos < n && (isHexDigit(src[pos]) || src[pos] == '_') {
			pos++
		}
		return token{kind: tokInt, lit: strings.ReplaceAll(src[start:pos], "_", ""), line: line}, pos
	}

	for pos < n && (isDigit(src[pos]) || src[pos] == '_') {
		pos++
	}
	if pos < n && src[pos] == '.' && (pos+1 >= n || src[pos+1] != '.') {
		isFloat = true
		pos++
		for pos < n && (isDigit(src[pos]) || src[pos] == '_') {
			pos++
		}
	}
	if pos < n && (src[pos] == 'e' || src[pos] == 'E') {
		isFloat = true
		pos++
		if pos < n && (src[pos] == '+' || src[pos] == '-') {
			pos++
		}
		for pos < n && (isDigit(src[pos]) || src[pos] == '_') {
			pos++
		}
	}
	lit := strings.ReplaceAll(src[start:pos], "_", "")
	kind := tokInt
	if isFloat {
		kind = tokFloat
	}
	return token{kind: kind, lit: lit, line: line}, pos
}

package scratch

import (
	"fmt"
	"strconv"
	"strings"
)

// --- AST Nodes ---

type stmt interface {
	stmtNode()
	stmtLine() int
}

type expr interface {
	exprNode()
	exprLine() int
}

type stmtBase struct{ line int }

func (stmtBase) stmtNode()         {}
func (b stmtBase) stmtLine() int   { return b.line }

type exprBase struct{ line int }

func (exprBase) exprNode()         {}
func (b exprBase) exprLine() int   { return b.line }

type paramSpec struct {
	name string
	def  expr
}

type stmtExpr struct {
	stmtBase
	val expr
}

type stmtAssign struct {
	stmtBase
	target expr
	val    expr
}

type stmtAugAssign struct {
	stmtBase
	target expr
	op     tokenKind
	val    expr
}

type ifBranch struct {
	cond expr
	body []stmt
}

type stmtIf struct {
	stmtBase
	branches []ifBranch
	elseBody []stmt
}

type stmtFor struct {
	stmtBase
	target expr
	iter   expr
	body   []stmt
}

type stmtWhile struct {
	stmtBase
	cond expr
	body []stmt
}

type stmtBreak struct{ stmtBase }
type stmtContinue struct{ stmtBase }
type stmtPass struct{ stmtBase }

type stmtReturn struct {
	stmtBase
	val expr
}

type stmtDef struct {
	stmtBase
	name   string
	params []paramSpec
	body   []stmt
}

type exceptClause struct {
	errType string
	asName  string
	body    []stmt
}

type stmtTry struct {
	stmtBase
	body        []stmt
	excepts     []exceptClause
	finallyBody []stmt
}

type stmtWith struct {
	stmtBase
	ctxExpr expr
	asName  string
	body    []stmt
}

type importItem struct {
	name  string
	alias string
}

type stmtImport struct {
	stmtBase
	items []importItem
}

type stmtFromImport struct {
	stmtBase
	module string
	items  []importItem
}

type stmtRaise struct {
	stmtBase
	val expr
}

type stmtDel struct {
	stmtBase
	target expr
}

// Expressions

type exprLit struct {
	exprBase
	val pyVal
}

type exprIdent struct {
	exprBase
	name string
}

type exprFString struct {
	exprBase
	raw string
}

type exprUnary struct {
	exprBase
	op   tokenKind
	arg  expr
}

type exprBinary struct {
	exprBase
	op    tokenKind
	left  expr
	right expr
}

type cmpOp struct {
	op    string
	right expr
}

type exprCompare struct {
	exprBase
	left expr
	ops  []cmpOp
}

type exprBoolOp struct {
	exprBase
	op     tokenKind // tokAnd or tokOr
	values []expr
}

type exprTernary struct {
	exprBase
	cond     expr
	trueVal  expr
	falseVal expr
}

type exprList struct {
	exprBase
	items []expr
}

type exprTuple struct {
	exprBase
	items []expr
}

type dictPair struct {
	key expr
	val expr
}

type exprDict struct {
	exprBase
	pairs []dictPair
}

type exprSet struct {
	exprBase
	items []expr
}

type compClause struct {
	target expr
	iter   expr
	conds  []expr
}

type exprListComp struct {
	exprBase
	elem    expr
	clauses []compClause
}

type exprSetComp struct {
	exprBase
	elem    expr
	clauses []compClause
}

type exprDictComp struct {
	exprBase
	keyExpr expr
	valExpr expr
	clauses []compClause
}

type exprIndex struct {
	exprBase
	obj   expr
	index expr
}

type exprSlice struct {
	exprBase
	obj   expr
	start expr
	stop  expr
	step  expr
}

type exprAttr struct {
	exprBase
	obj  expr
	attr string
}

type kwArg struct {
	name string
	val  expr
}

type exprCall struct {
	exprBase
	fn     expr
	args   []expr
	kwargs []kwArg
}

type exprLambda struct {
	exprBase
	params []paramSpec
	body   expr
}

// --- Parser ---

type pyParser struct {
	tokens []token
	pos    int
	budget *memBudget
	nodes  int
}

func parsePython(src string, budget *memBudget) ([]stmt, error) {
	toks, err := lexPython(src, budget)
	if err != nil {
		return nil, err
	}
	p := &pyParser{tokens: toks, budget: budget}
	return p.parseModule()
}

func (p *pyParser) chargeNode() error {
	p.nodes++
	if p.budget != nil && p.nodes%64 == 0 {
		return p.budget.charge(4096)
	}
	return nil
}

func (p *pyParser) cur() token {
	if p.pos >= len(p.tokens) {
		return token{kind: tokEOF}
	}
	return p.tokens[p.pos]
}

func (p *pyParser) peek(offset int) token {
	idx := p.pos + offset
	if idx >= len(p.tokens) {
		return token{kind: tokEOF}
	}
	return p.tokens[idx]
}

func (p *pyParser) next() token {
	t := p.cur()
	if p.pos < len(p.tokens) {
		p.pos++
	}
	return t
}

func (p *pyParser) expect(kind tokenKind) (token, error) {
	t := p.cur()
	if t.kind != kind {
		return t, fmt.Errorf("SyntaxError: unexpected token %q at line %d", t.lit, t.line)
	}
	p.pos++
	return t, nil
}

func (p *pyParser) skipNewlines() {
	for p.cur().kind == tokNewline || p.cur().kind == tokSemicolon {
		p.pos++
	}
}

func (p *pyParser) parseModule() ([]stmt, error) {
	var stmts []stmt
	p.skipNewlines()
	for p.cur().kind != tokEOF {
		st, err := p.parseStmt()
		if err != nil {
			return nil, err
		}
		if st != nil {
			stmts = append(stmts, st)
		}
		p.skipNewlines()
	}
	return stmts, nil
}

func (p *pyParser) parseSuite() ([]stmt, error) {
	if _, err := p.expect(tokColon); err != nil {
		return nil, err
	}
	// Single-line suite: `if cond: return 1`
	if p.cur().kind != tokNewline {
		st, err := p.parseSimpleStmt()
		if err != nil {
			return nil, err
		}
		if p.cur().kind == tokNewline {
			p.next()
		}
		return []stmt{st}, nil
	}
	p.skipNewlines()
	if _, err := p.expect(tokIndent); err != nil {
		return nil, err
	}
	var body []stmt
	p.skipNewlines()
	for p.cur().kind != tokDedent && p.cur().kind != tokEOF {
		st, err := p.parseStmt()
		if err != nil {
			return nil, err
		}
		if st != nil {
			body = append(body, st)
		}
		p.skipNewlines()
	}
	if p.cur().kind == tokDedent {
		p.next()
	}
	return body, nil
}

func (p *pyParser) parseStmt() (stmt, error) {
	if err := p.chargeNode(); err != nil {
		return nil, err
	}
	switch p.cur().kind {
	case tokIf:
		return p.parseIf()
	case tokFor:
		return p.parseFor()
	case tokWhile:
		return p.parseWhile()
	case tokDef:
		return p.parseDef()
	case tokTry:
		return p.parseTry()
	case tokWith:
		return p.parseWith()
	default:
		st, err := p.parseSimpleStmt()
		if err != nil {
			return nil, err
		}
		if p.cur().kind == tokNewline || p.cur().kind == tokSemicolon {
			p.next()
		}
		return st, nil
	}
}

func (p *pyParser) parseSimpleStmt() (stmt, error) {
	t := p.cur()
	switch t.kind {
	case tokPass:
		p.next()
		return &stmtPass{stmtBase{t.line}}, nil
	case tokBreak:
		p.next()
		return &stmtBreak{stmtBase{t.line}}, nil
	case tokContinue:
		p.next()
		return &stmtContinue{stmtBase{t.line}}, nil
	case tokReturn:
		p.next()
		if p.cur().kind == tokNewline || p.cur().kind == tokEOF || p.cur().kind == tokSemicolon || p.cur().kind == tokDedent {
			return &stmtReturn{stmtBase: stmtBase{t.line}}, nil
		}
		val, err := p.parseExprOrTuple()
		if err != nil {
			return nil, err
		}
		return &stmtReturn{stmtBase: stmtBase{t.line}, val: val}, nil
	case tokImport:
		return p.parseImport()
	case tokFrom:
		return p.parseFromImport()
	case tokRaise:
		p.next()
		var val expr
		if p.cur().kind != tokNewline && p.cur().kind != tokEOF && p.cur().kind != tokSemicolon {
			var err error
			val, err = p.parseExpr()
			if err != nil {
				return nil, err
			}
		}
		return &stmtRaise{stmtBase: stmtBase{t.line}, val: val}, nil
	case tokDel:
		p.next()
		target, err := p.parseExpr()
		if err != nil {
			return nil, err
		}
		return &stmtDel{stmtBase: stmtBase{t.line}, target: target}, nil
	}

	lhs, err := p.parseExprOrTuple()
	if err != nil {
		return nil, err
	}
	switch p.cur().kind {
	case tokAssign:
		p.next()
		rhs, err := p.parseExprOrTuple()
		if err != nil {
			return nil, err
		}
		return &stmtAssign{stmtBase: stmtBase{t.line}, target: lhs, val: rhs}, nil
	case tokPlusAssign, tokMinusAssign, tokStarAssign, tokSlashAssign, tokSlashSlashAssign, tokPercentAssign:
		op := p.next().kind
		rhs, err := p.parseExpr()
		if err != nil {
			return nil, err
		}
		return &stmtAugAssign{stmtBase: stmtBase{t.line}, target: lhs, op: op, val: rhs}, nil
	default:
		return &stmtExpr{stmtBase: stmtBase{t.line}, val: lhs}, nil
	}
}

func (p *pyParser) parseIf() (stmt, error) {
	line := p.next().line
	cond, err := p.parseExpr()
	if err != nil {
		return nil, err
	}
	body, err := p.parseSuite()
	if err != nil {
		return nil, err
	}
	branches := []ifBranch{{cond: cond, body: body}}
	p.skipNewlines()
	for p.cur().kind == tokElif {
		p.next()
		econd, err := p.parseExpr()
		if err != nil {
			return nil, err
		}
		ebody, err := p.parseSuite()
		if err != nil {
			return nil, err
		}
		branches = append(branches, ifBranch{cond: econd, body: ebody})
		p.skipNewlines()
	}
	var elseBody []stmt
	if p.cur().kind == tokElse {
		p.next()
		elseBody, err = p.parseSuite()
		if err != nil {
			return nil, err
		}
	}
	return &stmtIf{stmtBase: stmtBase{line}, branches: branches, elseBody: elseBody}, nil
}

func (p *pyParser) parseFor() (stmt, error) {
	line := p.next().line
	target, err := p.parseForTarget()
	if err != nil {
		return nil, err
	}
	if _, err := p.expect(tokIn); err != nil {
		return nil, err
	}
	iter, err := p.parseExprOrTuple()
	if err != nil {
		return nil, err
	}
	body, err := p.parseSuite()
	if err != nil {
		return nil, err
	}
	return &stmtFor{stmtBase: stmtBase{line}, target: target, iter: iter, body: body}, nil
}

func (p *pyParser) parseForTarget() (expr, error) {
	first, err := p.parseTargetAtom()
	if err != nil {
		return nil, err
	}
	if p.cur().kind != tokComma {
		return first, nil
	}
	items := []expr{first}
	for p.cur().kind == tokComma {
		p.next()
		if p.cur().kind == tokIn {
			break
		}
		nextItem, err := p.parseTargetAtom()
		if err != nil {
			return nil, err
		}
		items = append(items, nextItem)
	}
	return &exprTuple{exprBase: exprBase{first.exprLine()}, items: items}, nil
}

func (p *pyParser) parseTargetAtom() (expr, error) {
	if p.cur().kind == tokLParen {
		line := p.next().line
		var items []expr
		for p.cur().kind != tokRParen && p.cur().kind != tokEOF {
			it, err := p.parseTargetAtom()
			if err != nil {
				return nil, err
			}
			items = append(items, it)
			if p.cur().kind == tokComma {
				p.next()
			} else {
				break
			}
		}
		if _, err := p.expect(tokRParen); err != nil {
			return nil, err
		}
		return &exprTuple{exprBase: exprBase{line}, items: items}, nil
	}
	tok, err := p.expect(tokIdent)
	if err != nil {
		return nil, err
	}
	return &exprIdent{exprBase: exprBase{tok.line}, name: tok.lit}, nil
}

func (p *pyParser) parseWhile() (stmt, error) {
	line := p.next().line
	cond, err := p.parseExpr()
	if err != nil {
		return nil, err
	}
	body, err := p.parseSuite()
	if err != nil {
		return nil, err
	}
	return &stmtWhile{stmtBase: stmtBase{line}, cond: cond, body: body}, nil
}

func (p *pyParser) parseDef() (stmt, error) {
	line := p.next().line
	nameTok, err := p.expect(tokIdent)
	if err != nil {
		return nil, err
	}
	if _, err := p.expect(tokLParen); err != nil {
		return nil, err
	}
	params, err := p.parseParams(tokRParen)
	if err != nil {
		return nil, err
	}
	if _, err := p.expect(tokRParen); err != nil {
		return nil, err
	}
	body, err := p.parseSuite()
	if err != nil {
		return nil, err
	}
	return &stmtDef{stmtBase: stmtBase{line}, name: nameTok.lit, params: params, body: body}, nil
}

func (p *pyParser) parseParams(endTok tokenKind) ([]paramSpec, error) {
	var params []paramSpec
	for p.cur().kind != endTok && p.cur().kind != tokEOF {
		nt, err := p.expect(tokIdent)
		if err != nil {
			return nil, err
		}
		ps := paramSpec{name: nt.lit}
		if p.cur().kind == tokAssign {
			p.next()
			def, err := p.parseExpr()
			if err != nil {
				return nil, err
			}
			ps.def = def
		}
		params = append(params, ps)
		if p.cur().kind == tokComma {
			p.next()
		} else {
			break
		}
	}
	return params, nil
}

func (p *pyParser) parseTry() (stmt, error) {
	line := p.next().line
	body, err := p.parseSuite()
	if err != nil {
		return nil, err
	}
	var excepts []exceptClause
	p.skipNewlines()
	for p.cur().kind == tokExcept {
		p.next()
		ec := exceptClause{}
		if p.cur().kind == tokIdent {
			ec.errType = p.next().lit
			if p.cur().kind == tokAs {
				p.next()
				asTok, err := p.expect(tokIdent)
				if err != nil {
					return nil, err
				}
				ec.asName = asTok.lit
			}
		}
		ec.body, err = p.parseSuite()
		if err != nil {
			return nil, err
		}
		excepts = append(excepts, ec)
		p.skipNewlines()
	}
	var finallyBody []stmt
	if p.cur().kind == tokFinally {
		p.next()
		finallyBody, err = p.parseSuite()
		if err != nil {
			return nil, err
		}
	}
	if len(excepts) == 0 && len(finallyBody) == 0 {
		return nil, fmt.Errorf("SyntaxError: try without except or finally at line %d", line)
	}
	return &stmtTry{stmtBase: stmtBase{line}, body: body, excepts: excepts, finallyBody: finallyBody}, nil
}

func (p *pyParser) parseWith() (stmt, error) {
	line := p.next().line
	ctxExpr, err := p.parseExpr()
	if err != nil {
		return nil, err
	}
	asName := ""
	if p.cur().kind == tokAs {
		p.next()
		nt, err := p.expect(tokIdent)
		if err != nil {
			return nil, err
		}
		asName = nt.lit
	}
	body, err := p.parseSuite()
	if err != nil {
		return nil, err
	}
	return &stmtWith{stmtBase: stmtBase{line}, ctxExpr: ctxExpr, asName: asName, body: body}, nil
}

func (p *pyParser) parseImport() (stmt, error) {
	line := p.next().line
	var items []importItem
	for {
		nt, err := p.expect(tokIdent)
		if err != nil {
			return nil, err
		}
		it := importItem{name: nt.lit, alias: nt.lit}
		if p.cur().kind == tokAs {
			p.next()
			at, err := p.expect(tokIdent)
			if err != nil {
				return nil, err
			}
			it.alias = at.lit
		}
		items = append(items, it)
		if p.cur().kind == tokComma {
			p.next()
			continue
		}
		break
	}
	return &stmtImport{stmtBase: stmtBase{line}, items: items}, nil
}

func (p *pyParser) parseFromImport() (stmt, error) {
	line := p.next().line
	modTok, err := p.expect(tokIdent)
	if err != nil {
		return nil, err
	}
	if _, err := p.expect(tokImport); err != nil {
		return nil, err
	}
	paren := false
	if p.cur().kind == tokLParen {
		paren = true
		p.next()
	}
	var items []importItem
	for {
		nt, err := p.expect(tokIdent)
		if err != nil {
			return nil, err
		}
		it := importItem{name: nt.lit, alias: nt.lit}
		if p.cur().kind == tokAs {
			p.next()
			at, err := p.expect(tokIdent)
			if err != nil {
				return nil, err
			}
			it.alias = at.lit
		}
		items = append(items, it)
		if p.cur().kind == tokComma {
			p.next()
			if paren && p.cur().kind == tokRParen {
				break
			}
			continue
		}
		break
	}
	if paren {
		if _, err := p.expect(tokRParen); err != nil {
			return nil, err
		}
	}
	return &stmtFromImport{stmtBase: stmtBase{line}, module: modTok.lit, items: items}, nil
}

// --- Expressions ---

func (p *pyParser) parseExprOrTuple() (expr, error) {
	first, err := p.parseExpr()
	if err != nil {
		return nil, err
	}
	if p.cur().kind != tokComma {
		return first, nil
	}
	items := []expr{first}
	for p.cur().kind == tokComma {
		p.next()
		k := p.cur().kind
		if k == tokNewline || k == tokEOF || k == tokAssign || k == tokColon || k == tokSemicolon || k == tokRParen || k == tokRBracket {
			break
		}
		nextItem, err := p.parseExpr()
		if err != nil {
			return nil, err
		}
		items = append(items, nextItem)
	}
	return &exprTuple{exprBase: exprBase{first.exprLine()}, items: items}, nil
}

func (p *pyParser) parseExpr() (expr, error) {
	if err := p.chargeNode(); err != nil {
		return nil, err
	}
	if p.cur().kind == tokLambda {
		return p.parseLambda()
	}
	e, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if p.cur().kind == tokIf {
		p.next()
		cond, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if _, err := p.expect(tokElse); err != nil {
			return nil, err
		}
		falseVal, err := p.parseExpr()
		if err != nil {
			return nil, err
		}
		return &exprTernary{exprBase: exprBase{e.exprLine()}, cond: cond, trueVal: e, falseVal: falseVal}, nil
	}
	return e, nil
}

func (p *pyParser) parseLambda() (expr, error) {
	line := p.next().line
	params, err := p.parseParams(tokColon)
	if err != nil {
		return nil, err
	}
	if _, err := p.expect(tokColon); err != nil {
		return nil, err
	}
	body, err := p.parseExpr()
	if err != nil {
		return nil, err
	}
	return &exprLambda{exprBase: exprBase{line}, params: params, body: body}, nil
}

func (p *pyParser) parseOr() (expr, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	if p.cur().kind != tokOr {
		return left, nil
	}
	vals := []expr{left}
	for p.cur().kind == tokOr {
		p.next()
		r, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		vals = append(vals, r)
	}
	return &exprBoolOp{exprBase: exprBase{left.exprLine()}, op: tokOr, values: vals}, nil
}

func (p *pyParser) parseAnd() (expr, error) {
	left, err := p.parseNot()
	if err != nil {
		return nil, err
	}
	if p.cur().kind != tokAnd {
		return left, nil
	}
	vals := []expr{left}
	for p.cur().kind == tokAnd {
		p.next()
		r, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		vals = append(vals, r)
	}
	return &exprBoolOp{exprBase: exprBase{left.exprLine()}, op: tokAnd, values: vals}, nil
}

func (p *pyParser) parseNot() (expr, error) {
	if p.cur().kind == tokNot {
		line := p.next().line
		arg, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		return &exprUnary{exprBase: exprBase{line}, op: tokNot, arg: arg}, nil
	}
	return p.parseCompare()
}

func (p *pyParser) parseCompare() (expr, error) {
	left, err := p.parseBitOr()
	if err != nil {
		return nil, err
	}
	var ops []cmpOp
	for {
		op := ""
		switch p.cur().kind {
		case tokEq:
			op = "=="
			p.next()
		case tokNeq:
			op = "!="
			p.next()
		case tokLt:
			op = "<"
			p.next()
		case tokLte:
			op = "<="
			p.next()
		case tokGt:
			op = ">"
			p.next()
		case tokGte:
			op = ">="
			p.next()
		case tokIn:
			op = "in"
			p.next()
		case tokNot:
			if p.peek(1).kind == tokIn {
				op = "not in"
				p.next()
				p.next()
			}
		case tokIs:
			p.next()
			if p.cur().kind == tokNot {
				p.next()
				op = "is not"
			} else {
				op = "is"
			}
		}
		if op == "" {
			break
		}
		right, err := p.parseBitOr()
		if err != nil {
			return nil, err
		}
		ops = append(ops, cmpOp{op: op, right: right})
	}
	if len(ops) == 0 {
		return left, nil
	}
	return &exprCompare{exprBase: exprBase{left.exprLine()}, left: left, ops: ops}, nil
}

func (p *pyParser) parseBitOr() (expr, error) {
	left, err := p.parseBitXor()
	if err != nil {
		return nil, err
	}
	for p.cur().kind == tokPipe {
		op := p.next().kind
		right, err := p.parseBitXor()
		if err != nil {
			return nil, err
		}
		left = &exprBinary{exprBase: exprBase{left.exprLine()}, op: op, left: left, right: right}
	}
	return left, nil
}

func (p *pyParser) parseBitXor() (expr, error) {
	left, err := p.parseBitAnd()
	if err != nil {
		return nil, err
	}
	for p.cur().kind == tokCaret {
		op := p.next().kind
		right, err := p.parseBitAnd()
		if err != nil {
			return nil, err
		}
		left = &exprBinary{exprBase: exprBase{left.exprLine()}, op: op, left: left, right: right}
	}
	return left, nil
}

func (p *pyParser) parseBitAnd() (expr, error) {
	left, err := p.parseShift()
	if err != nil {
		return nil, err
	}
	for p.cur().kind == tokAmp {
		op := p.next().kind
		right, err := p.parseShift()
		if err != nil {
			return nil, err
		}
		left = &exprBinary{exprBase: exprBase{left.exprLine()}, op: op, left: left, right: right}
	}
	return left, nil
}

func (p *pyParser) parseShift() (expr, error) {
	left, err := p.parseAdd()
	if err != nil {
		return nil, err
	}
	for p.cur().kind == tokLShift || p.cur().kind == tokRShift {
		op := p.next().kind
		right, err := p.parseAdd()
		if err != nil {
			return nil, err
		}
		left = &exprBinary{exprBase: exprBase{left.exprLine()}, op: op, left: left, right: right}
	}
	return left, nil
}

func (p *pyParser) parseAdd() (expr, error) {
	left, err := p.parseMul()
	if err != nil {
		return nil, err
	}
	for p.cur().kind == tokPlus || p.cur().kind == tokMinus {
		op := p.next().kind
		right, err := p.parseMul()
		if err != nil {
			return nil, err
		}
		left = &exprBinary{exprBase: exprBase{left.exprLine()}, op: op, left: left, right: right}
	}
	return left, nil
}

func (p *pyParser) parseMul() (expr, error) {
	left, err := p.parseUnary()
	if err != nil {
		return nil, err
	}
	for p.cur().kind == tokStar || p.cur().kind == tokSlash || p.cur().kind == tokSlashSlash || p.cur().kind == tokPercent {
		op := p.next().kind
		right, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		left = &exprBinary{exprBase: exprBase{left.exprLine()}, op: op, left: left, right: right}
	}
	return left, nil
}

func (p *pyParser) parseUnary() (expr, error) {
	if p.cur().kind == tokMinus || p.cur().kind == tokPlus {
		t := p.next()
		arg, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return &exprUnary{exprBase: exprBase{t.line}, op: t.kind, arg: arg}, nil
	}
	return p.parsePower()
}

func (p *pyParser) parsePower() (expr, error) {
	left, err := p.parsePostfix()
	if err != nil {
		return nil, err
	}
	if p.cur().kind == tokStarStar {
		p.next()
		right, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return &exprBinary{exprBase: exprBase{left.exprLine()}, op: tokStarStar, left: left, right: right}, nil
	}
	return left, nil
}

func (p *pyParser) parsePostfix() (expr, error) {
	obj, err := p.parsePrimary()
	if err != nil {
		return nil, err
	}
	for {
		switch p.cur().kind {
		case tokDot:
			p.next()
			attr, err := p.expect(tokIdent)
			if err != nil {
				return nil, err
			}
			obj = &exprAttr{exprBase: exprBase{attr.line}, obj: obj, attr: attr.lit}
		case tokLParen:
			obj, err = p.parseCall(obj)
			if err != nil {
				return nil, err
			}
		case tokLBracket:
			obj, err = p.parseSubscript(obj)
			if err != nil {
				return nil, err
			}
		default:
			return obj, nil
		}
	}
}

func (p *pyParser) parseCall(fn expr) (expr, error) {
	line := p.next().line // consume '('
	var args []expr
	var kwargs []kwArg
	for p.cur().kind != tokRParen && p.cur().kind != tokEOF {
		if p.cur().kind == tokIdent && p.peek(1).kind == tokAssign {
			name := p.next().lit
			p.next() // '='
			val, err := p.parseExpr()
			if err != nil {
				return nil, err
			}
			kwargs = append(kwargs, kwArg{name: name, val: val})
		} else {
			arg, err := p.parseExpr()
			if err != nil {
				return nil, err
			}
			// Generator expression as sole argument: sum(x*2 for x in xs if x > 0)
			if p.cur().kind == tokFor {
				clauses, err := p.parseCompClauses()
				if err != nil {
					return nil, err
				}
				arg = &exprListComp{exprBase: exprBase{arg.exprLine()}, elem: arg, clauses: clauses}
			}
			args = append(args, arg)
		}
		if p.cur().kind == tokComma {
			p.next()
		} else {
			break
		}
	}
	if _, err := p.expect(tokRParen); err != nil {
		return nil, err
	}
	return &exprCall{exprBase: exprBase{line}, fn: fn, args: args, kwargs: kwargs}, nil
}

func (p *pyParser) parseSubscript(obj expr) (expr, error) {
	line := p.next().line // consume '['
	var first expr
	var err error
	if p.cur().kind != tokColon {
		first, err = p.parseExpr()
		if err != nil {
			return nil, err
		}
	}
	if p.cur().kind != tokColon {
		if _, err := p.expect(tokRBracket); err != nil {
			return nil, err
		}
		return &exprIndex{exprBase: exprBase{line}, obj: obj, index: first}, nil
	}
	// Slice: start:stop[:step]
	p.next() // first ':'
	var stop, step expr
	if p.cur().kind != tokColon && p.cur().kind != tokRBracket {
		stop, err = p.parseExpr()
		if err != nil {
			return nil, err
		}
	}
	if p.cur().kind == tokColon {
		p.next()
		if p.cur().kind != tokRBracket {
			step, err = p.parseExpr()
			if err != nil {
				return nil, err
			}
		}
	}
	if _, err := p.expect(tokRBracket); err != nil {
		return nil, err
	}
	return &exprSlice{exprBase: exprBase{line}, obj: obj, start: first, stop: stop, step: step}, nil
}

func (p *pyParser) parseCompClauses() ([]compClause, error) {
	var clauses []compClause
	for p.cur().kind == tokFor {
		p.next()
		target, err := p.parseForTarget()
		if err != nil {
			return nil, err
		}
		if _, err := p.expect(tokIn); err != nil {
			return nil, err
		}
		iter, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		var conds []expr
		for p.cur().kind == tokIf {
			p.next()
			c, err := p.parseOr()
			if err != nil {
				return nil, err
			}
			conds = append(conds, c)
		}
		clauses = append(clauses, compClause{target: target, iter: iter, conds: conds})
	}
	return clauses, nil
}

func (p *pyParser) parsePrimary() (expr, error) {
	t := p.cur()
	switch t.kind {
	case tokNone:
		p.next()
		return &exprLit{exprBase: exprBase{t.line}, val: noneVal}, nil
	case tokTrue:
		p.next()
		return &exprLit{exprBase: exprBase{t.line}, val: pyBool(true)}, nil
	case tokFalse:
		p.next()
		return &exprLit{exprBase: exprBase{t.line}, val: pyBool(false)}, nil
	case tokInt:
		p.next()
		v, err := strconv.ParseInt(t.lit, 0, 64)
		if err != nil {
			return nil, fmt.Errorf("ValueError: invalid int literal %q at line %d", t.lit, t.line)
		}
		return &exprLit{exprBase: exprBase{t.line}, val: pyInt(v)}, nil
	case tokFloat:
		p.next()
		v, err := strconv.ParseFloat(t.lit, 64)
		if err != nil {
			return nil, fmt.Errorf("ValueError: invalid float literal %q at line %d", t.lit, t.line)
		}
		return &exprLit{exprBase: exprBase{t.line}, val: pyFloat(v)}, nil
	case tokString:
		p.next()
		// Implicit adjacent string literal concatenation (standard Python).
		val := t.lit
		for p.cur().kind == tokString {
			val += p.next().lit
		}
		return &exprLit{exprBase: exprBase{t.line}, val: pyStr(val)}, nil
	case tokFString:
		p.next()
		return &exprFString{exprBase: exprBase{t.line}, raw: t.lit}, nil
	case tokIdent:
		p.next()
		return &exprIdent{exprBase: exprBase{t.line}, name: t.lit}, nil
	case tokLParen:
		return p.parseParenExpr()
	case tokLBracket:
		return p.parseListExpr()
	case tokLBrace:
		return p.parseBraceExpr()
	default:
		return nil, fmt.Errorf("SyntaxError: unexpected token %q at line %d", strings.TrimSpace(t.lit), t.line)
	}
}

func (p *pyParser) parseParenExpr() (expr, error) {
	line := p.next().line
	if p.cur().kind == tokRParen {
		p.next()
		return &exprTuple{exprBase: exprBase{line}}, nil
	}
	first, err := p.parseExpr()
	if err != nil {
		return nil, err
	}
	if p.cur().kind == tokFor {
		clauses, err := p.parseCompClauses()
		if err != nil {
			return nil, err
		}
		if _, err := p.expect(tokRParen); err != nil {
			return nil, err
		}
		return &exprListComp{exprBase: exprBase{line}, elem: first, clauses: clauses}, nil
	}
	if p.cur().kind == tokComma {
		items := []expr{first}
		for p.cur().kind == tokComma {
			p.next()
			if p.cur().kind == tokRParen {
				break
			}
			it, err := p.parseExpr()
			if err != nil {
				return nil, err
			}
			items = append(items, it)
		}
		if _, err := p.expect(tokRParen); err != nil {
			return nil, err
		}
		return &exprTuple{exprBase: exprBase{line}, items: items}, nil
	}
	if _, err := p.expect(tokRParen); err != nil {
		return nil, err
	}
	return first, nil
}

func (p *pyParser) parseListExpr() (expr, error) {
	line := p.next().line
	if p.cur().kind == tokRBracket {
		p.next()
		return &exprList{exprBase: exprBase{line}}, nil
	}
	first, err := p.parseExpr()
	if err != nil {
		return nil, err
	}
	if p.cur().kind == tokFor {
		clauses, err := p.parseCompClauses()
		if err != nil {
			return nil, err
		}
		if _, err := p.expect(tokRBracket); err != nil {
			return nil, err
		}
		return &exprListComp{exprBase: exprBase{line}, elem: first, clauses: clauses}, nil
	}
	items := []expr{first}
	for p.cur().kind == tokComma {
		p.next()
		if p.cur().kind == tokRBracket {
			break
		}
		it, err := p.parseExpr()
		if err != nil {
			return nil, err
		}
		items = append(items, it)
	}
	if _, err := p.expect(tokRBracket); err != nil {
		return nil, err
	}
	return &exprList{exprBase: exprBase{line}, items: items}, nil
}

func (p *pyParser) parseBraceExpr() (expr, error) {
	line := p.next().line
	if p.cur().kind == tokRBrace {
		p.next()
		return &exprDict{exprBase: exprBase{line}}, nil
	}
	first, err := p.parseExpr()
	if err != nil {
		return nil, err
	}
	// Dict literal or dict comprehension
	if p.cur().kind == tokColon {
		p.next()
		firstVal, err := p.parseExpr()
		if err != nil {
			return nil, err
		}
		if p.cur().kind == tokFor {
			clauses, err := p.parseCompClauses()
			if err != nil {
				return nil, err
			}
			if _, err := p.expect(tokRBrace); err != nil {
				return nil, err
			}
			return &exprDictComp{exprBase: exprBase{line}, keyExpr: first, valExpr: firstVal, clauses: clauses}, nil
		}
		pairs := []dictPair{{key: first, val: firstVal}}
		for p.cur().kind == tokComma {
			p.next()
			if p.cur().kind == tokRBrace {
				break
			}
			k, err := p.parseExpr()
			if err != nil {
				return nil, err
			}
			if _, err := p.expect(tokColon); err != nil {
				return nil, err
			}
			v, err := p.parseExpr()
			if err != nil {
				return nil, err
			}
			pairs = append(pairs, dictPair{key: k, val: v})
		}
		if _, err := p.expect(tokRBrace); err != nil {
			return nil, err
		}
		return &exprDict{exprBase: exprBase{line}, pairs: pairs}, nil
	}
	// Set comprehension
	if p.cur().kind == tokFor {
		clauses, err := p.parseCompClauses()
		if err != nil {
			return nil, err
		}
		if _, err := p.expect(tokRBrace); err != nil {
			return nil, err
		}
		return &exprSetComp{exprBase: exprBase{line}, elem: first, clauses: clauses}, nil
	}
	// Set literal
	items := []expr{first}
	for p.cur().kind == tokComma {
		p.next()
		if p.cur().kind == tokRBrace {
			break
		}
		it, err := p.parseExpr()
		if err != nil {
			return nil, err
		}
		items = append(items, it)
	}
	if _, err := p.expect(tokRBrace); err != nil {
		return nil, err
	}
	return &exprSet{exprBase: exprBase{line}, items: items}, nil
}

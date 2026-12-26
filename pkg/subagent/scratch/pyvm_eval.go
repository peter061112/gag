package scratch

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
)

// PyVM is a zero-dependency pure-Go Python subset virtual machine designed for
// distroless / FROM scratch environments with strict CPU, stack, time, output,
// and pre-allocation heap memory budgets.
type PyVM struct {
	cfg VMConfig
}

// NewPyVM constructs a PyVM with default resource guardrails applied.
func NewPyVM(cfg VMConfig) *PyVM {
	return &PyVM{cfg: cfg.withDefaults()}
}

// Run executes Python source code under ctx and the configured resource budgets.
func (vm *PyVM) Run(ctx context.Context, code string) (VMResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	start := time.Now()
	runCtx, cancel := context.WithTimeout(ctx, vm.cfg.Timeout)
	defer cancel()

	interp := newPyInterpreter(runCtx, vm.cfg)
	stmts, err := parsePython(code, interp.budget)
	if err != nil {
		interp.stderr.WriteString(err.Error() + "\n")
		return interp.result(1, start), err
	}

	_, execErr := interp.execBlock(stmts, interp.globals)
	if execErr != nil {
		interp.stderr.WriteString(execErr.Error() + "\n")
		return interp.result(1, start), execErr
	}
	return interp.result(0, start), nil
}

// --- Control Flow & Error Signals ---

type pyErr struct {
	kind string
	msg  string
}

func newPyErr(kind, msg string) *pyErr {
	return &pyErr{kind: kind, msg: msg}
}

func (e *pyErr) Error() string {
	return e.kind + ": " + e.msg
}

func isFatalVMError(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, ErrStepLimitExceeded) ||
		errors.Is(err, ErrStackDepthExceeded) ||
		errors.Is(err, ErrTimeoutExceeded) ||
		errors.Is(err, ErrMemoryLimitExceeded) ||
		errors.Is(err, ErrRepoScanLimitExceeded) ||
		errors.Is(err, ErrRegexLimitExceeded) ||
		errors.Is(err, ErrSymlinkEscape) ||
		errors.Is(err, ErrInvalidPath) ||
		errors.Is(err, ErrReservedFilename) ||
		errors.Is(err, ErrUnsafeText) ||
		errors.Is(err, ErrScratchFileLimit) ||
		errors.Is(err, ErrScratchFileTooLarge) ||
		errors.Is(err, ErrScratchQuotaExceeded)
}

type flowKind int

const (
	flowNone flowKind = iota
	flowBreak
	flowContinue
	flowReturn
)

type flowSignal struct {
	kind flowKind
	val  pyVal
}

type envFrame struct {
	parent *envFrame
	vars   map[string]pyVal
}

func newEnvFrame(parent *envFrame) *envFrame {
	return &envFrame{parent: parent, vars: make(map[string]pyVal)}
}

func (e *envFrame) lookup(name string) (pyVal, bool) {
	for cur := e; cur != nil; cur = cur.parent {
		if v, ok := cur.vars[name]; ok {
			return v, true
		}
	}
	return nil, false
}

func (e *envFrame) set(name string, v pyVal) {
	e.vars[name] = v
}

// --- Interpreter ---

type pyInterpreter struct {
	ctx        context.Context
	cfg        VMConfig
	budget     *memBudget
	stdout     boundedWriter
	stderr     boundedWriter
	steps      int
	stackDepth int
	globals    *envFrame
	modules    map[string]*pyModule
	repoState  *repoScanState
}

func newPyInterpreter(ctx context.Context, cfg VMConfig) *pyInterpreter {
	cfg = cfg.withDefaults()
	interp := &pyInterpreter{
		ctx:    ctx,
		cfg:    cfg,
		budget: newMemBudget(cfg),
		stdout: boundedWriter{maxBytes: cfg.MaxOutputBytes},
		stderr: boundedWriter{maxBytes: cfg.MaxOutputBytes},
		globals: newEnvFrame(nil),
		modules: make(map[string]*pyModule),
		repoState: &repoScanState{
			root:     cfg.RepoRoot,
			vfs:      cfg.RepoVFS,
			maxFiles: cfg.RepoMaxScanFiles,
			maxBytes: cfg.RepoMaxScanBytes,
		},
	}
	interp.registerBuiltins()
	interp.registerStdlib()

	// Inject ARGS global dict.
	if cfg.Args != nil {
		if argsVal, err := goToPy(interp.budget, cfg.Args); err == nil {
			interp.globals.set("ARGS", argsVal)
		} else {
			interp.globals.set("ARGS", newPyDict())
		}
	} else {
		interp.globals.set("ARGS", newPyDict())
	}
	return interp
}

func (vm *pyInterpreter) result(exitCode int, start time.Time) VMResult {
	return VMResult{
		ExitCode:       exitCode,
		Stdout:         vm.stdout.buf.String(),
		Stderr:         vm.stderr.buf.String(),
		Truncated:      vm.stdout.truncated || vm.stderr.truncated,
		Steps:          vm.steps,
		AllocatedBytes: vm.budget.used,
		DurationMS:     time.Since(start).Milliseconds(),
	}
}

func (vm *pyInterpreter) tick() error {
	vm.steps++
	if vm.steps > vm.cfg.MaxSteps {
		return fmt.Errorf("%w: exceeded %d steps", ErrStepLimitExceeded, vm.cfg.MaxSteps)
	}
	if vm.steps&63 == 0 {
		if err := vm.ctx.Err(); err != nil {
			return fmt.Errorf("%w: %v", ErrTimeoutExceeded, err)
		}
	}
	return nil
}

func (vm *pyInterpreter) checkTimeout() error {
	if err := vm.ctx.Err(); err != nil {
		return fmt.Errorf("%w: %v", ErrTimeoutExceeded, err)
	}
	return nil
}

func (vm *pyInterpreter) execBlock(stmts []stmt, env *envFrame) (flowSignal, error) {
	for _, st := range stmts {
		sig, err := vm.execStmt(st, env)
		if err != nil {
			return flowSignal{}, err
		}
		if sig.kind != flowNone {
			return sig, nil
		}
	}
	return flowSignal{}, nil
}

func (vm *pyInterpreter) execStmt(st stmt, env *envFrame) (flowSignal, error) {
	if err := vm.tick(); err != nil {
		return flowSignal{}, err
	}
	switch s := st.(type) {
	case *stmtPass:
		return flowSignal{}, nil
	case *stmtBreak:
		return flowSignal{kind: flowBreak}, nil
	case *stmtContinue:
		return flowSignal{kind: flowContinue}, nil
	case *stmtReturn:
		var val pyVal = noneVal
		if s.val != nil {
			var err error
			val, err = vm.evalExpr(s.val, env)
			if err != nil {
				return flowSignal{}, err
			}
		}
		return flowSignal{kind: flowReturn, val: val}, nil
	case *stmtExpr:
		_, err := vm.evalExpr(s.val, env)
		return flowSignal{}, err
	case *stmtAssign:
		val, err := vm.evalExpr(s.val, env)
		if err != nil {
			return flowSignal{}, err
		}
		return flowSignal{}, vm.assignTarget(s.target, val, env)
	case *stmtAugAssign:
		cur, err := vm.evalExpr(s.target, env)
		if err != nil {
			return flowSignal{}, err
		}
		rhs, err := vm.evalExpr(s.val, env)
		if err != nil {
			return flowSignal{}, err
		}
		var binOp tokenKind
		switch s.op {
		case tokPlusAssign:
			binOp = tokPlus
		case tokMinusAssign:
			binOp = tokMinus
		case tokStarAssign:
			binOp = tokStar
		case tokSlashAssign:
			binOp = tokSlash
		case tokSlashSlashAssign:
			binOp = tokSlashSlash
		case tokPercentAssign:
			binOp = tokPercent
		}
		res, err := vm.evalBinaryOp(binOp, cur, rhs)
		if err != nil {
			return flowSignal{}, err
		}
		return flowSignal{}, vm.assignTarget(s.target, res, env)
	case *stmtIf:
		for _, br := range s.branches {
			cond, err := vm.evalExpr(br.cond, env)
			if err != nil {
				return flowSignal{}, err
			}
			if cond.truthy() {
				return vm.execBlock(br.body, env)
			}
		}
		if len(s.elseBody) > 0 {
			return vm.execBlock(s.elseBody, env)
		}
		return flowSignal{}, nil
	case *stmtWhile:
		for {
			if err := vm.checkTimeout(); err != nil {
				return flowSignal{}, err
			}
			cond, err := vm.evalExpr(s.cond, env)
			if err != nil {
				return flowSignal{}, err
			}
			if !cond.truthy() {
				break
			}
			sig, err := vm.execBlock(s.body, env)
			if err != nil {
				return flowSignal{}, err
			}
			if sig.kind == flowBreak {
				break
			}
			if sig.kind == flowReturn {
				return sig, nil
			}
		}
		return flowSignal{}, nil
	case *stmtFor:
		iterVal, err := vm.evalExpr(s.iter, env)
		if err != nil {
			return flowSignal{}, err
		}
		items, err := vm.toSlice(iterVal)
		if err != nil {
			return flowSignal{}, err
		}
		for _, item := range items {
			if err := vm.checkTimeout(); err != nil {
				return flowSignal{}, err
			}
			if err := vm.assignTarget(s.target, item, env); err != nil {
				return flowSignal{}, err
			}
			sig, err := vm.execBlock(s.body, env)
			if err != nil {
				return flowSignal{}, err
			}
			if sig.kind == flowBreak {
				break
			}
			if sig.kind == flowReturn {
				return sig, nil
			}
		}
		return flowSignal{}, nil
	case *stmtDef:
		fn := &pyFunc{
			name:    s.name,
			params:  s.params,
			body:    s.body,
			closure: env,
		}
		env.set(s.name, fn)
		return flowSignal{}, nil
	case *stmtTry:
		sig, err := vm.execBlock(s.body, env)
		if err != nil && !isFatalVMError(err) {
			handled := false
			var pe *pyErr
			errors.As(err, &pe)
			for _, ec := range s.excepts {
				if ec.errType == "" || ec.errType == "Exception" || (pe != nil && pe.kind == ec.errType) {
					if ec.asName != "" {
						env.set(ec.asName, pyStr(err.Error()))
					}
					sig, err = vm.execBlock(ec.body, env)
					handled = true
					break
				}
			}
			if !handled && len(s.finallyBody) > 0 {
				_, finErr := vm.execBlock(s.finallyBody, env)
				if finErr != nil {
					return flowSignal{}, finErr
				}
				return flowSignal{}, err
			}
		}
		if len(s.finallyBody) > 0 {
			finSig, finErr := vm.execBlock(s.finallyBody, env)
			if finErr != nil {
				return flowSignal{}, finErr
			}
			if finSig.kind != flowNone {
				return finSig, nil
			}
		}
		return sig, err
	case *stmtWith:
		val, err := vm.evalExpr(s.ctxExpr, env)
		if err != nil {
			return flowSignal{}, err
		}
		if s.asName != "" {
			env.set(s.asName, val)
		}
		sig, execErr := vm.execBlock(s.body, env)
		if f, ok := val.(*pyFile); ok && !f.closed {
			if closeErr := vm.closeFile(f); closeErr != nil && execErr == nil {
				return flowSignal{}, closeErr
			}
		}
		return sig, execErr
	case *stmtImport:
		for _, it := range s.items {
			mod, ok := vm.modules[it.name]
			if !ok {
				return flowSignal{}, newPyErr("ImportError", "module '"+it.name+"' is not permitted in sandboxed PyVM")
			}
			env.set(it.alias, mod)
		}
		return flowSignal{}, nil
	case *stmtFromImport:
		mod, ok := vm.modules[s.module]
		if !ok {
			return flowSignal{}, newPyErr("ImportError", "module '"+s.module+"' is not permitted in sandboxed PyVM")
		}
		for _, it := range s.items {
			attr, exists := mod.attrs[it.name]
			if !exists {
				return flowSignal{}, newPyErr("ImportError", "cannot import name '"+it.name+"' from '"+s.module+"'")
			}
			env.set(it.alias, attr)
		}
		return flowSignal{}, nil
	case *stmtRaise:
		if s.val == nil {
			return flowSignal{}, newPyErr("RuntimeError", "raised exception")
		}
		v, err := vm.evalExpr(s.val, env)
		if err != nil {
			return flowSignal{}, err
		}
		return flowSignal{}, newPyErr("RuntimeError", v.str())
	case *stmtDel:
		switch tgt := s.target.(type) {
		case *exprIdent:
			delete(env.vars, tgt.name)
			return flowSignal{}, nil
		case *exprIndex:
			obj, err := vm.evalExpr(tgt.obj, env)
			if err != nil {
				return flowSignal{}, err
			}
			idx, err := vm.evalExpr(tgt.index, env)
			if err != nil {
				return flowSignal{}, err
			}
			if d, ok := obj.(*pyDict); ok {
				_, found, err := d.deleteKey(idx)
				if err != nil {
					return flowSignal{}, err
				}
				if !found {
					return flowSignal{}, newPyErr("KeyError", idx.str())
				}
				return flowSignal{}, nil
			}
			return flowSignal{}, newPyErr("TypeError", "del subscript not supported for "+obj.pyType())
		default:
			return flowSignal{}, newPyErr("SyntaxError", "cannot delete target")
		}
	default:
		return flowSignal{}, newPyErr("RuntimeError", "unsupported statement")
	}
}

func (vm *pyInterpreter) assignTarget(target expr, val pyVal, env *envFrame) error {
	switch t := target.(type) {
	case *exprIdent:
		env.set(t.name, val)
		return nil
	case *exprTuple:
		items, err := vm.toSlice(val)
		if err != nil {
			return err
		}
		if len(items) != len(t.items) {
			return newPyErr("ValueError", fmt.Sprintf("cannot unpack %d values into %d targets", len(items), len(t.items)))
		}
		for i, sub := range t.items {
			if err := vm.assignTarget(sub, items[i], env); err != nil {
				return err
			}
		}
		return nil
	case *exprIndex:
		obj, err := vm.evalExpr(t.obj, env)
		if err != nil {
			return err
		}
		idx, err := vm.evalExpr(t.index, env)
		if err != nil {
			return err
		}
		switch container := obj.(type) {
		case *pyDict:
			return container.set(vm.budget, idx, val)
		case *pyList:
			i, ok := asInt(idx)
			if !ok {
				return newPyErr("TypeError", "list indices must be integers")
			}
			pos := int(i)
			if pos < 0 {
				pos += len(container.items)
			}
			if pos < 0 || pos >= len(container.items) {
				return newPyErr("IndexError", "list assignment index out of range")
			}
			container.items[pos] = val
			return nil
		default:
			return newPyErr("TypeError", obj.pyType()+" does not support item assignment")
		}
	default:
		return newPyErr("SyntaxError", "invalid assignment target")
	}
}

func asInt(v pyVal) (int64, bool) {
	switch x := v.(type) {
	case pyInt:
		return int64(x), true
	case pyBool:
		return boolToInt(x), true
	default:
		return 0, false
	}
}

func (vm *pyInterpreter) evalExpr(e expr, env *envFrame) (pyVal, error) {
	if err := vm.tick(); err != nil {
		return nil, err
	}
	switch x := e.(type) {
	case *exprLit:
		return x.val, nil
	case *exprIdent:
		if v, ok := env.lookup(x.name); ok {
			return v, nil
		}
		return nil, newPyErr("NameError", "name '"+x.name+"' is not defined")
	case *exprFString:
		return vm.evalFString(x.raw, env)
	case *exprUnary:
		arg, err := vm.evalExpr(x.arg, env)
		if err != nil {
			return nil, err
		}
		switch x.op {
		case tokNot:
			return pyBool(!arg.truthy()), nil
		case tokMinus:
			ai, af, isFloat, ok := asNumber(arg)
			if !ok {
				return nil, newPyErr("TypeError", "bad operand type for unary -: "+arg.pyType())
			}
			if isFloat {
				return pyFloat(-af), nil
			}
			return pyInt(-ai), nil
		case tokPlus:
			ai, af, isFloat, ok := asNumber(arg)
			if !ok {
				return nil, newPyErr("TypeError", "bad operand type for unary +: "+arg.pyType())
			}
			if isFloat {
				return pyFloat(af), nil
			}
			return pyInt(ai), nil
		}
		return nil, newPyErr("RuntimeError", "unknown unary op")
	case *exprBinary:
		left, err := vm.evalExpr(x.left, env)
		if err != nil {
			return nil, err
		}
		right, err := vm.evalExpr(x.right, env)
		if err != nil {
			return nil, err
		}
		return vm.evalBinaryOp(x.op, left, right)
	case *exprCompare:
		left, err := vm.evalExpr(x.left, env)
		if err != nil {
			return nil, err
		}
		for _, c := range x.ops {
			right, err := vm.evalExpr(c.right, env)
			if err != nil {
				return nil, err
			}
			ok, err := vm.evalCompareOp(c.op, left, right)
			if err != nil {
				return nil, err
			}
			if !ok {
				return pyBool(false), nil
			}
			left = right
		}
		return pyBool(true), nil
	case *exprBoolOp:
		var last pyVal = noneVal
		for _, sub := range x.values {
			v, err := vm.evalExpr(sub, env)
			if err != nil {
				return nil, err
			}
			last = v
			if x.op == tokAnd && !v.truthy() {
				return v, nil
			}
			if x.op == tokOr && v.truthy() {
				return v, nil
			}
		}
		return last, nil
	case *exprTernary:
		cond, err := vm.evalExpr(x.cond, env)
		if err != nil {
			return nil, err
		}
		if cond.truthy() {
			return vm.evalExpr(x.trueVal, env)
		}
		return vm.evalExpr(x.falseVal, env)
	case *exprList:
		if err := vm.budget.checkContainer(int64(len(x.items)), int64(len(x.items))*32+64); err != nil {
			return nil, err
		}
		items := make([]pyVal, len(x.items))
		for i, sub := range x.items {
			v, err := vm.evalExpr(sub, env)
			if err != nil {
				return nil, err
			}
			items[i] = v
		}
		return &pyList{items: items}, nil
	case *exprTuple:
		if err := vm.budget.checkContainer(int64(len(x.items)), int64(len(x.items))*32+64); err != nil {
			return nil, err
		}
		items := make([]pyVal, len(x.items))
		for i, sub := range x.items {
			v, err := vm.evalExpr(sub, env)
			if err != nil {
				return nil, err
			}
			items[i] = v
		}
		return &pyTuple{items: items}, nil
	case *exprDict:
		d := newPyDict()
		for _, pair := range x.pairs {
			k, err := vm.evalExpr(pair.key, env)
			if err != nil {
				return nil, err
			}
			v, err := vm.evalExpr(pair.val, env)
			if err != nil {
				return nil, err
			}
			if err := d.set(vm.budget, k, v); err != nil {
				return nil, err
			}
		}
		return d, nil
	case *exprSet:
		s := newPySet()
		for _, sub := range x.items {
			v, err := vm.evalExpr(sub, env)
			if err != nil {
				return nil, err
			}
			if err := s.add(vm.budget, v); err != nil {
				return nil, err
			}
		}
		return s, nil
	case *exprListComp:
		res := &pyList{items: make([]pyVal, 0)}
		compEnv := newEnvFrame(env)
		if err := vm.evalComp(x.clauses, 0, compEnv, func(inner *envFrame) error {
			v, err := vm.evalExpr(x.elem, inner)
			if err != nil {
				return err
			}
			if err := vm.budget.checkContainer(int64(len(res.items)+1), 32); err != nil {
				return err
			}
			res.items = append(res.items, v)
			return nil
		}); err != nil {
			return nil, err
		}
		return res, nil
	case *exprSetComp:
		res := newPySet()
		compEnv := newEnvFrame(env)
		if err := vm.evalComp(x.clauses, 0, compEnv, func(inner *envFrame) error {
			v, err := vm.evalExpr(x.elem, inner)
			if err != nil {
				return err
			}
			return res.add(vm.budget, v)
		}); err != nil {
			return nil, err
		}
		return res, nil
	case *exprDictComp:
		res := newPyDict()
		compEnv := newEnvFrame(env)
		if err := vm.evalComp(x.clauses, 0, compEnv, func(inner *envFrame) error {
			k, err := vm.evalExpr(x.keyExpr, inner)
			if err != nil {
				return err
			}
			v, err := vm.evalExpr(x.valExpr, inner)
			if err != nil {
				return err
			}
			return res.set(vm.budget, k, v)
		}); err != nil {
			return nil, err
		}
		return res, nil
	case *exprIndex:
		obj, err := vm.evalExpr(x.obj, env)
		if err != nil {
			return nil, err
		}
		idx, err := vm.evalExpr(x.index, env)
		if err != nil {
			return nil, err
		}
		return vm.evalIndex(obj, idx)
	case *exprSlice:
		obj, err := vm.evalExpr(x.obj, env)
		if err != nil {
			return nil, err
		}
		return vm.evalSlice(obj, x.start, x.stop, x.step, env)
	case *exprAttr:
		obj, err := vm.evalExpr(x.obj, env)
		if err != nil {
			return nil, err
		}
		return vm.evalAttr(obj, x.attr)
	case *exprCall:
		fn, err := vm.evalExpr(x.fn, env)
		if err != nil {
			return nil, err
		}
		args := make([]pyVal, len(x.args))
		for i, a := range x.args {
			v, err := vm.evalExpr(a, env)
			if err != nil {
				return nil, err
			}
			args[i] = v
		}
		var kwargs map[string]pyVal
		if len(x.kwargs) > 0 {
			kwargs = make(map[string]pyVal, len(x.kwargs))
			for _, kw := range x.kwargs {
				v, err := vm.evalExpr(kw.val, env)
				if err != nil {
					return nil, err
				}
				kwargs[kw.name] = v
			}
		}
		return vm.callVal(fn, args, kwargs)
	case *exprLambda:
		return &pyFunc{
			name:     "<lambda>",
			params:   x.params,
			exprBody: x.body,
			closure:  env,
		}, nil
	default:
		return nil, newPyErr("RuntimeError", "unsupported expression")
	}
}

func (vm *pyInterpreter) evalComp(clauses []compClause, depth int, env *envFrame, emit func(*envFrame) error) error {
	if depth >= len(clauses) {
		return emit(env)
	}
	cl := clauses[depth]
	iterVal, err := vm.evalExpr(cl.iter, env)
	if err != nil {
		return err
	}
	items, err := vm.toSlice(iterVal)
	if err != nil {
		return err
	}
	for _, it := range items {
		if err := vm.checkTimeout(); err != nil {
			return err
		}
		if err := vm.assignTarget(cl.target, it, env); err != nil {
			return err
		}
		pass := true
		for _, condExpr := range cl.conds {
			c, err := vm.evalExpr(condExpr, env)
			if err != nil {
				return err
			}
			if !c.truthy() {
				pass = false
				break
			}
		}
		if !pass {
			continue
		}
		if err := vm.evalComp(clauses, depth+1, env, emit); err != nil {
			return err
		}
	}
	return nil
}

func (vm *pyInterpreter) evalFString(raw string, env *envFrame) (pyVal, error) {
	var b strings.Builder
	for i := 0; i < len(raw); {
		if raw[i] == '{' {
			if i+1 < len(raw) && raw[i+1] == '{' {
				b.WriteByte('{')
				i += 2
				continue
			}
			end := strings.IndexByte(raw[i+1:], '}')
			if end < 0 {
				return nil, newPyErr("SyntaxError", "unclosed '{' in f-string")
			}
			exprText := raw[i+1 : i+1+end]
			i = i + 1 + end + 1
			// Optional format spec `:...`
			fmtSpec := ""
			if colon := strings.IndexByte(exprText, ':'); colon >= 0 {
				fmtSpec = exprText[colon+1:]
				exprText = exprText[:colon]
			}
			subStmts, err := parsePython(strings.TrimSpace(exprText), vm.budget)
			if err != nil || len(subStmts) != 1 {
				return nil, newPyErr("SyntaxError", "invalid expression in f-string: "+exprText)
			}
			es, ok := subStmts[0].(*stmtExpr)
			if !ok {
				return nil, newPyErr("SyntaxError", "f-string interpolation must be an expression")
			}
			val, err := vm.evalExpr(es.val, env)
			if err != nil {
				return nil, err
			}
			formatted := formatFStringVal(val, fmtSpec)
			if err := vm.budget.checkString(int64(b.Len() + len(formatted))); err != nil {
				return nil, err
			}
			b.WriteString(formatted)
			continue
		}
		if raw[i] == '}' && i+1 < len(raw) && raw[i+1] == '}' {
			b.WriteByte('}')
			i += 2
			continue
		}
		b.WriteByte(raw[i])
		i++
	}
	out := b.String()
	if err := vm.budget.checkString(int64(len(out))); err != nil {
		return nil, err
	}
	return pyStr(out), nil
}

func formatFStringVal(v pyVal, spec string) string {
	if spec != "" && strings.HasSuffix(spec, "f") {
		if _, af, _, ok := asNumber(v); ok {
			prec := 6
			if dot := strings.IndexByte(spec, '.'); dot >= 0 {
				if p, err := strconv.Atoi(spec[dot+1 : len(spec)-1]); err == nil && p >= 0 && p <= 20 {
					prec = p
				}
			}
			return strconv.FormatFloat(af, 'f', prec, 64)
		}
	}
	return v.str()
}

func (vm *pyInterpreter) evalBinaryOp(op tokenKind, left, right pyVal) (pyVal, error) {
	// String operations (pre-checked BEFORE allocation!)
	if ls, ok := left.(pyStr); ok {
		if op == tokPlus {
			if rs, ok := right.(pyStr); ok {
				totalLen := int64(len(ls)) + int64(len(rs))
				if err := vm.budget.checkString(totalLen); err != nil {
					return nil, err
				}
				return pyStr(string(ls) + string(rs)), nil
			}
		}
		if op == tokStar {
			if n, ok := asInt(right); ok {
				return vm.repeatString(string(ls), n)
			}
		}
	}
	if op == tokStar {
		if n, ok := asInt(left); ok {
			if rs, ok := right.(pyStr); ok {
				return vm.repeatString(string(rs), n)
			}
		}
	}

	// List & tuple concat / repetition (pre-checked BEFORE allocation!)
	if ll, ok := left.(*pyList); ok {
		if op == tokPlus {
			if rl, ok := right.(*pyList); ok {
				total := int64(len(ll.items)) + int64(len(rl.items))
				if err := vm.budget.checkContainer(total, total*32+64); err != nil {
					return nil, err
				}
				items := make([]pyVal, 0, total)
				items = append(items, ll.items...)
				items = append(items, rl.items...)
				return &pyList{items: items}, nil
			}
		}
		if op == tokStar {
			if n, ok := asInt(right); ok {
				return vm.repeatList(ll.items, n)
			}
		}
	}
	if op == tokStar {
		if n, ok := asInt(left); ok {
			if rl, ok := right.(*pyList); ok {
				return vm.repeatList(rl.items, n)
			}
		}
	}
	if lt, ok := left.(*pyTuple); ok && op == tokPlus {
		if rt, ok := right.(*pyTuple); ok {
			total := int64(len(lt.items)) + int64(len(rt.items))
			if err := vm.budget.checkContainer(total, total*32+64); err != nil {
				return nil, err
			}
			items := make([]pyVal, 0, total)
			items = append(items, lt.items...)
			items = append(items, rt.items...)
			return &pyTuple{items: items}, nil
		}
	}

	// Numeric operations
	li, lf, lFloat, lNum := asNumber(left)
	ri, rf, rFloat, rNum := asNumber(right)
	if lNum && rNum {
		// Bitwise / shift (int only)
		switch op {
		case tokLShift:
			if lFloat || rFloat || ri < 0 || ri > 62 {
				return nil, newPyErr("ValueError", "invalid shift count")
			}
			return pyInt(li << uint(ri)), nil
		case tokRShift:
			if lFloat || rFloat || ri < 0 || ri > 62 {
				return nil, newPyErr("ValueError", "invalid shift count")
			}
			return pyInt(li >> uint(ri)), nil
		case tokAmp:
			if !lFloat && !rFloat {
				return pyInt(li & ri), nil
			}
		case tokPipe:
			if !lFloat && !rFloat {
				return pyInt(li | ri), nil
			}
		case tokCaret:
			if !lFloat && !rFloat {
				return pyInt(li ^ ri), nil
			}
		case tokSlash:
			if rf == 0 {
				return nil, newPyErr("ZeroDivisionError", "division by zero")
			}
			return pyFloat(lf / rf), nil
		}

		if lFloat || rFloat {
			switch op {
			case tokPlus:
				return pyFloat(lf + rf), nil
			case tokMinus:
				return pyFloat(lf - rf), nil
			case tokStar:
				return pyFloat(lf * rf), nil
			case tokSlashSlash:
				if rf == 0 {
					return nil, newPyErr("ZeroDivisionError", "floor division by zero")
				}
				return pyFloat(math.Floor(lf / rf)), nil
			case tokPercent:
				if rf == 0 {
					return nil, newPyErr("ZeroDivisionError", "modulo by zero")
				}
				return pyFloat(math.Mod(lf, rf)), nil
			case tokStarStar:
				return pyFloat(math.Pow(lf, rf)), nil
			}
		} else {
			switch op {
			case tokPlus:
				return pyInt(li + ri), nil
			case tokMinus:
				return pyInt(li - ri), nil
			case tokStar:
				return pyInt(li * ri), nil
			case tokSlashSlash:
				if ri == 0 {
					return nil, newPyErr("ZeroDivisionError", "integer division by zero")
				}
				q := li / ri
				r := li % ri
				if r != 0 && (r < 0) != (ri < 0) {
					q--
				}
				return pyInt(q), nil
			case tokPercent:
				if ri == 0 {
					return nil, newPyErr("ZeroDivisionError", "integer modulo by zero")
				}
				r := li % ri
				if r != 0 && (r < 0) != (ri < 0) {
					r += ri
				}
				return pyInt(r), nil
			case tokStarStar:
				if ri < 0 {
					return pyFloat(math.Pow(float64(li), float64(ri))), nil
				}
				if ri > 62 && li != 0 && li != 1 && li != -1 {
					return nil, newPyErr("OverflowError", "exponent too large")
				}
				return pyInt(int64(math.Pow(float64(li), float64(ri)))), nil
			}
		}
	}

	return nil, newPyErr("TypeError", fmt.Sprintf("unsupported operand types: %s and %s", left.pyType(), right.pyType()))
}

func (vm *pyInterpreter) repeatString(s string, n int64) (pyVal, error) {
	if n <= 0 || len(s) == 0 {
		return pyStr(""), nil
	}
	sl := int64(len(s))
	// Overflow-safe pre-check BEFORE strings.Repeat!
	if n > vm.budget.maxStringBytes/sl+1 {
		return nil, fmt.Errorf("%w: string repeat %d * %d exceeds max %d bytes", ErrMemoryLimitExceeded, sl, n, vm.budget.maxStringBytes)
	}
	total := sl * n
	if err := vm.budget.checkString(total); err != nil {
		return nil, err
	}
	return pyStr(strings.Repeat(s, int(n))), nil
}

func (vm *pyInterpreter) repeatList(items []pyVal, n int64) (pyVal, error) {
	if n <= 0 || len(items) == 0 {
		return &pyList{items: make([]pyVal, 0)}, nil
	}
	il := int64(len(items))
	if n > int64(vm.budget.maxContainerLen)/il+1 {
		return nil, fmt.Errorf("%w: list repeat %d * %d exceeds max %d", ErrMemoryLimitExceeded, il, n, vm.budget.maxContainerLen)
	}
	total := il * n
	if err := vm.budget.checkContainer(total, total*32+64); err != nil {
		return nil, err
	}
	out := make([]pyVal, 0, int(total))
	for i := int64(0); i < n; i++ {
		out = append(out, items...)
	}
	return &pyList{items: out}, nil
}

func (vm *pyInterpreter) evalCompareOp(op string, left, right pyVal) (bool, error) {
	switch op {
	case "==":
		return pyEqual(left, right), nil
	case "!=":
		return !pyEqual(left, right), nil
	case "is":
		if _, ok := left.(pyNone); ok {
			_, rok := right.(pyNone)
			return rok, nil
		}
		if lb, ok := left.(pyBool); ok {
			rb, rok := right.(pyBool)
			return rok && lb == rb, nil
		}
		return left == right, nil
	case "is not":
		eq, _ := vm.evalCompareOp("is", left, right)
		return !eq, nil
	case "in":
		return vm.evalContains(left, right)
	case "not in":
		has, err := vm.evalContains(left, right)
		return !has, err
	case "<", "<=", ">", ">=":
		c, err := pyCompare(left, right)
		if err != nil {
			return false, err
		}
		switch op {
		case "<":
			return c < 0, nil
		case "<=":
			return c <= 0, nil
		case ">":
			return c > 0, nil
		default:
			return c >= 0, nil
		}
	default:
		return false, newPyErr("RuntimeError", "unknown comparison operator: "+op)
	}
}

func (vm *pyInterpreter) evalContains(needle, haystack pyVal) (bool, error) {
	switch h := haystack.(type) {
	case pyStr:
		ns, ok := needle.(pyStr)
		if !ok {
			return false, newPyErr("TypeError", "'in <string>' requires string as left operand")
		}
		return strings.Contains(string(h), string(ns)), nil
	case *pyList:
		for _, it := range h.items {
			if pyEqual(needle, it) {
				return true, nil
			}
		}
		return false, nil
	case *pyTuple:
		for _, it := range h.items {
			if pyEqual(needle, it) {
				return true, nil
			}
		}
		return false, nil
	case *pyDict:
		_, ok, err := h.get(needle)
		return ok, err
	case *pySet:
		return h.has(needle)
	default:
		return false, newPyErr("TypeError", "argument of type '"+haystack.pyType()+"' is not iterable")
	}
}

func (vm *pyInterpreter) evalIndex(obj, idx pyVal) (pyVal, error) {
	switch c := obj.(type) {
	case *pyDict:
		v, found, err := c.get(idx)
		if err != nil {
			return nil, err
		}
		if found {
			return v, nil
		}
		if c.isCounter {
			return pyInt(0), nil
		}
		if c.defaultFactory != nil {
			defVal, err := vm.callVal(c.defaultFactory, nil, nil)
			if err != nil {
				return nil, err
			}
			if err := c.set(vm.budget, idx, defVal); err != nil {
				return nil, err
			}
			return defVal, nil
		}
		return nil, newPyErr("KeyError", idx.str())
	case *pyList:
		i, ok := asInt(idx)
		if !ok {
			return nil, newPyErr("TypeError", "list indices must be integers")
		}
		pos := int(i)
		if pos < 0 {
			pos += len(c.items)
		}
		if pos < 0 || pos >= len(c.items) {
			return nil, newPyErr("IndexError", "list index out of range")
		}
		return c.items[pos], nil
	case *pyTuple:
		i, ok := asInt(idx)
		if !ok {
			return nil, newPyErr("TypeError", "tuple indices must be integers")
		}
		pos := int(i)
		if pos < 0 {
			pos += len(c.items)
		}
		if pos < 0 || pos >= len(c.items) {
			return nil, newPyErr("IndexError", "tuple index out of range")
		}
		return c.items[pos], nil
	case pyStr:
		i, ok := asInt(idx)
		if !ok {
			return nil, newPyErr("TypeError", "string indices must be integers")
		}
		runes := []rune(string(c))
		pos := int(i)
		if pos < 0 {
			pos += len(runes)
		}
		if pos < 0 || pos >= len(runes) {
			return nil, newPyErr("IndexError", "string index out of range")
		}
		return pyStr(string(runes[pos])), nil
	default:
		return nil, newPyErr("TypeError", "'"+obj.pyType()+"' object is not subscriptable")
	}
}

func (vm *pyInterpreter) evalSlice(obj pyVal, startExpr, stopExpr, stepExpr expr, env *envFrame) (pyVal, error) {
	step := 1
	if stepExpr != nil {
		sv, err := vm.evalExpr(stepExpr, env)
		if err != nil {
			return nil, err
		}
		if _, isNone := sv.(pyNone); !isNone {
			i, ok := asInt(sv)
			if !ok {
				return nil, newPyErr("TypeError", "slice step must be int")
			}
			if i == 0 {
				return nil, newPyErr("ValueError", "slice step cannot be zero")
			}
			step = int(i)
		}
	}

	resolveBounds := func(n int) (int, int, error) {
		var start, stop int
		if step > 0 {
			start, stop = 0, n
		} else {
			start, stop = n-1, -1
		}
		if startExpr != nil {
			v, err := vm.evalExpr(startExpr, env)
			if err != nil {
				return 0, 0, err
			}
			if _, isNone := v.(pyNone); !isNone {
				i, ok := asInt(v)
				if !ok {
					return 0, 0, newPyErr("TypeError", "slice indices must be integers")
				}
				start = int(i)
				if start < 0 {
					start += n
				}
				if step > 0 {
					if start < 0 {
						start = 0
					}
					if start > n {
						start = n
					}
				} else {
					if start < -1 {
						start = -1
					}
					if start >= n {
						start = n - 1
					}
				}
			}
		}
		if stopExpr != nil {
			v, err := vm.evalExpr(stopExpr, env)
			if err != nil {
				return 0, 0, err
			}
			if _, isNone := v.(pyNone); !isNone {
				i, ok := asInt(v)
				if !ok {
					return 0, 0, newPyErr("TypeError", "slice indices must be integers")
				}
				stop = int(i)
				if stop < 0 {
					stop += n
				}
				if step > 0 {
					if stop < 0 {
						stop = 0
					}
					if stop > n {
						stop = n
					}
				} else {
					if stop < -1 {
						stop = -1
					}
					if stop >= n {
						stop = n - 1
					}
				}
			}
		}
		return start, stop, nil
	}

	switch c := obj.(type) {
	case pyStr:
		runes := []rune(string(c))
		start, stop, err := resolveBounds(len(runes))
		if err != nil {
			return nil, err
		}
		var out []rune
		if step > 0 {
			for i := start; i < stop; i += step {
				out = append(out, runes[i])
			}
		} else {
			for i := start; i > stop; i += step {
				out = append(out, runes[i])
			}
		}
		s := string(out)
		if err := vm.budget.checkString(int64(len(s))); err != nil {
			return nil, err
		}
		return pyStr(s), nil
	case *pyList:
		start, stop, err := resolveBounds(len(c.items))
		if err != nil {
			return nil, err
		}
		out := make([]pyVal, 0)
		if step > 0 {
			for i := start; i < stop; i += step {
				out = append(out, c.items[i])
			}
		} else {
			for i := start; i > stop; i += step {
				out = append(out, c.items[i])
			}
		}
		if err := vm.budget.checkContainer(int64(len(out)), int64(len(out))*32+64); err != nil {
			return nil, err
		}
		return &pyList{items: out}, nil
	case *pyTuple:
		start, stop, err := resolveBounds(len(c.items))
		if err != nil {
			return nil, err
		}
		out := make([]pyVal, 0)
		if step > 0 {
			for i := start; i < stop; i += step {
				out = append(out, c.items[i])
			}
		} else {
			for i := start; i > stop; i += step {
				out = append(out, c.items[i])
			}
		}
		if err := vm.budget.checkContainer(int64(len(out)), int64(len(out))*32+64); err != nil {
			return nil, err
		}
		return &pyTuple{items: out}, nil
	default:
		return nil, newPyErr("TypeError", "'"+obj.pyType()+"' object is not sliceable")
	}
}

func (vm *pyInterpreter) callVal(fn pyVal, args []pyVal, kwargs map[string]pyVal) (pyVal, error) {
	if err := vm.checkTimeout(); err != nil {
		return nil, err
	}
	switch f := fn.(type) {
	case *pyBuiltin:
		return f.fn(vm, args, kwargs)
	case *pyFunc:
		vm.stackDepth++
		if vm.stackDepth > vm.cfg.MaxStackDepth {
			vm.stackDepth--
			return nil, fmt.Errorf("%w: exceeded depth %d in %s", ErrStackDepthExceeded, vm.cfg.MaxStackDepth, f.name)
		}
		defer func() { vm.stackDepth-- }()

		callEnv := newEnvFrame(f.closure)
		for i, ps := range f.params {
			if i < len(args) {
				callEnv.set(ps.name, args[i])
			} else if kwargs != nil {
				if kwv, ok := kwargs[ps.name]; ok {
					callEnv.set(ps.name, kwv)
				} else if ps.def != nil {
					dv, err := vm.evalExpr(ps.def, f.closure)
					if err != nil {
						return nil, err
					}
					callEnv.set(ps.name, dv)
				} else {
					return nil, newPyErr("TypeError", f.name+"() missing required argument: '"+ps.name+"'")
				}
			} else if ps.def != nil {
				dv, err := vm.evalExpr(ps.def, f.closure)
				if err != nil {
					return nil, err
				}
				callEnv.set(ps.name, dv)
			} else {
				return nil, newPyErr("TypeError", f.name+"() missing required argument: '"+ps.name+"'")
			}
		}
		if f.exprBody != nil {
			return vm.evalExpr(f.exprBody, callEnv)
		}
		sig, err := vm.execBlock(f.body, callEnv)
		if err != nil {
			return nil, err
		}
		if sig.kind == flowReturn {
			return sig.val, nil
		}
		return noneVal, nil
	default:
		return nil, newPyErr("TypeError", "'"+fn.pyType()+"' object is not callable")
	}
}

func (vm *pyInterpreter) toSlice(v pyVal) ([]pyVal, error) {
	switch x := v.(type) {
	case *pyList:
		cp := make([]pyVal, len(x.items))
		copy(cp, x.items)
		return cp, nil
	case *pyTuple:
		cp := make([]pyVal, len(x.items))
		copy(cp, x.items)
		return cp, nil
	case *pyDict:
		out := make([]pyVal, len(x.entries))
		for i, e := range x.entries {
			out[i] = e.key
		}
		return out, nil
	case *pySet:
		out := make([]pyVal, len(x.entries))
		for i, e := range x.entries {
			out[i] = e.key
		}
		return out, nil
	case pyStr:
		runes := []rune(string(x))
		out := make([]pyVal, len(runes))
		for i, r := range runes {
			out[i] = pyStr(string(r))
		}
		return out, nil
	default:
		return nil, newPyErr("TypeError", "'"+v.pyType()+"' object is not iterable")
	}
}

func (vm *pyInterpreter) evalAttr(obj pyVal, attr string) (pyVal, error) {
	switch o := obj.(type) {
	case *pyModule:
		if v, ok := o.attrs[attr]; ok {
			return v, nil
		}
		return nil, newPyErr("AttributeError", "module '"+o.name+"' has no attribute '"+attr+"'")
	case *pyObject:
		if v, ok := o.attrs[attr]; ok {
			return v, nil
		}
		return nil, newPyErr("AttributeError", "'"+o.typeName+"' object has no attribute '"+attr+"'")
	case pyStr:
		return vm.strMethod(string(o), attr)
	case *pyList:
		return vm.listMethod(o, attr)
	case *pyDict:
		return vm.dictMethod(o, attr)
	case *pySet:
		return vm.setMethod(o, attr)
	case *pyFile:
		return vm.fileMethod(o, attr)
	default:
		return nil, newPyErr("AttributeError", "'"+obj.pyType()+"' object has no attribute '"+attr+"'")
	}
}

func (vm *pyInterpreter) strMethod(s, method string) (pyVal, error) {
	switch method {
	case "strip":
		return &pyBuiltin{name: "str.strip", fn: func(_ *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
			if len(args) == 1 {
				return pyStr(strings.Trim(s, args[0].str())), nil
			}
			return pyStr(strings.TrimSpace(s)), nil
		}}, nil
	case "lstrip":
		return &pyBuiltin{name: "str.lstrip", fn: func(_ *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
			if len(args) == 1 {
				return pyStr(strings.TrimLeft(s, args[0].str())), nil
			}
			return pyStr(strings.TrimLeft(s, " \t\n\r\v\f")), nil
		}}, nil
	case "rstrip":
		return &pyBuiltin{name: "str.rstrip", fn: func(_ *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
			if len(args) == 1 {
				return pyStr(strings.TrimRight(s, args[0].str())), nil
			}
			return pyStr(strings.TrimRight(s, " \t\n\r\v\f")), nil
		}}, nil
	case "lower":
		return &pyBuiltin{name: "str.lower", fn: func(_ *pyInterpreter, _ []pyVal, _ map[string]pyVal) (pyVal, error) {
			return pyStr(strings.ToLower(s)), nil
		}}, nil
	case "upper":
		return &pyBuiltin{name: "str.upper", fn: func(_ *pyInterpreter, _ []pyVal, _ map[string]pyVal) (pyVal, error) {
			return pyStr(strings.ToUpper(s)), nil
		}}, nil
	case "startswith":
		return &pyBuiltin{name: "str.startswith", fn: func(_ *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
			if len(args) != 1 {
				return nil, newPyErr("TypeError", "startswith expects 1 argument")
			}
			return pyBool(strings.HasPrefix(s, args[0].str())), nil
		}}, nil
	case "endswith":
		return &pyBuiltin{name: "str.endswith", fn: func(_ *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
			if len(args) != 1 {
				return nil, newPyErr("TypeError", "endswith expects 1 argument")
			}
			return pyBool(strings.HasSuffix(s, args[0].str())), nil
		}}, nil
	case "split":
		return &pyBuiltin{name: "str.split", fn: func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
			var parts []string
			if len(args) == 0 {
				parts = strings.Fields(s)
			} else {
				sep := args[0].str()
				if len(args) >= 2 {
					maxSplit, ok := asInt(args[1])
					if !ok {
						return nil, newPyErr("TypeError", "maxsplit must be int")
					}
					parts = strings.SplitN(s, sep, int(maxSplit)+1)
				} else {
					parts = strings.Split(s, sep)
				}
			}
			if err := interp.budget.checkContainer(int64(len(parts)), int64(len(parts))*32+64); err != nil {
				return nil, err
			}
			items := make([]pyVal, len(parts))
			for i, p := range parts {
				items[i] = pyStr(p)
			}
			return &pyList{items: items}, nil
		}}, nil
	case "splitlines":
		return &pyBuiltin{name: "str.splitlines", fn: func(interp *pyInterpreter, _ []pyVal, _ map[string]pyVal) (pyVal, error) {
			if s == "" {
				return &pyList{items: make([]pyVal, 0)}, nil
			}
			trimmed := strings.TrimSuffix(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
			parts := strings.Split(trimmed, "\n")
			if err := interp.budget.checkContainer(int64(len(parts)), int64(len(parts))*32+64); err != nil {
				return nil, err
			}
			items := make([]pyVal, len(parts))
			for i, p := range parts {
				items[i] = pyStr(p)
			}
			return &pyList{items: items}, nil
		}}, nil
	case "join":
		return &pyBuiltin{name: "str.join", fn: func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
			if len(args) != 1 {
				return nil, newPyErr("TypeError", "join expects 1 iterable")
			}
			items, err := interp.toSlice(args[0])
			if err != nil {
				return nil, err
			}
			var total int64
			strs := make([]string, len(items))
			for i, it := range items {
				sv, ok := it.(pyStr)
				if !ok {
					return nil, newPyErr("TypeError", "join expects string elements")
				}
				strs[i] = string(sv)
				total += int64(len(sv))
				if i > 0 {
					total += int64(len(s))
				}
			}
			if err := interp.budget.checkString(total); err != nil {
				return nil, err
			}
			return pyStr(strings.Join(strs, s)), nil
		}}, nil
	case "replace":
		return &pyBuiltin{name: "str.replace", fn: func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
			if len(args) < 2 {
				return nil, newPyErr("TypeError", "replace expects at least 2 args")
			}
			oldS := args[0].str()
			newS := args[1].str()
			count := -1
			if len(args) >= 3 {
				if c, ok := asInt(args[2]); ok {
					count = int(c)
				}
			}
			occurrences := 0
			if oldS != "" {
				occurrences = strings.Count(s, oldS)
				if count >= 0 && occurrences > count {
					occurrences = count
				}
			}
			estLen := int64(len(s)) + int64(occurrences)*int64(len(newS)-len(oldS))
			if estLen < int64(len(s)) {
				estLen = int64(len(s))
			}
			if err := interp.budget.checkString(estLen); err != nil {
				return nil, err
			}
			return pyStr(strings.Replace(s, oldS, newS, count)), nil
		}}, nil
	case "find":
		return &pyBuiltin{name: "str.find", fn: func(_ *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
			if len(args) != 1 {
				return nil, newPyErr("TypeError", "find expects 1 argument")
			}
			return pyInt(strings.Index(s, args[0].str())), nil
		}}, nil
	case "count":
		return &pyBuiltin{name: "str.count", fn: func(_ *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
			if len(args) != 1 {
				return nil, newPyErr("TypeError", "count expects 1 argument")
			}
			return pyInt(strings.Count(s, args[0].str())), nil
		}}, nil
	default:
		return nil, newPyErr("AttributeError", "'str' object has no attribute '"+method+"'")
	}
}

func (vm *pyInterpreter) listMethod(l *pyList, method string) (pyVal, error) {
	switch method {
	case "append":
		return &pyBuiltin{name: "list.append", fn: func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
			if len(args) != 1 {
				return nil, newPyErr("TypeError", "append takes exactly 1 argument")
			}
			if err := interp.budget.checkContainer(int64(len(l.items)+1), 32); err != nil {
				return nil, err
			}
			l.items = append(l.items, args[0])
			return noneVal, nil
		}}, nil
	case "extend":
		return &pyBuiltin{name: "list.extend", fn: func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
			if len(args) != 1 {
				return nil, newPyErr("TypeError", "extend takes exactly 1 argument")
			}
			add, err := interp.toSlice(args[0])
			if err != nil {
				return nil, err
			}
			total := int64(len(l.items)) + int64(len(add))
			if err := interp.budget.checkContainer(total, int64(len(add))*32); err != nil {
				return nil, err
			}
			l.items = append(l.items, add...)
			return noneVal, nil
		}}, nil
	case "pop":
		return &pyBuiltin{name: "list.pop", fn: func(_ *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
			if len(l.items) == 0 {
				return nil, newPyErr("IndexError", "pop from empty list")
			}
			idx := len(l.items) - 1
			if len(args) == 1 {
				i, ok := asInt(args[0])
				if !ok {
					return nil, newPyErr("TypeError", "index must be int")
				}
				idx = int(i)
				if idx < 0 {
					idx += len(l.items)
				}
				if idx < 0 || idx >= len(l.items) {
					return nil, newPyErr("IndexError", "pop index out of range")
				}
			}
			val := l.items[idx]
			l.items = append(l.items[:idx], l.items[idx+1:]...)
			return val, nil
		}}, nil
	case "sort":
		return &pyBuiltin{name: "list.sort", fn: func(interp *pyInterpreter, _ []pyVal, kwargs map[string]pyVal) (pyVal, error) {
			sorted, err := interp.sortSlice(l.items, kwargs)
			if err != nil {
				return nil, err
			}
			l.items = sorted
			return noneVal, nil
		}}, nil
	case "reverse":
		return &pyBuiltin{name: "list.reverse", fn: func(_ *pyInterpreter, _ []pyVal, _ map[string]pyVal) (pyVal, error) {
			for i, j := 0, len(l.items)-1; i < j; i, j = i+1, j-1 {
				l.items[i], l.items[j] = l.items[j], l.items[i]
			}
			return noneVal, nil
		}}, nil
	case "copy":
		return &pyBuiltin{name: "list.copy", fn: func(interp *pyInterpreter, _ []pyVal, _ map[string]pyVal) (pyVal, error) {
			if err := interp.budget.checkContainer(int64(len(l.items)), int64(len(l.items))*32+64); err != nil {
				return nil, err
			}
			cp := make([]pyVal, len(l.items))
			copy(cp, l.items)
			return &pyList{items: cp}, nil
		}}, nil
	default:
		return nil, newPyErr("AttributeError", "'list' object has no attribute '"+method+"'")
	}
}

func (vm *pyInterpreter) dictMethod(d *pyDict, method string) (pyVal, error) {
	switch method {
	case "get":
		return &pyBuiltin{name: "dict.get", fn: func(_ *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
			if len(args) < 1 {
				return nil, newPyErr("TypeError", "get requires at least 1 argument")
			}
			v, found, err := d.get(args[0])
			if err != nil {
				return nil, err
			}
			if found {
				return v, nil
			}
			if len(args) >= 2 {
				return args[1], nil
			}
			return noneVal, nil
		}}, nil
	case "keys":
		return &pyBuiltin{name: "dict.keys", fn: func(_ *pyInterpreter, _ []pyVal, _ map[string]pyVal) (pyVal, error) {
			items := make([]pyVal, len(d.entries))
			for i, e := range d.entries {
				items[i] = e.key
			}
			return &pyList{items: items}, nil
		}}, nil
	case "values":
		return &pyBuiltin{name: "dict.values", fn: func(_ *pyInterpreter, _ []pyVal, _ map[string]pyVal) (pyVal, error) {
			items := make([]pyVal, len(d.entries))
			for i, e := range d.entries {
				items[i] = e.val
			}
			return &pyList{items: items}, nil
		}}, nil
	case "items":
		return &pyBuiltin{name: "dict.items", fn: func(_ *pyInterpreter, _ []pyVal, _ map[string]pyVal) (pyVal, error) {
			items := make([]pyVal, len(d.entries))
			for i, e := range d.entries {
				items[i] = &pyTuple{items: []pyVal{e.key, e.val}}
			}
			return &pyList{items: items}, nil
		}}, nil
	case "update":
		return &pyBuiltin{name: "dict.update", fn: func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
			if len(args) != 1 {
				return nil, newPyErr("TypeError", "update expects 1 dict")
			}
			other, ok := args[0].(*pyDict)
			if !ok {
				return nil, newPyErr("TypeError", "update argument must be dict")
			}
			for _, e := range other.entries {
				if err := d.set(interp.budget, e.key, e.val); err != nil {
					return nil, err
				}
			}
			return noneVal, nil
		}}, nil
	case "pop":
		return &pyBuiltin{name: "dict.pop", fn: func(_ *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
			if len(args) < 1 {
				return nil, newPyErr("TypeError", "pop requires key")
			}
			v, found, err := d.deleteKey(args[0])
			if err != nil {
				return nil, err
			}
			if found {
				return v, nil
			}
			if len(args) >= 2 {
				return args[1], nil
			}
			return nil, newPyErr("KeyError", args[0].str())
		}}, nil
	case "setdefault":
		return &pyBuiltin{name: "dict.setdefault", fn: func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
			if len(args) < 1 {
				return nil, newPyErr("TypeError", "setdefault requires key")
			}
			if v, found, err := d.get(args[0]); err != nil {
				return nil, err
			} else if found {
				return v, nil
			}
			var def pyVal = noneVal
			if len(args) >= 2 {
				def = args[1]
			}
			if err := d.set(interp.budget, args[0], def); err != nil {
				return nil, err
			}
			return def, nil
		}}, nil
	case "most_common":
		return &pyBuiltin{name: "Counter.most_common", fn: func(_ *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
			cp := make([]dictEntry, len(d.entries))
			copy(cp, d.entries)
			sort.SliceStable(cp, func(i, j int) bool {
				c, err := pyCompare(cp[i].val, cp[j].val)
				return err == nil && c > 0
			})
			limit := len(cp)
			if len(args) == 1 {
				if n, ok := asInt(args[0]); ok && int(n) < limit {
					limit = int(n)
					if limit < 0 {
						limit = 0
					}
				}
			}
			items := make([]pyVal, limit)
			for i := 0; i < limit; i++ {
				items[i] = &pyTuple{items: []pyVal{cp[i].key, cp[i].val}}
			}
			return &pyList{items: items}, nil
		}}, nil
	default:
		return nil, newPyErr("AttributeError", "'dict' object has no attribute '"+method+"'")
	}
}

func (vm *pyInterpreter) setMethod(s *pySet, method string) (pyVal, error) {
	switch method {
	case "add":
		return &pyBuiltin{name: "set.add", fn: func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
			if len(args) != 1 {
				return nil, newPyErr("TypeError", "add expects 1 argument")
			}
			return noneVal, s.add(interp.budget, args[0])
		}}, nil
	case "discard":
		return &pyBuiltin{name: "set.discard", fn: func(_ *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
			if len(args) != 1 {
				return nil, newPyErr("TypeError", "discard expects 1 argument")
			}
			_, err := s.remove(args[0])
			return noneVal, err
		}}, nil
	case "remove":
		return &pyBuiltin{name: "set.remove", fn: func(_ *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
			if len(args) != 1 {
				return nil, newPyErr("TypeError", "remove expects 1 argument")
			}
			removed, err := s.remove(args[0])
			if err != nil {
				return nil, err
			}
			if !removed {
				return nil, newPyErr("KeyError", args[0].str())
			}
			return noneVal, nil
		}}, nil
	case "union":
		return &pyBuiltin{name: "set.union", fn: func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
			out := newPySet()
			for _, e := range s.entries {
				if err := out.add(interp.budget, e.key); err != nil {
					return nil, err
				}
			}
			for _, arg := range args {
				items, err := interp.toSlice(arg)
				if err != nil {
					return nil, err
				}
				for _, it := range items {
					if err := out.add(interp.budget, it); err != nil {
						return nil, err
					}
				}
			}
			return out, nil
		}}, nil
	case "intersection":
		return &pyBuiltin{name: "set.intersection", fn: func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
			if len(args) != 1 {
				return nil, newPyErr("TypeError", "intersection expects 1 iterable")
			}
			other := newPySet()
			items, err := interp.toSlice(args[0])
			if err != nil {
				return nil, err
			}
			for _, it := range items {
				if err := other.add(interp.budget, it); err != nil {
					return nil, err
				}
			}
			out := newPySet()
			for _, e := range s.entries {
				if has, _ := other.has(e.key); has {
					if err := out.add(interp.budget, e.key); err != nil {
						return nil, err
					}
				}
			}
			return out, nil
		}}, nil
	default:
		return nil, newPyErr("AttributeError", "'set' object has no attribute '"+method+"'")
	}
}

func (vm *pyInterpreter) fileMethod(f *pyFile, method string) (pyVal, error) {
	switch method {
	case "read":
		return &pyBuiltin{name: "file.read", fn: func(_ *pyInterpreter, _ []pyVal, _ map[string]pyVal) (pyVal, error) {
			if f.closed {
				return nil, newPyErr("ValueError", "I/O operation on closed file")
			}
			out := f.data[f.readPos:]
			f.readPos = len(f.data)
			return pyStr(out), nil
		}}, nil
	case "readlines":
		return &pyBuiltin{name: "file.readlines", fn: func(_ *pyInterpreter, _ []pyVal, _ map[string]pyVal) (pyVal, error) {
			if f.closed {
				return nil, newPyErr("ValueError", "I/O operation on closed file")
			}
			rem := f.data[f.readPos:]
			f.readPos = len(f.data)
			if rem == "" {
				return &pyList{items: make([]pyVal, 0)}, nil
			}
			parts := strings.SplitAfter(rem, "\n")
			items := make([]pyVal, 0, len(parts))
			for _, p := range parts {
				if p != "" {
					items = append(items, pyStr(p))
				}
			}
			return &pyList{items: items}, nil
		}}, nil
	case "write":
		return &pyBuiltin{name: "file.write", fn: func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
			if f.closed {
				return nil, newPyErr("ValueError", "I/O operation on closed file")
			}
			if f.mode != "w" && f.mode != "a" {
				return nil, newPyErr("IOError", "file not open for writing")
			}
			if len(args) != 1 {
				return nil, newPyErr("TypeError", "write expects 1 string")
			}
			s := args[0].str()
			if err := interp.budget.checkString(int64(f.buf.Len() + len(s))); err != nil {
				return nil, err
			}
			f.buf.WriteString(s)
			return pyInt(len(s)), nil
		}}, nil
	case "close":
		return &pyBuiltin{name: "file.close", fn: func(interp *pyInterpreter, _ []pyVal, _ map[string]pyVal) (pyVal, error) {
			return noneVal, interp.closeFile(f)
		}}, nil
	default:
		return nil, newPyErr("AttributeError", "'file' object has no attribute '"+method+"'")
	}
}

func (vm *pyInterpreter) closeFile(f *pyFile) error {
	if f.closed {
		return nil
	}
	f.closed = true
	if f.scratch == nil {
		return nil
	}
	switch f.mode {
	case "w":
		return f.scratch.WriteFile(f.relPath, []byte(f.buf.String()))
	case "a":
		return f.scratch.AppendFile(f.relPath, []byte(f.buf.String()))
	default:
		return nil
	}
}

func (vm *pyInterpreter) sortSlice(items []pyVal, kwargs map[string]pyVal) ([]pyVal, error) {
	cp := make([]pyVal, len(items))
	copy(cp, items)

	var keyFn pyVal
	reverse := false
	if kwargs != nil {
		if k, ok := kwargs["key"]; ok {
			keyFn = k
		}
		if r, ok := kwargs["reverse"]; ok {
			reverse = r.truthy()
		}
	}

	keys := make([]pyVal, len(cp))
	for i, it := range cp {
		if keyFn != nil {
			kv, err := vm.callVal(keyFn, []pyVal{it}, nil)
			if err != nil {
				return nil, err
			}
			keys[i] = kv
		} else {
			keys[i] = it
		}
	}

	type keyed struct {
		val pyVal
		key pyVal
	}
	wrapped := make([]keyed, len(cp))
	for i := range cp {
		wrapped[i] = keyed{val: cp[i], key: keys[i]}
	}
	var sortErr error
	sort.SliceStable(wrapped, func(i, j int) bool {
		if sortErr != nil {
			return false
		}
		c, err := pyCompare(wrapped[i].key, wrapped[j].key)
		if err != nil {
			sortErr = err
			return false
		}
		if reverse {
			return c > 0
		}
		return c < 0
	})
	if sortErr != nil {
		return nil, sortErr
	}
	for i := range wrapped {
		cp[i] = wrapped[i].val
	}
	return cp, nil
}

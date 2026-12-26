package scratch

import (
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

func (vm *pyInterpreter) registerBuiltins() {
	set := func(name string, fn pyBuiltinFn) {
		vm.globals.set(name, &pyBuiltin{name: name, fn: fn})
	}

	set("len", func(_ *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
		if len(args) != 1 {
			return nil, newPyErr("TypeError", "len() takes exactly 1 argument")
		}
		switch x := args[0].(type) {
		case pyStr:
			return pyInt(len([]rune(string(x)))), nil
		case *pyList:
			return pyInt(len(x.items)), nil
		case *pyTuple:
			return pyInt(len(x.items)), nil
		case *pyDict:
			return pyInt(len(x.entries)), nil
		case *pySet:
			return pyInt(len(x.entries)), nil
		default:
			return nil, newPyErr("TypeError", "object of type '"+args[0].pyType()+"' has no len()")
		}
	})

	set("range", func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
		var start, stop, step int64 = 0, 0, 1
		switch len(args) {
		case 1:
			v, ok := asInt(args[0])
			if !ok {
				return nil, newPyErr("TypeError", "range() integer expected")
			}
			stop = v
		case 2:
			s, ok1 := asInt(args[0])
			e, ok2 := asInt(args[1])
			if !ok1 || !ok2 {
				return nil, newPyErr("TypeError", "range() integers expected")
			}
			start, stop = s, e
		case 3:
			s, ok1 := asInt(args[0])
			e, ok2 := asInt(args[1])
			st, ok3 := asInt(args[2])
			if !ok1 || !ok2 || !ok3 {
				return nil, newPyErr("TypeError", "range() integers expected")
			}
			if st == 0 {
				return nil, newPyErr("ValueError", "range() step must not be zero")
			}
			start, stop, step = s, e, st
		default:
			return nil, newPyErr("TypeError", "range() expects 1 to 3 arguments")
		}
		var count int64
		if step > 0 && stop > start {
			count = (stop - start + step - 1) / step
		} else if step < 0 && start > stop {
			count = (start - stop - step - 1) / (-step)
		}
		if err := interp.budget.checkContainer(count, count*24+64); err != nil {
			return nil, err
		}
		items := make([]pyVal, 0, int(count))
		if step > 0 {
			for i := start; i < stop; i += step {
				items = append(items, pyInt(i))
			}
		} else {
			for i := start; i > stop; i += step {
				items = append(items, pyInt(i))
			}
		}
		return &pyList{items: items}, nil
	})

	set("enumerate", func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
		if len(args) < 1 || len(args) > 2 {
			return nil, newPyErr("TypeError", "enumerate() expects 1 or 2 arguments")
		}
		items, err := interp.toSlice(args[0])
		if err != nil {
			return nil, err
		}
		startIdx := int64(0)
		if len(args) == 2 {
			s, ok := asInt(args[1])
			if !ok {
				return nil, newPyErr("TypeError", "enumerate() start must be int")
			}
			startIdx = s
		}
		out := make([]pyVal, len(items))
		for i, it := range items {
			out[i] = &pyTuple{items: []pyVal{pyInt(startIdx + int64(i)), it}}
		}
		return &pyList{items: out}, nil
	})

	set("zip", func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
		if len(args) == 0 {
			return &pyList{items: make([]pyVal, 0)}, nil
		}
		slices := make([][]pyVal, len(args))
		minLen := math.MaxInt
		for i, a := range args {
			sl, err := interp.toSlice(a)
			if err != nil {
				return nil, err
			}
			slices[i] = sl
			if len(sl) < minLen {
				minLen = len(sl)
			}
		}
		out := make([]pyVal, minLen)
		for i := 0; i < minLen; i++ {
			tup := make([]pyVal, len(slices))
			for j := range slices {
				tup[j] = slices[j][i]
			}
			out[i] = &pyTuple{items: tup}
		}
		return &pyList{items: out}, nil
	})

	set("sorted", func(interp *pyInterpreter, args []pyVal, kwargs map[string]pyVal) (pyVal, error) {
		if len(args) != 1 {
			return nil, newPyErr("TypeError", "sorted() takes 1 iterable")
		}
		items, err := interp.toSlice(args[0])
		if err != nil {
			return nil, err
		}
		res, err := interp.sortSlice(items, kwargs)
		if err != nil {
			return nil, err
		}
		return &pyList{items: res}, nil
	})

	set("min", func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
		return interp.minMax(args, false)
	})

	set("max", func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
		return interp.minMax(args, true)
	})

	set("sum", func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
		if len(args) < 1 || len(args) > 2 {
			return nil, newPyErr("TypeError", "sum() takes 1 or 2 arguments")
		}
		items, err := interp.toSlice(args[0])
		if err != nil {
			return nil, err
		}
		var acc pyVal = pyInt(0)
		if len(args) == 2 {
			acc = args[1]
		}
		for _, it := range items {
			acc, err = interp.evalBinaryOp(tokPlus, acc, it)
			if err != nil {
				return nil, err
			}
		}
		return acc, nil
	})

	set("abs", func(_ *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
		if len(args) != 1 {
			return nil, newPyErr("TypeError", "abs() takes 1 argument")
		}
		ai, af, isFloat, ok := asNumber(args[0])
		if !ok {
			return nil, newPyErr("TypeError", "bad operand type for abs()")
		}
		if isFloat {
			return pyFloat(math.Abs(af)), nil
		}
		if ai < 0 {
			return pyInt(-ai), nil
		}
		return pyInt(ai), nil
	})

	set("round", func(_ *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
		if len(args) < 1 || len(args) > 2 {
			return nil, newPyErr("TypeError", "round() takes 1 or 2 arguments")
		}
		_, af, _, ok := asNumber(args[0])
		if !ok {
			return nil, newPyErr("TypeError", "round() number expected")
		}
		if len(args) == 1 {
			return pyInt(int64(math.Round(af))), nil
		}
		nd, ok := asInt(args[1])
		if !ok {
			return nil, newPyErr("TypeError", "round() ndigits must be int")
		}
		pow := math.Pow(10, float64(nd))
		return pyFloat(math.Round(af*pow) / pow), nil
	})

	set("int", func(_ *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
		if len(args) == 0 {
			return pyInt(0), nil
		}
		switch x := args[0].(type) {
		case pyInt:
			return x, nil
		case pyBool:
			return pyInt(boolToInt(x)), nil
		case pyFloat:
			return pyInt(int64(x)), nil
		case pyStr:
			base := 10
			if len(args) == 2 {
				if b, ok := asInt(args[1]); ok {
					base = int(b)
				}
			}
			v, err := strconv.ParseInt(strings.TrimSpace(string(x)), base, 64)
			if err != nil {
				return nil, newPyErr("ValueError", "invalid literal for int(): "+string(x))
			}
			return pyInt(v), nil
		default:
			return nil, newPyErr("TypeError", "cannot convert "+args[0].pyType()+" to int")
		}
	})

	set("float", func(_ *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
		if len(args) == 0 {
			return pyFloat(0), nil
		}
		if _, af, _, ok := asNumber(args[0]); ok {
			return pyFloat(af), nil
		}
		if s, ok := args[0].(pyStr); ok {
			v, err := strconv.ParseFloat(strings.TrimSpace(string(s)), 64)
			if err != nil {
				return nil, newPyErr("ValueError", "could not convert string to float: "+string(s))
			}
			return pyFloat(v), nil
		}
		return nil, newPyErr("TypeError", "cannot convert "+args[0].pyType()+" to float")
	})

	set("str", func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
		if len(args) == 0 {
			return pyStr(""), nil
		}
		out := args[0].str()
		if err := interp.budget.checkString(int64(len(out))); err != nil {
			return nil, err
		}
		return pyStr(out), nil
	})

	set("bool", func(_ *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
		if len(args) == 0 {
			return pyBool(false), nil
		}
		return pyBool(args[0].truthy()), nil
	})

	set("list", func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
		if len(args) == 0 {
			return &pyList{items: make([]pyVal, 0)}, nil
		}
		items, err := interp.toSlice(args[0])
		if err != nil {
			return nil, err
		}
		return &pyList{items: items}, nil
	})

	set("tuple", func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
		if len(args) == 0 {
			return &pyTuple{items: make([]pyVal, 0)}, nil
		}
		items, err := interp.toSlice(args[0])
		if err != nil {
			return nil, err
		}
		return &pyTuple{items: items}, nil
	})

	set("dict", func(interp *pyInterpreter, args []pyVal, kwargs map[string]pyVal) (pyVal, error) {
		d := newPyDict()
		if len(args) == 1 {
			if other, ok := args[0].(*pyDict); ok {
				for _, e := range other.entries {
					if err := d.set(interp.budget, e.key, e.val); err != nil {
						return nil, err
					}
				}
			} else {
				items, err := interp.toSlice(args[0])
				if err != nil {
					return nil, err
				}
				for _, it := range items {
					pair, err := interp.toSlice(it)
					if err != nil || len(pair) != 2 {
						return nil, newPyErr("ValueError", "dict() sequence element must have length 2")
					}
					if err := d.set(interp.budget, pair[0], pair[1]); err != nil {
						return nil, err
					}
				}
			}
		}
		if len(kwargs) > 0 {
			keys := make([]string, 0, len(kwargs))
			for k := range kwargs {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				if err := d.set(interp.budget, pyStr(k), kwargs[k]); err != nil {
					return nil, err
				}
			}
		}
		return d, nil
	})

	set("set", func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
		s := newPySet()
		if len(args) == 1 {
			items, err := interp.toSlice(args[0])
			if err != nil {
				return nil, err
			}
			for _, it := range items {
				if err := s.add(interp.budget, it); err != nil {
					return nil, err
				}
			}
		}
		return s, nil
	})

	set("print", func(interp *pyInterpreter, args []pyVal, kwargs map[string]pyVal) (pyVal, error) {
		sep := " "
		end := "\n"
		if kwargs != nil {
			if v, ok := kwargs["sep"]; ok {
				sep = v.str()
			}
			if v, ok := kwargs["end"]; ok {
				end = v.str()
			}
		}
		for i, a := range args {
			if i > 0 {
				interp.stdout.WriteString(sep)
			}
			interp.stdout.WriteString(a.str())
		}
		interp.stdout.WriteString(end)
		return noneVal, nil
	})

	set("isinstance", func(_ *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
		if len(args) != 2 {
			return nil, newPyErr("TypeError", "isinstance() expects 2 arguments")
		}
		val := args[0]
		expected := args[1]
		matchOne := func(t pyVal) bool {
			if b, ok := t.(*pyBuiltin); ok {
				if b.name == "int" && val.pyType() == "bool" {
					return true
				}
				return val.pyType() == b.name
			}
			return val.pyType() == t.str()
		}
		if tup, ok := expected.(*pyTuple); ok {
			for _, it := range tup.items {
				if matchOne(it) {
					return pyBool(true), nil
				}
			}
			return pyBool(false), nil
		}
		return pyBool(matchOne(expected)), nil
	})

	set("any", func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
		if len(args) != 1 {
			return nil, newPyErr("TypeError", "any() expects 1 iterable")
		}
		items, err := interp.toSlice(args[0])
		if err != nil {
			return nil, err
		}
		for _, it := range items {
			if it.truthy() {
				return pyBool(true), nil
			}
		}
		return pyBool(false), nil
	})

	set("all", func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
		if len(args) != 1 {
			return nil, newPyErr("TypeError", "all() expects 1 iterable")
		}
		items, err := interp.toSlice(args[0])
		if err != nil {
			return nil, err
		}
		for _, it := range items {
			if !it.truthy() {
				return pyBool(false), nil
			}
		}
		return pyBool(true), nil
	})

	// Restricted open() scoped STRICTLY to current ScratchDir.
	set("open", func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
		if interp.cfg.Scratch == nil {
			return nil, newPyErr("RuntimeError", "scratch workspace is not configured")
		}
		if len(args) < 1 || len(args) > 2 {
			return nil, newPyErr("TypeError", "open() expects path and optional mode")
		}
		relPath := args[0].str()
		mode := "r"
		if len(args) == 2 {
			mode = strings.TrimSuffix(args[1].str(), "t")
		}
		if mode != "r" && mode != "w" && mode != "a" {
			return nil, newPyErr("ValueError", "unsupported open() mode: "+mode)
		}
		if _, err := ValidateRelativePath(relPath); err != nil {
			return nil, err
		}
		f := &pyFile{scratch: interp.cfg.Scratch, relPath: relPath, mode: mode}
		if mode == "r" {
			raw, err := interp.cfg.Scratch.ReadFile(relPath)
			if err != nil {
				return nil, err
			}
			if err := interp.budget.checkString(int64(len(raw))); err != nil {
				return nil, err
			}
			f.data = string(raw)
		}
		return f, nil
	})
}

func (vm *pyInterpreter) minMax(args []pyVal, wantMax bool) (pyVal, error) {
	if len(args) == 0 {
		return nil, newPyErr("TypeError", "min/max expects at least 1 argument")
	}
	items := args
	if len(args) == 1 {
		var err error
		items, err = vm.toSlice(args[0])
		if err != nil {
			return nil, err
		}
	}
	if len(items) == 0 {
		return nil, newPyErr("ValueError", "min/max arg is an empty sequence")
	}
	best := items[0]
	for _, it := range items[1:] {
		c, err := pyCompare(it, best)
		if err != nil {
			return nil, err
		}
		if (wantMax && c > 0) || (!wantMax && c < 0) {
			best = it
		}
	}
	return best, nil
}

// --- Safe Stdlib Modules ---

func (vm *pyInterpreter) registerStdlib() {
	vm.modules["json"] = vm.modJSON()
	vm.modules["re"] = vm.modRE()
	vm.modules["math"] = vm.modMath()
	vm.modules["collections"] = vm.modCollections()
	vm.modules["statistics"] = vm.modStatistics()
	vm.modules["csv"] = vm.modCSV()
	vm.modules["hashlib"] = vm.modHashlib()
	vm.modules["base64"] = vm.modBase64()
	vm.modules["work"] = vm.modWork()
	vm.modules["repo"] = vm.modRepo()
	vm.modules["go_ast"] = vm.modGoAST()
}

func (vm *pyInterpreter) modJSON() *pyModule {
	return &pyModule{
		name: "json",
		attrs: map[string]pyVal{
			"loads": &pyBuiltin{name: "json.loads", fn: func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
				if len(args) != 1 {
					return nil, newPyErr("TypeError", "json.loads expects 1 string")
				}
				dec := json.NewDecoder(strings.NewReader(args[0].str()))
				dec.UseNumber()
				var raw any
				if err := dec.Decode(&raw); err != nil {
					return nil, newPyErr("ValueError", "json.loads: "+err.Error())
				}
				return goToPy(interp.budget, raw)
			}},
			"dumps": &pyBuiltin{name: "json.dumps", fn: func(interp *pyInterpreter, args []pyVal, kwargs map[string]pyVal) (pyVal, error) {
				if len(args) != 1 {
					return nil, newPyErr("TypeError", "json.dumps expects 1 value")
				}
				gv, err := pyToGo(args[0])
				if err != nil {
					return nil, err
				}
				var out []byte
				indent := 0
				if kwargs != nil {
					if iv, ok := kwargs["indent"]; ok {
						if n, ok := asInt(iv); ok && n > 0 && n <= 8 {
							indent = int(n)
						}
					}
				}
				if indent > 0 {
					out, err = json.MarshalIndent(gv, "", strings.Repeat(" ", indent))
				} else {
					out, err = json.Marshal(gv)
				}
				if err != nil {
					return nil, newPyErr("TypeError", "json.dumps: "+err.Error())
				}
				if err := interp.budget.checkString(int64(len(out))); err != nil {
					return nil, err
				}
				return pyStr(string(out)), nil
			}},
		},
	}
}

func (vm *pyInterpreter) compileRE2(pattern string) (*regexp.Regexp, error) {
	if len(pattern) > vm.cfg.MaxRegexLen {
		return nil, fmt.Errorf("%w: regex pattern length %d exceeds max %d", ErrRegexLimitExceeded, len(pattern), vm.cfg.MaxRegexLen)
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, newPyErr("ValueError", "invalid regex: "+err.Error())
	}
	return re, nil
}

func (vm *pyInterpreter) checkRegexInput(text string) error {
	if len(text) > vm.cfg.MaxRegexInput {
		return fmt.Errorf("%w: regex input length %d exceeds max %d", ErrRegexLimitExceeded, len(text), vm.cfg.MaxRegexInput)
	}
	return nil
}

func makeMatchObject(groups []string) pyVal {
	if groups == nil {
		return noneVal
	}
	return &pyObject{
		typeName: "re.Match",
		attrs: map[string]pyVal{
			"group": &pyBuiltin{name: "Match.group", fn: func(_ *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
				idx := 0
				if len(args) == 1 {
					i, ok := asInt(args[0])
					if !ok {
						return nil, newPyErr("TypeError", "group index must be int")
					}
					idx = int(i)
				}
				if idx < 0 || idx >= len(groups) {
					return nil, newPyErr("IndexError", "no such group")
				}
				return pyStr(groups[idx]), nil
			}},
			"groups": &pyBuiltin{name: "Match.groups", fn: func(_ *pyInterpreter, _ []pyVal, _ map[string]pyVal) (pyVal, error) {
				if len(groups) <= 1 {
					return &pyTuple{items: make([]pyVal, 0)}, nil
				}
				items := make([]pyVal, len(groups)-1)
				for i := 1; i < len(groups); i++ {
					items[i-1] = pyStr(groups[i])
				}
				return &pyTuple{items: items}, nil
			}},
		},
	}
}

func (vm *pyInterpreter) modRE() *pyModule {
	runSearch := func(re *regexp.Regexp, text string) (pyVal, error) {
		if err := vm.checkRegexInput(text); err != nil {
			return nil, err
		}
		return makeMatchObject(re.FindStringSubmatch(text)), nil
	}
	runMatch := func(re *regexp.Regexp, text string) (pyVal, error) {
		if err := vm.checkRegexInput(text); err != nil {
			return nil, err
		}
		loc := re.FindStringSubmatchIndex(text)
		if loc == nil || loc[0] != 0 {
			return noneVal, nil
		}
		groups := make([]string, len(loc)/2)
		for i := 0; i < len(loc); i += 2 {
			if loc[i] >= 0 && loc[i+1] >= 0 {
				groups[i/2] = text[loc[i]:loc[i+1]]
			}
		}
		return makeMatchObject(groups), nil
	}
	runFindall := func(interp *pyInterpreter, re *regexp.Regexp, text string) (pyVal, error) {
		if err := interp.checkRegexInput(text); err != nil {
			return nil, err
		}
		matches := re.FindAllStringSubmatch(text, -1)
		if err := interp.budget.checkContainer(int64(len(matches)), int64(len(matches))*64+64); err != nil {
			return nil, err
		}
		items := make([]pyVal, len(matches))
		for i, m := range matches {
			switch len(m) {
			case 1:
				items[i] = pyStr(m[0])
			case 2:
				items[i] = pyStr(m[1])
			default:
				sub := make([]pyVal, len(m)-1)
				for j := 1; j < len(m); j++ {
					sub[j-1] = pyStr(m[j])
				}
				items[i] = &pyTuple{items: sub}
			}
		}
		return &pyList{items: items}, nil
	}
	runSub := func(interp *pyInterpreter, re *regexp.Regexp, repl, text string) (pyVal, error) {
		if err := interp.checkRegexInput(text); err != nil {
			return nil, err
		}
		out := re.ReplaceAllString(text, repl)
		if err := interp.budget.checkString(int64(len(out))); err != nil {
			return nil, err
		}
		return pyStr(out), nil
	}
	runSplit := func(interp *pyInterpreter, re *regexp.Regexp, text string) (pyVal, error) {
		if err := interp.checkRegexInput(text); err != nil {
			return nil, err
		}
		parts := re.Split(text, -1)
		if err := interp.budget.checkContainer(int64(len(parts)), int64(len(parts))*32+64); err != nil {
			return nil, err
		}
		items := make([]pyVal, len(parts))
		for i, p := range parts {
			items[i] = pyStr(p)
		}
		return &pyList{items: items}, nil
	}

	return &pyModule{
		name: "re",
		attrs: map[string]pyVal{
			"search": &pyBuiltin{name: "re.search", fn: func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
				if len(args) != 2 {
					return nil, newPyErr("TypeError", "re.search expects pattern and string")
				}
				re, err := interp.compileRE2(args[0].str())
				if err != nil {
					return nil, err
				}
				return runSearch(re, args[1].str())
			}},
			"match": &pyBuiltin{name: "re.match", fn: func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
				if len(args) != 2 {
					return nil, newPyErr("TypeError", "re.match expects pattern and string")
				}
				re, err := interp.compileRE2(args[0].str())
				if err != nil {
					return nil, err
				}
				return runMatch(re, args[1].str())
			}},
			"findall": &pyBuiltin{name: "re.findall", fn: func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
				if len(args) != 2 {
					return nil, newPyErr("TypeError", "re.findall expects pattern and string")
				}
				re, err := interp.compileRE2(args[0].str())
				if err != nil {
					return nil, err
				}
				return runFindall(interp, re, args[1].str())
			}},
			"sub": &pyBuiltin{name: "re.sub", fn: func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
				if len(args) != 3 {
					return nil, newPyErr("TypeError", "re.sub expects pattern, repl, string")
				}
				re, err := interp.compileRE2(args[0].str())
				if err != nil {
					return nil, err
				}
				return runSub(interp, re, args[1].str(), args[2].str())
			}},
			"split": &pyBuiltin{name: "re.split", fn: func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
				if len(args) != 2 {
					return nil, newPyErr("TypeError", "re.split expects pattern and string")
				}
				re, err := interp.compileRE2(args[0].str())
				if err != nil {
					return nil, err
				}
				return runSplit(interp, re, args[1].str())
			}},
			"compile": &pyBuiltin{name: "re.compile", fn: func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
				if len(args) != 1 {
					return nil, newPyErr("TypeError", "re.compile expects 1 pattern")
				}
				re, err := interp.compileRE2(args[0].str())
				if err != nil {
					return nil, err
				}
				return &pyObject{
					typeName: "re.Pattern",
					attrs: map[string]pyVal{
						"search": &pyBuiltin{name: "Pattern.search", fn: func(_ *pyInterpreter, a []pyVal, _ map[string]pyVal) (pyVal, error) {
							return runSearch(re, a[0].str())
						}},
						"match": &pyBuiltin{name: "Pattern.match", fn: func(_ *pyInterpreter, a []pyVal, _ map[string]pyVal) (pyVal, error) {
							return runMatch(re, a[0].str())
						}},
						"findall": &pyBuiltin{name: "Pattern.findall", fn: func(i *pyInterpreter, a []pyVal, _ map[string]pyVal) (pyVal, error) {
							return runFindall(i, re, a[0].str())
						}},
						"sub": &pyBuiltin{name: "Pattern.sub", fn: func(i *pyInterpreter, a []pyVal, _ map[string]pyVal) (pyVal, error) {
							return runSub(i, re, a[0].str(), a[1].str())
						}},
					},
				}, nil
			}},
		},
	}
}

func (vm *pyInterpreter) modMath() *pyModule {
	unaryFloat := func(name string, fn func(float64) float64) pyVal {
		return &pyBuiltin{name: "math." + name, fn: func(_ *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
			if len(args) != 1 {
				return nil, newPyErr("TypeError", name+" expects 1 numeric arg")
			}
			_, af, _, ok := asNumber(args[0])
			if !ok {
				return nil, newPyErr("TypeError", name+" expects numeric arg")
			}
			return pyFloat(fn(af)), nil
		}}
	}
	return &pyModule{
		name: "math",
		attrs: map[string]pyVal{
			"pi":    pyFloat(math.Pi),
			"e":     pyFloat(math.E),
			"sqrt":  unaryFloat("sqrt", math.Sqrt),
			"fabs":  unaryFloat("fabs", math.Abs),
			"log":   unaryFloat("log", math.Log),
			"log10": unaryFloat("log10", math.Log10),
			"sin":   unaryFloat("sin", math.Sin),
			"cos":   unaryFloat("cos", math.Cos),
			"ceil": &pyBuiltin{name: "math.ceil", fn: func(_ *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
				_, af, _, ok := asNumber(args[0])
				if !ok {
					return nil, newPyErr("TypeError", "ceil expects numeric arg")
				}
				return pyInt(int64(math.Ceil(af))), nil
			}},
			"floor": &pyBuiltin{name: "math.floor", fn: func(_ *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
				_, af, _, ok := asNumber(args[0])
				if !ok {
					return nil, newPyErr("TypeError", "floor expects numeric arg")
				}
				return pyInt(int64(math.Floor(af))), nil
			}},
			"pow": &pyBuiltin{name: "math.pow", fn: func(_ *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
				_, a, _, ok1 := asNumber(args[0])
				_, b, _, ok2 := asNumber(args[1])
				if !ok1 || !ok2 {
					return nil, newPyErr("TypeError", "pow expects 2 numeric args")
				}
				return pyFloat(math.Pow(a, b)), nil
			}},
		},
	}
}

func (vm *pyInterpreter) modCollections() *pyModule {
	return &pyModule{
		name: "collections",
		attrs: map[string]pyVal{
			"Counter": &pyBuiltin{name: "collections.Counter", fn: func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
				d := newPyDict()
				d.isCounter = true
				if len(args) == 1 {
					items, err := interp.toSlice(args[0])
					if err != nil {
						return nil, err
					}
					for _, it := range items {
						cur, found, err := d.get(it)
						if err != nil {
							return nil, err
						}
						n := int64(1)
						if found {
							if prev, ok := asInt(cur); ok {
								n = prev + 1
							}
						}
						if err := d.set(interp.budget, it, pyInt(n)); err != nil {
							return nil, err
						}
					}
				}
				return d, nil
			}},
			"defaultdict": &pyBuiltin{name: "collections.defaultdict", fn: func(_ *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
				d := newPyDict()
				if len(args) >= 1 {
					d.defaultFactory = args[0]
				}
				return d, nil
			}},
		},
	}
}

func (vm *pyInterpreter) modStatistics() *pyModule {
	extractFloats := func(interp *pyInterpreter, args []pyVal) ([]float64, error) {
		if len(args) != 1 {
			return nil, newPyErr("TypeError", "statistics function expects 1 iterable")
		}
		items, err := interp.toSlice(args[0])
		if err != nil {
			return nil, err
		}
		if len(items) == 0 {
			return nil, newPyErr("ValueError", "statistics requires at least 1 data point")
		}
		nums := make([]float64, len(items))
		for i, it := range items {
			_, af, _, ok := asNumber(it)
			if !ok {
				return nil, newPyErr("TypeError", "statistics data must be numeric")
			}
			nums[i] = af
		}
		return nums, nil
	}
	calcMean := func(nums []float64) float64 {
		var sum float64
		for _, v := range nums {
			sum += v
		}
		return sum / float64(len(nums))
	}
	calcVar := func(nums []float64) (float64, error) {
		if len(nums) < 2 {
			return 0, newPyErr("ValueError", "variance requires at least two data points")
		}
		m := calcMean(nums)
		var sq float64
		for _, v := range nums {
			d := v - m
			sq += d * d
		}
		return sq / float64(len(nums)-1), nil
	}
	return &pyModule{
		name: "statistics",
		attrs: map[string]pyVal{
			"mean": &pyBuiltin{name: "statistics.mean", fn: func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
				nums, err := extractFloats(interp, args)
				if err != nil {
					return nil, err
				}
				return pyFloat(calcMean(nums)), nil
			}},
			"median": &pyBuiltin{name: "statistics.median", fn: func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
				nums, err := extractFloats(interp, args)
				if err != nil {
					return nil, err
				}
				sort.Float64s(nums)
				mid := len(nums) / 2
				if len(nums)%2 == 1 {
					return pyFloat(nums[mid]), nil
				}
				return pyFloat((nums[mid-1] + nums[mid]) / 2.0), nil
			}},
			"variance": &pyBuiltin{name: "statistics.variance", fn: func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
				nums, err := extractFloats(interp, args)
				if err != nil {
					return nil, err
				}
				v, err := calcVar(nums)
				if err != nil {
					return nil, err
				}
				return pyFloat(v), nil
			}},
			"stdev": &pyBuiltin{name: "statistics.stdev", fn: func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
				nums, err := extractFloats(interp, args)
				if err != nil {
					return nil, err
				}
				v, err := calcVar(nums)
				if err != nil {
					return nil, err
				}
				return pyFloat(math.Sqrt(v)), nil
			}},
		},
	}
}

func (vm *pyInterpreter) modCSV() *pyModule {
	toCSVString := func(interp *pyInterpreter, arg pyVal) (string, error) {
		if s, ok := arg.(pyStr); ok {
			return string(s), nil
		}
		items, err := interp.toSlice(arg)
		if err != nil {
			return "", err
		}
		lines := make([]string, len(items))
		for i, it := range items {
			lines[i] = strings.TrimRight(it.str(), "\r\n")
		}
		return strings.Join(lines, "\n"), nil
	}
	return &pyModule{
		name: "csv",
		attrs: map[string]pyVal{
			"reader": &pyBuiltin{name: "csv.reader", fn: func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
				if len(args) != 1 {
					return nil, newPyErr("TypeError", "csv.reader expects 1 argument")
				}
				text, err := toCSVString(interp, args[0])
				if err != nil {
					return nil, err
				}
				rows, err := csv.NewReader(strings.NewReader(text)).ReadAll()
				if err != nil {
					return nil, newPyErr("ValueError", "csv.reader: "+err.Error())
				}
				if err := interp.budget.checkContainer(int64(len(rows)), int64(len(rows))*64+64); err != nil {
					return nil, err
				}
				out := make([]pyVal, len(rows))
				for i, row := range rows {
					cols := make([]pyVal, len(row))
					for j, c := range row {
						cols[j] = pyStr(c)
					}
					out[i] = &pyList{items: cols}
				}
				return &pyList{items: out}, nil
			}},
			"DictReader": &pyBuiltin{name: "csv.DictReader", fn: func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
				if len(args) != 1 {
					return nil, newPyErr("TypeError", "csv.DictReader expects 1 argument")
				}
				text, err := toCSVString(interp, args[0])
				if err != nil {
					return nil, err
				}
				rows, err := csv.NewReader(strings.NewReader(text)).ReadAll()
				if err != nil {
					return nil, newPyErr("ValueError", "csv.DictReader: "+err.Error())
				}
				if len(rows) <= 1 {
					return &pyList{items: make([]pyVal, 0)}, nil
				}
				header := rows[0]
				out := make([]pyVal, 0, len(rows)-1)
				for _, row := range rows[1:] {
					d := newPyDict()
					for j, h := range header {
						val := ""
						if j < len(row) {
							val = row[j]
						}
						if err := d.set(interp.budget, pyStr(h), pyStr(val)); err != nil {
							return nil, err
						}
					}
					out = append(out, d)
				}
				return &pyList{items: out}, nil
			}},
		},
	}
}

func (vm *pyInterpreter) modHashlib() *pyModule {
	makeDigestObj := func(hexStr string) pyVal {
		return &pyObject{
			typeName: "hashlib.HASH",
			attrs: map[string]pyVal{
				"hexdigest": &pyBuiltin{name: "HASH.hexdigest", fn: func(_ *pyInterpreter, _ []pyVal, _ map[string]pyVal) (pyVal, error) {
					return pyStr(hexStr), nil
				}},
			},
		}
	}
	return &pyModule{
		name: "hashlib",
		attrs: map[string]pyVal{
			"sha256": &pyBuiltin{name: "hashlib.sha256", fn: func(_ *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
				s := ""
				if len(args) == 1 {
					s = args[0].str()
				}
				sum := sha256.Sum256([]byte(s))
				return makeDigestObj(hex.EncodeToString(sum[:])), nil
			}},
			"md5": &pyBuiltin{name: "hashlib.md5", fn: func(_ *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
				s := ""
				if len(args) == 1 {
					s = args[0].str()
				}
				sum := md5.Sum([]byte(s))
				return makeDigestObj(hex.EncodeToString(sum[:])), nil
			}},
		},
	}
}

func (vm *pyInterpreter) modBase64() *pyModule {
	return &pyModule{
		name: "base64",
		attrs: map[string]pyVal{
			"b64encode": &pyBuiltin{name: "base64.b64encode", fn: func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
				if len(args) != 1 {
					return nil, newPyErr("TypeError", "b64encode expects 1 argument")
				}
				out := base64.StdEncoding.EncodeToString([]byte(args[0].str()))
				if err := interp.budget.checkString(int64(len(out))); err != nil {
					return nil, err
				}
				return pyStr(out), nil
			}},
			"b64decode": &pyBuiltin{name: "base64.b64decode", fn: func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
				if len(args) != 1 {
					return nil, newPyErr("TypeError", "b64decode expects 1 argument")
				}
				raw, err := base64.StdEncoding.DecodeString(args[0].str())
				if err != nil {
					return nil, newPyErr("ValueError", "b64decode: "+err.Error())
				}
				if err := interp.budget.checkString(int64(len(raw))); err != nil {
					return nil, err
				}
				return pyStr(string(raw)), nil
			}},
		},
	}
}

func (vm *pyInterpreter) modWork() *pyModule {
	requireScratch := func(interp *pyInterpreter) (*ScratchDir, error) {
		if interp.cfg.Scratch == nil {
			return nil, newPyErr("RuntimeError", "work module requires a scratch workspace")
		}
		return interp.cfg.Scratch, nil
	}
	return &pyModule{
		name: "work",
		attrs: map[string]pyVal{
			"write": &pyBuiltin{name: "work.write", fn: func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
				sc, err := requireScratch(interp)
				if err != nil {
					return nil, err
				}
				if len(args) != 2 {
					return nil, newPyErr("TypeError", "work.write expects path and content")
				}
				if err := sc.WriteFile(args[0].str(), []byte(args[1].str())); err != nil {
					return nil, err
				}
				return pyInt(len(args[1].str())), nil
			}},
			"append": &pyBuiltin{name: "work.append", fn: func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
				sc, err := requireScratch(interp)
				if err != nil {
					return nil, err
				}
				if len(args) != 2 {
					return nil, newPyErr("TypeError", "work.append expects path and content")
				}
				if err := sc.AppendFile(args[0].str(), []byte(args[1].str())); err != nil {
					return nil, err
				}
				return pyInt(len(args[1].str())), nil
			}},
			"read": &pyBuiltin{name: "work.read", fn: func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
				sc, err := requireScratch(interp)
				if err != nil {
					return nil, err
				}
				if len(args) != 1 {
					return nil, newPyErr("TypeError", "work.read expects path")
				}
				raw, err := sc.ReadFile(args[0].str())
				if err != nil {
					return nil, err
				}
				if err := interp.budget.checkString(int64(len(raw))); err != nil {
					return nil, err
				}
				return pyStr(string(raw)), nil
			}},
			"list": &pyBuiltin{name: "work.list", fn: func(interp *pyInterpreter, _ []pyVal, _ map[string]pyVal) (pyVal, error) {
				sc, err := requireScratch(interp)
				if err != nil {
					return nil, err
				}
				files, err := sc.ListFiles()
				if err != nil {
					return nil, err
				}
				items := make([]pyVal, len(files))
				for i, f := range files {
					items[i] = pyStr(f.Path)
				}
				return &pyList{items: items}, nil
			}},
			"exists": &pyBuiltin{name: "work.exists", fn: func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
				sc, err := requireScratch(interp)
				if err != nil {
					return nil, err
				}
				if len(args) != 1 {
					return nil, newPyErr("TypeError", "work.exists expects path")
				}
				return pyBool(sc.Exists(args[0].str())), nil
			}},
		},
	}
}

// --- Read-Only Repo Scanner Module (Hard Scan Caps) ---

type repoScanState struct {
	root         string
	vfs          map[string]string
	maxFiles     int
	maxBytes     int64
	filesScanned int
	bytesScanned int64
}

func (r *repoScanState) chargeFile(n int) error {
	r.filesScanned += n
	if r.filesScanned > r.maxFiles {
		return fmt.Errorf("%w: scanned %d files (max %d)", ErrRepoScanLimitExceeded, r.filesScanned, r.maxFiles)
	}
	return nil
}

func (r *repoScanState) chargeBytes(n int64) error {
	r.bytesScanned += n
	if r.bytesScanned > r.maxBytes {
		return fmt.Errorf("%w: read %d bytes (max %d)", ErrRepoScanLimitExceeded, r.bytesScanned, r.maxBytes)
	}
	return nil
}

func validateRepoRelPath(rel string) (string, error) {
	if rel == "" || strings.HasPrefix(rel, "/") || strings.ContainsRune(rel, '\\') || strings.ContainsRune(rel, 0) {
		return "", fmt.Errorf("%w: invalid repo relative path %q", ErrInvalidPath, rel)
	}
	parts := strings.Split(rel, "/")
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." || seg == ".git" {
			return "", fmt.Errorf("%w: disallowed repo path segment %q", ErrInvalidPath, rel)
		}
	}
	return path.Join(parts...), nil
}

func (r *repoScanState) listFiles(prefix string) ([]string, error) {
	if r.vfs != nil {
		out := make([]string, 0, len(r.vfs))
		for k := range r.vfs {
			if prefix != "" && !strings.HasPrefix(k, prefix) && !matchSimpleGlob(prefix, k) {
				continue
			}
			out = append(out, k)
		}
		sort.Strings(out)
		if err := r.chargeFile(len(out)); err != nil {
			return nil, err
		}
		return out, nil
	}
	if r.root == "" {
		return []string{}, nil
	}
	cleanRoot := filepath.Clean(r.root)
	out := make([]string, 0)
	err := filepath.WalkDir(cleanRoot, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if p == cleanRoot {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(cleanRoot, p)
		if err != nil {
			return nil
		}
		slash := filepath.ToSlash(rel)
		if prefix != "" && !strings.HasPrefix(slash, prefix) && !matchSimpleGlob(prefix, slash) {
			return nil
		}
		if err := r.chargeFile(1); err != nil {
			return err
		}
		out = append(out, slash)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(out)
	return out, nil
}

func matchSimpleGlob(pattern, name string) bool {
	if matched, err := path.Match(pattern, name); err == nil && matched {
		return true
	}
	if matched, err := path.Match(pattern, path.Base(name)); err == nil && matched {
		return true
	}
	return false
}

func (r *repoScanState) readFile(rel string) (string, error) {
	norm, err := validateRepoRelPath(rel)
	if err != nil {
		return "", err
	}
	if err := r.chargeFile(1); err != nil {
		return "", err
	}
	if r.vfs != nil {
		content, ok := r.vfs[norm]
		if !ok {
			return "", newPyErr("FileNotFoundError", "repo file not found: "+norm)
		}
		if err := r.chargeBytes(int64(len(content))); err != nil {
			return "", err
		}
		return content, nil
	}
	if r.root == "" {
		return "", newPyErr("RuntimeError", "repo root not configured")
	}
	cleanRoot := filepath.Clean(r.root)
	cur := cleanRoot
	for _, seg := range strings.Split(norm, "/") {
		cur = filepath.Join(cur, seg)
		info, lerr := os.Lstat(cur)
		if lerr != nil {
			if errors.Is(lerr, os.ErrNotExist) {
				return "", newPyErr("FileNotFoundError", "repo file not found: "+norm)
			}
			return "", lerr
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("%w: repo symlink %q", ErrSymlinkEscape, norm)
		}
	}
	info, err := os.Lstat(cur)
	if err != nil {
		return "", err
	}
	if err := r.chargeBytes(info.Size()); err != nil {
		return "", err
	}
	raw, err := os.ReadFile(cur)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func (vm *pyInterpreter) modRepo() *pyModule {
	return &pyModule{
		name: "repo",
		attrs: map[string]pyVal{
			"list": &pyBuiltin{name: "repo.list", fn: func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
				prefix := ""
				if len(args) >= 1 {
					prefix = args[0].str()
				}
				files, err := interp.repoState.listFiles(prefix)
				if err != nil {
					return nil, err
				}
				if err := interp.budget.checkContainer(int64(len(files)), int64(len(files))*32+64); err != nil {
					return nil, err
				}
				items := make([]pyVal, len(files))
				for i, f := range files {
					items[i] = pyStr(f)
				}
				return &pyList{items: items}, nil
			}},
			"read": &pyBuiltin{name: "repo.read", fn: func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
				if len(args) != 1 {
					return nil, newPyErr("TypeError", "repo.read expects 1 path")
				}
				content, err := interp.repoState.readFile(args[0].str())
				if err != nil {
					return nil, err
				}
				if err := interp.budget.checkString(int64(len(content))); err != nil {
					return nil, err
				}
				return pyStr(content), nil
			}},
			"search": &pyBuiltin{name: "repo.search", fn: func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
				if len(args) < 1 || len(args) > 2 {
					return nil, newPyErr("TypeError", "repo.search expects pattern and optional glob/prefix")
				}
				re, err := interp.compileRE2(args[0].str())
				if err != nil {
					return nil, err
				}
				prefix := ""
				if len(args) == 2 {
					prefix = args[1].str()
				}
				files, err := interp.repoState.listFiles(prefix)
				if err != nil {
					return nil, err
				}
				matches := make([]pyVal, 0)
				for _, f := range files {
					if err := interp.checkTimeout(); err != nil {
						return nil, err
					}
					content, err := interp.repoState.readFile(f)
					if err != nil {
						return nil, err
					}
					for lineIdx, line := range strings.Split(content, "\n") {
						if re.MatchString(line) {
							d := newPyDict()
							_ = d.set(interp.budget, pyStr("file"), pyStr(f))
							_ = d.set(interp.budget, pyStr("line"), pyInt(lineIdx+1))
							_ = d.set(interp.budget, pyStr("text"), pyStr(line))
							if err := interp.budget.checkContainer(int64(len(matches)+1), 96); err != nil {
								return nil, err
							}
							matches = append(matches, d)
						}
					}
				}
				return &pyList{items: matches}, nil
			}},
		},
	}
}

// --- Go AST Parser Module (`go_ast.parse`) ---

func (vm *pyInterpreter) modGoAST() *pyModule {
	parseGoSource := func(interp *pyInterpreter, src, filename string) (pyVal, error) {
		if filename == "" {
			filename = "input.go"
		}
		fset := gotoken.NewFileSet()
		file, err := parser.ParseFile(fset, filename, src, parser.ParseComments)
		if err != nil {
			return nil, newPyErr("SyntaxError", "go_ast.parse: "+err.Error())
		}

		imports := make([]any, 0, len(file.Imports))
		for _, imp := range file.Imports {
			name := ""
			if imp.Name != nil {
				name = imp.Name.Name
			}
			impPath := strings.Trim(imp.Path.Value, `"`)
			imports = append(imports, map[string]any{
				"name": name,
				"path": impPath,
				"line": fset.Position(imp.Pos()).Line,
			})
		}

		functions := make([]any, 0)
		types := make([]any, 0)
		vars := make([]any, 0)
		consts := make([]any, 0)

		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				recv := ""
				if d.Recv != nil && len(d.Recv.List) > 0 {
					recv = exprTypeName(d.Recv.List[0].Type)
				}
				params := extractFieldNames(d.Type.Params)
				results := extractFieldNames(d.Type.Results)
				functions = append(functions, map[string]any{
					"name":     d.Name.Name,
					"receiver": recv,
					"params":   params,
					"results":  results,
					"line":     fset.Position(d.Pos()).Line,
					"end_line": fset.Position(d.End()).Line,
					"exported": ast.IsExported(d.Name.Name),
				})
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch sp := spec.(type) {
					case *ast.TypeSpec:
						kind := "alias"
						fields := make([]any, 0)
						switch st := sp.Type.(type) {
						case *ast.StructType:
							kind = "struct"
							if st.Fields != nil {
								for _, fld := range st.Fields.List {
									tname := exprTypeName(fld.Type)
									if len(fld.Names) == 0 {
										fields = append(fields, map[string]any{"name": tname, "type": tname})
									}
									for _, n := range fld.Names {
										fields = append(fields, map[string]any{"name": n.Name, "type": tname})
									}
								}
							}
						case *ast.InterfaceType:
							kind = "interface"
							if st.Methods != nil {
								for _, m := range st.Methods.List {
									for _, n := range m.Names {
										fields = append(fields, map[string]any{"name": n.Name, "type": "method"})
									}
								}
							}
						}
						types = append(types, map[string]any{
							"name":     sp.Name.Name,
							"kind":     kind,
							"fields":   fields,
							"line":     fset.Position(sp.Pos()).Line,
							"exported": ast.IsExported(sp.Name.Name),
						})
					case *ast.ValueSpec:
						for _, n := range sp.Names {
							entry := map[string]any{
								"name":     n.Name,
								"line":     fset.Position(n.Pos()).Line,
								"exported": ast.IsExported(n.Name),
							}
							if d.Tok == gotoken.CONST {
								consts = append(consts, entry)
							} else {
								vars = append(vars, entry)
							}
						}
					}
				}
			}
		}

		root := map[string]any{
			"package":   file.Name.Name,
			"imports":   imports,
			"functions": functions,
			"types":     types,
			"vars":      vars,
			"consts":    consts,
		}
		return goToPy(interp.budget, root)
	}

	return &pyModule{
		name: "go_ast",
		attrs: map[string]pyVal{
			"parse": &pyBuiltin{name: "go_ast.parse", fn: func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
				if len(args) < 1 || len(args) > 2 {
					return nil, newPyErr("TypeError", "go_ast.parse expects source and optional filename")
				}
				fname := "input.go"
				if len(args) == 2 {
					fname = args[1].str()
				}
				return parseGoSource(interp, args[0].str(), fname)
			}},
			"parse_file": &pyBuiltin{name: "go_ast.parse_file", fn: func(interp *pyInterpreter, args []pyVal, _ map[string]pyVal) (pyVal, error) {
				if len(args) != 1 {
					return nil, newPyErr("TypeError", "go_ast.parse_file expects 1 relative repo path")
				}
				rel := args[0].str()
				content, err := interp.repoState.readFile(rel)
				if err != nil {
					return nil, err
				}
				return parseGoSource(interp, content, rel)
			}},
		},
	}
}

func extractFieldNames(fl *ast.FieldList) []any {
	out := make([]any, 0)
	if fl == nil {
		return out
	}
	for _, f := range fl.List {
		tname := exprTypeName(f.Type)
		if len(f.Names) == 0 {
			out = append(out, tname)
			continue
		}
		for _, n := range f.Names {
			out = append(out, n.Name+" "+tname)
		}
	}
	return out
}

func exprTypeName(e ast.Expr) string {
	var b bytes.Buffer
	writeExprType(&b, e)
	return b.String()
}

func writeExprType(b *bytes.Buffer, e ast.Expr) {
	switch t := e.(type) {
	case *ast.Ident:
		b.WriteString(t.Name)
	case *ast.StarExpr:
		b.WriteByte('*')
		writeExprType(b, t.X)
	case *ast.SelectorExpr:
		writeExprType(b, t.X)
		b.WriteByte('.')
		b.WriteString(t.Sel.Name)
	case *ast.ArrayType:
		b.WriteString("[]")
		writeExprType(b, t.Elt)
	case *ast.MapType:
		b.WriteString("map[")
		writeExprType(b, t.Key)
		b.WriteByte(']')
		writeExprType(b, t.Value)
	case *ast.Ellipsis:
		b.WriteString("...")
		writeExprType(b, t.Elt)
	case *ast.InterfaceType:
		b.WriteString("any")
	case *ast.FuncType:
		b.WriteString("func")
	default:
		b.WriteString("expr")
	}
}

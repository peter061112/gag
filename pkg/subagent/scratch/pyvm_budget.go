package scratch

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
)

// VMConfig configures an embedded Pure-Go Python subset VM execution.
type VMConfig struct {
	MaxSteps         int
	MaxStackDepth    int
	Timeout          time.Duration
	MaxOutputBytes   int
	MaxMemoryBytes   int64
	MaxStringBytes   int64
	MaxContainerLen  int
	MaxRegexLen      int
	MaxRegexInput    int
	RepoRoot         string
	RepoVFS          map[string]string
	RepoMaxScanFiles int
	RepoMaxScanBytes int64
	Scratch          *ScratchDir
	Args             map[string]any
}

func (c VMConfig) withDefaults() VMConfig {
	if c.MaxSteps <= 0 {
		c.MaxSteps = DefaultVMMaxSteps
	}
	if c.MaxStackDepth <= 0 {
		c.MaxStackDepth = DefaultVMMaxStackDepth
	}
	if c.Timeout <= 0 {
		c.Timeout = DefaultVMTimeout
	}
	if c.MaxOutputBytes <= 0 {
		c.MaxOutputBytes = DefaultVMMaxOutputBytes
	}
	if c.MaxMemoryBytes <= 0 {
		c.MaxMemoryBytes = DefaultVMMaxMemoryBytes
	}
	if c.MaxStringBytes <= 0 {
		c.MaxStringBytes = DefaultVMMaxStringBytes
	}
	if c.MaxContainerLen <= 0 {
		c.MaxContainerLen = DefaultVMMaxContainerLen
	}
	if c.MaxRegexLen <= 0 {
		c.MaxRegexLen = DefaultVMMaxRegexLen
	}
	if c.MaxRegexInput <= 0 {
		c.MaxRegexInput = DefaultVMMaxRegexInput
	}
	if c.RepoMaxScanFiles <= 0 {
		c.RepoMaxScanFiles = DefaultRepoMaxScanFiles
	}
	if c.RepoMaxScanBytes <= 0 {
		c.RepoMaxScanBytes = DefaultRepoMaxScanBytes
	}
	return c
}

// VMResult holds structured output from a Pure-Go Python VM run.
type VMResult struct {
	ExitCode       int    `json:"exit_code"`
	Stdout         string `json:"stdout"`
	Stderr         string `json:"stderr"`
	Truncated      bool   `json:"truncated"`
	Steps          int    `json:"steps"`
	AllocatedBytes int64  `json:"allocated_bytes"`
	DurationMS     int64  `json:"duration_ms"`
}

// memBudget enforces pre-allocation heap ceilings so memory bombs fail BEFORE host allocation.
type memBudget struct {
	used            int64
	maxBytes        int64
	maxStringBytes  int64
	maxContainerLen int
}

func newMemBudget(cfg VMConfig) *memBudget {
	return &memBudget{
		maxBytes:        cfg.MaxMemoryBytes,
		maxStringBytes:  cfg.MaxStringBytes,
		maxContainerLen: cfg.MaxContainerLen,
	}
}

func (m *memBudget) charge(n int64) error {
	if n <= 0 {
		return nil
	}
	if n > m.maxBytes || m.used > m.maxBytes-n {
		return fmt.Errorf("%w: requested +%d bytes (used=%d, limit=%d)", ErrMemoryLimitExceeded, n, m.used, m.maxBytes)
	}
	m.used += n
	return nil
}

func (m *memBudget) checkString(length int64) error {
	if length < 0 {
		return nil
	}
	if length > m.maxStringBytes {
		return fmt.Errorf("%w: string length %d exceeds max %d bytes", ErrMemoryLimitExceeded, length, m.maxStringBytes)
	}
	return m.charge(length + 32)
}

func (m *memBudget) checkContainer(length int64, deltaBytes int64) error {
	if length > int64(m.maxContainerLen) {
		return fmt.Errorf("%w: container length %d exceeds max %d", ErrMemoryLimitExceeded, length, m.maxContainerLen)
	}
	return m.charge(deltaBytes)
}

// boundedWriter caps accumulated stdout/stderr output cleanly at maxBytes.
type boundedWriter struct {
	buf       bytes.Buffer
	maxBytes  int
	truncated bool
}

func (w *boundedWriter) WriteString(s string) {
	if w.buf.Len() >= w.maxBytes {
		if len(s) > 0 {
			w.truncated = true
		}
		return
	}
	rem := w.maxBytes - w.buf.Len()
	if len(s) > rem {
		cut, _ := TruncateUTF8(s, rem)
		w.buf.WriteString(cut)
		w.truncated = true
		return
	}
	w.buf.WriteString(s)
}

// --- Runtime Value Types ---

type pyVal interface {
	pyType() string
	truthy() bool
	str() string
}

type pyNone struct{}

func (pyNone) pyType() string { return "NoneType" }
func (pyNone) truthy() bool   { return false }
func (pyNone) str() string    { return "None" }

var noneVal = pyNone{}

type pyBool bool

func (b pyBool) pyType() string { return "bool" }
func (b pyBool) truthy() bool   { return bool(b) }
func (b pyBool) str() string {
	if b {
		return "True"
	}
	return "False"
}

type pyInt int64

func (i pyInt) pyType() string { return "int" }
func (i pyInt) truthy() bool   { return i != 0 }
func (i pyInt) str() string    { return strconv.FormatInt(int64(i), 10) }

type pyFloat float64

func (f pyFloat) pyType() string { return "float" }
func (f pyFloat) truthy() bool   { return f != 0 && !math.IsNaN(float64(f)) }
func (f pyFloat) str() string    { return strconv.FormatFloat(float64(f), 'g', -1, 64) }

type pyStr string

func (s pyStr) pyType() string { return "str" }
func (s pyStr) truthy() bool   { return len(s) > 0 }
func (s pyStr) str() string    { return string(s) }

type pyList struct {
	items []pyVal
}

func (l *pyList) pyType() string { return "list" }
func (l *pyList) truthy() bool   { return len(l.items) > 0 }
func (l *pyList) str() string {
	parts := make([]string, len(l.items))
	for i, it := range l.items {
		parts[i] = pyRepr(it)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

type pyTuple struct {
	items []pyVal
}

func (t *pyTuple) pyType() string { return "tuple" }
func (t *pyTuple) truthy() bool   { return len(t.items) > 0 }
func (t *pyTuple) str() string {
	parts := make([]string, len(t.items))
	for i, it := range t.items {
		parts[i] = pyRepr(it)
	}
	if len(parts) == 1 {
		return "(" + parts[0] + ",)"
	}
	return "(" + strings.Join(parts, ", ") + ")"
}

type dictEntry struct {
	hash string
	key  pyVal
	val  pyVal
}

type pyDict struct {
	entries        []dictEntry
	index          map[string]int
	defaultFactory pyVal // non-nil for collections.defaultdict
	isCounter      bool
}

func newPyDict() *pyDict {
	return &pyDict{
		entries: make([]dictEntry, 0),
		index:   make(map[string]int),
	}
}

func (d *pyDict) pyType() string { return "dict" }
func (d *pyDict) truthy() bool   { return len(d.entries) > 0 }
func (d *pyDict) str() string {
	parts := make([]string, 0, len(d.entries))
	for _, e := range d.entries {
		parts = append(parts, pyRepr(e.key)+": "+pyRepr(e.val))
	}
	return "{" + strings.Join(parts, ", ") + "}"
}

func (d *pyDict) get(k pyVal) (pyVal, bool, error) {
	hk, err := pyHashKey(k)
	if err != nil {
		return nil, false, err
	}
	idx, ok := d.index[hk]
	if !ok {
		return nil, false, nil
	}
	return d.entries[idx].val, true, nil
}

func (d *pyDict) set(b *memBudget, k, v pyVal) error {
	hk, err := pyHashKey(k)
	if err != nil {
		return err
	}
	if idx, ok := d.index[hk]; ok {
		d.entries[idx].val = v
		return nil
	}
	if b != nil {
		if err := b.checkContainer(int64(len(d.entries)+1), 96); err != nil {
			return err
		}
	}
	d.index[hk] = len(d.entries)
	d.entries = append(d.entries, dictEntry{hash: hk, key: k, val: v})
	return nil
}

func (d *pyDict) deleteKey(k pyVal) (pyVal, bool, error) {
	hk, err := pyHashKey(k)
	if err != nil {
		return nil, false, err
	}
	idx, ok := d.index[hk]
	if !ok {
		return nil, false, nil
	}
	old := d.entries[idx].val
	d.entries = append(d.entries[:idx], d.entries[idx+1:]...)
	delete(d.index, hk)
	for i := idx; i < len(d.entries); i++ {
		d.index[d.entries[i].hash] = i
	}
	return old, true, nil
}

type pySet struct {
	entries []dictEntry
	index   map[string]int
}

func newPySet() *pySet {
	return &pySet{
		entries: make([]dictEntry, 0),
		index:   make(map[string]int),
	}
}

func (s *pySet) pyType() string { return "set" }
func (s *pySet) truthy() bool   { return len(s.entries) > 0 }
func (s *pySet) str() string {
	if len(s.entries) == 0 {
		return "set()"
	}
	parts := make([]string, 0, len(s.entries))
	for _, e := range s.entries {
		parts = append(parts, pyRepr(e.key))
	}
	return "{" + strings.Join(parts, ", ") + "}"
}

func (s *pySet) has(k pyVal) (bool, error) {
	hk, err := pyHashKey(k)
	if err != nil {
		return false, err
	}
	_, ok := s.index[hk]
	return ok, nil
}

func (s *pySet) add(b *memBudget, k pyVal) error {
	hk, err := pyHashKey(k)
	if err != nil {
		return err
	}
	if _, ok := s.index[hk]; ok {
		return nil
	}
	if b != nil {
		if err := b.checkContainer(int64(len(s.entries)+1), 64); err != nil {
			return err
		}
	}
	s.index[hk] = len(s.entries)
	s.entries = append(s.entries, dictEntry{hash: hk, key: k})
	return nil
}

func (s *pySet) remove(k pyVal) (bool, error) {
	hk, err := pyHashKey(k)
	if err != nil {
		return false, err
	}
	idx, ok := s.index[hk]
	if !ok {
		return false, nil
	}
	s.entries = append(s.entries[:idx], s.entries[idx+1:]...)
	delete(s.index, hk)
	for i := idx; i < len(s.entries); i++ {
		s.index[s.entries[i].hash] = i
	}
	return true, nil
}

type pyFunc struct {
	name     string
	params   []paramSpec
	body     []stmt
	exprBody expr // non-nil for lambda
	closure  *envFrame
}

func (f *pyFunc) pyType() string { return "function" }
func (f *pyFunc) truthy() bool   { return true }
func (f *pyFunc) str() string    { return "<function " + f.name + ">" }

type pyBuiltinFn func(vm *pyInterpreter, args []pyVal, kwargs map[string]pyVal) (pyVal, error)

type pyBuiltin struct {
	name string
	fn   pyBuiltinFn
}

func (b *pyBuiltin) pyType() string { return "builtin_function_or_method" }
func (b *pyBuiltin) truthy() bool   { return true }
func (b *pyBuiltin) str() string    { return "<built-in function " + b.name + ">" }

type pyModule struct {
	name  string
	attrs map[string]pyVal
}

func (m *pyModule) pyType() string { return "module" }
func (m *pyModule) truthy() bool   { return true }
func (m *pyModule) str() string    { return "<module '" + m.name + "'>" }

type pyObject struct {
	typeName string
	attrs    map[string]pyVal
}

func (o *pyObject) pyType() string { return o.typeName }
func (o *pyObject) truthy() bool   { return true }
func (o *pyObject) str() string    { return "<" + o.typeName + " object>" }

type pyFile struct {
	scratch *ScratchDir
	relPath string
	mode    string
	closed  bool
	buf     strings.Builder
	readPos int
	data    string
}

func (f *pyFile) pyType() string { return "file" }
func (f *pyFile) truthy() bool   { return !f.closed }
func (f *pyFile) str() string    { return "<scratch file '" + f.relPath + "'>" }

func pyRepr(v pyVal) string {
	if s, ok := v.(pyStr); ok {
		return strconv.Quote(string(s))
	}
	return v.str()
}

func pyHashKey(v pyVal) (string, error) {
	switch x := v.(type) {
	case pyNone:
		return "N:", nil
	case pyBool:
		if x {
			return "I:1", nil
		}
		return "I:0", nil
	case pyInt:
		return "I:" + strconv.FormatInt(int64(x), 10), nil
	case pyFloat:
		if float64(int64(x)) == float64(x) && !math.IsInf(float64(x), 0) && !math.IsNaN(float64(x)) {
			return "I:" + strconv.FormatInt(int64(x), 10), nil
		}
		return "F:" + strconv.FormatFloat(float64(x), 'g', -1, 64), nil
	case pyStr:
		return "S:" + string(x), nil
	case *pyTuple:
		parts := make([]string, len(x.items))
		for i, it := range x.items {
			hk, err := pyHashKey(it)
			if err != nil {
				return "", err
			}
			parts[i] = strconv.Itoa(len(hk)) + ":" + hk
		}
		return "T:" + strings.Join(parts, ","), nil
	default:
		return "", newPyErr("TypeError", "unhashable type: '"+v.pyType()+"'")
	}
}

func pyEqual(a, b pyVal) bool {
	switch x := a.(type) {
	case pyNone:
		_, ok := b.(pyNone)
		return ok
	case pyBool:
		if y, ok := b.(pyBool); ok {
			return x == y
		}
		if y, ok := b.(pyInt); ok {
			return boolToInt(x) == int64(y)
		}
		if y, ok := b.(pyFloat); ok {
			return float64(boolToInt(x)) == float64(y)
		}
		return false
	case pyInt:
		switch y := b.(type) {
		case pyInt:
			return x == y
		case pyBool:
			return int64(x) == boolToInt(y)
		case pyFloat:
			return float64(x) == float64(y)
		}
		return false
	case pyFloat:
		switch y := b.(type) {
		case pyFloat:
			return x == y
		case pyInt:
			return float64(x) == float64(y)
		case pyBool:
			return float64(x) == float64(boolToInt(y))
		}
		return false
	case pyStr:
		y, ok := b.(pyStr)
		return ok && x == y
	case *pyList:
		y, ok := b.(*pyList)
		if !ok || len(x.items) != len(y.items) {
			return false
		}
		for i := range x.items {
			if !pyEqual(x.items[i], y.items[i]) {
				return false
			}
		}
		return true
	case *pyTuple:
		y, ok := b.(*pyTuple)
		if !ok || len(x.items) != len(y.items) {
			return false
		}
		for i := range x.items {
			if !pyEqual(x.items[i], y.items[i]) {
				return false
			}
		}
		return true
	case *pyDict:
		y, ok := b.(*pyDict)
		if !ok || len(x.entries) != len(y.entries) {
			return false
		}
		for _, e := range x.entries {
			yv, found, err := y.get(e.key)
			if err != nil || !found || !pyEqual(e.val, yv) {
				return false
			}
		}
		return true
	case *pySet:
		y, ok := b.(*pySet)
		if !ok || len(x.entries) != len(y.entries) {
			return false
		}
		for _, e := range x.entries {
			has, err := y.has(e.key)
			if err != nil || !has {
				return false
			}
		}
		return true
	default:
		return a == b
	}
}

func boolToInt(b pyBool) int64 {
	if b {
		return 1
	}
	return 0
}

func asNumber(v pyVal) (int64, float64, bool, bool) {
	switch x := v.(type) {
	case pyBool:
		return boolToInt(x), float64(boolToInt(x)), false, true
	case pyInt:
		return int64(x), float64(x), false, true
	case pyFloat:
		return 0, float64(x), true, true
	default:
		return 0, 0, false, false
	}
}

func pyCompare(a, b pyVal) (int, error) {
	ai, af, aFloat, aNum := asNumber(a)
	bi, bf, bFloat, bNum := asNumber(b)
	if aNum && bNum {
		if !aFloat && !bFloat {
			if ai < bi {
				return -1, nil
			}
			if ai > bi {
				return 1, nil
			}
			return 0, nil
		}
		if af < bf {
			return -1, nil
		}
		if af > bf {
			return 1, nil
		}
		return 0, nil
	}
	if sa, ok := a.(pyStr); ok {
		if sb, ok := b.(pyStr); ok {
			return strings.Compare(string(sa), string(sb)), nil
		}
	}
	if ta, ok := a.(*pyTuple); ok {
		if tb, ok := b.(*pyTuple); ok {
			n := len(ta.items)
			if len(tb.items) < n {
				n = len(tb.items)
			}
			for i := 0; i < n; i++ {
				c, err := pyCompare(ta.items[i], tb.items[i])
				if err != nil || c != 0 {
					return c, err
				}
			}
			if len(ta.items) < len(tb.items) {
				return -1, nil
			}
			if len(ta.items) > len(tb.items) {
				return 1, nil
			}
			return 0, nil
		}
	}
	if la, ok := a.(*pyList); ok {
		if lb, ok := b.(*pyList); ok {
			return pyCompare(&pyTuple{items: la.items}, &pyTuple{items: lb.items})
		}
	}
	return 0, newPyErr("TypeError", fmt.Sprintf("cannot compare %s and %s", a.pyType(), b.pyType()))
}

// pyToGo converts a Python runtime value to a JSON-safe Go value,
// guaranteeing that empty lists/tuples/sets encode as [] (never null) and dicts as {}.
func pyToGo(v pyVal) (any, error) {
	switch x := v.(type) {
	case pyNone:
		return nil, nil
	case pyBool:
		return bool(x), nil
	case pyInt:
		return int64(x), nil
	case pyFloat:
		if math.IsNaN(float64(x)) || math.IsInf(float64(x), 0) {
			return nil, newPyErr("ValueError", "cannot JSON encode NaN or Inf")
		}
		return float64(x), nil
	case pyStr:
		return string(x), nil
	case *pyList:
		out := make([]any, len(x.items))
		for i, it := range x.items {
			gv, err := pyToGo(it)
			if err != nil {
				return nil, err
			}
			out[i] = gv
		}
		return out, nil
	case *pyTuple:
		out := make([]any, len(x.items))
		for i, it := range x.items {
			gv, err := pyToGo(it)
			if err != nil {
				return nil, err
			}
			out[i] = gv
		}
		return out, nil
	case *pySet:
		out := make([]any, 0, len(x.entries))
		for _, e := range x.entries {
			gv, err := pyToGo(e.key)
			if err != nil {
				return nil, err
			}
			out = append(out, gv)
		}
		return out, nil
	case *pyDict:
		out := make(map[string]any, len(x.entries))
		for _, e := range x.entries {
			gv, err := pyToGo(e.val)
			if err != nil {
				return nil, err
			}
			out[e.key.str()] = gv
		}
		return out, nil
	default:
		return nil, newPyErr("TypeError", "Object of type "+v.pyType()+" is not JSON serializable")
	}
}

// goToPy converts arbitrary Go values (e.g. JSON or ARGS) into pyVal while charging memBudget.
func goToPy(b *memBudget, v any) (pyVal, error) {
	switch x := v.(type) {
	case nil:
		return noneVal, nil
	case bool:
		return pyBool(x), nil
	case int:
		return pyInt(x), nil
	case int64:
		return pyInt(x), nil
	case float64:
		return pyFloat(x), nil
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return pyInt(i), nil
		}
		f, err := x.Float64()
		if err != nil {
			return nil, err
		}
		return pyFloat(f), nil
	case string:
		if b != nil {
			if err := b.checkString(int64(len(x))); err != nil {
				return nil, err
			}
		}
		return pyStr(x), nil
	case []string:
		if b != nil {
			if err := b.checkContainer(int64(len(x)), int64(len(x))*32+64); err != nil {
				return nil, err
			}
		}
		items := make([]pyVal, len(x))
		for i, s := range x {
			pv, err := goToPy(b, s)
			if err != nil {
				return nil, err
			}
			items[i] = pv
		}
		return &pyList{items: items}, nil
	case []any:
		if b != nil {
			if err := b.checkContainer(int64(len(x)), int64(len(x))*32+64); err != nil {
				return nil, err
			}
		}
		items := make([]pyVal, len(x))
		for i, it := range x {
			pv, err := goToPy(b, it)
			if err != nil {
				return nil, err
			}
			items[i] = pv
		}
		return &pyList{items: items}, nil
	case map[string]any:
		d := newPyDict()
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			kv, err := goToPy(b, k)
			if err != nil {
				return nil, err
			}
			vv, err := goToPy(b, x[k])
			if err != nil {
				return nil, err
			}
			if err := d.set(b, kv, vv); err != nil {
				return nil, err
			}
		}
		return d, nil
	default:
		// Fallback via JSON round-trip for typed structs/maps.
		raw, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		var generic any
		if err := dec.Decode(&generic); err != nil {
			return nil, err
		}
		return goToPy(b, generic)
	}
}

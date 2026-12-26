package stream

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/telemetry"
)

var (
	jsonBufPool = sync.Pool{
		New: func() any {
			return bytes.NewBuffer(make([]byte, 0, 512))
		},
	}
	sseBufPool = sync.Pool{
		New: func() any {
			return bytes.NewBuffer(make([]byte, 0, 640))
		},
	}
)

// generateTraceID produces a non-zero W3C 32-lowercase-hex trace identifier.
func generateTraceID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	allZero := true
	for _, v := range b {
		if v != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		b[15] = 1
	}
	return hex.EncodeToString(b[:])
}

func resolveTraceID(ctx context.Context, fallback string) string {
	if tc, ok := telemetry.TraceFromContext(ctx); ok && tc.TraceID != "" {
		return tc.TraceID
	}
	if fallback != "" {
		return fallback
	}
	return generateTraceID()
}

// marshalJSONPooled serializes payload once into an immutable compact JSON byte slice
// using a pooled bytes.Buffer.
func marshalJSONPooled(payload any) ([]byte, error) {
	if payload == nil {
		return []byte("{}"), nil
	}
	if raw, ok := payload.(json.RawMessage); ok {
		if len(raw) == 0 {
			return []byte("{}"), nil
		}
		if !json.Valid(raw) {
			return nil, fmt.Errorf("%w: invalid json.RawMessage", events.ErrInvalidPayload)
		}
		buf := jsonBufPool.Get().(*bytes.Buffer)
		buf.Reset()
		if err := json.Compact(buf, raw); err != nil {
			if buf.Cap() <= MaxFrameBytes+1024 {
				jsonBufPool.Put(buf)
			}
			return nil, fmt.Errorf("%w: %v", events.ErrInvalidPayload, err)
		}
		out := bytes.Clone(buf.Bytes())
		if buf.Cap() <= MaxFrameBytes+1024 {
			jsonBufPool.Put(buf)
		}
		return out, nil
	}

	buf := jsonBufPool.Get().(*bytes.Buffer)
	buf.Reset()
	enc := json.NewEncoder(buf)
	if err := enc.Encode(payload); err != nil {
		if buf.Cap() <= MaxFrameBytes+1024 {
			jsonBufPool.Put(buf)
		}
		return nil, fmt.Errorf("%w: %v", events.ErrInvalidPayload, err)
	}
	// json.Encoder.Encode appends a single trailing newline; strip it for compact wire JSON.
	data := buf.Bytes()
	if len(data) > 0 && data[len(data)-1] == '\n' {
		data = data[:len(data)-1]
	}
	out := bytes.Clone(data)
	if buf.Cap() <= MaxFrameBytes+1024 {
		jsonBufPool.Put(buf)
	}
	return out, nil
}

// buildSSEBytesPooled pre-assembles the immutable SSE wire representation
// ("id: <Seq>\nevent: <Type>\ndata: <RawJSON>\n\n") using a pooled bytes.Buffer.
func buildSSEBytesPooled(seq uint64, typ events.EventType, rawJSON []byte) []byte {
	buf := sseBufPool.Get().(*bytes.Buffer)
	buf.Reset()
	buf.Grow(len(rawJSON) + len(typ) + 48)

	buf.WriteString("id: ")
	var numBuf [20]byte
	buf.Write(strconv.AppendUint(numBuf[:0], seq, 10))
	buf.WriteString("\nevent: ")
	buf.WriteString(string(typ))
	buf.WriteByte('\n')

	if bytes.IndexByte(rawJSON, '\n') < 0 && bytes.IndexByte(rawJSON, '\r') < 0 {
		buf.WriteString("data: ")
		buf.Write(rawJSON)
		buf.WriteString("\n\n")
	} else {
		rest := rawJSON
		for {
			idx := bytes.IndexByte(rest, '\n')
			var line []byte
			if idx < 0 {
				line = rest
			} else {
				line = rest[:idx]
			}
			line = bytes.TrimSuffix(line, []byte{'\r'})
			buf.WriteString("data: ")
			buf.Write(line)
			buf.WriteByte('\n')
			if idx < 0 {
				break
			}
			rest = rest[idx+1:]
		}
		buf.WriteByte('\n')
	}

	out := bytes.Clone(buf.Bytes())
	if buf.Cap() <= MaxFrameBytes+1024 {
		sseBufPool.Put(buf)
	}
	return out
}

func redactStr(r *redactor.Redactor, s string) (string, int) {
	if r == nil || s == "" {
		return s, 0
	}
	return r.RedactString(s)
}

func redactStrPtr(r *redactor.Redactor, p *string) (*string, int) {
	if p == nil {
		return nil, 0
	}
	out, hits := redactStr(r, *p)
	return &out, hits
}

func redactStringSlice(r *redactor.Redactor, in []string) ([]string, int) {
	if len(in) == 0 {
		return nil, 0
	}
	out := make([]string, len(in))
	total := 0
	for i, s := range in {
		v, hits := redactStr(r, s)
		out[i] = v
		total += hits
	}
	return out, total
}

func redactMap(r *redactor.Redactor, m map[string]any) (map[string]any, int) {
	if m == nil {
		return nil, 0
	}
	out := make(map[string]any, len(m))
	total := 0
	for k, v := range m {
		rv, hits := redactAnyValue(r, v)
		out[k] = rv
		total += hits
	}
	return out, total
}

func redactArtifactUpsert(r *redactor.Redactor, p events.ArtifactUpsertPayload) (events.ArtifactUpsertPayload, int) {
	total := 0
	var h int
	p.Title, h = redactStr(r, p.Title)
	total += h
	p.URL, h = redactStr(r, p.URL)
	total += h
	p.Metadata, h = redactMap(r, p.Metadata)
	total += h
	return p, total
}

func redactSubagentUpdate(r *redactor.Redactor, p events.SubagentUpdatePayload) (events.SubagentUpdatePayload, int) {
	total := 0
	var h int
	p.Name, h = redactStr(r, p.Name)
	total += h
	p.Role, h = redactStr(r, p.Role)
	total += h
	p.LastActivity, h = redactStr(r, p.LastActivity)
	total += h
	p.Summary, h = redactStr(r, p.Summary)
	total += h
	p.Error, h = redactStr(r, p.Error)
	total += h
	return p, total
}

func redactTasks(r *redactor.Redactor, tasks []events.TaskItem) ([]events.TaskItem, int) {
	if len(tasks) == 0 {
		return nil, 0
	}
	out := make([]events.TaskItem, len(tasks))
	total := 0
	for i, item := range tasks {
		var h int
		item.Title, h = redactStr(r, item.Title)
		total += h
		item.Note, h = redactStr(r, item.Note)
		total += h
		out[i] = item
	}
	return out, total
}

func redactSnapshot(r *redactor.Redactor, p events.SnapshotPayload) (events.SnapshotPayload, int) {
	total := 0
	var h int
	p.Title, h = redactStr(r, p.Title)
	total += h
	p.WorkspaceDir, h = redactStr(r, p.WorkspaceDir)
	total += h
	p.Tasks, h = redactTasks(r, p.Tasks)
	total += h
	if len(p.Subagents) > 0 {
		subs := make([]events.SubagentUpdatePayload, len(p.Subagents))
		for i, sub := range p.Subagents {
			subs[i], h = redactSubagentUpdate(r, sub)
			total += h
		}
		p.Subagents = subs
	}
	if len(p.Artifacts) > 0 {
		arts := make([]events.ArtifactUpsertPayload, len(p.Artifacts))
		for i, art := range p.Artifacts {
			arts[i], h = redactArtifactUpsert(r, art)
			total += h
		}
		p.Artifacts = arts
	}
	if len(p.State) > 0 && r != nil {
		var parsed any
		if err := json.Unmarshal(p.State, &parsed); err == nil {
			redacted, rh := redactAnyValue(r, parsed)
			total += rh
			if b, err := marshalJSONPooled(redacted); err == nil {
				p.State = json.RawMessage(b)
			}
		}
	}
	return p, total
}

func redactStepUpdate(r *redactor.Redactor, p events.StepUpdatePayload) (events.StepUpdatePayload, int) {
	total := 0
	var h int
	p.ArgsSummary, h = redactStr(r, p.ArgsSummary)
	total += h
	p.ResultSummary, h = redactStr(r, p.ResultSummary)
	total += h
	p.Error, h = redactStr(r, p.Error)
	total += h

	// Enforce http:// / https:// allowlist on sources[] (blocks javascript:, data:, file:).
	if len(p.Sources) > 0 {
		safe := events.FilterSafeSources(p.Sources)
		for i := range safe {
			safe[i].Title, h = redactStr(r, safe[i].Title)
			total += h
			safe[i].Snippet, h = redactStr(r, safe[i].Snippet)
			total += h
			safe[i].URL, h = redactStr(r, safe[i].URL)
			total += h
		}
		p.Sources = safe
	}

	if p.ArtifactsUpdate != nil {
		au := &events.ArtifactsUpdate{
			Removed: append([]string(nil), p.ArtifactsUpdate.Removed...),
		}
		if len(p.ArtifactsUpdate.Added) > 0 {
			au.Added = make([]events.ArtifactUpsertPayload, len(p.ArtifactsUpdate.Added))
			for i, a := range p.ArtifactsUpdate.Added {
				au.Added[i], h = redactArtifactUpsert(r, a)
				total += h
			}
		}
		if len(p.ArtifactsUpdate.Updated) > 0 {
			au.Updated = make([]events.ArtifactUpsertPayload, len(p.ArtifactsUpdate.Updated))
			for i, a := range p.ArtifactsUpdate.Updated {
				au.Updated[i], h = redactArtifactUpsert(r, a)
				total += h
			}
		}
		p.ArtifactsUpdate = au
	}

	if p.SessionMetaUpdate != nil {
		sm := *p.SessionMetaUpdate
		sm.Title, h = redactStrPtr(r, sm.Title)
		total += h
		sm.Intent, h = redactStrPtr(r, sm.Intent)
		total += h
		sm.Taxonomy, h = redactStringSlice(r, sm.Taxonomy)
		total += h
		p.SessionMetaUpdate = &sm
	}
	return p, total
}

// redactAnyValue recursively redacts all strings in maps, slices, strings, and
// exported struct fields without mutating the caller's original containers.
func redactAnyValue(r *redactor.Redactor, v any) (any, int) {
	if r == nil || v == nil {
		return v, 0
	}
	switch x := v.(type) {
	case string:
		return r.RedactString(x)
	case []byte:
		if utf8.Valid(x) {
			out, hits := r.RedactBytes(x)
			if hits > 0 {
				return out, hits
			}
		}
		return x, 0
	case json.RawMessage:
		var parsed any
		if err := json.Unmarshal(x, &parsed); err == nil {
			rv, hits := redactAnyValue(r, parsed)
			if hits > 0 {
				if b, merr := marshalJSONPooled(rv); merr == nil {
					return json.RawMessage(b), hits
				}
			}
			return x, hits
		}
		return x, 0
	case map[string]any:
		return redactMap(r, x)
	case []any:
		out := make([]any, len(x))
		total := 0
		for i, elem := range x {
			rv, h := redactAnyValue(r, elem)
			out[i] = rv
			total += h
		}
		return out, total
	case []string:
		return redactStringSlice(r, x)
	}

	rv := reflect.ValueOf(v)
	res, hits := redactReflect(r, rv)
	return res.Interface(), hits
}

func redactReflect(r *redactor.Redactor, v reflect.Value) (reflect.Value, int) {
	if !v.IsValid() {
		return v, 0
	}
	switch v.Kind() {
	case reflect.String:
		out, hits := r.RedactString(v.String())
		if hits == 0 {
			return v, 0
		}
		nv := reflect.New(v.Type()).Elem()
		nv.SetString(out)
		return nv, hits

	case reflect.Interface:
		if v.IsNil() {
			return v, 0
		}
		inner, hits := redactReflect(r, v.Elem())
		if hits == 0 {
			return v, 0
		}
		nv := reflect.New(v.Type()).Elem()
		nv.Set(inner)
		return nv, hits

	case reflect.Pointer:
		if v.IsNil() {
			return v, 0
		}
		inner, hits := redactReflect(r, v.Elem())
		if hits == 0 {
			return v, 0
		}
		ptr := reflect.New(v.Type().Elem())
		ptr.Elem().Set(inner)
		return ptr, hits

	case reflect.Slice:
		if v.IsNil() || v.Type().Elem().Kind() == reflect.Uint8 {
			return v, 0
		}
		total := 0
		var cloned reflect.Value
		for i := 0; i < v.Len(); i++ {
			elem, hits := redactReflect(r, v.Index(i))
			if hits > 0 {
				if !cloned.IsValid() {
					cloned = reflect.MakeSlice(v.Type(), v.Len(), v.Len())
					reflect.Copy(cloned, v)
				}
				cloned.Index(i).Set(elem)
				total += hits
			}
		}
		if cloned.IsValid() {
			return cloned, total
		}
		return v, 0

	case reflect.Map:
		if v.IsNil() {
			return v, 0
		}
		total := 0
		var cloned reflect.Value
		iter := v.MapRange()
		for iter.Next() {
			mk := iter.Key()
			mv := iter.Value()
			newV, hits := redactReflect(r, mv)
			if hits > 0 {
				if !cloned.IsValid() {
					cloned = reflect.MakeMapWithSize(v.Type(), v.Len())
					cIter := v.MapRange()
					for cIter.Next() {
						cloned.SetMapIndex(cIter.Key(), cIter.Value())
					}
				}
				cloned.SetMapIndex(mk, newV)
				total += hits
			}
		}
		if cloned.IsValid() {
			return cloned, total
		}
		return v, 0

	case reflect.Struct:
		// Preserve time.Time and structs without exported string-bearing fields.
		if v.Type().PkgPath() == "time" && v.Type().Name() == "Time" {
			return v, 0
		}
		total := 0
		var cloned reflect.Value
		for i := 0; i < v.NumField(); i++ {
			sf := v.Type().Field(i)
			if !sf.IsExported() {
				continue
			}
			fv := v.Field(i)
			newFV, hits := redactReflect(r, fv)
			if hits > 0 {
				if !cloned.IsValid() {
					cloned = reflect.New(v.Type()).Elem()
					cloned.Set(v)
				}
				cloned.Field(i).Set(newFV)
				total += hits
			}
		}
		if cloned.IsValid() {
			return cloned, total
		}
		return v, 0

	default:
		return v, 0
	}
}

// isBinaryString reports whether s contains NUL bytes or invalid UTF-8 sequences.
func isBinaryString(s string) bool {
	return strings.IndexByte(s, 0) >= 0 || !utf8.ValidString(s)
}

// splitUTF8Prefix returns the largest valid UTF-8 prefix of s whose byte length <= maxBytes.
func splitUTF8Prefix(s string, maxBytes int) int {
	if len(s) <= maxBytes {
		return len(s)
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	if cut == 0 {
		_, size := utf8.DecodeRuneInString(s)
		return size
	}
	return cut
}

// computeSHA256Hex returns the lowercase 64-char SHA-256 hex digest of data.
func computeSHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

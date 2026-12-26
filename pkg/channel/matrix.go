package channel

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// BatchItem defines a single task entry in a batch execution matrix (FUN-145 §2.3).
type BatchItem struct {
	ID           string            `json:"id"`
	Prompt       string            `json:"prompt"`
	Workdir      string            `json:"workdir,omitempty"`
	Vars         map[string]string `json:"vars,omitempty"`
	OutputSchema json.RawMessage   `json:"output_schema,omitempty"`
	Timeout      time.Duration     `json:"-"`
	TimeoutRaw   string            `json:"timeout,omitempty"`
}

// RenderPrompt substitutes {{key}} placeholders in Prompt using Vars.
func (b BatchItem) RenderPrompt() string {
	out := b.Prompt
	if len(b.Vars) == 0 || !strings.Contains(out, "{{") {
		return out
	}
	keys := make([]string, 0, len(b.Vars))
	for k := range b.Vars {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out = strings.ReplaceAll(out, "{{"+k+"}}", b.Vars[k])
	}
	return out
}

// InputDigest returns a deterministic SHA-256 hex digest of the item's canonical inputs
// used for checkpoint resume verification.
func (b BatchItem) InputDigest() string {
	h := sha256.New()
	h.Write([]byte(b.ID))
	h.Write([]byte{0})
	h.Write([]byte(b.RenderPrompt()))
	h.Write([]byte{0})
	h.Write([]byte(b.Workdir))
	h.Write([]byte{0})
	h.Write(bytes.TrimSpace(b.OutputSchema))
	return hex.EncodeToString(h.Sum(nil))
}

func (b *BatchItem) normalize() error {
	b.ID = strings.TrimSpace(b.ID)
	b.Prompt = strings.TrimSpace(b.Prompt)
	b.Workdir = strings.TrimSpace(b.Workdir)
	if b.ID == "" {
		return fmt.Errorf("%w: batch item missing required id", ErrInvalidMatrix)
	}
	if b.Prompt == "" {
		return fmt.Errorf("%w: batch item %q missing required prompt", ErrInvalidMatrix, b.ID)
	}
	if b.Timeout == 0 && strings.TrimSpace(b.TimeoutRaw) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(b.TimeoutRaw))
		if err != nil || d < 0 {
			return fmt.Errorf("%w: batch item %q has invalid timeout %q", ErrInvalidMatrix, b.ID, b.TimeoutRaw)
		}
		b.Timeout = d
	}
	if len(bytes.TrimSpace(b.OutputSchema)) > 0 {
		if !json.Valid(b.OutputSchema) {
			return fmt.Errorf("%w: batch item %q has invalid JSON output_schema", ErrInvalidMatrix, b.ID)
		}
	}
	return nil
}

// LoadBatchMatrix detects format by extension or glob pattern and loads BatchItems from pathOrGlob.
// Supports JSONL (.jsonl/.ndjson), CSV (.csv), YAML (.yaml/.yml), and directory-glob patterns.
func LoadBatchMatrix(pathOrGlob string, defaultPromptTemplate string) ([]BatchItem, error) {
	spec := strings.TrimSpace(pathOrGlob)
	if spec == "" {
		return nil, fmt.Errorf("%w: empty matrix path", ErrInvalidMatrix)
	}

	if strings.ContainsAny(spec, "*?[") {
		return LoadDirectoryGlobMatrix(spec, defaultPromptTemplate)
	}

	info, err := os.Stat(spec)
	if err != nil {
		return nil, fmt.Errorf("%w: stat %q: %v", ErrInvalidMatrix, spec, err)
	}
	if info.IsDir() {
		return LoadDirectoryGlobMatrix(filepath.Join(spec, "*"), defaultPromptTemplate)
	}

	raw, err := readFileNoSymlink(spec)
	if err != nil {
		return nil, fmt.Errorf("%w: read %q: %v", ErrInvalidMatrix, spec, err)
	}

	switch strings.ToLower(filepath.Ext(spec)) {
	case ".jsonl", ".ndjson":
		return ParseJSONLMatrix(bytes.NewReader(raw))
	case ".csv":
		return ParseCSVMatrix(bytes.NewReader(raw))
	case ".yaml", ".yml":
		return ParseYAMLMatrix(bytes.NewReader(raw))
	default:
		// Attempt JSONL fallback for extensionless files.
		return ParseJSONLMatrix(bytes.NewReader(raw))
	}
}

// ParseJSONLMatrix parses newline-delimited JSON batch items.
func ParseJSONLMatrix(r io.Reader) ([]BatchItem, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	var items []BatchItem
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var item BatchItem
		if err := json.Unmarshal([]byte(line), &item); err != nil {
			return nil, fmt.Errorf("%w: jsonl line %d: %v", ErrInvalidMatrix, lineNo, err)
		}
		if err := item.normalize(); err != nil {
			return nil, fmt.Errorf("jsonl line %d: %w", lineNo, err)
		}
		items = append(items, item)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("%w: read jsonl: %v", ErrInvalidMatrix, err)
	}
	return validateUniqueBatchItems(items)
}

// ParseCSVMatrix parses a CSV batch matrix with header columns:
// id, prompt, workdir, vars (JSON object), output_schema (JSON), timeout, and optional var.<key> columns.
func ParseCSVMatrix(r io.Reader) ([]BatchItem, error) {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	rows, err := cr.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("%w: read csv: %v", ErrInvalidMatrix, err)
	}
	if len(rows) < 2 {
		return nil, fmt.Errorf("%w: csv matrix requires header and at least one row", ErrInvalidMatrix)
	}

	headers := make([]string, len(rows[0]))
	for i, h := range rows[0] {
		headers[i] = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(h, "\ufeff")))
	}

	var items []BatchItem
	for rowIdx := 1; rowIdx < len(rows); rowIdx++ {
		row := rows[rowIdx]
		if isAllBlank(row) {
			continue
		}
		item := BatchItem{Vars: make(map[string]string)}
		for colIdx, val := range row {
			if colIdx >= len(headers) {
				break
			}
			v := strings.TrimSpace(val)
			switch h := headers[colIdx]; {
			case h == "id":
				item.ID = v
			case h == "prompt":
				item.Prompt = v
			case h == "workdir":
				item.Workdir = v
			case h == "timeout":
				item.TimeoutRaw = v
			case h == "output_schema":
				if v != "" {
					item.OutputSchema = json.RawMessage(v)
				}
			case h == "vars":
				if v != "" {
					var m map[string]string
					if err := json.Unmarshal([]byte(v), &m); err != nil {
						return nil, fmt.Errorf("%w: csv row %d invalid vars JSON: %v", ErrInvalidMatrix, rowIdx+1, err)
					}
					for mk, mv := range m {
						item.Vars[mk] = mv
					}
				}
			case strings.HasPrefix(h, "var."):
				k := strings.TrimPrefix(h, "var.")
				if k != "" && v != "" {
					item.Vars[k] = v
				}
			}
		}
		if len(item.Vars) == 0 {
			item.Vars = nil
		}
		if err := item.normalize(); err != nil {
			return nil, fmt.Errorf("csv row %d: %w", rowIdx+1, err)
		}
		items = append(items, item)
	}
	return validateUniqueBatchItems(items)
}

func isAllBlank(cols []string) bool {
	for _, c := range cols {
		if strings.TrimSpace(c) != "" {
			return false
		}
	}
	return true
}

// ParseYAMLMatrix parses a pure-stdlib YAML batch matrix supporting top-level sequences (`- id: ...`)
// or `items:`/`tasks:` lists with nested `vars:` maps, inline JSON/map `output_schema`, and `timeout`.
func ParseYAMLMatrix(r io.Reader) ([]BatchItem, error) {
	raw, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("%w: read yaml: %v", ErrInvalidMatrix, err)
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")

	var items []BatchItem
	var current *BatchItem
	inVars := false
	varsIndent := -1

	flushCurrent := func() error {
		if current == nil {
			return nil
		}
		if len(current.Vars) == 0 {
			current.Vars = nil
		}
		if err := current.normalize(); err != nil {
			return err
		}
		items = append(items, *current)
		current = nil
		inVars = false
		varsIndent = -1
		return nil
	}

	for lineIdx, rawLine := range lines {
		lineNo := lineIdx + 1
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || trimmed == "---" || trimmed == "..." {
			continue
		}
		indent := countLeadingSpaces(rawLine)

		// Top-level wrapper key like "items:" or "tasks:".
		if indent == 0 && (trimmed == "items:" || trimmed == "tasks:") {
			continue
		}

		// Start of a new list item: "- id: ..." or bare "-".
		if strings.HasPrefix(trimmed, "- ") || trimmed == "-" {
			if err := flushCurrent(); err != nil {
				return nil, fmt.Errorf("yaml line %d: %w", lineNo, err)
			}
			current = &BatchItem{Vars: make(map[string]string)}
			inVars = false
			varsIndent = -1
			rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "-"))
			if rest != "" {
				if err := applyYAMLField(current, rest, &inVars, &varsIndent, indent+2); err != nil {
					return nil, fmt.Errorf("yaml line %d: %w", lineNo, err)
				}
			}
			continue
		}

		if current == nil {
			return nil, fmt.Errorf("%w: yaml line %d unexpected mapping outside sequence item", ErrInvalidMatrix, lineNo)
		}

		if inVars {
			if varsIndent < 0 {
				varsIndent = indent
			}
			if indent >= varsIndent {
				k, v, ok := splitYAMLKV(trimmed)
				if !ok {
					return nil, fmt.Errorf("%w: yaml line %d invalid vars entry %q", ErrInvalidMatrix, lineNo, trimmed)
				}
				current.Vars[k] = unquoteYAMLScalar(v)
				continue
			}
			inVars = false
			varsIndent = -1
		}

		if err := applyYAMLField(current, trimmed, &inVars, &varsIndent, indent); err != nil {
			return nil, fmt.Errorf("yaml line %d: %w", lineNo, err)
		}
	}

	if err := flushCurrent(); err != nil {
		return nil, err
	}
	return validateUniqueBatchItems(items)
}

func applyYAMLField(item *BatchItem, kv string, inVars *bool, varsIndent *int, indent int) error {
	k, v, ok := splitYAMLKV(kv)
	if !ok {
		return fmt.Errorf("%w: malformed yaml key/value %q", ErrInvalidMatrix, kv)
	}
	val := unquoteYAMLScalar(v)
	switch strings.ToLower(k) {
	case "id":
		item.ID = val
	case "prompt":
		item.Prompt = val
	case "workdir":
		item.Workdir = val
	case "timeout":
		item.TimeoutRaw = val
	case "output_schema":
		if val != "" {
			item.OutputSchema = json.RawMessage(val)
		}
	case "vars":
		if strings.HasPrefix(v, "{") {
			var m map[string]string
			if err := json.Unmarshal([]byte(v), &m); err != nil {
				return fmt.Errorf("%w: invalid inline vars json: %v", ErrInvalidMatrix, err)
			}
			for mk, mv := range m {
				item.Vars[mk] = mv
			}
		} else {
			*inVars = true
			*varsIndent = indent + 1
		}
	}
	return nil
}

func countLeadingSpaces(s string) int {
	n := 0
	for n < len(s) && s[n] == ' ' {
		n++
	}
	return n
}

func splitYAMLKV(line string) (string, string, bool) {
	idx := strings.IndexByte(line, ':')
	if idx <= 0 {
		return "", "", false
	}
	key := strings.TrimSpace(line[:idx])
	rest := strings.TrimSpace(line[idx+1:])
	// Strip unquoted trailing comments.
	if rest != "" && rest[0] != '"' && rest[0] != '\'' && rest[0] != '{' && rest[0] != '[' {
		if cIdx := strings.Index(rest, " #"); cIdx >= 0 {
			rest = strings.TrimSpace(rest[:cIdx])
		}
	}
	return key, rest, true
}

func unquoteYAMLScalar(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		if unq, err := strconv.Unquote(s); err == nil {
			return unq
		}
		return s[1 : len(s)-1]
	}
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'")
	}
	return s
}

// LoadDirectoryGlobMatrix builds a deterministic batch matrix from filesystem entries matching pattern.
func LoadDirectoryGlobMatrix(pattern string, promptTemplate string) ([]BatchItem, error) {
	matches, err := filepath.Glob(pattern)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid glob %q: %v", ErrInvalidMatrix, pattern, err)
	}
	if len(matches) == 0 {
		return nil, fmt.Errorf("%w: glob %q matched zero targets", ErrInvalidMatrix, pattern)
	}
	sort.Strings(matches)
	if strings.TrimSpace(promptTemplate) == "" {
		promptTemplate = "Inspect {{target}}"
	}

	items := make([]BatchItem, 0, len(matches))
	seen := make(map[string]int, len(matches))
	for _, m := range matches {
		info, statErr := os.Stat(m)
		if statErr != nil {
			continue
		}
		base := filepath.Base(m)
		id := base
		if cnt := seen[id]; cnt > 0 {
			id = fmt.Sprintf("%s-%d", base, cnt+1)
		}
		seen[base]++

		workdir := m
		if !info.IsDir() {
			workdir = filepath.Dir(m)
		}
		item := BatchItem{
			ID:      id,
			Prompt:  promptTemplate,
			Workdir: workdir,
			Vars: map[string]string{
				"target": base,
				"path":   m,
			},
		}
		if err := item.normalize(); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return validateUniqueBatchItems(items)
}

func validateUniqueBatchItems(items []BatchItem) ([]BatchItem, error) {
	if len(items) == 0 {
		return nil, fmt.Errorf("%w: batch matrix contains zero items", ErrInvalidMatrix)
	}
	seen := make(map[string]struct{}, len(items))
	for _, item := range items {
		if _, dup := seen[item.ID]; dup {
			return nil, fmt.Errorf("%w: duplicate batch item id %q", ErrInvalidMatrix, item.ID)
		}
		seen[item.ID] = struct{}{}
	}
	return items, nil
}

// ValidateOutputSchema validates that output is valid JSON satisfying the basic JSON Schema
// constraints ("type" and "required" properties) declared in schema.
func ValidateOutputSchema(output string, schema json.RawMessage) error {
	trimmedSchema := bytes.TrimSpace(schema)
	if len(trimmedSchema) == 0 {
		return nil
	}
	var spec struct {
		Type     string   `json:"type"`
		Required []string `json:"required"`
	}
	if err := json.Unmarshal(trimmedSchema, &spec); err != nil {
		return fmt.Errorf("invalid output_schema: %w", err)
	}

	var parsed any
	if err := json.Unmarshal([]byte(strings.TrimSpace(output)), &parsed); err != nil {
		return fmt.Errorf("output is not valid JSON: %w", err)
	}

	switch strings.ToLower(strings.TrimSpace(spec.Type)) {
	case "", "any":
		return nil
	case "object":
		obj, ok := parsed.(map[string]any)
		if !ok {
			return errors.New("output does not match schema type=object")
		}
		for _, reqKey := range spec.Required {
			if _, exists := obj[reqKey]; !exists {
				return fmt.Errorf("output missing required schema field %q", reqKey)
			}
		}
	case "array":
		if _, ok := parsed.([]any); !ok {
			return errors.New("output does not match schema type=array")
		}
	case "string":
		if _, ok := parsed.(string); !ok {
			return errors.New("output does not match schema type=string")
		}
	case "number":
		if _, ok := parsed.(float64); !ok {
			return errors.New("output does not match schema type=number")
		}
	case "boolean":
		if _, ok := parsed.(bool); !ok {
			return errors.New("output does not match schema type=boolean")
		}
	}
	return nil
}

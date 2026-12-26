package tools

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"sort"
	"strconv"
	"strings"
)

// GenerateSchema derives a deterministic JSON Schema (Draft 2020-12 subset) from Go type t
// using struct tags: json, desc/description, enum, required, minimum, maximum, minLength, maxLength.
func GenerateSchema(t reflect.Type) (json.RawMessage, error) {
	if t == nil {
		return json.RawMessage(`{"type":"object","properties":{}}`), nil
	}
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct {
		return nil, fmt.Errorf("tools: input type %s must be a struct", t.String())
	}
	visited := make(map[reflect.Type]bool)
	node, err := buildTypeSchema(t, visited)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(node)
	if err != nil {
		return nil, fmt.Errorf("tools: marshal schema: %w", err)
	}
	return json.RawMessage(raw), nil
}

func buildTypeSchema(t reflect.Type, visited map[reflect.Type]bool) (map[string]any, error) {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}

	// Special-case json.RawMessage and []byte.
	if t == reflect.TypeOf(json.RawMessage{}) {
		return map[string]any{}, nil
	}
	if t.Kind() == reflect.Slice && t.Elem().Kind() == reflect.Uint8 {
		return map[string]any{
			"type":            "string",
			"contentEncoding": "base64",
		}, nil
	}

	switch t.Kind() {
	case reflect.String:
		return map[string]any{"type": "string"}, nil
	case reflect.Bool:
		return map[string]any{"type": "boolean"}, nil
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return map[string]any{"type": "integer"}, nil
	case reflect.Float32, reflect.Float64:
		return map[string]any{"type": "number"}, nil
	case reflect.Slice, reflect.Array:
		itemSchema, err := buildTypeSchema(t.Elem(), visited)
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"type":  "array",
			"items": itemSchema,
		}, nil
	case reflect.Map:
		if t.Key().Kind() != reflect.String {
			return nil, fmt.Errorf("tools: map key type %s must be string", t.Key().String())
		}
		valSchema, err := buildTypeSchema(t.Elem(), visited)
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"type":                 "object",
			"additionalProperties": valSchema,
		}, nil
	case reflect.Interface:
		return map[string]any{}, nil
	case reflect.Struct:
		if visited[t] {
			return map[string]any{"type": "object"}, nil
		}
		visited[t] = true
		defer delete(visited, t)

		props := make(map[string]any)
		var req []string
		if err := collectStructFields(t, visited, props, &req); err != nil {
			return nil, err
		}
		sort.Strings(req)
		schema := map[string]any{
			"type":       "object",
			"properties": props,
		}
		if len(req) > 0 {
			schema["required"] = req
		}
		return schema, nil
	default:
		return nil, fmt.Errorf("tools: unsupported schema kind %s", t.Kind().String())
	}
}

func collectStructFields(t reflect.Type, visited map[reflect.Type]bool, props map[string]any, req *[]string) error {
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}

		jsonTag := f.Tag.Get("json")
		if jsonTag == "-" {
			continue
		}

		// Handle anonymous embedded structs cleanly when they have no explicit json field name.
		if f.Anonymous && jsonTag == "" {
			ft := f.Type
			for ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Struct {
				if err := collectStructFields(ft, visited, props, req); err != nil {
					return err
				}
				continue
			}
		}

		name, omitempty := parseJSONTag(f.Name, jsonTag)
		prop, err := buildTypeSchema(f.Type, visited)
		if err != nil {
			return fmt.Errorf("field %s: %w", f.Name, err)
		}

		if err := applyFieldTags(f, prop); err != nil {
			return fmt.Errorf("field %s: %w", f.Name, err)
		}
		props[name] = prop

		// Determine required status:
		// explicit required:"true" => required; required:"false" => optional;
		// otherwise non-pointer field without omitempty is required.
		reqTag := strings.ToLower(strings.TrimSpace(f.Tag.Get("required")))
		isRequired := false
		switch reqTag {
		case "true", "1", "yes":
			isRequired = true
		case "false", "0", "no":
			isRequired = false
		default:
			isRequired = f.Type.Kind() != reflect.Pointer && !omitempty
		}
		if isRequired {
			*req = append(*req, name)
		}
	}
	return nil
}

func parseJSONTag(defaultName, tag string) (name string, omitempty bool) {
	if tag == "" {
		return defaultName, false
	}
	parts := strings.Split(tag, ",")
	if parts[0] != "" {
		name = parts[0]
	} else {
		name = defaultName
	}
	for _, opt := range parts[1:] {
		if opt == "omitempty" {
			omitempty = true
		}
	}
	return name, omitempty
}

func applyFieldTags(f reflect.StructField, prop map[string]any) error {
	if desc := f.Tag.Get("desc"); desc != "" {
		prop["description"] = desc
	} else if desc := f.Tag.Get("description"); desc != "" {
		prop["description"] = desc
	}

	if enumTag := strings.TrimSpace(f.Tag.Get("enum")); enumTag != "" {
		rawVals := strings.Split(enumTag, ",")
		enumVals := make([]any, 0, len(rawVals))
		ft := f.Type
		for ft.Kind() == reflect.Pointer {
			ft = ft.Elem()
		}
		for _, rv := range rawVals {
			item := strings.TrimSpace(rv)
			if item == "" {
				continue
			}
			switch ft.Kind() {
			case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
				v, err := strconv.ParseInt(item, 10, 64)
				if err != nil {
					return fmt.Errorf("invalid integer enum %q: %w", item, err)
				}
				enumVals = append(enumVals, v)
			case reflect.Float32, reflect.Float64:
				v, err := strconv.ParseFloat(item, 64)
				if err != nil {
					return fmt.Errorf("invalid number enum %q: %w", item, err)
				}
				enumVals = append(enumVals, v)
			default:
				enumVals = append(enumVals, item)
			}
		}
		if len(enumVals) > 0 {
			prop["enum"] = enumVals
		}
	}

	if minTag := strings.TrimSpace(f.Tag.Get("minimum")); minTag != "" {
		v, err := strconv.ParseFloat(minTag, 64)
		if err != nil {
			return fmt.Errorf("invalid minimum %q: %w", minTag, err)
		}
		prop["minimum"] = v
	}
	if maxTag := strings.TrimSpace(f.Tag.Get("maximum")); maxTag != "" {
		v, err := strconv.ParseFloat(maxTag, 64)
		if err != nil {
			return fmt.Errorf("invalid maximum %q: %w", maxTag, err)
		}
		prop["maximum"] = v
	}
	if minLen := strings.TrimSpace(f.Tag.Get("minLength")); minLen != "" {
		v, err := strconv.Atoi(minLen)
		if err != nil {
			return fmt.Errorf("invalid minLength %q: %w", minLen, err)
		}
		prop["minLength"] = v
	}
	if maxLen := strings.TrimSpace(f.Tag.Get("maxLength")); maxLen != "" {
		v, err := strconv.Atoi(maxLen)
		if err != nil {
			return fmt.Errorf("invalid maxLength %q: %w", maxLen, err)
		}
		prop["maxLength"] = v
	}
	return nil
}

type schemaNode struct {
	Type       string                `json:"type"`
	Properties map[string]schemaNode `json:"properties"`
	Required   []string              `json:"required"`
	Enum       []any                 `json:"enum"`
	Minimum    *float64              `json:"minimum"`
	Maximum    *float64              `json:"maximum"`
	MinLength  *int                  `json:"minLength"`
	MaxLength  *int                  `json:"maxLength"`
	Items      *schemaNode           `json:"items"`
}

// ValidateArgsAgainstSchema validates a raw JSON object argument payload against schemaBytes,
// enforcing required non-null fields, enum membership, numeric minimum/maximum bounds, and types.
func ValidateArgsAgainstSchema(args, schemaBytes json.RawMessage) error {
	if len(bytes.TrimSpace(schemaBytes)) == 0 {
		return nil
	}
	var root schemaNode
	if err := json.Unmarshal(schemaBytes, &root); err != nil {
		return nil
	}

	trimmed := bytes.TrimSpace(args)
	if len(trimmed) == 0 {
		trimmed = []byte("{}")
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return fmt.Errorf("%w: invalid JSON: %v", ErrInvalidArguments, err)
	}
	// Reject any trailing tokens or garbage after the first JSON value.
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return fmt.Errorf("%w: trailing characters after JSON object", ErrInvalidArguments)
	}
	return validateValueNode("$", val, root)
}

func validateValueNode(path string, val any, node schemaNode) error {
	if val == nil {
		if node.Type != "" && node.Type != "null" {
			return fmt.Errorf("%w: %s must not be null", ErrInvalidArguments, path)
		}
		return nil
	}

	switch node.Type {
	case "object":
		m, ok := val.(map[string]any)
		if !ok {
			return fmt.Errorf("%w: %s must be an object", ErrInvalidArguments, path)
		}
		for _, reqKey := range node.Required {
			v, exists := m[reqKey]
			if !exists || v == nil {
				return fmt.Errorf("%w: missing required field %q", ErrInvalidArguments, joinPath(path, reqKey))
			}
		}
		for k, v := range m {
			if prop, ok := node.Properties[k]; ok {
				if err := validateValueNode(joinPath(path, k), v, prop); err != nil {
					return err
				}
			}
		}
	case "array":
		arr, ok := val.([]any)
		if !ok {
			return fmt.Errorf("%w: %s must be an array", ErrInvalidArguments, path)
		}
		if node.Items != nil {
			for idx, item := range arr {
				if err := validateValueNode(fmt.Sprintf("%s[%d]", path, idx), item, *node.Items); err != nil {
					return err
				}
			}
		}
	case "string":
		s, ok := val.(string)
		if !ok {
			return fmt.Errorf("%w: %s must be a string", ErrInvalidArguments, path)
		}
		if node.MinLength != nil && len([]rune(s)) < *node.MinLength {
			return fmt.Errorf("%w: %s length %d < minLength %d", ErrInvalidArguments, path, len([]rune(s)), *node.MinLength)
		}
		if node.MaxLength != nil && len([]rune(s)) > *node.MaxLength {
			return fmt.Errorf("%w: %s length %d > maxLength %d", ErrInvalidArguments, path, len([]rune(s)), *node.MaxLength)
		}
		if len(node.Enum) > 0 && !matchesEnum(s, node.Enum) {
			return fmt.Errorf("%w: %s value %q not in enum", ErrInvalidArguments, path, s)
		}
	case "boolean":
		if _, ok := val.(bool); !ok {
			return fmt.Errorf("%w: %s must be a boolean", ErrInvalidArguments, path)
		}
	case "integer", "number":
		num, ok := val.(json.Number)
		if !ok {
			return fmt.Errorf("%w: %s must be a %s", ErrInvalidArguments, path, node.Type)
		}
		if node.Type == "integer" {
			if _, err := strconv.ParseInt(num.String(), 10, 64); err != nil {
				return fmt.Errorf("%w: %s must be an integer", ErrInvalidArguments, path)
			}
		}
		f, err := num.Float64()
		if err != nil {
			return fmt.Errorf("%w: %s invalid number", ErrInvalidArguments, path)
		}
		if node.Minimum != nil && f < *node.Minimum {
			return fmt.Errorf("%w: %s value %v < minimum %v", ErrInvalidArguments, path, f, *node.Minimum)
		}
		if node.Maximum != nil && f > *node.Maximum {
			return fmt.Errorf("%w: %s value %v > maximum %v", ErrInvalidArguments, path, f, *node.Maximum)
		}
		if len(node.Enum) > 0 && !matchesNumericEnum(f, node.Enum) {
			return fmt.Errorf("%w: %s value %v not in enum", ErrInvalidArguments, path, f)
		}
	}
	return nil
}

func joinPath(base, key string) string {
	if base == "$" {
		return key
	}
	return base + "." + key
}

func matchesEnum(val string, allowed []any) bool {
	for _, a := range allowed {
		if s, ok := a.(string); ok && s == val {
			return true
		}
	}
	return false
}

func matchesNumericEnum(val float64, allowed []any) bool {
	for _, a := range allowed {
		switch x := a.(type) {
		case float64:
			if x == val {
				return true
			}
		case json.Number:
			if f, err := x.Float64(); err == nil && f == val {
				return true
			}
		}
	}
	return false
}

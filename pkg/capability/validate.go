package capability

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
)

// DecodeStrictJSON decodes raw into dst enforcing all FUN-106 §2.2 / G-04 strict
// meta-tool validation invariants:
//   - payload must be a single JSON object (rejects double-encoded strings, arrays, primitives);
//   - rejects unknown fields (DisallowUnknownFields);
//   - rejects any trailing non-whitespace tokens/garbage after the JSON object;
//   - rejects explicit JSON null on any field, and verifies every requiredField is present and non-null.
func DecodeStrictJSON(raw json.RawMessage, dst any, requiredFields ...string) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		if len(requiredFields) > 0 {
			return fmt.Errorf("%w: empty arguments; missing required field %q", ErrInvalidArguments, requiredFields[0])
		}
		trimmed = []byte("{}")
	}
	if trimmed[0] != '{' {
		return fmt.Errorf("%w: arguments must be a JSON object", ErrInvalidArguments)
	}

	// Pass 1: parse top-level object strictly with trailing-data check to inspect nulls & required keys.
	var rawObj map[string]json.RawMessage
	decObj := json.NewDecoder(bytes.NewReader(trimmed))
	if err := decObj.Decode(&rawObj); err != nil {
		return fmt.Errorf("%w: malformed JSON object: %v", ErrInvalidArguments, err)
	}
	if err := ensureNoTrailingData(decObj); err != nil {
		return err
	}
	if rawObj == nil {
		return fmt.Errorf("%w: arguments object cannot be null", ErrInvalidArguments)
	}

	for k, v := range rawObj {
		if bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return fmt.Errorf("%w: field %q must not be null", ErrInvalidArguments, k)
		}
	}
	for _, req := range requiredFields {
		v, ok := rawObj[req]
		if !ok {
			return fmt.Errorf("%w: missing required field %q", ErrInvalidArguments, req)
		}
		if bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return fmt.Errorf("%w: required field %q must not be null", ErrInvalidArguments, req)
		}
	}

	// Pass 2: decode into typed target with DisallowUnknownFields and trailing check.
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidArguments, err)
	}
	if err := ensureNoTrailingData(dec); err != nil {
		return err
	}
	return nil
}

func ensureNoTrailingData(dec *json.Decoder) error {
	var extra any
	err := dec.Decode(&extra)
	if err == io.EOF {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%w: trailing invalid data: %v", ErrInvalidArguments, err)
	}
	return fmt.Errorf("%w: unexpected trailing JSON value", ErrInvalidArguments)
}

// canonicalJSON encodes v into deterministic compact JSON with all nested object
// keys sorted lexicographically.
func canonicalJSON(v any) ([]byte, error) {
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
	var buf bytes.Buffer
	if err := writeCanonicalValue(&buf, generic); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeCanonicalValue(buf *bytes.Buffer, v any) error {
	switch val := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if val {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case json.Number:
		buf.WriteString(val.String())
	case string:
		b, err := json.Marshal(val)
		if err != nil {
			return err
		}
		buf.Write(b)
	case []any:
		buf.WriteByte('[')
		for i, item := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalValue(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			kb, err := json.Marshal(k)
			if err != nil {
				return err
			}
			buf.Write(kb)
			buf.WriteByte(':')
			if err := writeCanonicalValue(buf, val[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		b, err := json.Marshal(val)
		if err != nil {
			return err
		}
		buf.Write(b)
	}
	return nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func validateNonEmptyStrings(field string, vals []string) error {
	if len(vals) == 0 {
		return fmt.Errorf("%w: %s must not be empty", ErrInvalidArguments, field)
	}
	for _, s := range vals {
		if strings.TrimSpace(s) == "" {
			return fmt.Errorf("%w: %s contains blank entry", ErrInvalidArguments, field)
		}
	}
	return nil
}

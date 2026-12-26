package kv

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
)

// CanonicalJSON encodes any JSON-serializable Go value into compact, deterministic
// JSON with all object keys sorted lexicographically at every nesting depth.
// This eliminates Go map iteration randomness from KV-cache prefixes.
func CanonicalJSON(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return CanonicalizeJSONBytes(raw)
}

// CanonicalizeJSONBytes parses raw JSON bytes and re-encodes them with all
// nested object keys recursively sorted in lexicographical order.
func CanonicalizeJSONBytes(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var generic any
	if err := dec.Decode(&generic); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := writeCanonical(&buf, generic); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeCanonical(buf *bytes.Buffer, v any) error {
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
			if err := writeCanonical(buf, item); err != nil {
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
			if err := writeCanonical(buf, val[k]); err != nil {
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

// SHA256Hex returns the full 64-char lowercase hex SHA-256 digest of b.
func SHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// ComputeBasePrefixHash computes the canonical 16-character lowercase hex
// fingerprint over the static Zone 2 system prompt and canonical Zone 1 tools
// (FUN-107 §2.2: sha256(BaseSystemPrompt + canonicalJSON(CoreTools))[:16]).
func ComputeBasePrefixHash(zone2System []byte, zone1CanonicalTools []byte) string {
	h := sha256.New()
	h.Write(zone2System)
	h.Write(zone1CanonicalTools)
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return hex.EncodeToString(sum[:8])
}

// OpenAIPromptCacheKey returns the deterministic OpenAI prompt_cache_key for a
// session and prefix_version (FUN-107 §2.1: sha256(session_id + ":" + prefix_version)).
func OpenAIPromptCacheKey(sessionID string, prefixVersion int) string {
	raw := fmt.Sprintf("%s:%d", sessionID, prefixVersion)
	return SHA256Hex([]byte(raw))
}

// OpenAIScopedPromptCacheKey returns a deterministic OpenAI prompt_cache_key
// bound to (session_id, model, zone1_hash, zone2_hash).
func OpenAIScopedPromptCacheKey(sessionID, model, zone1Hash, zone2Hash string) string {
	raw := fmt.Sprintf("%s:%s:%s:%s", sessionID, model, zone1Hash, zone2Hash)
	return SHA256Hex([]byte(raw))
}

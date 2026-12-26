package tenant

import (
	"encoding/json"
	"strings"
)

// shareOwnerDeniedKeys enumerates exact internal ownership and privacy fields
// that MUST be stripped before serving any public or shared snapshot.
var shareOwnerDeniedKeys = map[string]struct{}{
	"owner":            {},
	"owner_id":         {},
	"owner_subject":    {},
	"owner_tenant":     {},
	"owner_tenant_id":  {},
	"owner_email":      {},
	"owner_name":       {},
	"owner_roles":      {},
	"owner_scopes":     {},
	"tenant_id":        {},
	"tenant":           {},
	"subject":          {},
	"principal":        {},
	"auth_type":        {},
	"app_scope":        {},
	"created_by":       {},
	"updated_by":       {},
	"internal_owner":   {},
	"owner_meta":       {},
	"owner_metadata":   {},
	"session_owner_id": {},
}

func isShareOwnerMetadataKey(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	if _, denied := shareOwnerDeniedKeys[lower]; denied {
		return true
	}
	if strings.HasPrefix(lower, "owner_") ||
		strings.HasPrefix(lower, "_owner") ||
		strings.HasPrefix(lower, "_internal") ||
		strings.HasPrefix(lower, "internal_owner") {
		return true
	}
	return false
}

// StripShareOwnerFields unconditionally strips owner_subject, owner_id, tenant_id,
// and all internal owner metadata fields recursively from snapshot (in-place and
// returned for chaining) before serving public or shared snapshots.
func StripShareOwnerFields(snapshot map[string]any) map[string]any {
	if snapshot == nil {
		return nil
	}
	stripMapInPlace(snapshot)
	return snapshot
}

// SanitizeShareSnapshot returns a deep-cloned copy of snapshot with all
// owner_subject, owner_id, tenant_id, and internal owner metadata recursively
// removed, leaving the input map unmodified.
func SanitizeShareSnapshot(snapshot map[string]any) map[string]any {
	if snapshot == nil {
		return nil
	}
	cloned := cloneValue(snapshot).(map[string]any)
	stripMapInPlace(cloned)
	return cloned
}

// StripShareOwnerJSON parses raw JSON, recursively strips all owner/tenant
// metadata fields, and re-marshals the sanitized JSON document.
func StripShareOwnerJSON(raw []byte) ([]byte, error) {
	var root any
	if err := json.Unmarshal(raw, &root); err != nil {
		return nil, err
	}
	sanitized := stripValueInPlace(root)
	return json.Marshal(sanitized)
}

func stripMapInPlace(m map[string]any) {
	for k, v := range m {
		if isShareOwnerMetadataKey(k) {
			delete(m, k)
			continue
		}
		m[k] = stripValueInPlace(v)
	}
}

func stripValueInPlace(v any) any {
	switch tv := v.(type) {
	case map[string]any:
		stripMapInPlace(tv)
		return tv
	case []any:
		for i, item := range tv {
			tv[i] = stripValueInPlace(item)
		}
		return tv
	case []map[string]any:
		for i := range tv {
			stripMapInPlace(tv[i])
		}
		return tv
	default:
		return v
	}
}

func cloneValue(v any) any {
	switch tv := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(tv))
		for k, val := range tv {
			out[k] = cloneValue(val)
		}
		return out
	case []any:
		out := make([]any, len(tv))
		for i, item := range tv {
			out[i] = cloneValue(item)
		}
		return out
	case []map[string]any:
		out := make([]map[string]any, len(tv))
		for i, item := range tv {
			if item != nil {
				out[i] = cloneValue(item).(map[string]any)
			}
		}
		return out
	default:
		return v
	}
}

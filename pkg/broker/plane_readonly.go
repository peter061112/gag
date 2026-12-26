package broker

import (
	"net/http"
	"net/url"
	"path"
	"strings"
)

// handleReadOnly enforces Plane 1 — ReadOnly HTTP/API:
//  1. Allows ONLY GET, HEAD, OPTIONS (all other methods -> 405).
//  2. Blocks path traversal and built-in + extensible credential-issuance paths (-> 403).
//  3. Enforces query parameter and RPC Action allowlists with HPP protection (-> 403).
//  4. Injects server-side auth headers and/or invokes pluggable CloudSigner.
func (b *Broker) handleReadOnly(w http.ResponseWriter, r *http.Request, cr *compiledRoute) {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
	default:
		b.recordDeny(r.Context(), "method_not_allowed", cr.rule.Name, r.Method, sanitizeReqTarget(r))
		w.Header().Set("Allow", "GET, HEAD, OPTIONS")
		writeBrokerError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}

	rawPath := rawRequestPath(r)
	if hasPathTraversal(rawPath) {
		b.recordDeny(r.Context(), "path_traversal_denied", cr.rule.Name, r.Method, sanitizeReqTarget(r))
		writeBrokerError(w, http.StatusForbidden, "path_denied")
		return
	}

	forwardPath := computeForwardPath(r.URL.Path, cr)
	if isCredentialPathDenied(r.URL.Path, cr.deniedPaths) || isCredentialPathDenied(forwardPath, cr.deniedPaths) {
		b.recordDeny(r.Context(), "credential_path_denied", cr.rule.Name, r.Method, sanitizeReqTarget(r))
		writeBrokerError(w, http.StatusForbidden, "credential_path_denied")
		return
	}

	if err := validateReadOnlyQueryAndAction(r.URL.Query(), cr); err != nil {
		b.recordDeny(r.Context(), "action_or_query_denied", cr.rule.Name, r.Method, sanitizeReqTarget(r))
		writeBrokerError(w, http.StatusForbidden, "action_not_allowed")
		return
	}

	b.forwardUpstream(w, r, cr, forwardPath, nil, 0)
}

func isCredentialPathDenied(reqPath string, deniedPaths []string) bool {
	cleaned := path.Clean("/" + reqPath)
	lower := strings.ToLower(cleaned)
	unescaped, err := url.PathUnescape(lower)
	if err != nil {
		unescaped = lower
	}
	unescaped = path.Clean("/" + unescaped)

	for _, pattern := range deniedPaths {
		if matchesDeniedPath(lower, pattern) || matchesDeniedPath(unescaped, pattern) {
			return true
		}
	}
	return false
}

func matchesDeniedPath(p, pattern string) bool {
	if pattern == "" {
		return false
	}
	if !strings.HasPrefix(pattern, "/") {
		pattern = "/" + pattern
	}
	pattern = strings.TrimRight(pattern, "/")
	if p == pattern || strings.HasPrefix(p, pattern+"/") {
		return true
	}
	// Also match when credential path appears under a versioned or service prefix (e.g. /v1/oauth/token, /api/v2/sts).
	if strings.HasSuffix(p, pattern) || strings.Contains(p, pattern+"/") {
		return true
	}
	return false
}

func validateReadOnlyQueryAndAction(q url.Values, cr *compiledRoute) error {
	if len(cr.allowedQueries) > 0 {
		for k := range q {
			allowed := false
			for ak := range cr.allowedQueries {
				if strings.EqualFold(k, ak) {
					allowed = true
					break
				}
			}
			if !allowed {
				return ErrActionNotAllowed
			}
		}
	}

	if len(cr.rule.AllowedActions) == 0 {
		return nil
	}

	foundAction := false
	for k, vals := range q {
		isActionParam := false
		for _, paramName := range cr.actionParams {
			if strings.EqualFold(k, paramName) {
				isActionParam = true
				break
			}
		}
		if !isActionParam {
			continue
		}
		foundAction = true
		if len(vals) == 0 {
			return ErrActionNotAllowed
		}
		// Inspect EVERY value across all case variants (defends against HTTP Parameter
		// Pollution like ?Action=DescribeInstances&ACTION=DeleteInstances).
		for _, v := range vals {
			trimmed := strings.TrimSpace(v)
			if trimmed == "" || !matchesAnyGlob(trimmed, cr.rule.AllowedActions) {
				return ErrActionNotAllowed
			}
		}
	}

	if cr.rule.RequireActionParam && !foundAction {
		return ErrActionNotAllowed
	}
	return nil
}

func matchesAnyGlob(val string, patterns []string) bool {
	for _, pat := range patterns {
		if matchSimpleGlob(val, pat) {
			return true
		}
	}
	return false
}

// matchSimpleGlob matches '*' wildcards against val without regex backtracking.
func matchSimpleGlob(val, pattern string) bool {
	if pattern == "" {
		return false
	}
	if !strings.Contains(pattern, "*") {
		return val == pattern
	}
	parts := strings.Split(pattern, "*")
	if !strings.HasPrefix(val, parts[0]) {
		return false
	}
	rem := val[len(parts[0]):]
	for i := 1; i < len(parts)-1; i++ {
		idx := strings.Index(rem, parts[i])
		if idx < 0 {
			return false
		}
		rem = rem[idx+len(parts[i]):]
	}
	last := parts[len(parts)-1]
	return strings.HasSuffix(rem, last)
}

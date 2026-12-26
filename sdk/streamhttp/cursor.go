package streamhttp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
)

// Sentinel errors returned by sdk/streamhttp helpers.
var (
	ErrNilBroker       = errors.New("streamhttp: nil stream broker")
	ErrNilWriter       = errors.New("streamhttp: nil response or frame writer")
	ErrInvalidCursor   = errors.New("streamhttp: invalid sequence cursor")
	ErrOriginForbidden = errors.New("streamhttp: origin not allowed")
)

// ParseAfterSeq extracts the replay sequence cursor from explicit (> 0),
// query parameter ?after_seq=, or HTTP header Last-Event-ID (in that precedence order).
func ParseAfterSeq(r *http.Request, explicit uint64) (uint64, error) {
	if explicit > 0 {
		return explicit, nil
	}
	if r == nil {
		return 0, nil
	}
	if r.URL != nil {
		if raw := strings.TrimSpace(r.URL.Query().Get("after_seq")); raw != "" {
			v, err := strconv.ParseUint(raw, 10, 64)
			if err != nil {
				return 0, fmt.Errorf("%w: query after_seq=%q", ErrInvalidCursor, raw)
			}
			return v, nil
		}
	}
	if raw := strings.TrimSpace(r.Header.Get("Last-Event-ID")); raw != "" {
		v, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("%w: Last-Event-ID=%q", ErrInvalidCursor, raw)
		}
		return v, nil
	}
	return 0, nil
}

// ValidateOrigin enforces a strict Origin allowlist during WebSocket HTTP Upgrade
// to prevent Cross-Site WebSocket Hijacking (CSWSH).
//
// When Origin is absent: permitted unless requireOrigin is true (allowing non-browser
// CLI/TUI clients while rejecting browser cross-site upgrades).
// When Origin is present:
//   - "null" origins and non-http(s) origins are always rejected.
//   - If allowedOrigins is empty, Origin host must exactly match r.Host (case-insensitive).
//   - If allowedOrigins is non-empty, Origin must match at least one allowlist entry
//     (exact "scheme://host[:port]" or host/glob pattern via path.Match).
func ValidateOrigin(r *http.Request, allowedOrigins []string, requireOrigin bool) error {
	if r == nil {
		return ErrOriginForbidden
	}
	rawOrigin := strings.TrimSpace(r.Header.Get("Origin"))
	if rawOrigin == "" {
		if requireOrigin {
			return fmt.Errorf("%w: missing Origin header", ErrOriginForbidden)
		}
		return nil
	}
	if strings.EqualFold(rawOrigin, "null") {
		return fmt.Errorf("%w: null origin rejected", ErrOriginForbidden)
	}

	originURL, err := url.Parse(rawOrigin)
	if err != nil || originURL.Host == "" {
		return fmt.Errorf("%w: malformed origin %q", ErrOriginForbidden, rawOrigin)
	}
	scheme := strings.ToLower(originURL.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("%w: unsupported origin scheme %q", ErrOriginForbidden, originURL.Scheme)
	}

	if len(allowedOrigins) == 0 {
		if r.Host != "" && strings.EqualFold(originURL.Host, r.Host) {
			return nil
		}
		return fmt.Errorf("%w: cross-origin %q != host %q", ErrOriginForbidden, originURL.Host, r.Host)
	}

	originHostLower := strings.ToLower(originURL.Host)
	for _, entry := range allowedOrigins {
		pat := strings.TrimSpace(entry)
		if pat == "" {
			continue
		}
		if strings.Contains(pat, "://") {
			patURL, perr := url.Parse(pat)
			if perr != nil || patURL.Host == "" {
				continue
			}
			if !strings.EqualFold(originURL.Scheme, patURL.Scheme) {
				continue
			}
			if matchHostPattern(strings.ToLower(patURL.Host), originHostLower) {
				return nil
			}
			continue
		}
		if matchHostPattern(strings.ToLower(pat), originHostLower) {
			return nil
		}
	}
	return fmt.Errorf("%w: origin %q not in allowlist", ErrOriginForbidden, rawOrigin)
}

func matchHostPattern(pattern, host string) bool {
	if pattern == host {
		return true
	}
	if strings.ContainsAny(pattern, "*?[") {
		matched, err := path.Match(pattern, host)
		return err == nil && matched
	}
	return false
}

// mergeRequestContext derives a context that cancels whenever either ctx or
// r.Context() cancels, cleaning up its registration via context.AfterFunc.
func mergeRequestContext(ctx context.Context, r *http.Request) (context.Context, context.CancelFunc) {
	if ctx == nil && r != nil {
		ctx = r.Context()
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if r == nil || r.Context() == nil || r.Context() == ctx {
		return context.WithCancel(ctx)
	}
	merged, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(r.Context(), cancel)
	return merged, func() {
		stop()
		cancel()
	}
}

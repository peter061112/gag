package broker

import (
	"net/http"
	"net/textproto"
	"strings"
)

// strippedSharedHeaders are unconditionally removed on both ingress and egress
// per RFC 9110 hop-by-hop rules and zero-credential cookie/proxy isolation.
var strippedSharedHeaders = map[string]struct{}{
	"Connection":          {},
	"Keep-Alive":          {},
	"Proxy-Authenticate":  {},
	"Proxy-Authorization": {},
	"Proxy-Connection":    {},
	"Set-Cookie":          {},
	"Te":                  {},
	"Trailer":             {},
	"Trailers":            {},
	"Transfer-Encoding":   {},
	"Upgrade":             {},
}

func collectConnectionNominated(h http.Header) map[string]struct{} {
	if h == nil {
		return nil
	}
	vals := h.Values("Connection")
	if len(vals) == 0 {
		return nil
	}
	nominated := make(map[string]struct{})
	for _, raw := range vals {
		for _, tok := range strings.Split(raw, ",") {
			name := textproto.CanonicalMIMEHeaderKey(strings.TrimSpace(tok))
			if name != "" {
				nominated[name] = struct{}{}
			}
		}
	}
	return nominated
}

// SanitizeIngressHeaders copies safe headers from src to dst, unconditionally
// stripping Set-Cookie, Cookie, Proxy-Authorization, Proxy-Authenticate, and
// all RFC hop-by-hop headers (including Connection-nominated headers).
// When stripClientAuth is true, incoming Authorization headers are also stripped
// before broker-side auth injection or signing.
func SanitizeIngressHeaders(dst, src http.Header, stripClientAuth bool) {
	if dst == nil || src == nil {
		return
	}
	nominated := collectConnectionNominated(src)
	for k, vals := range src {
		canon := textproto.CanonicalMIMEHeaderKey(k)
		if _, banned := strippedSharedHeaders[canon]; banned {
			continue
		}
		if _, nom := nominated[canon]; nom {
			continue
		}
		if canon == "Cookie" {
			continue
		}
		if stripClientAuth && canon == "Authorization" {
			continue
		}
		for _, v := range vals {
			dst.Add(canon, v)
		}
	}
}

// SanitizeEgressHeaders copies safe upstream response headers from src to dst,
// unconditionally stripping Set-Cookie, Proxy-Authorization, Proxy-Authenticate,
// and all RFC hop-by-hop headers (including Connection-nominated headers) so
// upstream session cookies and proxy credentials never leak back to agent containers.
func SanitizeEgressHeaders(dst, src http.Header) {
	if dst == nil || src == nil {
		return
	}
	nominated := collectConnectionNominated(src)
	for k, vals := range src {
		canon := textproto.CanonicalMIMEHeaderKey(k)
		if _, banned := strippedSharedHeaders[canon]; banned {
			continue
		}
		if _, nom := nominated[canon]; nom {
			continue
		}
		for _, v := range vals {
			dst.Add(canon, v)
		}
	}
}

// StripForbiddenHeaders mutates h in place to remove Set-Cookie, Proxy-*,
// and all RFC hop-by-hop headers (including headers nominated by Connection).
func StripForbiddenHeaders(h http.Header) {
	if h == nil {
		return
	}
	nominated := collectConnectionNominated(h)
	for k := range nominated {
		h.Del(k)
	}
	for k := range strippedSharedHeaders {
		h.Del(k)
	}
}

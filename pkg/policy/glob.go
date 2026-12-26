package policy

import (
	"net"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// ResolveCanonicalPath normalizes rawPath against workspaceRoot and homeDir,
// expanding leading "~/" and resolving symlinks via filepath.EvalSymlinks.
// When the target file does not yet exist, it resolves the nearest existing
// ancestor directory and re-joins the remaining relative segments so symlinked
// parent directories cannot bypass write-protection or workspace boundaries.
func ResolveCanonicalPath(rawPath, workspaceRoot, homeDir string) (canonical string, workspaceRel string, withinWorkspace bool) {
	p := strings.TrimSpace(rawPath)
	if p == "" {
		return "", "", false
	}

	if p == "~" || strings.HasPrefix(p, "~/") {
		if homeDir == "" {
			if h, err := os.UserHomeDir(); err == nil {
				homeDir = h
			}
		}
		if homeDir != "" {
			if p == "~" {
				p = homeDir
			} else {
				p = filepath.Join(homeDir, p[2:])
			}
		}
	}

	wsCanon := ""
	if workspaceRoot != "" {
		wsCanon = evalPathWithAncestorFallback(workspaceRoot)
	}

	if !filepath.IsAbs(p) && wsCanon != "" {
		p = filepath.Join(wsCanon, p)
	}

	canonical = evalPathWithAncestorFallback(p)
	if wsCanon == "" {
		return canonical, "", false
	}

	rel, err := filepath.Rel(wsCanon, canonical)
	if err != nil {
		return canonical, "", false
	}
	relSlash := filepath.ToSlash(rel)
	if relSlash == "." {
		return canonical, ".", true
	}
	if relSlash == ".." || strings.HasPrefix(relSlash, "../") {
		return canonical, "", false
	}
	return canonical, relSlash, true
}

// evalPathWithAncestorFallback cleans p, resolves symlinks when possible, and
// walks up to the nearest existing ancestor when leaf components do not exist yet.
func evalPathWithAncestorFallback(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		abs = filepath.Clean(p)
	} else {
		abs = filepath.Clean(abs)
	}

	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return filepath.Clean(resolved)
	}

	var tail []string
	cur := abs
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			parts := make([]string, 0, len(tail)+1)
			parts = append(parts, filepath.Clean(resolved))
			for i := len(tail) - 1; i >= 0; i-- {
				parts = append(parts, tail[i])
			}
			return filepath.Clean(filepath.Join(parts...))
		}
	}
	return abs
}

// MatchGlob performs general string glob matching where '*' matches any sequence
// of characters (including '/'), '?' matches a single byte, and '[...]' matches
// character classes. Intended for tool names, MCP tool names, and command patterns.
func MatchGlob(pattern, value string) bool {
	if pattern == "" {
		return false
	}
	if pattern == "*" {
		return true
	}
	return matchWildcard(pattern, value)
}

func matchWildcard(pat, s string) bool {
	px, sx := 0, 0
	starIdx, matchIdx := -1, 0

	for sx < len(s) {
		if px < len(pat) && pat[px] == '*' {
			starIdx = px
			matchIdx = sx
			px++
			continue
		}
		if px < len(pat) && pat[px] == '?' {
			px++
			sx++
			continue
		}
		if px < len(pat) && pat[px] == '[' {
			if end := strings.IndexByte(pat[px+1:], ']'); end >= 0 {
				cls := pat[px+1 : px+1+end]
				if matchCharClass(cls, s[sx]) {
					px = px + 1 + end + 1
					sx++
					continue
				}
			}
		}
		if px < len(pat) && pat[px] == s[sx] {
			px++
			sx++
			continue
		}
		if starIdx != -1 {
			px = starIdx + 1
			matchIdx++
			sx = matchIdx
			continue
		}
		return false
	}
	for px < len(pat) && pat[px] == '*' {
		px++
	}
	return px == len(pat)
}

func matchCharClass(cls string, c byte) bool {
	if cls == "" {
		return false
	}
	negated := false
	if cls[0] == '!' || cls[0] == '^' {
		negated = true
		cls = cls[1:]
	}
	matched := false
	for i := 0; i < len(cls); i++ {
		if i+2 < len(cls) && cls[i+1] == '-' {
			if c >= cls[i] && c <= cls[i+2] {
				matched = true
			}
			i += 2
		} else if c == cls[i] {
			matched = true
		}
	}
	if negated {
		return !matched
	}
	return matched
}

// MatchPathGlob matches slash-normalized paths against patterns supporting single-segment
// '*', '?', '[...]', and multi-segment recursive '**' (e.g. ".git/hooks/**", "src/**/*.go").
func MatchPathGlob(pattern, target string) bool {
	pat := path.Clean(strings.ReplaceAll(strings.TrimSpace(pattern), "\\", "/"))
	val := path.Clean(strings.ReplaceAll(strings.TrimSpace(target), "\\", "/"))
	if pat == "" || val == "" || pat == "." {
		return false
	}
	pat = strings.TrimPrefix(pat, "./")
	val = strings.TrimPrefix(val, "./")

	patAbs := strings.HasPrefix(pat, "/")
	valAbs := strings.HasPrefix(val, "/")
	if patAbs != valAbs {
		return false
	}
	if patAbs {
		pat = strings.TrimPrefix(pat, "/")
		val = strings.TrimPrefix(val, "/")
	}

	patSegs := splitNonEmpty(pat)
	valSegs := splitNonEmpty(val)
	return matchPathSegments(patSegs, valSegs)
}

func splitNonEmpty(s string) []string {
	if s == "" {
		return nil
	}
	raw := strings.Split(s, "/")
	out := make([]string, 0, len(raw))
	for _, seg := range raw {
		if seg != "" {
			out = append(out, seg)
		}
	}
	return out
}

func matchPathSegments(pat, val []string) bool {
	memo := make(map[[2]int]bool)
	var dp func(i, j int) bool
	dp = func(i, j int) bool {
		if i == len(pat) && j == len(val) {
			return true
		}
		if i == len(pat) {
			return false
		}
		key := [2]int{i, j}
		if res, ok := memo[key]; ok {
			return res
		}
		var res bool
		if pat[i] == "**" {
			// Match zero segments OR consume one segment and stay on "**".
			res = dp(i+1, j) || (j < len(val) && dp(i, j+1))
		} else if j < len(val) && matchSegment(pat[i], val[j]) {
			res = dp(i+1, j+1)
		}
		memo[key] = res
		return res
	}
	return dp(0, 0)
}

func matchSegment(pat, val string) bool {
	if pat == "*" {
		return true
	}
	return matchWildcard(pat, val)
}

// ExtractHost normalizes a raw hostname, host:port, IP literal, or full URL into
// a lowercase host string without brackets or trailing dot.
func ExtractHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			s = u.Hostname()
		}
	} else if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	s = strings.TrimSuffix(s, ".")
	return strings.ToLower(strings.TrimSpace(s))
}

// MatchHost checks whether rawHost matches pattern, where pattern may be:
//   - "*" (any host)
//   - exact domain or IP ("api.example.com", "198.51.100.7")
//   - domain wildcard ("*.example.com", matching one or more subdomain labels)
//   - IPv4/IPv6 CIDR prefix ("198.51.100.0/24", "2001:db8::/32")
func MatchHost(pattern, rawHost string) bool {
	pat := strings.ToLower(strings.TrimSpace(pattern))
	host := ExtractHost(rawHost)
	if pat == "" || host == "" {
		return false
	}
	if pat == "*" {
		return true
	}

	// CIDR prefix check.
	if strings.Contains(pat, "/") {
		prefix, err := netip.ParsePrefix(pat)
		if err != nil {
			return false
		}
		addr, err := netip.ParseAddr(host)
		if err != nil {
			return false
		}
		addr = addr.Unmap().WithZone("")
		pAddr := prefix.Addr()
		if pAddr.Is4In6() {
			bits := prefix.Bits() - 96
			if bits < 0 {
				bits = 0
			}
			prefix = netip.PrefixFrom(pAddr.Unmap(), bits)
		}
		return prefix.Contains(addr)
	}

	patNorm := ExtractHost(pat)
	if strings.HasPrefix(patNorm, "*.") {
		suffix := patNorm[1:] // ".example.com"
		if !strings.HasSuffix(host, suffix) {
			return false
		}
		prefix := host[:len(host)-len(suffix)]
		return prefix != "" && !strings.HasSuffix(prefix, ".")
	}

	if strings.ContainsAny(patNorm, "*?") {
		return MatchGlob(patNorm, host)
	}
	return host == patNorm
}

package workspace

import (
	"path"
	"regexp"
	"strings"
)

type ignoreRule struct {
	baseDir  string // "" for root, or "sub/dir"
	pattern  string
	negated  bool
	dirOnly  bool
	anchored bool
	re       *regexp.Regexp
}

// IgnoreMatcher evaluates hierarchical .gitignore and .gagignore rules cleanly in pure Go.
type IgnoreMatcher struct {
	rules []ignoreRule
}

// NewIgnoreMatcher creates an empty IgnoreMatcher.
func NewIgnoreMatcher() *IgnoreMatcher {
	return &IgnoreMatcher{}
}

// Clone returns a shallow copy whose rule slice can be appended to safely when descending.
func (m *IgnoreMatcher) Clone() *IgnoreMatcher {
	if m == nil || len(m.rules) == 0 {
		return &IgnoreMatcher{}
	}
	cp := make([]ignoreRule, len(m.rules))
	copy(cp, m.rules)
	return &IgnoreMatcher{rules: cp}
}

// LoadFile parses gitignore-format content rooted at baseDir ("." or "" means workspace root).
func (m *IgnoreMatcher) LoadFile(baseDir string, data []byte) {
	if baseDir == "." {
		baseDir = ""
	}
	baseDir = strings.Trim(baseDir, "/")
	for _, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimSuffix(rawLine, "\r")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		negated := false
		if strings.HasPrefix(line, "!") {
			negated = true
			line = line[1:]
		} else if strings.HasPrefix(line, `\#`) || strings.HasPrefix(line, `\!`) {
			line = line[1:]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		dirOnly := strings.HasSuffix(line, "/")
		line = strings.TrimSuffix(line, "/")
		anchored := strings.HasPrefix(line, "/")
		line = strings.TrimPrefix(line, "/")
		if strings.Contains(line, "/") {
			anchored = true
		}
		re := compileGlobToRegex(line, anchored)
		if re == nil {
			continue
		}
		m.rules = append(m.rules, ignoreRule{
			baseDir:  baseDir,
			pattern:  line,
			negated:  negated,
			dirOnly:  dirOnly,
			anchored: anchored,
			re:       re,
		})
	}
}

// Match reports whether relPath (POSIX relative path from workspace root) is ignored.
func (m *IgnoreMatcher) Match(relPath string, isDir bool) bool {
	if m == nil || len(m.rules) == 0 {
		return false
	}
	relPath = strings.TrimPrefix(path.Clean(relPath), "./")
	if relPath == "" || relPath == "." {
		return false
	}
	ignored := false
	for _, r := range m.rules {
		var sub string
		if r.baseDir == "" {
			sub = relPath
		} else {
			prefix := r.baseDir + "/"
			if !strings.HasPrefix(relPath, prefix) {
				continue
			}
			sub = relPath[len(prefix):]
		}
		if r.dirOnly && !isDir {
			// Also ignore files inside an ignored directory when queried directly.
			if !matchAnyParentDir(r, sub) {
				continue
			}
			ignored = !r.negated
			continue
		}
		var target string
		if r.anchored {
			target = sub
		} else {
			target = path.Base(sub)
		}
		if r.re.MatchString(target) || (!r.anchored && r.re.MatchString(sub)) {
			ignored = !r.negated
		}
	}
	return ignored
}

func matchAnyParentDir(r ignoreRule, sub string) bool {
	parts := strings.Split(sub, "/")
	for i := 0; i < len(parts)-1; i++ {
		prefix := strings.Join(parts[:i+1], "/")
		target := parts[i]
		if r.anchored {
			target = prefix
		}
		if r.re.MatchString(target) {
			return true
		}
	}
	return false
}

// MatchDoubleStarGlob matches relPath against a glob pattern supporting **, *, ?, and [abc].
func MatchDoubleStarGlob(pattern, relPath string) bool {
	pat := strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(pattern), "\\", "/"), "./")
	if pat == "" || pat == "*" || pat == "**" {
		return true
	}
	rel := strings.TrimPrefix(path.Clean(relPath), "./")
	anchored := strings.Contains(pat, "/")
	re := compileGlobToRegex(pat, anchored)
	if re == nil {
		return false
	}
	if anchored {
		return re.MatchString(rel)
	}
	return re.MatchString(path.Base(rel)) || re.MatchString(rel)
}

func compileGlobToRegex(pat string, anchored bool) *regexp.Regexp {
	var b strings.Builder
	b.WriteString("^")
	if !anchored {
		b.WriteString("(?:.*/)?")
	}
	for i := 0; i < len(pat); i++ {
		c := pat[i]
		switch c {
		case '*':
			if i+1 < len(pat) && pat[i+1] == '*' {
				if i+2 < len(pat) && pat[i+2] == '/' {
					b.WriteString("(?:.*/)?")
					i += 2
				} else {
					b.WriteString(".*")
					i++
				}
			} else {
				b.WriteString("[^/]*")
			}
		case '?':
			b.WriteString("[^/]")
		case '.', '+', '(', ')', '|', '^', '$', '{', '}', '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		default:
			b.WriteByte(c)
		}
	}
	b.WriteString("$")
	re, err := regexp.Compile(b.String())
	if err != nil {
		return nil
	}
	return re
}

type dirKey struct {
	dev uint64
	ino uint64
}

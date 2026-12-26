package checkpoint

import (
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

type ignoreEntry struct {
	baseDir  string
	negated  bool
	dirOnly  bool
	anchored bool
	re       *regexp.Regexp
}

type ignoreFilter struct {
	rules []ignoreEntry
}

func loadIgnoreFilter(rootDir string) *ignoreFilter {
	f := &ignoreFilter{}
	for _, name := range []string{".gitignore", ".gagignore"} {
		if data, err := os.ReadFile(filepath.Join(rootDir, name)); err == nil {
			f.load("", data)
		}
	}
	return f
}

func (f *ignoreFilter) clone() *ignoreFilter {
	cp := make([]ignoreEntry, len(f.rules))
	copy(cp, f.rules)
	return &ignoreFilter{rules: cp}
}

func (f *ignoreFilter) loadDir(rootDir, relDir string) {
	for _, name := range []string{".gitignore", ".gagignore"} {
		p := filepath.Join(rootDir, filepath.FromSlash(relDir), name)
		if data, err := os.ReadFile(p); err == nil {
			f.load(relDir, data)
		}
	}
}

func (f *ignoreFilter) load(baseDir string, data []byte) {
	baseDir = strings.Trim(baseDir, "/")
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		neg := false
		if strings.HasPrefix(line, "!") {
			neg = true
			line = strings.TrimSpace(line[1:])
		}
		dirOnly := strings.HasSuffix(line, "/")
		line = strings.TrimSuffix(line, "/")
		anchored := strings.HasPrefix(line, "/") || strings.Contains(line, "/")
		line = strings.TrimPrefix(line, "/")
		if line == "" {
			continue
		}
		if re := globRegex(line, anchored); re != nil {
			f.rules = append(f.rules, ignoreEntry{
				baseDir:  baseDir,
				negated:  neg,
				dirOnly:  dirOnly,
				anchored: anchored,
				re:       re,
			})
		}
	}
}

func (f *ignoreFilter) match(relPath string, isDir bool) bool {
	if f == nil || len(f.rules) == 0 {
		return false
	}
	relPath = strings.TrimPrefix(path.Clean(relPath), "./")
	ignored := false
	for _, r := range f.rules {
		sub := relPath
		if r.baseDir != "" {
			prefix := r.baseDir + "/"
			if !strings.HasPrefix(relPath, prefix) {
				continue
			}
			sub = relPath[len(prefix):]
		}
		if r.dirOnly && !isDir {
			parts := strings.Split(sub, "/")
			matchedParent := false
			for i := 0; i < len(parts)-1; i++ {
				target := parts[i]
				if r.anchored {
					target = strings.Join(parts[:i+1], "/")
				}
				if r.re.MatchString(target) {
					matchedParent = true
					break
				}
			}
			if matchedParent {
				ignored = !r.negated
			}
			continue
		}
		target := path.Base(sub)
		if r.anchored {
			target = sub
		}
		if r.re.MatchString(target) || (!r.anchored && r.re.MatchString(sub)) {
			ignored = !r.negated
		}
	}
	return ignored
}

func globRegex(pat string, anchored bool) *regexp.Regexp {
	var b strings.Builder
	b.WriteByte('^')
	if !anchored {
		b.WriteString("(?:.*/)?")
	}
	for i := 0; i < len(pat); i++ {
		switch pat[i] {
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
			b.WriteByte(pat[i])
		default:
			b.WriteByte(pat[i])
		}
	}
	b.WriteByte('$')
	re, err := regexp.Compile(b.String())
	if err != nil {
		return nil
	}
	return re
}

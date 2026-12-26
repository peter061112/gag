package workspace

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"path"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/peter061112/gag/pkg/security/redactor"
)

const (
	// BinaryProbeBytes is the prefix length inspected for NUL bytes (8 KiB).
	BinaryProbeBytes = 8 * 1024
	// DefaultMaxOutputBytes is the default 24 KiB head/tail output cap.
	DefaultMaxOutputBytes = 24 * 1024
	// DefaultMaxReadLines is the default maximum lines returned by read_file.
	DefaultMaxReadLines = 300
	// DefaultMaxScanLineBytes is the ReDoS/minified-line truncation threshold (10 MiB).
	DefaultMaxScanLineBytes = 10 * 1024 * 1024
)

// IsBinary reports whether data contains a NUL (0x00) byte within the first 8 KiB.
func IsBinary(data []byte) bool {
	n := len(data)
	if n > BinaryProbeBytes {
		n = BinaryProbeBytes
	}
	return bytes.IndexByte(data[:n], 0) >= 0
}

// SensitivePolicy enforces the expanded sensitive-file hard denylist across all
// workspace tools. Allowlist entries may only be supplied by trusted Go host code.
type SensitivePolicy struct {
	extraDeny []string
	allow     map[string]struct{}
}

// NewSensitivePolicy builds a SensitivePolicy with optional extra deny globs and
// host-level read allowlist paths.
func NewSensitivePolicy(extraDeny, allow []string) *SensitivePolicy {
	allowMap := make(map[string]struct{}, len(allow))
	for _, a := range allow {
		if cleaned, err := cleanRelPath(a); err == nil {
			allowMap[cleaned] = struct{}{}
		}
	}
	return &SensitivePolicy{
		extraDeny: append([]string(nil), extraDeny...),
		allow:     allowMap,
	}
}

// IsBlocked reports whether relPath matches the expanded sensitive-file denylist.
func (p *SensitivePolicy) IsBlocked(relPath string) (bool, string) {
	rel, err := cleanRelPath(relPath)
	if err != nil {
		return true, "path_escape"
	}
	if rel == "." {
		return false, ""
	}
	if p != nil {
		if _, ok := p.allow[rel]; ok {
			return false, ""
		}
	}

	lowerRel := strings.ToLower(rel)
	parts := strings.Split(lowerRel, "/")
	base := parts[len(parts)-1]

	// Block .git internal metadata directory anywhere in the path.
	for _, seg := range parts {
		if seg == ".git" {
			return true, "sensitive_git_metadata"
		}
	}

	// Specific relative path credential files (.aws/credentials, .docker/config.json).
	if strings.HasSuffix(lowerRel, "/.aws/credentials") || lowerRel == ".aws/credentials" ||
		strings.HasSuffix(lowerRel, "/.docker/config.json") || lowerRel == ".docker/config.json" {
		return true, "sensitive_cloud_credential"
	}

	// Exact basename matches and prefixes.
	switch base {
	case ".env", "id_rsa", "id_ed25519", "id_dsa", "id_ecdsa",
		".keystore", ".git-credentials", "auth.json",
		".netrc", ".npmrc", ".pypirc":
		return true, "sensitive_credential_file"
	}
	if strings.HasPrefix(base, ".env.") ||
		strings.HasPrefix(base, "id_rsa.") ||
		strings.HasPrefix(base, "id_ed25519.") ||
		strings.HasPrefix(base, "secrets.") ||
		strings.Contains(base, "kubeconfig") {
		return true, "sensitive_credential_file"
	}

	// Sensitive extensions.
	for _, ext := range []string{".pem", ".key", ".p12", ".pfx", ".jks", ".keystore"} {
		if strings.HasSuffix(base, ext) {
			return true, "sensitive_key_material"
		}
	}

	// Extra configured deny patterns.
	if p != nil {
		for _, pat := range p.extraDeny {
			patLower := strings.ToLower(strings.TrimSpace(pat))
			if patLower == "" {
				continue
			}
			if ok, _ := path.Match(patLower, base); ok {
				return true, "sensitive_extra_denylist"
			}
			if ok, _ := path.Match(patLower, lowerRel); ok {
				return true, "sensitive_extra_denylist"
			}
		}
	}

	return false, ""
}

// FileStamp captures the optimistic-concurrency fingerprint of a file at read time.
type FileStamp struct {
	ModTimeUnixNano int64  `json:"mtime_unix_nano"`
	Size            int64  `json:"size"`
	SHA256          string `json:"sha256"`
}

// ComputeFileStamp builds a FileStamp from FileInfo and file content bytes.
func ComputeFileStamp(info fs.FileInfo, data []byte) FileStamp {
	sum := sha256.Sum256(data)
	var mtime int64
	if info != nil {
		mtime = info.ModTime().UnixNano()
	}
	return FileStamp{
		ModTimeUnixNano: mtime,
		Size:            int64(len(data)),
		SHA256:          hex.EncodeToString(sum[:]),
	}
}

type stampTracker struct {
	mu     sync.RWMutex
	stamps map[string]FileStamp
}

func newStampTracker() *stampTracker {
	return &stampTracker{stamps: make(map[string]FileStamp)}
}

func (t *stampTracker) Record(relPath string, st FileStamp) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.stamps[relPath] = st
}

func (t *stampTracker) Get(relPath string) (FileStamp, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	st, ok := t.stamps[relPath]
	return st, ok
}

func (t *stampTracker) Delete(relPath string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.stamps, relPath)
}

// LineEnding identifies a file's dominant line ending style.
type LineEnding string

const (
	LineEndingLF   LineEnding = "LF"
	LineEndingCRLF LineEnding = "CRLF"
)

// DetectLineEnding returns LineEndingCRLF if data uses CRLF line endings, else LineEndingLF.
func DetectLineEnding(data []byte) LineEnding {
	crlfCount := bytes.Count(data, []byte("\r\n"))
	lfCount := bytes.Count(data, []byte("\n"))
	if crlfCount > 0 && crlfCount*2 >= lfCount {
		return LineEndingCRLF
	}
	return LineEndingLF
}

// ApplyLineEnding converts line endings in text to match style without doubling CRs.
func ApplyLineEnding(text string, style LineEnding) string {
	normalized := strings.ReplaceAll(text, "\r\n", "\n")
	if style == LineEndingCRLF {
		return strings.ReplaceAll(normalized, "\n", "\r\n")
	}
	return normalized
}

// SanitizeAndTruncate redacts secrets via r and applies UTF-8 rune-safe head/tail
// truncation within maxBytes.
func SanitizeAndTruncate(s string, maxBytes int, r *redactor.Redactor) (string, bool, int) {
	if r == nil {
		r = redactor.New()
	}
	redacted, _ := r.RedactString(s)
	return TruncateHeadTailUTF8(redacted, maxBytes)
}

// TruncateHeadTailUTF8 caps s at maxBytes by keeping head and tail slices strictly
// aligned to UTF-8 rune boundaries so utf8.ValidString(out) is always true.
func TruncateHeadTailUTF8(s string, maxBytes int) (string, bool, int) {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return ensureValidUTF8(s), false, 0
	}
	s = ensureValidUTF8(s)
	if len(s) <= maxBytes {
		return s, false, 0
	}

	// Reserve budget for marker; refine once exact omitted byte count is known.
	markerSample := fmt.Sprintf("\n... [truncated %d bytes] ...\n", len(s))
	if maxBytes <= len(markerSample)+8 {
		end := alignUTF8End(s, maxBytes)
		return s[:end], true, len(s) - end
	}

	avail := maxBytes - len(markerSample)
	headBudget := (avail * 6) / 10
	tailBudget := avail - headBudget

	headEnd := alignUTF8End(s, headBudget)
	tailStart := alignUTF8Start(s, len(s)-tailBudget)
	if tailStart < headEnd {
		tailStart = headEnd
	}
	omitted := tailStart - headEnd
	marker := fmt.Sprintf("\n... [truncated %d bytes] ...\n", omitted)

	// Re-trim if marker is somehow longer than sample (impossible since omitted <= len(s)),
	// still guard strictly for len(out) <= maxBytes.
	for headEnd+len(marker)+(len(s)-tailStart) > maxBytes && headEnd > 0 {
		headEnd = alignUTF8End(s, headEnd-1)
		omitted = tailStart - headEnd
		marker = fmt.Sprintf("\n... [truncated %d bytes] ...\n", omitted)
	}
	out := s[:headEnd] + marker + s[tailStart:]
	return out, true, omitted
}

func ensureValidUTF8(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	return strings.ToValidUTF8(s, "\uFFFD")
}

func alignUTF8End(s string, limit int) int {
	if limit >= len(s) {
		return len(s)
	}
	if limit <= 0 {
		return 0
	}
	i := limit
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return i
}

func alignUTF8Start(s string, pos int) int {
	if pos <= 0 {
		return 0
	}
	if pos >= len(s) {
		return len(s)
	}
	i := pos
	for i < len(s) && !utf8.RuneStart(s[i]) {
		i++
	}
	return i
}

// ScrubEnv strips all sensitive credential environment variables from hostEnv and
// retains only safe baseline keys plus explicitly allowlisted variables.
func ScrubEnv(hostEnv []string, allowlist map[string]string) []string {
	safeBase := map[string]struct{}{
		"PATH":   {},
		"HOME":   {},
		"LANG":   {},
		"LC_ALL": {},
		"LC_CTYPE": {},
		"TERM":   {},
		"TMPDIR": {},
		"USER":   {},
		"TZ":     {},
	}
	result := make(map[string]string)
	for _, entry := range hostEnv {
		eq := strings.IndexByte(entry, '=')
		if eq <= 0 {
			continue
		}
		k := entry[:eq]
		v := entry[eq+1:]
		if IsSensitiveEnvVar(k) {
			continue
		}
		if _, ok := safeBase[strings.ToUpper(k)]; ok {
			result[k] = v
		}
	}
	for k, v := range allowlist {
		if IsSensitiveEnvVar(k) {
			continue
		}
		result[k] = v
	}
	out := make([]string, 0, len(result))
	for k, v := range result {
		out = append(out, k+"="+v)
	}
	return out
}

// IsSensitiveEnvVar reports whether an environment variable name holds credentials.
func IsSensitiveEnvVar(name string) bool {
	u := strings.ToUpper(strings.TrimSpace(name))
	if u == "" {
		return false
	}
	if strings.HasPrefix(u, "AWS_") || u == "KUBECONFIG" || u == "NETRC" || u == "DOCKER_CONFIG" {
		return true
	}
	for _, needle := range []string{"KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "CREDENTIAL", "AUTH"} {
		if strings.Contains(u, needle) {
			return true
		}
	}
	return false
}

// ReadOnlyExecGuard strictly validates a command string against a read-only
// allowlist, rejecting shell metacharacters, env/interpreter escapes, write
// HTTP calls, and dangerous git flags.
type ReadOnlyExecGuard struct {
	AllowedCommands map[string]struct{}
}

// NewReadOnlyExecGuard returns a guard with the default safe read-only command allowlist.
func NewReadOnlyExecGuard() *ReadOnlyExecGuard {
	return &ReadOnlyExecGuard{
		AllowedCommands: map[string]struct{}{
			"ls": {}, "cat": {}, "head": {}, "tail": {}, "wc": {},
			"stat": {}, "file": {}, "pwd": {}, "echo": {}, "uname": {},
			"date": {}, "true": {}, "false": {}, "git": {}, "go": {},
			"curl": {}, "grep": {}, "rg": {}, "find": {}, "du": {}, "df": {},
		},
	}
}

var forbiddenROCommands = map[string]struct{}{
	"env": {}, "printenv": {}, "set": {}, "export": {},
	"awk": {}, "gawk": {}, "mawk": {}, "sed": {},
	"sh": {}, "bash": {}, "zsh": {}, "dash": {}, "ksh": {},
	"python": {}, "python3": {}, "perl": {}, "ruby": {}, "node": {},
	"eval": {}, "exec": {}, "xargs": {}, "rm": {}, "mv": {}, "cp": {},
	"chmod": {}, "chown": {}, "dd": {}, "tee": {}, "touch": {}, "mkdir": {},
	"rmdir": {}, "ln": {}, "kill": {}, "pkill": {}, "killall": {},
}

var allowedGitROSubcommands = map[string]struct{}{
	"status": {}, "log": {}, "diff": {}, "show": {}, "rev-parse": {},
	"ls-files": {}, "ls-tree": {}, "describe": {}, "blame": {}, "grep": {},
	"branch": {}, "tag": {}, "cat-file": {}, "rev-list": {},
}

// Validate parses and checks cmdLine under read-only constraints. Returns tokenized
// argv when permitted or ErrSecurityBlocked when rejected.
func (g *ReadOnlyExecGuard) Validate(cmdLine string) ([]string, error) {
	trimmed := strings.TrimSpace(cmdLine)
	if trimmed == "" {
		return nil, newCodeErr(CodeInvalidArgument, ErrInvalidArgument, "", "empty command", nil)
	}
	// Lexical rejection of shell control, redirection, pipe, and command substitution characters.
	for _, bad := range []string{"&", ";", "|", ">", "<", "`", "$(", "${", "\n", "\r"} {
		if strings.Contains(trimmed, bad) {
			return nil, securityBlockedErr("ro_exec_shell_meta", "", "shell metacharacter "+bad+" blocked in read-only exec mode", nil)
		}
	}

	argv, err := splitShellArgs(trimmed)
	if err != nil {
		return nil, securityBlockedErr("ro_exec_parse", "", err.Error(), err)
	}
	if len(argv) == 0 {
		return nil, newCodeErr(CodeInvalidArgument, ErrInvalidArgument, "", "empty command", nil)
	}

	bin := path.Base(argv[0])
	if _, forbidden := forbiddenROCommands[bin]; forbidden {
		return nil, securityBlockedErr("ro_exec_forbidden_cmd", "", "command "+bin+" is forbidden in read-only exec mode", nil)
	}
	if _, ok := g.AllowedCommands[bin]; !ok {
		return nil, securityBlockedErr("ro_exec_not_allowlisted", "", "command "+bin+" is not in read-only allowlist", nil)
	}

	switch bin {
	case "git":
		if err := validateReadOnlyGit(argv[1:]); err != nil {
			return nil, err
		}
	case "curl":
		if err := validateReadOnlyCurl(argv[1:]); err != nil {
			return nil, err
		}
	case "find":
		for _, arg := range argv[1:] {
			switch arg {
			case "-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprintf":
				return nil, securityBlockedErr("ro_exec_find_mutate", "", "find flag "+arg+" is forbidden in read-only exec mode", nil)
			}
		}
	case "go":
		if len(argv) < 2 {
			return nil, securityBlockedErr("ro_exec_go_subcmd", "", "go subcommand required", nil)
		}
		switch argv[1] {
		case "version", "list", "doc":
		default:
			return nil, securityBlockedErr("ro_exec_go_subcmd", "", "go subcommand "+argv[1]+" forbidden in read-only exec mode", nil)
		}
	}
	return argv, nil
}

func validateReadOnlyGit(args []string) error {
	subcmd := ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "-c" || strings.HasPrefix(a, "-c") && len(a) > 2 && subcmd == "" ||
			a == "--config-env" || strings.HasPrefix(a, "--config-env=") ||
			a == "--exec-path" || strings.HasPrefix(a, "--exec-path=") ||
			a == "--upload-pack" || strings.HasPrefix(a, "--upload-pack=") {
			return securityBlockedErr("ro_exec_git_config_override", "", "git config/exec override flag "+a+" blocked", nil)
		}
		if subcmd == "" {
			if a == "-C" || a == "--git-dir" || a == "--work-tree" {
				i++
				continue
			}
			if strings.HasPrefix(a, "-") {
				continue
			}
			subcmd = a
			if _, ok := allowedGitROSubcommands[subcmd]; !ok {
				return securityBlockedErr("ro_exec_git_write_subcmd", "", "git subcommand "+subcmd+" blocked in read-only mode", nil)
			}
		} else if subcmd == "branch" || subcmd == "tag" {
			switch a {
			case "-d", "-D", "-m", "-M", "-f", "--delete", "--force", "--move":
				return securityBlockedErr("ro_exec_git_mutate_flag", "", "mutating git flag "+a+" blocked", nil)
			}
		}
	}
	if subcmd == "" {
		return securityBlockedErr("ro_exec_git_no_subcmd", "", "git subcommand required", nil)
	}
	return nil
}

func validateReadOnlyCurl(args []string) error {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-d" || a == "--data" || strings.HasPrefix(a, "--data-") ||
			a == "-F" || a == "--form" || a == "-T" || a == "--upload-file" ||
			a == "-o" || a == "--output" || a == "-O" || a == "--remote-name" ||
			a == "-K" || a == "--config":
			return securityBlockedErr("ro_exec_curl_write", "", "curl write/upload flag "+a+" blocked in read-only mode", nil)
		case a == "-X" || a == "--request":
			if i+1 >= len(args) {
				return securityBlockedErr("ro_exec_curl_method", "", "missing curl method", nil)
			}
			method := strings.ToUpper(args[i+1])
			if method != "GET" && method != "HEAD" {
				return securityBlockedErr("ro_exec_curl_write_method", "", "curl method "+method+" blocked in read-only mode", nil)
			}
			i++
		case strings.HasPrefix(a, "-X") && len(a) > 2:
			method := strings.ToUpper(a[2:])
			if method != "GET" && method != "HEAD" {
				return securityBlockedErr("ro_exec_curl_write_method", "", "curl method "+method+" blocked in read-only mode", nil)
			}
		}
	}
	return nil
}

func splitShellArgs(s string) ([]string, error) {
	var args []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	escaped := false
	hasToken := false

	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			hasToken = true
			continue
		}
		if c == '\\' && !inSingle {
			escaped = true
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			hasToken = true
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			hasToken = true
			continue
		}
		if (c == ' ' || c == '\t') && !inSingle && !inDouble {
			if hasToken {
				args = append(args, cur.String())
				cur.Reset()
				hasToken = false
			}
			continue
		}
		cur.WriteByte(c)
		hasToken = true
	}
	if inSingle || inDouble || escaped {
		return nil, fmt.Errorf("unterminated quote or escape in command")
	}
	if hasToken {
		args = append(args, cur.String())
	}
	return args, nil
}

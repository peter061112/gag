package isolated

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/peter061112/gag/pkg/security/redactor"
)

// DefaultWorkerEnvAllowlist lists the minimal safe host environment keys
// permitted to pass into an isolated worker process.
var DefaultWorkerEnvAllowlist = []string{
	"PATH",
	"LANG",
	"LC_ALL",
	"TERM",
	"TZ",
}

// VolatilePaths describes temp and build-cache directories diverted onto tmpfs
// or outside the CoW workspace snapshot tree.
type VolatilePaths struct {
	Root         string `json:"root"`
	TmpDir       string `json:"tmp_dir"`
	HomeDir      string `json:"home_dir"`
	GoCacheDir   string `json:"go_cache_dir"`
	XDGCacheDir  string `json:"xdg_cache_dir"`
}

// DivertVolatilePaths computes volatile cache/tmp directories rooted under tmpfsRoot
// so random 4K writes and Go build caches never dirty the CoW clone tree.
func DivertVolatilePaths(tmpfsRoot string) VolatilePaths {
	root := filepath.Clean(tmpfsRoot)
	return VolatilePaths{
		Root:        root,
		TmpDir:      filepath.Join(root, "tmp"),
		HomeDir:     filepath.Join(root, "home", "agent"),
		GoCacheDir:  filepath.Join(root, "gocache"),
		XDGCacheDir: filepath.Join(root, "cache"),
	}
}

var forbiddenEnvExact = map[string]struct{}{
	"TRACEPARENT":            {},
	"TRACESTATE":             {},
	"KUBECONFIG":             {},
	"SSH_AUTH_SOCK":          {},
	"SSH_AGENT_PID":          {},
	"DOCKER_AUTH_CONFIG":     {},
	"NPM_TOKEN":              {},
	"NETRC":                  {},
	"HISTFILE":               {},
	"AWS_PROFILE":            {},
	"AWS_SHARED_CREDENTIALS": {},
}

var forbiddenEnvSubstrings = []string{
	"SECRET",
	"TOKEN",
	"API_KEY",
	"APIKEY",
	"ACCESS_KEY",
	"PRIVATE_KEY",
	"PASSWORD",
	"PASSWD",
	"CREDENTIAL",
	"AUTH",
	"COOKIE",
	"BEARER",
	"SIGNING",
	"SESSION_KEY",
	"OPENAI_",
	"ANTHROPIC_",
	"GOOGLE_API",
	"GEMINI_",
	"AWS_",
	"AZURE_",
	"GCP_",
	"GITHUB_",
	"GITLAB_",
	"BOS_",
	"S3_",
	"DTFS_",
	"STORAGE_KEY",
}

// IsForbiddenWorkerEnvKey reports whether key must NEVER appear in an isolated worker's
// os.Environ() (credentials, storage keys, host config paths, or W3C trace variables).
func IsForbiddenWorkerEnvKey(key string) bool {
	upper := strings.ToUpper(strings.TrimSpace(key))
	if upper == "" {
		return true
	}
	if _, banned := forbiddenEnvExact[upper]; banned {
		return true
	}
	for _, sub := range forbiddenEnvSubstrings {
		if strings.Contains(upper, sub) {
			return true
		}
	}
	return false
}

// BuildWorkerEnv constructs a zero-credential environment for an isolated worker:
// - Starts completely empty (never inherits host credentials or TRACEPARENT).
// - Copies only explicitly allowlisted non-secret keys from hostEnv.
// - Diverts HOME, TMPDIR, GOCACHE, and XDG_CACHE_HOME onto tmpfsRoot.
// - Applies explicit overrides after verifying none violate the secret/trace boundary.
func BuildWorkerEnv(hostEnv []string, overrides map[string]string, tmpfsRoot string, red *redactor.Redactor) ([]string, error) {
	if red == nil {
		red = redactor.New()
	}

	allow := make(map[string]struct{}, len(DefaultWorkerEnvAllowlist))
	for _, k := range DefaultWorkerEnvAllowlist {
		allow[k] = struct{}{}
	}

	envMap := make(map[string]string, 16)
	for _, entry := range hostEnv {
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		if _, allowed := allow[k]; !allowed {
			continue
		}
		if IsForbiddenWorkerEnvKey(k) {
			continue
		}
		if _, hits := red.RedactString(v); hits > 0 {
			continue
		}
		envMap[k] = v
	}

	if _, ok := envMap["PATH"]; !ok {
		envMap["PATH"] = "/usr/local/bin:/usr/bin:/bin"
	}
	if _, ok := envMap["LANG"]; !ok {
		envMap["LANG"] = "C.UTF-8"
	}
	if _, ok := envMap["TERM"]; !ok {
		envMap["TERM"] = "dumb"
	}

	if strings.TrimSpace(tmpfsRoot) != "" {
		vp := DivertVolatilePaths(tmpfsRoot)
		envMap["HOME"] = vp.HomeDir
		envMap["TMPDIR"] = vp.TmpDir
		envMap["GOCACHE"] = vp.GoCacheDir
		envMap["XDG_CACHE_HOME"] = vp.XDGCacheDir
	}

	for k, v := range overrides {
		if IsForbiddenWorkerEnvKey(k) {
			return nil, &CodedError{
				Code:    CodeSecretInEnv,
				Message: fmt.Sprintf("forbidden worker environment key %q", k),
			}
		}
		if _, h1 := red.RedactString(v); h1 > 0 {
			return nil, &CodedError{
				Code:    CodeSecretInEnv,
				Message: fmt.Sprintf("credential-like value rejected for worker env key %q", k),
			}
		}
		if _, h2 := red.RedactString(k + "=" + v); h2 > 0 {
			return nil, &CodedError{
				Code:    CodeSecretInEnv,
				Message: fmt.Sprintf("credential-like value rejected for worker env key %q", k),
			}
		}
		envMap[k] = v
	}

	keys := make([]string, 0, len(envMap))
	for k := range envMap {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+envMap[k])
	}
	return out, nil
}

// ValidateWorkerEnv audits an environment slice to guarantee zero forbidden keys,
// zero W3C trace env vars, and zero detectable secret values.
func ValidateWorkerEnv(env []string, red *redactor.Redactor) error {
	if red == nil {
		red = redactor.New()
	}
	for _, entry := range env {
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			return &CodedError{
				Code:    CodeSecretInEnv,
				Message: "malformed environment entry",
			}
		}
		if IsForbiddenWorkerEnvKey(k) {
			return &CodedError{
				Code:    CodeSecretInEnv,
				Message: fmt.Sprintf("forbidden environment key %q present", k),
			}
		}
		if _, h1 := red.RedactString(v); h1 > 0 {
			return &CodedError{
				Code:    CodeSecretInEnv,
				Message: fmt.Sprintf("secret pattern detected in worker env key %q", k),
			}
		}
		if _, h2 := red.RedactString(entry); h2 > 0 {
			return &CodedError{
				Code:    CodeSecretInEnv,
				Message: fmt.Sprintf("secret pattern detected in worker env key %q", k),
			}
		}
	}
	return nil
}

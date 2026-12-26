package config

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/peter061112/gag/pkg/security/redactor"
)

var (
	reEnvRefName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

// IsSecretRef reports whether raw uses the indirect credential reference syntax
// {env:VAR_NAME} or {file:/path/to/secret}.
func IsSecretRef(raw string) bool {
	s := strings.TrimSpace(raw)
	return (strings.HasPrefix(s, "{env:") && strings.HasSuffix(s, "}")) ||
		(strings.HasPrefix(s, "{file:") && strings.HasSuffix(s, "}"))
}

// ParseSecretRef parses an indirect reference into kind ("env" or "file") and target.
// Returns ("", "", false, nil) when raw is not a reference syntax.
func ParseSecretRef(raw string) (kind, target string, isRef bool, err error) {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "{env:") && strings.HasSuffix(s, "}") {
		name := strings.TrimSpace(s[len("{env:") : len(s)-1])
		if !reEnvRefName.MatchString(name) {
			return "env", name, true, fmt.Errorf("%w: invalid env variable name %q", ErrInvalidSecretRef, name)
		}
		return "env", name, true, nil
	}
	if strings.HasPrefix(s, "{file:") && strings.HasSuffix(s, "}") {
		path := strings.TrimSpace(s[len("{file:") : len(s)-1])
		if path == "" {
			return "file", "", true, fmt.Errorf("%w: empty file path", ErrInvalidSecretRef)
		}
		return "file", path, true, nil
	}
	return "", "", false, nil
}

// ResolveSecretRef resolves {env:VAR_NAME} and {file:/path} references.
// For {file:...}, it verifies the target file is a regular file with permissions
// no looser than 0600 (rejecting any group or world permission bits).
func ResolveSecretRef(raw string, envLookup func(string) (string, bool), homeDir string) (resolved string, refKind string, isRef bool, err error) {
	kind, target, ok, parseErr := ParseSecretRef(raw)
	if parseErr != nil {
		return "", kind, true, parseErr
	}
	if !ok {
		return raw, "", false, nil
	}

	switch kind {
	case "env":
		if envLookup == nil {
			envLookup = os.LookupEnv
		}
		val, exists := envLookup(target)
		if !exists || strings.TrimSpace(val) == "" {
			return "", "env", true, fmt.Errorf("%w: environment variable %s is unset or empty", ErrUnresolvedSecretRef, target)
		}
		return strings.TrimRight(val, "\r\n"), "env", true, nil

	case "file":
		path := expandHomePath(target, homeDir)
		if !filepath.IsAbs(path) {
			return "", "file", true, fmt.Errorf("%w: credential file path must be absolute: %q", ErrInvalidSecretRef, target)
		}
		fi, statErr := os.Stat(path)
		if statErr != nil {
			return "", "file", true, fmt.Errorf("%w: cannot stat credential file %q: %v", ErrUnresolvedSecretRef, path, statErr)
		}
		if !fi.Mode().IsRegular() {
			return "", "file", true, fmt.Errorf("%w: credential path %q is not a regular file", ErrInvalidSecretRef, path)
		}
		perm := fi.Mode().Perm()
		if perm&0o077 != 0 {
			return "", "file", true, fmt.Errorf("%w: %s has mode %04o (require 0600 or stricter)", ErrInsecureFileMode, path, perm)
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return "", "file", true, fmt.Errorf("%w: cannot read credential file %q: %v", ErrUnresolvedSecretRef, path, readErr)
		}
		val := strings.TrimRight(string(data), "\r\n")
		if val == "" {
			return "", "file", true, fmt.Errorf("%w: credential file %q is empty", ErrUnresolvedSecretRef, path)
		}
		return val, "file", true, nil
	default:
		return raw, "", false, nil
	}
}

func expandHomePath(p, homeDir string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		h := homeDir
		if h == "" {
			h, _ = os.UserHomeDir()
		}
		if h != "" {
			if p == "~" {
				return h
			}
			return filepath.Join(h, p[2:])
		}
	}
	return p
}

// IsSecretKey reports whether a dotted configuration key stores credentials or auth material.
func IsSecretKey(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	if k == "" {
		return false
	}
	parts := strings.Split(k, ".")
	leaf := parts[len(parts)-1]
	switch leaf {
	case "api_key", "api-key", "apikey", "api_key_ref",
		"token", "access_token", "refresh_token", "auth_token", "bearer_token", "relay_api_key",
		"secret", "client_secret", "signing_key", "private_key",
		"password", "passwd", "authorization", "x-api-key", "cookie", "set-cookie", "x-auth-token":
		return true
	}
	return strings.HasSuffix(leaf, "_api_key") ||
		strings.HasSuffix(leaf, "_token") ||
		strings.HasSuffix(leaf, "_secret") ||
		strings.HasSuffix(leaf, "_password") ||
		strings.HasSuffix(leaf, "_private_key")
}

// RejectPlaintextSecretWrite blocks writing plaintext secrets into config.toml
// (used by both `g config set` and config file loading).
// Indirect references {env:VAR_NAME} and {file:/path} are explicitly permitted.
func RejectPlaintextSecretWrite(key, value string) error {
	return rejectPlaintextSecretWithRedactor(key, value, nil)
}

func rejectPlaintextSecretWithRedactor(key, value string, red *redactor.Redactor) error {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return nil
	}
	if _, _, isRef, err := ParseSecretRef(trimmed); isRef {
		return err
	}
	if IsSecretKey(key) {
		return fmt.Errorf("%w: key %q must use {env:VAR} or {file:/path} reference or 0600 auth.json", ErrPlaintextSecret, key)
	}
	if red == nil {
		red = redactor.New()
	}
	if _, hits := red.RedactString(trimmed); hits > 0 {
		return fmt.Errorf("%w: key %q contains sensitive credential literal; use {env:VAR} or {file:/path}", ErrPlaintextSecret, key)
	}
	return nil
}

// RedactConfigValue masks sensitive values using the unified FUN-143 redactor
// format [REDACTED:<type>:fp=<8hex>].
func RedactConfigValue(red *redactor.Redactor, key string, val any) (any, bool) {
	if red == nil {
		red = redactor.New()
	}
	switch v := val.(type) {
	case string:
		if v == "" {
			return "", false
		}
		if IsSecretKey(key) {
			if IsSecretRef(v) {
				// Preserve reference pointer metadata only when caller displays RawRef;
				// resolved secret values are always fingerprinted.
				return "[REDACTED:secret_ref:fp=" + red.Fingerprint(v) + "]", true
			}
			redacted, hits := red.RedactString(v)
			if hits > 0 {
				return redacted, true
			}
			return "[REDACTED:secret:fp=" + red.Fingerprint(v) + "]", true
		}
		redacted, hits := red.RedactString(v)
		if hits > 0 {
			return redacted, true
		}
		return v, false
	default:
		return val, false
	}
}

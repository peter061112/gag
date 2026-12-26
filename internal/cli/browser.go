package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

const browserLaunchWaitWindow = 400 * time.Millisecond

type browserEnvLookup func(key string) (string, bool)
type browserLookPath func(name string) (string, error)

// validateBrowserURL ensures only safe http(s) URLs with a valid host and no
// control characters, whitespace, or embedded userinfo are ever handed to an
// OS URL opener.
func validateBrowserURL(rawURL string, allowInsecureLocalhost bool) (string, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return "", errors.New("empty browser URL")
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if c <= 0x20 || c == 0x7f {
			return "", errors.New("browser URL contains whitespace or control character")
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid browser URL: %w", err)
	}
	if u.User != nil {
		return "", errors.New("browser URL must not contain userinfo")
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return "", errors.New("browser URL missing host")
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
		return trimmed, nil
	case "http":
		if !allowInsecureLocalhost || !isLoopbackHost(host) {
			return "", errors.New("plaintext http:// browser URL is only permitted for loopback")
		}
		return trimmed, nil
	default:
		return "", fmt.Errorf("unsupported browser URL scheme %q", scheme)
	}
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(host), "["), "]"), "."))
	if h == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(h)
	if err != nil {
		return false
	}
	return addr.Unmap().IsLoopback()
}

func envTruthy(lookup browserEnvLookup, key string) bool {
	if lookup == nil {
		return false
	}
	v, ok := lookup(key)
	if !ok {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func envNonEmpty(lookup browserEnvLookup, key string) bool {
	if lookup == nil {
		return false
	}
	v, ok := lookup(key)
	return ok && strings.TrimSpace(v) != ""
}

func isWSLEnv(lookup browserEnvLookup) bool {
	return envNonEmpty(lookup, "WSL_DISTRO_NAME") || envNonEmpty(lookup, "WSL_INTEROP")
}

// browserSkipReason returns a human-readable skip reason when automatic browser
// launching should be bypassed (flag, env var, CI, remote SSH, or headless Linux).
func browserSkipReason(goos string, noBrowserFlag bool, lookup browserEnvLookup) string {
	if noBrowserFlag {
		return "disabled via --no-browser"
	}
	if envTruthy(lookup, "GAG_NO_BROWSER") {
		return "disabled via GAG_NO_BROWSER"
	}
	if envTruthy(lookup, "CI") {
		return "CI environment"
	}
	isSSH := envNonEmpty(lookup, "SSH_CONNECTION") || envNonEmpty(lookup, "SSH_TTY") || envNonEmpty(lookup, "SSH_CLIENT")
	switch goos {
	case "darwin", "windows":
		if isSSH {
			return "remote SSH session"
		}
		return ""
	case "linux":
		if isWSLEnv(lookup) {
			return ""
		}
		if !envNonEmpty(lookup, "DISPLAY") && !envNonEmpty(lookup, "WAYLAND_DISPLAY") {
			return "no graphical display"
		}
		return ""
	default:
		return fmt.Sprintf("unsupported platform %s", goos)
	}
}

// browserCommandSpec resolves the OS-native executable and argv to open targetURL
// without invoking a shell interpreter.
func browserCommandSpec(goos, targetURL string, lookup browserEnvLookup, lookPath browserLookPath) (string, []string, error) {
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	switch goos {
	case "darwin":
		bin, err := lookPath("open")
		if err != nil {
			return "", nil, fmt.Errorf("macOS open command not found: %w", err)
		}
		return bin, []string{targetURL}, nil
	case "windows":
		bin, err := lookPath("rundll32")
		if err != nil {
			return "", nil, fmt.Errorf("Windows rundll32 command not found: %w", err)
		}
		return bin, []string{"url.dll,FileProtocolHandler", targetURL}, nil
	case "linux":
		if isWSLEnv(lookup) {
			if bin, err := lookPath("wslview"); err == nil {
				return bin, []string{targetURL}, nil
			}
			if bin, err := lookPath("explorer.exe"); err == nil {
				return bin, []string{targetURL}, nil
			}
		}
		if bin, err := lookPath("xdg-open"); err == nil {
			return bin, []string{targetURL}, nil
		}
		if bin, err := lookPath("gio"); err == nil {
			return bin, []string{"open", targetURL}, nil
		}
		for _, candidate := range []string{"sensible-browser", "google-chrome", "chromium", "chromium-browser", "firefox"} {
			if bin, err := lookPath(candidate); err == nil {
				return bin, []string{targetURL}, nil
			}
		}
		return "", nil, errors.New("no browser opener found (tried xdg-open, gio, sensible-browser)")
	default:
		return "", nil, fmt.Errorf("browser auto-open unsupported on %s", goos)
	}
}

// startDetachedBrowser launches bin with args without blocking device-login polling.
// It waits briefly (up to waitWindow) to catch immediate exit failures (e.g., missing
// desktop session) and reaps long-running child processes in a background goroutine.
func startDetachedBrowser(ctx context.Context, bin string, args []string, waitWindow time.Duration) error {
	if waitWindow <= 0 {
		waitWindow = browserLaunchWaitWindow
	}
	// Do not bind cmd lifecycle to ctx so closing/canceling login never kills the user's browser.
	cmd := exec.Command(bin, args...)
	cmd.Stdin = nil
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()
	timer := time.NewTimer(waitWindow)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (a *cliApp) openLoginBrowser(ctx context.Context, rawURL string, noBrowser, allowInsecureLocalhost bool) (opened bool, skipReason string, err error) {
	safeURL, err := validateBrowserURL(rawURL, allowInsecureLocalhost)
	if err != nil {
		return false, "", err
	}
	if a.deps.BrowserOpener != nil {
		if noBrowser || envTruthy(a.lookupEnv, "GAG_NO_BROWSER") {
			if noBrowser {
				return false, "disabled via --no-browser", nil
			}
			return false, "disabled via GAG_NO_BROWSER", nil
		}
		if err := a.deps.BrowserOpener(ctx, safeURL); err != nil {
			return false, "", err
		}
		return true, "", nil
	}
	if reason := browserSkipReason(runtime.GOOS, noBrowser, a.lookupEnv); reason != "" {
		return false, reason, nil
	}
	bin, args, err := browserCommandSpec(runtime.GOOS, safeURL, a.lookupEnv, exec.LookPath)
	if err != nil {
		return false, "", err
	}
	if err := startDetachedBrowser(ctx, bin, args, browserLaunchWaitWindow); err != nil {
		return false, "", err
	}
	return true, "", nil
}

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/peter061112/gag/pkg/auth"
	"github.com/peter061112/gag/pkg/config"
)

func TestValidateBrowserURL(t *testing.T) {
	u, err := validateBrowserURL("https://gateway.example.test/device?user_code=ABCD-1234", false)
	if err != nil || u != "https://gateway.example.test/device?user_code=ABCD-1234" {
		t.Fatalf("expected valid https url, got %q err=%v", u, err)
	}
	u, err = validateBrowserURL("http://127.0.0.1:8080/device?user_code=ABCD-1234", true)
	if err != nil || !strings.HasPrefix(u, "http://127.0.0.1:8080/") {
		t.Fatalf("expected loopback http allowed with allowInsecureLocalhost, got %q err=%v", u, err)
	}
	if _, err := validateBrowserURL("http://localhost:3000/device", true); err != nil {
		t.Fatalf("expected localhost allowed: %v", err)
	}
	if _, err := validateBrowserURL("http://[::1]:3000/device", true); err != nil {
		t.Fatalf("expected ipv6 loopback allowed: %v", err)
	}

	for _, bad := range []struct {
		raw      string
		insecure bool
	}{
		{"", false},
		{"   ", false},
		{"https://gateway.example.test/device\n--evil", false},
		{"https://gateway.example.test/device with space", false},
		{"https://user:pass@gateway.example.test/device", false},
		{"https:///no-host", false},
		{"javascript:alert(1)", false},
		{"file:///etc/passwd", false},
		{"http://gateway.example.test/device", true},
		{"http://127.0.0.1:8080/device", false},
		{"http://[::1]:8080/device", false},
		{"http://192.0.2.1:8080/device", true},
	} {
		if _, err := validateBrowserURL(bad.raw, bad.insecure); err == nil {
			t.Errorf("expected validateBrowserURL(%q, %v) to fail", bad.raw, bad.insecure)
		}
	}
}

func TestBrowserSkipReasonAndCommandSpec(t *testing.T) {
	mapLookup := func(m map[string]string) browserEnvLookup {
		return func(k string) (string, bool) {
			v, ok := m[k]
			return v, ok
		}
	}

	if envTruthy(nil, "CI") || envNonEmpty(nil, "DISPLAY") {
		t.Fatal("nil lookup must return false")
	}
	if r := browserSkipReason("darwin", true, mapLookup(nil)); !strings.Contains(r, "--no-browser") {
		t.Fatalf("expected --no-browser skip, got %q", r)
	}
	if r := browserSkipReason("darwin", false, mapLookup(map[string]string{"GAG_NO_BROWSER": "1"})); !strings.Contains(r, "GAG_NO_BROWSER") {
		t.Fatalf("expected GAG_NO_BROWSER skip, got %q", r)
	}
	if r := browserSkipReason("darwin", false, mapLookup(map[string]string{"GAG_NO_BROWSER": "0"})); r != "" {
		t.Fatalf("expected GAG_NO_BROWSER=0 not to skip, got %q", r)
	}
	if r := browserSkipReason("darwin", false, mapLookup(map[string]string{"CI": "true"})); !strings.Contains(r, "CI") {
		t.Fatalf("expected CI skip, got %q", r)
	}
	if r := browserSkipReason("darwin", false, mapLookup(map[string]string{"SSH_CONNECTION": "1 2 3 4"})); !strings.Contains(r, "SSH") {
		t.Fatalf("expected SSH skip on darwin, got %q", r)
	}
	if r := browserSkipReason("windows", false, mapLookup(map[string]string{"SSH_CLIENT": "1 2 3"})); !strings.Contains(r, "SSH") {
		t.Fatalf("expected SSH_CLIENT skip on windows, got %q", r)
	}
	if r := browserSkipReason("darwin", false, mapLookup(nil)); r != "" {
		t.Fatalf("expected local darwin enabled, got %q", r)
	}
	if r := browserSkipReason("windows", false, mapLookup(nil)); r != "" {
		t.Fatalf("expected local windows enabled, got %q", r)
	}
	if r := browserSkipReason("linux", false, mapLookup(nil)); !strings.Contains(r, "display") {
		t.Fatalf("expected headless linux skip, got %q", r)
	}
	if r := browserSkipReason("linux", false, mapLookup(map[string]string{"DISPLAY": ":0"})); r != "" {
		t.Fatalf("expected desktop linux enabled, got %q", r)
	}
	if r := browserSkipReason("linux", false, mapLookup(map[string]string{"WAYLAND_DISPLAY": "wayland-0"})); r != "" {
		t.Fatalf("expected wayland linux enabled, got %q", r)
	}
	if r := browserSkipReason("linux", false, mapLookup(map[string]string{"WSL_DISTRO_NAME": "Ubuntu"})); r != "" {
		t.Fatalf("expected WSL enabled, got %q", r)
	}
	if r := browserSkipReason("plan9", false, mapLookup(nil)); !strings.Contains(r, "unsupported") {
		t.Fatalf("expected unsupported platform skip, got %q", r)
	}

	fakeLookPath := func(avail ...string) browserLookPath {
		set := map[string]bool{}
		for _, a := range avail {
			set[a] = true
		}
		return func(name string) (string, error) {
			if set[name] {
				return "/mock/bin/" + name, nil
			}
			return "", errors.New("not found")
		}
	}

	const target = "https://gateway.example.test/device?user_code=F9YQ-5U54"
	bin, args, err := browserCommandSpec("darwin", target, mapLookup(nil), fakeLookPath("open"))
	if err != nil || bin != "/mock/bin/open" || len(args) != 1 || args[0] != target {
		t.Fatalf("darwin spec: bin=%q args=%v err=%v", bin, args, err)
	}
	if _, _, err := browserCommandSpec("darwin", target, mapLookup(nil), fakeLookPath()); err == nil {
		t.Fatal("expected darwin missing open error")
	}

	bin, args, err = browserCommandSpec("windows", target, mapLookup(nil), fakeLookPath("rundll32"))
	if err != nil || bin != "/mock/bin/rundll32" || len(args) != 2 || args[0] != "url.dll,FileProtocolHandler" || args[1] != target {
		t.Fatalf("windows spec: bin=%q args=%v err=%v", bin, args, err)
	}
	if _, _, err := browserCommandSpec("windows", target, mapLookup(nil), fakeLookPath()); err == nil {
		t.Fatal("expected windows missing rundll32 error")
	}

	bin, args, err = browserCommandSpec("linux", target, mapLookup(map[string]string{"WSL_DISTRO_NAME": "Ubuntu"}), fakeLookPath("wslview"))
	if err != nil || bin != "/mock/bin/wslview" {
		t.Fatalf("wsl wslview spec: bin=%q args=%v err=%v", bin, args, err)
	}
	bin, args, err = browserCommandSpec("linux", target, mapLookup(map[string]string{"WSL_INTEROP": "/run/WSL"}), fakeLookPath("explorer.exe"))
	if err != nil || bin != "/mock/bin/explorer.exe" {
		t.Fatalf("wsl explorer spec: bin=%q args=%v err=%v", bin, args, err)
	}
	bin, args, err = browserCommandSpec("linux", target, mapLookup(nil), fakeLookPath("xdg-open"))
	if err != nil || bin != "/mock/bin/xdg-open" {
		t.Fatalf("linux xdg-open spec: bin=%q args=%v err=%v", bin, args, err)
	}
	bin, args, err = browserCommandSpec("linux", target, mapLookup(nil), fakeLookPath("gio"))
	if err != nil || bin != "/mock/bin/gio" || len(args) != 2 || args[0] != "open" {
		t.Fatalf("linux gio spec: bin=%q args=%v err=%v", bin, args, err)
	}
	bin, args, err = browserCommandSpec("linux", target, mapLookup(nil), fakeLookPath("firefox"))
	if err != nil || bin != "/mock/bin/firefox" {
		t.Fatalf("linux firefox fallback spec: bin=%q args=%v err=%v", bin, args, err)
	}
	if _, _, err := browserCommandSpec("linux", target, mapLookup(nil), fakeLookPath()); err == nil {
		t.Fatal("expected linux no-browser error")
	}
	if _, _, err := browserCommandSpec("plan9", target, mapLookup(nil), fakeLookPath()); err == nil {
		t.Fatal("expected unsupported OS error")
	}
}

func TestStartDetachedBrowserLifecycle(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX helper test")
	}
	trueBin, err := exec.LookPath("true")
	if err != nil {
		t.Skip("true binary unavailable")
	}
	if err := startDetachedBrowser(context.Background(), trueBin, nil, 0); err != nil {
		t.Fatalf("expected fast exit 0 to succeed: %v", err)
	}
	falseBin, err := exec.LookPath("false")
	if err == nil {
		if err := startDetachedBrowser(context.Background(), falseBin, nil, 200*time.Millisecond); err == nil {
			t.Fatal("expected fast non-zero exit to report error")
		}
	}
	if err := startDetachedBrowser(context.Background(), "/nonexistent/browser-binary-xyz", nil, 50*time.Millisecond); err == nil {
		t.Fatal("expected missing binary error")
	}
	sleepBin, err := exec.LookPath("sleep")
	if err == nil {
		start := time.Now()
		if err := startDetachedBrowser(context.Background(), sleepBin, []string{"0.3"}, 40*time.Millisecond); err != nil {
			t.Fatalf("expected detached long-running process to return nil after wait window: %v", err)
		}
		if time.Since(start) > 200*time.Millisecond {
			t.Fatalf("startDetachedBrowser blocked too long: %v", time.Since(start))
		}
		cancelCtx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := startDetachedBrowser(cancelCtx, sleepBin, []string{"0.2"}, 200*time.Millisecond); !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	}
}

func TestOpenLoginBrowserEdgeCases(t *testing.T) {
	env := newCLITestEnv(t)
	deps := env.baseDeps()
	app := newCLIApp(context.Background(), IOStreams{}, deps)

	if opened, _, err := app.openLoginBrowser(context.Background(), "javascript:alert(1)", false, false); opened || err == nil {
		t.Fatalf("expected invalid URL error, got opened=%v err=%v", opened, err)
	}
	// With GAG_NO_BROWSER=1 and nil BrowserOpener -> skipped cleanly without error.
	opened, reason, err := app.openLoginBrowser(context.Background(), "https://gateway.example.test/device?user_code=ABCD-1234", false, false)
	if opened || err != nil || !strings.Contains(reason, "GAG_NO_BROWSER") {
		t.Fatalf("expected GAG_NO_BROWSER skip, got opened=%v reason=%q err=%v", opened, reason, err)
	}
	// With custom BrowserOpener and GAG_NO_BROWSER=1 -> still skipped cleanly.
	called := false
	deps.BrowserOpener = func(context.Context, string) error {
		called = true
		return nil
	}
	app2 := newCLIApp(context.Background(), IOStreams{}, deps)
	opened, reason, err = app2.openLoginBrowser(context.Background(), "https://gateway.example.test/device?user_code=ABCD-1234", false, false)
	if opened || err != nil || called || !strings.Contains(reason, "GAG_NO_BROWSER") {
		t.Fatalf("expected custom opener skipped by GAG_NO_BROWSER, got opened=%v reason=%q err=%v called=%v", opened, reason, err, called)
	}
}

func TestLoginAutoOpensBrowserAndRespectsNoBrowserAndFallback(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/user/login/device/start":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data": map[string]any{
					"device_code":               "dev-browser-1",
					"user_code":                 "F9YQ-5U54",
					"verification_uri":          srv.URL + "/device",
					"verification_uri_complete": srv.URL + "/device?user_code=F9YQ-5U54",
					"expires_in":                600,
					"interval":                  1,
				},
			})
		case "/api/user/login/device/token":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data": map[string]any{
					"access_token":      "acc-browser-1",
					"token_type":        "Bearer",
					"access_expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
					"user":              map[string]any{"id": 1, "username": "alice", "role": 1},
				},
			})
		case "/api/token/default":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data":    map[string]any{"key": "sk-browser-key"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	makeClient := func(_ *config.Config, store auth.CredentialStore) *auth.DeviceLoginClient {
		c := auth.NewDeviceLoginClient(store)
		c.BaseURLPolicy.AllowInsecureLocalhost = true
		c.HTTPClient = srv.Client()
		c.Sleep = func(context.Context, time.Duration) error { return nil }
		return c
	}

	// 1. Default login auto-opens browser with verification_uri_complete.
	env1 := newCLITestEnv(t)
	deps1 := env1.baseDeps()
	delete(deps1.Env, "GAG_NO_BROWSER")
	deps1.AuthClientFactory = makeClient
	var openedURLs []string
	deps1.BrowserOpener = func(_ context.Context, targetURL string) error {
		openedURLs = append(openedURLs, targetURL)
		return nil
	}

	code, _, stderr := runCLI(context.Background(), []string{
		"login", "--base-url", srv.URL, "--allow-insecure-localhost",
	}, "", deps1)
	if code != ExitCodeOK {
		t.Fatalf("login auto-open failed: code=%d err=%s", code, stderr)
	}
	wantURL := srv.URL + "/device?user_code=F9YQ-5U54"
	if len(openedURLs) != 1 || openedURLs[0] != wantURL {
		t.Fatalf("expected browser opened with %q, got %v", wantURL, openedURLs)
	}
	if !strings.Contains(stderr, "Opened browser to complete login:") || !strings.Contains(stderr, wantURL) {
		t.Fatalf("expected opened browser prompt on stderr, got:\n%s", stderr)
	}

	// 2. --no-browser skips BrowserOpener and prints manual open prompt.
	openedURLs = nil
	code, _, stderr = runCLI(context.Background(), []string{
		"login", "--base-url", srv.URL, "--allow-insecure-localhost", "--no-browser",
	}, "", deps1)
	if code != ExitCodeOK {
		t.Fatalf("login --no-browser failed: code=%d err=%s", code, stderr)
	}
	if len(openedURLs) != 0 {
		t.Fatalf("expected 0 browser calls with --no-browser, got %v", openedURLs)
	}
	if !strings.Contains(stderr, "To complete login, open this URL in your browser:") {
		t.Fatalf("expected manual URL prompt with --no-browser, got:\n%s", stderr)
	}

	// 3. BrowserOpener failure gracefully falls back to printing URL + note and still completes login.
	env3 := newCLITestEnv(t)
	deps3 := env3.baseDeps()
	delete(deps3.Env, "GAG_NO_BROWSER")
	deps3.AuthClientFactory = makeClient
	deps3.BrowserOpener = func(_ context.Context, _ string) error {
		return errors.New("desktop session unavailable")
	}
	code, _, stderr = runCLI(context.Background(), []string{
		"login", "--base-url", srv.URL, "--allow-insecure-localhost",
	}, "", deps3)
	if code != ExitCodeOK {
		t.Fatalf("login fallback failed: code=%d err=%s", code, stderr)
	}
	if !strings.Contains(stderr, "To complete login, open this URL in your browser:") ||
		!strings.Contains(stderr, "could not launch browser automatically") {
		t.Fatalf("expected graceful fallback message on stderr, got:\n%s", stderr)
	}
}

func TestModelCapabilitiesFromSpec(t *testing.T) {
	if empty := modelCapabilitiesFromSpec(nil); empty.ContextLimit != 0 || empty.MaxOutput != 0 {
		t.Fatalf("expected zero capabilities for nil spec, got %+v", empty)
	}
	cat := config.NewModelCatalog()
	ds, ok := cat.Get("deepseek-flash")
	if !ok {
		t.Fatal("deepseek-flash missing from catalog")
	}
	dsCaps := modelCapabilitiesFromSpec(&ds)
	if dsCaps.ContextLimit != 1000000 || dsCaps.MaxOutput != 393216 || dsCaps.DefaultMaxOutput != 65536 || !dsCaps.RequireReasoningRoundtripWithTools || !dsCaps.IgnoreSamplingParamsWhenThinking || !dsCaps.WireQuirks.OmitPromptCacheKey {
		t.Fatalf("unexpected deepseek-flash caps: %+v", dsCaps)
	}
	if dsCaps.EffectiveMaxOutputCap("none", 0) != 8192 || dsCaps.EffectiveMaxOutputCap("high", 0) != 65536 || dsCaps.EffectiveMaxOutputCap("max", 0) != 131072 {
		t.Fatalf("unexpected effort max outputs: %+v", dsCaps.EffortMaxOutput)
	}
	if got := dsCaps.EffortWireMap["max"].ReasoningEffort; got != "max" {
		t.Fatalf("expected max->max wire mapping, got %q", got)
	}
	if !dsCaps.Pricing.Known || dsCaps.Pricing.InputPerMillion != 0.30 {
		t.Fatalf("expected deepseek-flash pricing copied, got %+v", dsCaps.Pricing)
	}
	gpt, ok := cat.Get("gpt-5")
	if !ok {
		t.Fatal("gpt-5 missing from catalog")
	}
	gptCaps := modelCapabilitiesFromSpec(&gpt)
	if !gptCaps.Pricing.Known || gptCaps.Pricing.InputPerMillion <= 0 {
		t.Fatalf("expected pricing copied for gpt-5, got %+v", gptCaps.Pricing)
	}

	// Verify TUI compact threshold matches real effort-aware ComputePolicy(1M, 393216, O_cfg).
	// S_buf = floor(0.03 * 1_000_000) = 30_000.
	rc := &ResolvedCLIContext{Catalog: cat}
	tNone := computeCompactThresholdForModel(rc, "deepseek-flash", "none", 0)
	tHigh := computeCompactThresholdForModel(rc, "deepseek-flash", "high", 0)
	tMax := computeCompactThresholdForModel(rc, "deepseek-flash", "max", 0)
	if tNone != 817536 || tHigh != 768794 || tMax != 713088 {
		t.Fatalf("unexpected deepseek-flash compact thresholds: none=%d high=%d max=%d", tNone, tHigh, tMax)
	}
	rc.Config.MaxOutputTokens = 393216
	if tFull := computeCompactThresholdForModel(rc, "deepseek-flash", "high", 0); tFull != 490266 {
		t.Fatalf("expected full 384K override compact threshold 490266, got %d", tFull)
	}
}

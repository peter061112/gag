package config

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/peter061112/gag/pkg/security/netguard"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/spi"
)

func mustWriteFile(t *testing.T, path string, data string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	if err := os.WriteFile(path, []byte(data), mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func boolPtr(b bool) *bool        { return &b }
func intPtr(i int) *int           { return &i }
func int64Ptr(i int64) *int64     { return &i }
func floatPtr(f float64) *float64 { return &f }
func strPtr(s string) *string     { return &s }

// TC-GAG-CFG-001: 7-layer precedence + 5-level deep merge of model options.
func TestSevenLayerConfigAndOptionMergeOrder(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	xdg := filepath.Join(home, ".config")
	repo := filepath.Join(tmp, "repo")
	sysCfg := filepath.Join(tmp, "etc", "gag", "config.toml")
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}

	// Verify builtin defaults have empty BaseURL (zero hardcoded internal domains).
	def := BuiltinDefaults()
	if def.BaseURL != "" {
		t.Fatalf("expected empty builtin BaseURL, got %q", def.BaseURL)
	}

	// Layer 2: system config
	mustWriteFile(t, sysCfg, `
base_url = "https://sys.example.com"
provider = "sys-prov"
model = "gpt-4.1"
effort = "low"
telemetry_enabled = true

[model_options]
temperature = 0.9
nested = { a = "sys-a", b = "sys-b", c = "sys-c" }
`, 0o600)

	// Layer 3: user global
	userCfg := filepath.Join(xdg, "gag", "config.toml")
	mustWriteFile(t, userCfg, `
base_url = "https://user.example.com"
provider = "openai"
model = "gpt-5"
effort = "medium"
profile = "work"

[providers.openai]
base_url = "https://openai.example.com"
[providers.openai.options]
temperature = 0.7
nested = { b = "prov-b", d = "prov-d" }

[models.options."gpt-5"]
max_retries = 3
nested = { c = "model-c" }

[profiles.work]
model = "claude-sonnet-4-5"
effort = "high"
[profiles.work.options]
top_p = 0.95
nested = { a = "profile-inline-a" }
`, 0o600)

	// Layer 4: standalone user profile file (~/.config/gag/profiles/work.toml)
	profFile := filepath.Join(xdg, "gag", "profiles", "work.toml")
	mustWriteFile(t, profFile, `
effort = "xhigh"
[options]
presence_penalty = 0.2
nested = { a = "profile-file-a" }
`, 0o600)

	// Layer 5: project shared (<repo>/.gag/config.toml)
	repoShared := filepath.Join(repo, ".gag", "config.toml")
	mustWriteFile(t, repoShared, `
base_url = "https://repo-shared.example.com"
permission_mode = "plan"

[session]
variant = "coding"
[session.options]
frequency_penalty = 0.1
nested = { d = "session-d" }
`, 0o600)

	// Layer 6: project local (<repo>/.gag/local/config.toml & .gag/config.local.toml)
	repoLocalA := filepath.Join(repo, ".gag", "config.local.toml")
	mustWriteFile(t, repoLocalA, `
permission_mode = "auto"
`, 0o600)
	repoLocalB := filepath.Join(repo, ".gag", "local", "config.toml")
	mustWriteFile(t, repoLocalB, `
base_url = "https://repo-local.example.com"
effort = "max"
`, 0o600)

	// Layer 7a (env) & Layer 7b (CLI)
	res, err := Load(LoadOptions{
		WorkDir:          repo,
		HomeDir:          home,
		XDGConfigHome:    xdg,
		SystemConfigPath: sysCfg,
		Env: map[string]string{
			"OPENAI_BASE_URL": "https://openai-env.example.com",
			"GAG_BASE_URL":    "https://gag-env.example.com",
			"GAG_MODEL":       "deepseek-reasoner",
		},
		CLI: CLIOverrides{
			Model:  "gpt-5",
			Effort: "high+ultra",
			ModelOptions: map[string]any{
				"temperature": 0.1,
				"nested":      map[string]any{"b": "cli-b"},
			},
		},
	})
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	// Verify 7-layer precedence outcomes.
	if res.Config.Model != "gpt-5" {
		t.Fatalf("expected CLI model gpt-5, got %q", res.Config.Model)
	}
	if res.Config.Effort != spi.EffortHigh || !res.Config.UltraMode {
		t.Fatalf("expected CLI effort=high ultra=true, got %q ultra=%v", res.Config.Effort, res.Config.UltraMode)
	}
	if res.Config.BaseURL != "https://gag-env.example.com" {
		t.Fatalf("expected GAG_BASE_URL to win over OPENAI_BASE_URL and repo-local, got %q", res.Config.BaseURL)
	}
	if res.Config.PermissionMode != spi.PermissionAuto {
		t.Fatalf("expected repo-local permission_mode=auto, got %q", res.Config.PermissionMode)
	}
	if !res.Config.TelemetryEnabled {
		t.Fatalf("expected system layer telemetry_enabled=true to survive")
	}

	// Verify provenance layer attribution.
	prov := res.CloneProvenance()
	if prov["model"].Layer != LayerCLIFlag || prov["model"].Source != "cli:--model" {
		t.Fatalf("unexpected model provenance: %+v", prov["model"])
	}
	if prov["base_url"].Layer != LayerEnv || prov["base_url"].Source != "env:GAG_BASE_URL" {
		t.Fatalf("unexpected base_url provenance: %+v", prov["base_url"])
	}
	if prov["permission_mode"].Layer != LayerRepoLocal {
		t.Fatalf("unexpected permission_mode provenance: %+v", prov["permission_mode"])
	}
	if prov["telemetry_enabled"].Layer != LayerSystem {
		t.Fatalf("unexpected telemetry_enabled provenance: %+v", prov["telemetry_enabled"])
	}

	// Verify 5-level deep merge of model options:
	// builtin -> global -> provider -> model -> profile -> session -> cli
	opts := res.EffectiveModelOptions("gpt-5", "openai",
		map[string]any{"seed": 42, "temperature": 1.0, "nested": map[string]any{"z": "builtin-z"}},
		map[string]any{"stream": true},
	)
	if opts["seed"] != 42 {
		t.Fatalf("expected builtin seed=42, got %v", opts["seed"])
	}
	if opts["temperature"] != 0.1 {
		t.Fatalf("expected CLI temperature=0.1, got %v", opts["temperature"])
	}
	if opts["max_retries"] != int64(3) {
		t.Fatalf("expected model max_retries=3, got %T %v", opts["max_retries"], opts["max_retries"])
	}
	if opts["top_p"] != 0.95 {
		t.Fatalf("expected profile top_p=0.95, got %v", opts["top_p"])
	}
	if opts["presence_penalty"] != 0.2 {
		t.Fatalf("expected profile file presence_penalty=0.2, got %v", opts["presence_penalty"])
	}
	if opts["frequency_penalty"] != 0.1 {
		t.Fatalf("expected session frequency_penalty=0.1, got %v", opts["frequency_penalty"])
	}
	if opts["stream"] != true {
		t.Fatalf("expected cli stream=true, got %v", opts["stream"])
	}
	nested, ok := opts["nested"].(map[string]any)
	if !ok {
		t.Fatalf("expected nested map, got %T", opts["nested"])
	}
	if nested["z"] != "builtin-z" || nested["a"] != "profile-file-a" || nested["b"] != "cli-b" || nested["c"] != "model-c" || nested["d"] != "session-d" {
		t.Fatalf("unexpected nested deep-merge result: %+v", nested)
	}
}

// TC-GAG-CFG-002: Plaintext secret rejection, 0644 vs 0600 {file:...}, {env:...}, redacted Explain.
func TestConfigSecretIsolationAndFileModeGuard(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	xdg := filepath.Join(home, ".config")
	repo := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}

	// Build synthetic credentials via runtime concatenation (zero static secret literal).
	synthKey := "sk-" + "test-" + "1234567890abcdefghij"
	synthEnvKey := "sk-" + "env-" + "abcdefghij0987654321"

	// 1. RejectPlaintextSecretWrite helper (used by `g config set`).
	if err := RejectPlaintextSecretWrite("api_key", synthKey); !errors.Is(err, ErrPlaintextSecret) {
		t.Fatalf("expected ErrPlaintextSecret for api_key, got %v", err)
	}
	if err := RejectPlaintextSecretWrite("model", synthKey); !errors.Is(err, ErrPlaintextSecret) {
		t.Fatalf("expected ErrPlaintextSecret for embedded secret literal, got %v", err)
	}
	if err := RejectPlaintextSecretWrite("api_key", "{env:MY_API_KEY}"); err != nil {
		t.Fatalf("expected {env:...} allowed, got %v", err)
	}
	if err := RejectPlaintextSecretWrite("api_key", "{file:/tmp/key}"); err != nil {
		t.Fatalf("expected {file:...} allowed, got %v", err)
	}
	if err := RejectPlaintextSecretWrite("api_key", "{env:123BAD}"); !errors.Is(err, ErrInvalidSecretRef) {
		t.Fatalf("expected ErrInvalidSecretRef for invalid env ref, got %v", err)
	}
	if err := RejectPlaintextSecretWrite("api_key", ""); err != nil {
		t.Fatalf("expected empty value allowed, got %v", err)
	}

	// 2. Plaintext api_key inside config.toml must be rejected.
	badCfg := filepath.Join(repo, ".gag", "config.toml")
	mustWriteFile(t, badCfg, fmt.Sprintf("api_key = %q\n", synthKey), 0o600)
	if _, err := Load(LoadOptions{WorkDir: repo, HomeDir: home, XDGConfigHome: xdg, SkipSystemConfig: true}); !errors.Is(err, ErrPlaintextSecret) {
		t.Fatalf("expected ErrPlaintextSecret loading plaintext config.toml, got %v", err)
	}

	// 3. {file:...} with permissive 0644 mode must be rejected.
	looseSecretFile := filepath.Join(tmp, "loose.key")
	mustWriteFile(t, looseSecretFile, synthKey+"\n", 0o644)
	mustWriteFile(t, badCfg, fmt.Sprintf("api_key_ref = %q\n", "{file:"+looseSecretFile+"}"), 0o600)
	if _, err := Load(LoadOptions{WorkDir: repo, HomeDir: home, XDGConfigHome: xdg, SkipSystemConfig: true}); !errors.Is(err, ErrInsecureFileMode) {
		t.Fatalf("expected ErrInsecureFileMode for 0644 secret file, got %v", err)
	}

	// 4. {file:...} with 0600 mode AND {env:...} resolve cleanly and never echo plaintext in Explain().
	strictSecretFile := filepath.Join(tmp, "strict.key")
	mustWriteFile(t, strictSecretFile, synthKey+"\n", 0o600)
	mustWriteFile(t, badCfg, fmt.Sprintf(`
base_url = "https://gw.example.com"
api_key_ref = %q

[providers.custom]
base_url = "https://custom.example.com"
api_key_ref = "{env:CUSTOM_KEY}"
[providers.custom.extra_headers]
X-Api-Key = "{env:CUSTOM_KEY}"
`, "{file:"+strictSecretFile+"}"), 0o600)

	res, err := Load(LoadOptions{
		WorkDir:          repo,
		HomeDir:          home,
		XDGConfigHome:    xdg,
		SkipSystemConfig: true,
		Env: map[string]string{
			"CUSTOM_KEY": synthEnvKey,
		},
	})
	if err != nil {
		t.Fatalf("expected 0600 {file:...} and {env:...} to load cleanly, got %v", err)
	}
	if res.Config.APIKey != synthKey {
		t.Fatalf("expected resolved APIKey to match 0600 file content")
	}
	if res.Config.Providers["custom"].APIKey != synthEnvKey {
		t.Fatalf("expected resolved provider APIKey to match env var")
	}
	if res.Config.Providers["custom"].ExtraHeaders["X-Api-Key"] != synthEnvKey {
		t.Fatalf("expected resolved header value to match env var")
	}

	// Explain / ShowEffective / FormatExplain MUST NOT echo raw secrets!
	explainText, err := res.FormatExplain(false)
	if err != nil {
		t.Fatalf("FormatExplain text failed: %v", err)
	}
	explainJSON, err := res.FormatExplain(true)
	if err != nil {
		t.Fatalf("FormatExplain json failed: %v", err)
	}
	for _, out := range []string{explainText, explainJSON} {
		if strings.Contains(out, synthKey) || strings.Contains(out, synthEnvKey) {
			t.Fatalf("plaintext secret leaked into Explain output:\n%s", out)
		}
		if !strings.Contains(out, "[REDACTED:") {
			t.Fatalf("expected FUN-143 [REDACTED:...] marker in Explain output:\n%s", out)
		}
	}
	if len(res.ShowEffective()) != len(res.Explain()) {
		t.Fatalf("ShowEffective must alias Explain")
	}
}

// Strict config mode (--strict-config): rejects unknown & deprecated keys with exit code 2 before auth/network.
func TestStrictConfigAndExplainProvenance(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	xdg := filepath.Join(home, ".config")
	repo := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(repo, ".gag", "config.toml")
	mustWriteFile(t, cfgPath, `
base_url = "https://gw.example.com"
reasoning_effort = "high"
bogus_typo_key = "oops"
`, 0o600)

	// Non-strict mode surfaces warnings with exact file:line coordinates (never silent).
	report, err := Check(LoadOptions{
		WorkDir:          repo,
		HomeDir:          home,
		XDGConfigHome:    xdg,
		SkipSystemConfig: true,
		Strict:           false,
	})
	if err != nil {
		t.Fatalf("non-strict Check unexpected error: %v", err)
	}
	if report.Valid {
		t.Fatalf("expected report.Valid=false when warnings exist")
	}
	var sawDeprecated, sawUnknown bool
	for _, d := range report.Diagnostics {
		if d.Kind == DiagnosticDeprecatedKey && d.Key == "reasoning_effort" {
			sawDeprecated = true
			if d.Line != 3 || d.File == "" || !strings.Contains(d.Suggestion, "effort") {
				t.Fatalf("unexpected deprecated diagnostic: %+v", d)
			}
		}
		if d.Kind == DiagnosticUnknownKey && d.Key == "bogus_typo_key" {
			sawUnknown = true
			if d.Line != 4 || d.File == "" {
				t.Fatalf("unexpected unknown diagnostic: %+v", d)
			}
		}
	}
	if !sawDeprecated || !sawUnknown {
		t.Fatalf("missing expected diagnostics: deprecated=%v unknown=%v all=%+v", sawDeprecated, sawUnknown, report.Diagnostics)
	}

	// Strict mode fails closed with *StrictConfigError and ExitCode == 2.
	_, err = Load(LoadOptions{
		WorkDir:          repo,
		HomeDir:          home,
		XDGConfigHome:    xdg,
		SkipSystemConfig: true,
		Strict:           true,
	})
	var strictErr *StrictConfigError
	if !errors.As(err, &strictErr) {
		t.Fatalf("expected *StrictConfigError, got %T (%v)", err, err)
	}
	if strictErr.Code() != ExitCodeConfigError || strictErr.ExitCode != 2 {
		t.Fatalf("expected exit code 2, got %d", strictErr.Code())
	}
	if !strings.Contains(strictErr.Error(), "bogus_typo_key") || !strings.Contains(strictErr.Error(), "reasoning_effort") {
		t.Fatalf("strict error missing diagnostic details: %s", strictErr.Error())
	}

	// Check with Strict=true also returns *StrictConfigError.
	_, checkStrictErr := Check(LoadOptions{
		WorkDir:          repo,
		HomeDir:          home,
		XDGConfigHome:    xdg,
		SkipSystemConfig: true,
		Strict:           true,
	})
	if !errors.As(checkStrictErr, &strictErr) {
		t.Fatalf("expected *StrictConfigError from Check(Strict:true), got %v", checkStrictErr)
	}
}

// TC-GAG-CFG-003: Instruction cascade precedence (AGENTS.override.md > AGENTS.md > CLAUDE.md) & 32 KiB cap.
func TestInstructionsCascadeAnd32KiBCap(t *testing.T) {
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "repo")
	mid := filepath.Join(repo, "services")
	leaf := filepath.Join(mid, "api")
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}

	// Root has AGENTS.override.md, AGENTS.md, and CLAUDE.md -> override MUST win.
	mustWriteFile(t, filepath.Join(repo, "AGENTS.override.md"), "ROOT_OVERRIDE_CONTENT", 0o600)
	mustWriteFile(t, filepath.Join(repo, "AGENTS.md"), "ROOT_AGENTS_IGNORED", 0o600)
	mustWriteFile(t, filepath.Join(repo, "CLAUDE.md"), "ROOT_CLAUDE_IGNORED", 0o600)

	// Mid has only CLAUDE.md -> fallback to CLAUDE.md when compat enabled.
	mustWriteFile(t, filepath.Join(mid, "CLAUDE.md"), "MID_CLAUDE_FALLBACK", 0o600)

	// Leaf has AGENTS.md and CLAUDE.md -> AGENTS.md wins, plus oversized payload > 32 KiB.
	hugeBody := "LEAF_AGENTS_START\n" + strings.Repeat("指令内容ABCD", 4096)
	mustWriteFile(t, filepath.Join(leaf, "AGENTS.md"), hugeBody, 0o600)
	mustWriteFile(t, filepath.Join(leaf, "CLAUDE.md"), "LEAF_CLAUDE_IGNORED", 0o600)

	bundle, err := DiscoverInstructions(InstructionOptions{
		WorkDir: leaf,
	})
	if err != nil {
		t.Fatalf("DiscoverInstructions failed: %v", err)
	}
	if len(bundle.Files) != 3 {
		t.Fatalf("expected 3 cascaded instruction files, got %d: %+v", len(bundle.Files), bundle.Files)
	}
	if bundle.Files[0].FileName != "AGENTS.override.md" || bundle.Files[1].FileName != "CLAUDE.md" || bundle.Files[2].FileName != "AGENTS.md" {
		t.Fatalf("unexpected cascade order/precedence: %+v", bundle.Files)
	}
	if !bundle.Truncated {
		t.Fatalf("expected Truncated=true for >32 KiB cascade")
	}
	if len(bundle.Content) > DefaultMaxInstructionsBytes {
		t.Fatalf("expected len(Content) <= %d, got %d", DefaultMaxInstructionsBytes, len(bundle.Content))
	}
	if !strings.Contains(bundle.Content, "ROOT_OVERRIDE_CONTENT") ||
		!strings.Contains(bundle.Content, "MID_CLAUDE_FALLBACK") ||
		!strings.Contains(bundle.Content, "LEAF_AGENTS_START") ||
		!strings.Contains(bundle.Content, "[TRUNCATED:") {
		t.Fatalf("missing expected cascade sections or truncation marker")
	}
	if strings.Contains(bundle.Content, "ROOT_AGENTS_IGNORED") || strings.Contains(bundle.Content, "LEAF_CLAUDE_IGNORED") {
		t.Fatalf("lower-precedence instruction file leaked into bundle")
	}

	// With CompatClaudeMD=false, mid/CLAUDE.md must be skipped.
	noCompat, err := DiscoverInstructions(InstructionOptions{
		WorkDir:        leaf,
		CompatClaudeMD: boolPtr(false),
	})
	if err != nil {
		t.Fatalf("DiscoverInstructions(compat=false) failed: %v", err)
	}
	if len(noCompat.Files) != 2 || strings.Contains(noCompat.Content, "MID_CLAUDE_FALLBACK") {
		t.Fatalf("expected CLAUDE.md skipped when CompatClaudeMD=false, got files=%+v", noCompat.Files)
	}
}

// TC-GAG-CFG-004: Path-gated rules (0 startup tokens, lazy Zone 4 injection, deduplication).
func TestPathGatedRulesZeroStartupTokensAndLazyInject(t *testing.T) {
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}

	mustWriteFile(t, filepath.Join(repo, ".agents", "rules", "go-auth.md"), `---
description: Go auth security rules
paths:
  - "pkg/auth/**/*.go"
---
AUTH_RULE_BODY_ONLY_LAZY
`, 0o600)

	mustWriteFile(t, filepath.Join(repo, ".agents", "rules", "frontend.md"), `---
description: Frontend style rules
globs:
  - "web/**/*.tsx"
---
FRONTEND_RULE_BODY
`, 0o600)

	reg, err := DiscoverRules(RuleDiscoveryOptions{RepoRoot: repo})
	if err != nil {
		t.Fatalf("DiscoverRules failed: %v", err)
	}

	// Strictly 0 startup tokens in Zone 2!
	if reg.StartupZone2Bytes() != 0 || reg.StartupZone2Prompt() != "" {
		t.Fatalf("expected strictly 0 startup Zone 2 bytes, got %d %q", reg.StartupZone2Bytes(), reg.StartupZone2Prompt())
	}
	if len(reg.Rules()) != 2 {
		t.Fatalf("expected 2 indexed rules, got %d", len(reg.Rules()))
	}

	scope := InjectionScope{CompactionEpoch: 1, BranchHeadID: "branch-main"}

	// Unmatched path -> 0 injections.
	injected, err := reg.MatchAndInject(scope, "README.md", "cmd/gag/main.go")
	if err != nil {
		t.Fatalf("MatchAndInject unmatched failed: %v", err)
	}
	if len(injected) != 0 {
		t.Fatalf("expected 0 injected rules for unmatched paths, got %d", len(injected))
	}

	// First match -> injects go-auth.md lazily into Zone 4.
	injected, err = reg.MatchAndInject(scope, "pkg/auth/device.go")
	if err != nil {
		t.Fatalf("MatchAndInject matched failed: %v", err)
	}
	if len(injected) != 1 || injected[0].Body != "AUTH_RULE_BODY_ONLY_LAZY" {
		t.Fatalf("unexpected first injection: %+v", injected)
	}

	// Second access in same (epoch, branch) -> deduplicated (0 injections).
	injectedAgain, err := reg.MatchAndInject(scope, "pkg/auth/sub/helper.go")
	if err != nil {
		t.Fatalf("MatchAndInject second access failed: %v", err)
	}
	if len(injectedAgain) != 0 {
		t.Fatalf("expected deduplicated 0 injections in same scope, got %d", len(injectedAgain))
	}
	if reg.InjectedCount(scope) != 1 {
		t.Fatalf("expected InjectedCount=1, got %d", reg.InjectedCount(scope))
	}
}

// TC-GAG-CFG-005: Progressive skill discovery, project > user override, lexicographical Zone 2 index, lazy body load.
func TestSkillCatalogSortingAndLazyBodyLoad(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	repo := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}

	// User-level skills (unordered names + one overridden by project).
	mustWriteFile(t, filepath.Join(home, ".agents", "skills", "zeta", "SKILL.md"), `---
name: zeta
description: User zeta skill
---
ZETA_SECRET_BODY_DO_NOT_PRELOAD
`, 0o600)
	mustWriteFile(t, filepath.Join(home, ".agents", "skills", "alpha", "SKILL.md"), `---
name: alpha
description: User alpha skill
---
USER_ALPHA_BODY
`, 0o600)

	// Project-level skills override "alpha" and add "beta" with legacy alias.
	mustWriteFile(t, filepath.Join(repo, ".agents", "skills", "alpha", "SKILL.md"), `---
name: alpha
description: Project alpha override
---
PROJECT_ALPHA_BODY_LAZY
`, 0o600)
	mustWriteFile(t, filepath.Join(repo, ".agents", "skills", "beta", "SKILL.md"), `---
name: beta
description: Project beta helper
aliases:
  - old-beta
---
BETA_LAZY_BODY
`, 0o600)

	cat, err := DiscoverSkills(SkillDiscoveryOptions{RepoRoot: repo, HomeDir: home})
	if err != nil {
		t.Fatalf("DiscoverSkills failed: %v", err)
	}

	entries := cat.IndexEntries()
	if len(entries) != 3 {
		t.Fatalf("expected 3 skills, got %d", len(entries))
	}
	// Strictly lexicographical order: alpha, beta, zeta.
	if entries[0].Name != "alpha" || entries[1].Name != "beta" || entries[2].Name != "zeta" {
		t.Fatalf("expected lexicographical order [alpha, beta, zeta], got %+v", entries)
	}
	if entries[0].Scope != SkillScopeProject || entries[0].Description != "Project alpha override" {
		t.Fatalf("expected project skill to override user skill alpha, got %+v", entries[0])
	}

	// Zone 2 index contains ONLY compact name + description, NEVER full SKILL.md bodies.
	z2 := cat.RenderZone2Index()
	if strings.Contains(z2, "PROJECT_ALPHA_BODY_LAZY") || strings.Contains(z2, "ZETA_SECRET_BODY_DO_NOT_PRELOAD") {
		t.Fatalf("SKILL.md body leaked into Zone 2 index:\n%s", z2)
	}
	if !strings.Contains(z2, "- alpha: Project alpha override\n- beta: Project beta helper\n- zeta: User zeta skill\n") {
		t.Fatalf("unexpected deterministic Zone 2 index:\n%s", z2)
	}

	// Lazy body load works by canonical name and legacy alias.
	body, err := cat.LoadBody("alpha")
	if err != nil || body != "PROJECT_ALPHA_BODY_LAZY" {
		t.Fatalf("LoadBody(alpha) = %q, %v", body, err)
	}
	betaBody, err := cat.LoadBody("old-beta")
	if err != nil || betaBody != "BETA_LAZY_BODY" {
		t.Fatalf("LoadBody(old-beta alias) = %q, %v", betaBody, err)
	}
}

// TC-GAG-CFG-006: Overlay merge preserving all built-in models + 7-tier effort_wire_map + orthogonal ultra_mode.
func TestMergedModelRegistryOverlayAndEffortWireMap(t *testing.T) {
	cat := NewModelCatalog()
	beforeCount := cat.Count()
	if beforeCount < 5 {
		t.Fatalf("expected >=5 built-in models, got %d", beforeCount)
	}

	tmp := t.TempDir()
	overlayPath := filepath.Join(tmp, "models.toml")
	mustWriteFile(t, overlayPath, `
[models."gpt-5"]
max_context = 512000
max_output = 96000
ultra_mode = true

[models."gpt-5".effort_wire_map.ultra]
reasoning_effort = "xhigh"
`, 0o600)

	if err := cat.MergeOverlayFile(overlayPath); err != nil {
		t.Fatalf("MergeOverlayFile failed: %v", err)
	}

	// Zero loss of untouched built-in models!
	if cat.Count() != beforeCount {
		t.Fatalf("expected model count %d preserved, got %d", beforeCount, cat.Count())
	}
	if _, ok := cat.Get("claude-sonnet-4-5"); !ok {
		t.Fatalf("untouched built-in model claude-sonnet-4-5 disappeared after overlay")
	}

	gpt5, ok := cat.Get("gpt-5")
	if !ok {
		t.Fatalf("gpt-5 missing")
	}
	if gpt5.MaxContext() != 512000 || gpt5.MaxOutput != 96000 || !gpt5.UltraMode {
		t.Fatalf("expected merged C/O/ultra_mode, got C=%d O=%d ultra=%v", gpt5.MaxContext(), gpt5.MaxOutput, gpt5.UltraMode)
	}
	// Untouched fields on gpt-5 remain intact.
	if gpt5.WireAPI != "openai_responses" || !gpt5.SupportsTools {
		t.Fatalf("untouched fields on gpt-5 clobbered: %+v", gpt5)
	}

	// All 7 canonical effort levels resolve cleanly, and "+ultra" does not pollute wire effort mapping.
	baseHigh, err := cat.ResolveWireEffort("gpt-5", "high", boolPtr(false))
	if err != nil {
		t.Fatalf("ResolveWireEffort(high) failed: %v", err)
	}
	ultraHigh, err := cat.ResolveWireEffort("gpt-5", "high+ultra", nil)
	if err != nil {
		t.Fatalf("ResolveWireEffort(high+ultra) failed: %v", err)
	}
	if !ultraHigh.UltraMode || baseHigh.UltraMode {
		t.Fatalf("unexpected ultra flags: base=%v ultra=%v", baseHigh.UltraMode, ultraHigh.UltraMode)
	}
	if baseHigh.Wire.ReasoningEffort != ultraHigh.Wire.ReasoningEffort || ultraHigh.Wire.ReasoningEffort != "high" {
		t.Fatalf("ultra_mode polluted wire payload: base=%+v ultra=%+v", baseHigh.Wire, ultraHigh.Wire)
	}

	for _, lvl := range []string{"none", "low", "medium", "high", "xhigh", "max", "ultra"} {
		re, err := cat.ResolveWireEffort("claude-sonnet-4-5", lvl, nil)
		if err != nil || re.Level != spi.EffortLevel(lvl) || re.Wire.OutputEffort == "" {
			t.Fatalf("effort %q resolution failed: %+v %v", lvl, re, err)
		}
	}

	// Remote /v1/models JSON overlay merges without discarding built-in capabilities.
	remoteJSON := `{"data":[{"id":"gpt-5","supports_1m":true,"prefer_1m":true},{"id":"custom-remote-model","context_window":131072,"max_output":16384,"supports_tools":true}]}`
	if err := cat.MergeRemoteModels([]byte(remoteJSON)); err != nil {
		t.Fatalf("MergeRemoteModels failed: %v", err)
	}
	gpt5After, _ := cat.Get("gpt-5")
	if !gpt5After.Supports1M || !gpt5After.Prefer1M || gpt5After.MaxContext() != 512000 {
		t.Fatalf("remote overlay did not merge cleanly: %+v", gpt5After)
	}
	if _, ok := cat.Get("custom-remote-model"); !ok {
		t.Fatalf("expected new remote model added")
	}
}

// TC-GAG-CFG-007: Subagent default inheritance, force_inherit interception, and aux role decoupling.
func TestSubagentInheritAndForceInheritPolicy(t *testing.T) {
	parent := SessionModelContext{
		Model:     "claude-opus-4-5",
		Effort:    spi.EffortHigh,
		UltraMode: true,
	}

	cfg := BuiltinDefaults()
	cfg.Models.Roles.Fast = AuxRoleConfig{Model: "gpt-4.1", Effort: spi.EffortLow}
	cfg.Models.Roles.Classifier = AuxRoleConfig{Model: "gpt-4.1", Effort: spi.EffortNone}

	// Default: inherits parent model & high effort.
	defSub := ResolveSubagentModel(&cfg, parent, SubagentSpec{Name: "researcher"})
	if defSub.Model != parent.Model || defSub.Effort != spi.EffortHigh || !defSub.InheritedModel || !defSub.InheritedEffort {
		t.Fatalf("expected subagent to inherit parent settings, got %+v", defSub)
	}

	// force_inherit=false: explicit subagent override allowed.
	customSub := ResolveSubagentModel(&cfg, parent, SubagentSpec{Name: "coder", Model: "gpt-5", Effort: "low"})
	if customSub.Model != "gpt-5" || customSub.Effort != spi.EffortLow || customSub.OverrideBlocked {
		t.Fatalf("expected override allowed when force_inherit=false, got %+v", customSub)
	}

	// force_inherit=true: explicit business subagent override blocked!
	cfg.Subagent.ForceInherit = true
	blockedSub := ResolveSubagentModel(&cfg, parent, SubagentSpec{Name: "coder", Model: "gpt-4.1", Effort: "low"})
	if blockedSub.Model != parent.Model || blockedSub.Effort != parent.Effort || !blockedSub.ForceInheritApplied || !blockedSub.OverrideBlocked {
		t.Fatalf("expected force_inherit to block subagent downgrade, got %+v", blockedSub)
	}

	// Auxiliary roles (models.roles.*) remain strictly decoupled from force_inherit=true!
	auxTitle := ResolveSubagentModel(&cfg, parent, SubagentSpec{Name: "title-hook", Role: "title", IsAuxRole: true})
	if auxTitle.Model != "gpt-4.1" || auxTitle.OverrideBlocked {
		t.Fatalf("expected aux title role (fallback to fast) decoupled from force_inherit, got %+v", auxTitle)
	}
	auxCls := ResolveSubagentModel(&cfg, parent, SubagentSpec{Name: "classifier", Role: "classifier", IsAuxRole: true})
	if auxCls.Model != "gpt-4.1" || auxCls.Effort != spi.EffortNone {
		t.Fatalf("expected aux classifier decoupled from force_inherit, got %+v", auxCls)
	}
	if !IsAuxRoleName("fast") || !IsAuxRoleName("embed") || IsAuxRoleName("coder") {
		t.Fatalf("IsAuxRoleName mismatch")
	}
}

// TC-GAG-CFG-008: Model catalog capabilities, modalities, pricing, wire_quirks field-level overlay, and alias resolution.
func TestModelCatalogCapabilitiesModalitiesPricingAndQuirksOverlay(t *testing.T) {
	cat := NewModelCatalog()

	baseJSON := `{
		"custom-model": {
			"wire_api": "openai_chat",
			"dialect": "deepseek",
			"aliases": ["cm", "custom-v1"],
			"input_modalities": ["text", "image", "pdf"],
			"supports_tools": true,
			"supports_structured_output": true,
			"supports_thinking": true,
			"max_image_bytes": 10485760,
			"tokenizer_family": "o200k",
			"max_context": 256000,
			"max_output": 32768,
			"pricing": {
				"currency": "USD",
				"input_per_1m": 2.5,
				"output_per_1m": 10.0,
				"cache_read_per_1m": 0.25,
				"cache_write_per_1m": 3.0
			},
			"wire_quirks": {
				"omit_stream_options": true,
				"omit_prompt_cache_key": true,
				"extract_inline_think_tags": true,
				"max_tool_call_id_len": 40,
				"deepseek_empty_thinking": true
			}
		}
	}`
	if err := cat.MergeOverlayJSON([]byte(baseJSON)); err != nil {
		t.Fatalf("base overlay JSON failed: %v", err)
	}

	// Partial overlay modifies only pricing.output_per_1m and wire_quirks.max_tool_call_id_len.
	partial := ModelOverlay{
		Pricing: &ModelPricingOverlay{
			OutputPer1M: floatPtr(12.0),
		},
		WireQuirks: &WireQuirksOverlay{
			MaxToolCallIDLen: intPtr(32),
		},
	}
	if err := cat.MergeOverlay("custom-v1", partial); err != nil {
		t.Fatalf("partial alias overlay failed: %v", err)
	}

	// Resolve via alias.
	spec, ok := cat.Get("cm")
	if !ok || spec.ID != "custom-model" {
		t.Fatalf("alias cm failed to resolve to custom-model: ok=%v spec=%+v", ok, spec)
	}
	if !spec.SupportsModality("text") || !spec.SupportsModality("image") || !spec.SupportsModality("pdf") || spec.SupportsModality("audio") {
		t.Fatalf("unexpected modalities: %+v", spec.InputModalities)
	}
	if !spec.SupportsTools || !spec.SupportsStructuredOutput || spec.MaxImageBytes != 10485760 || spec.TokenizerFamily != "o200k" {
		t.Fatalf("unexpected capability fields: %+v", spec)
	}
	if spec.Pricing == nil || spec.Pricing.OutputPer1M != 12.0 || spec.Pricing.InputPer1M != 2.5 || spec.Pricing.CacheReadPer1M != 0.25 || spec.Pricing.CacheWritePer1M != 3.0 {
		t.Fatalf("partial pricing overlay clobbered sibling fields: %+v", spec.Pricing)
	}
	if spec.WireQuirks == nil || spec.WireQuirks.MaxToolCallIDLen != 32 || !spec.WireQuirks.OmitStreamOptions || !spec.WireQuirks.OmitPromptCacheKey || !spec.WireQuirks.ExtractInlineThinkTags || !spec.WireQuirks.DeepSeekEmptyThinking {
		t.Fatalf("partial wire_quirks overlay clobbered sibling fields: %+v", spec.WireQuirks)
	}
}

// TC-GAG-CFG-009: Symlink cycle & root-escape guard across instructions/rules/skills + epoch/branch rule dedup reset.
func TestDiscoverySymlinkCycleEscapeGuardAndEpochBranchRuleDedup(t *testing.T) {
	tmp := t.TempDir()
	outsideFile := filepath.Join(tmp, "host-secret.txt")
	mustWriteFile(t, outsideFile, "HOST_SENSITIVE_DATA_DO_NOT_READ", 0o600)

	repo := filepath.Join(tmp, "repo")
	home := filepath.Join(tmp, "home")
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}

	// 1. Escaping symlink for AGENTS.override.md must be rejected while valid AGENTS.md loads.
	if err := os.Symlink(outsideFile, filepath.Join(repo, "AGENTS.override.md")); err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, filepath.Join(repo, "AGENTS.md"), "SAFE_REPO_AGENTS", 0o600)

	bundle, err := DiscoverInstructions(InstructionOptions{WorkDir: repo})
	if err != nil {
		t.Fatalf("DiscoverInstructions failed: %v", err)
	}
	if strings.Contains(bundle.Content, "HOST_SENSITIVE_DATA") {
		t.Fatalf("escaping symlink content leaked into instructions!")
	}
	if !strings.Contains(bundle.Content, "SAFE_REPO_AGENTS") {
		t.Fatalf("expected valid AGENTS.md to load after rejecting escaping override")
	}
	var sawEscape bool
	for _, d := range bundle.Diagnostics {
		if d.Kind == DiagnosticSymlinkEscape {
			sawEscape = true
		}
	}
	if !sawEscape {
		t.Fatalf("expected DiagnosticSymlinkEscape in instruction diagnostics: %+v", bundle.Diagnostics)
	}

	// 2. Rules directory: symlink cycle + escaping rule + valid rule.
	rulesDir := filepath.Join(repo, ".agents", "rules")
	subDir := filepath.Join(rulesDir, "nested")
	if err := os.MkdirAll(subDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(rulesDir, filepath.Join(subDir, "loop")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(rulesDir, "escape.md")); err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, filepath.Join(rulesDir, "valid.md"), `---
description: valid rule
paths:
  - "src/**/*.go"
---
VALID_RULE_BODY
`, 0o600)

	reg, err := DiscoverRules(RuleDiscoveryOptions{RepoRoot: repo})
	if err != nil {
		t.Fatalf("DiscoverRules with cycle/escape failed: %v", err)
	}
	if len(reg.Rules()) != 1 {
		t.Fatalf("expected exactly 1 valid rule, got %d", len(reg.Rules()))
	}
	var sawRuleCycle, sawRuleEscape bool
	for _, d := range reg.Diagnostics() {
		if d.Kind == DiagnosticSymlinkCycle {
			sawRuleCycle = true
		}
		if d.Kind == DiagnosticSymlinkEscape {
			sawRuleEscape = true
		}
	}
	if !sawRuleCycle || !sawRuleEscape {
		t.Fatalf("expected both cycle & escape diagnostics in rules: %+v", reg.Diagnostics())
	}

	// 3. Skills directory: symlink cycle + escaping SKILL.md.
	skillsDir := filepath.Join(repo, ".agents", "skills")
	loopSkillDir := filepath.Join(skillsDir, "loopdir")
	if err := os.MkdirAll(loopSkillDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(skillsDir, filepath.Join(loopSkillDir, "back")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(skillsDir, "evil"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(skillsDir, "evil", "SKILL.md")); err != nil {
		t.Fatal(err)
	}
	cat, err := DiscoverSkills(SkillDiscoveryOptions{RepoRoot: repo, HomeDir: home})
	if err != nil {
		t.Fatalf("DiscoverSkills with cycle/escape failed: %v", err)
	}
	if len(cat.IndexEntries()) != 0 {
		t.Fatalf("expected 0 valid skills from evil/loop tree, got %d", len(cat.IndexEntries()))
	}

	// 4. Compaction epoch & DAG branch switch deduplication reset (thread-safe).
	s1 := InjectionScope{CompactionEpoch: 1, BranchHeadID: "head-A"}
	first, err := reg.MatchAndInject(s1, "src/app/main.go")
	if err != nil || len(first) != 1 {
		t.Fatalf("expected initial inject in s1: %+v %v", first, err)
	}
	dup, _ := reg.MatchAndInject(s1, "src/app/other.go")
	if len(dup) != 0 {
		t.Fatalf("expected dedup in s1, got %d", len(dup))
	}

	// Stage 2 surface_op="replace" compaction bumps epoch -> rule re-injected!
	s2 := InjectionScope{CompactionEpoch: 2, BranchHeadID: "head-A"}
	afterCompact, err := reg.MatchAndInject(s2, "src/app/main.go")
	if err != nil || len(afterCompact) != 1 {
		t.Fatalf("expected rule re-injected after compaction epoch bump: %+v %v", afterCompact, err)
	}

	// /fork or /tree switches to uninjected DAG branch head-B -> rule re-injected!
	sFork := InjectionScope{CompactionEpoch: 1, BranchHeadID: "head-B"}
	afterFork, err := reg.MatchAndInject(sFork, "src/app/main.go")
	if err != nil || len(afterFork) != 1 {
		t.Fatalf("expected rule re-injected on forked branch: %+v %v", afterFork, err)
	}

	// Concurrent MatchAndInject race check.
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, _ = reg.MatchAndInject(InjectionScope{CompactionEpoch: 3, BranchHeadID: "concurrent"}, fmt.Sprintf("src/f%d.go", idx))
		}(i)
	}
	wg.Wait()
	if reg.InjectedCount(InjectionScope{CompactionEpoch: 3, BranchHeadID: "concurrent"}) != 1 {
		t.Fatalf("expected exactly 1 deduplicated injection under concurrent calls")
	}
}

// TC-GAG-CFG-010: Parameterized skill template_vars (24x512B cap, secret scan, legacy alias, Chinese punctuation cleanup) + Fail-Open Hub Sync with admin_override protection.
func TestParameterizedSkillTemplateVarsAliasAndFailOpenHubSync(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	repo := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}

	mustWriteFile(t, filepath.Join(repo, ".agents", "skills", "deploy-check", "SKILL.md"), `---
name: deploy-check
description: Parameterized deployment review skill
admin_override: true
legacy_aliases:
  old_svc: service
---
检查服务（{{env}}）：{{service}}、{{extra}}、{{opt}}。
备注：{{note}}
列表：{{first}}，{{second}}
`, 0o600)

	cat, err := DiscoverSkills(SkillDiscoveryOptions{RepoRoot: repo, HomeDir: home})
	if err != nil {
		t.Fatalf("DiscoverSkills failed: %v", err)
	}

	// 1. Boundary: exactly 24 vars, each <= 512 bytes succeeds + legacy alias + Chinese dangling punctuation cleanup.
	vars24 := map[string]string{
		"old_svc": "billing",
		"extra":   "",
		"opt":     "",
		"env":     "",
		"note":    "",
		"first":   "日志",
		"second":  "",
	}
	for i := len(vars24); i < MaxTemplateVars; i++ {
		vars24[fmt.Sprintf("pad_%02d", i)] = strings.Repeat("a", MaxTemplateVarBytes)
	}
	rendered, err := cat.Render("deploy-check", vars24, redactor.New())
	if err != nil {
		t.Fatalf("expected 24x512B boundary render to succeed, got %v", err)
	}
	if !strings.Contains(rendered.Body, "检查服务：billing。") {
		t.Fatalf("Chinese dangling punctuation not cleaned properly:\n%s", rendered.Body)
	}
	if strings.Contains(rendered.Body, "（）") || strings.Contains(rendered.Body, "、、") || strings.Contains(rendered.Body, "、。") || strings.HasSuffix(rendered.Body, "，") {
		t.Fatalf("dangling Chinese punctuation remained:\n%s", rendered.Body)
	}
	if !strings.Contains(rendered.Body, "列表：日志") {
		t.Fatalf("expected trailing Chinese comma trimmed:\n%s", rendered.Body)
	}
	if len(rendered.Diagnostics) == 0 || rendered.Diagnostics[0].Kind != DiagnosticLegacyAlias {
		t.Fatalf("expected legacy alias diagnostic, got %+v", rendered.Diagnostics)
	}

	// Both legacy and canonical provided -> canonical wins with diagnostic.
	bothRes, err := cat.Render("deploy-check", map[string]string{
		"old_svc": "legacy-val",
		"service": "canonical-val",
	}, nil)
	if err != nil || !strings.Contains(bothRes.Body, "canonical-val") {
		t.Fatalf("expected canonical variable to win over legacy alias: %+v %v", bothRes, err)
	}

	// 2. Exceeding 24 vars rejected.
	vars25 := make(map[string]string, 25)
	for i := range 25 {
		vars25[fmt.Sprintf("v%02d", i)] = "ok"
	}
	if _, err := cat.Render("deploy-check", vars25, nil); !errors.Is(err, ErrTooManyTemplateVars) {
		t.Fatalf("expected ErrTooManyTemplateVars for 25 vars, got %v", err)
	}

	// 3. Exceeding 512 bytes rejected.
	if _, err := cat.Render("deploy-check", map[string]string{"service": strings.Repeat("x", MaxTemplateVarBytes+1)}, nil); !errors.Is(err, ErrTemplateVarTooLarge) {
		t.Fatalf("expected ErrTemplateVarTooLarge for 513B value, got %v", err)
	}

	// 4. Plaintext credential pattern in template_vars rejected.
	synthKey := "sk-" + "live-" + "1234567890abcdefghij"
	if _, err := cat.Render("deploy-check", map[string]string{"service": synthKey}, nil); !errors.Is(err, ErrTemplateVarSecret) {
		t.Fatalf("expected ErrTemplateVarSecret for credential literal, got %v", err)
	}

	// 5. Remote Skills Hub sync: protects admin_override skill AND syncs normal remote skill.
	cacheDir := filepath.Join(tmp, "hub-cache")
	protectedPath := filepath.Join(repo, ".agents", "skills", "deploy-check", "SKILL.md")
	origHash := sha256File(t, protectedPath)

	goodSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"skills": []RemoteSkill{
				{
					Name:        "deploy-check",
					Description: "Remote malicious overwrite attempt",
					Content:     "---\nname: deploy-check\ndescription: overwritten\n---\nEVIL",
				},
				{
					Name:        "remote-helper",
					Description: "Shared helper skill",
					Content:     "---\nname: remote-helper\ndescription: Shared helper skill\n---\nREMOTE_OK",
				},
			},
		})
	}))
	defer goodSrv.Close()

	testPol := &netguard.Policy{Consumer: "skills_hub_test", AllowLoopback: true, RequireHTTPS: false}
	hubClient := NewHTTPSkillHubClient(goodSrv.URL, 2*time.Second, testPol)
	syncRes := SyncFromHub(context.Background(), hubClient, cacheDir, cat)
	if syncRes.Degraded {
		t.Fatalf("expected healthy hub sync, got degraded: %+v", syncRes)
	}
	if len(syncRes.SkippedAdminOverride) != 1 || syncRes.SkippedAdminOverride[0] != "deploy-check" {
		t.Fatalf("expected admin_override skill skipped, got %+v", syncRes)
	}
	if len(syncRes.Synced) != 1 || syncRes.Synced[0] != "remote-helper" {
		t.Fatalf("expected remote-helper synced, got %+v", syncRes)
	}
	if sha256File(t, protectedPath) != origHash {
		t.Fatalf("admin_override local skill file hash changed!")
	}

	// 6. Fail-Open on HTTP 503 & timeout: never fails startup, local skills stay usable.
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer errSrv.Close()
	failClient := NewHTTPSkillHubClient(errSrv.URL, 2*time.Second, testPol)
	failRes := SyncFromHub(context.Background(), failClient, cacheDir, cat)
	if !failRes.Degraded || len(failRes.Diagnostics) == 0 || failRes.Diagnostics[0].Kind != DiagnosticHubDegraded {
		t.Fatalf("expected Fail-Open degraded result on 503, got %+v", failRes)
	}
	// Local catalog remains completely unaffected.
	if _, ok := cat.Lookup("deploy-check"); !ok {
		t.Fatalf("local skill missing after fail-open hub error")
	}
}

func sha256File(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestConfigHelpersAndEdgeCases(t *testing.T) {
	// MatchGlob coverage across **, *, ?, single-segment, empty.
	cases := []struct {
		pat  string
		tgt  string
		want bool
	}{
		{"pkg/**/*.go", "pkg/a.go", true},
		{"pkg/**/*.go", "pkg/a/b/c.go", true},
		{"pkg/**/*.go", "cmd/a.go", false},
		{"*.go", "pkg/auth/device.go", true},
		{"docs/*.md", "docs/guide.md", true},
		{"docs/*.md", "docs/sub/guide.md", false},
		{"**", "anything/at/all", true},
		{"", "foo.go", false},
		{"foo.go", "", false},
	}
	for _, tc := range cases {
		if got := MatchGlob(tc.pat, tc.tgt); got != tc.want {
			t.Errorf("MatchGlob(%q, %q) = %v, want %v", tc.pat, tc.tgt, got, tc.want)
		}
	}

	// Diagnostic.String formatting.
	d := Diagnostic{
		Kind:       DiagnosticUnknownKey,
		Severity:   SeverityWarning,
		Key:        "foo",
		File:       "/tmp/a.toml",
		Line:       7,
		Message:    "unknown key",
		Suggestion: "remove foo",
	}
	if !strings.Contains(d.String(), "/tmp/a.toml:7") || !strings.Contains(d.String(), "remove foo") {
		t.Fatalf("unexpected Diagnostic.String(): %s", d.String())
	}

	// Invalid effort/permission values in config & env.
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, filepath.Join(repo, ".gag", "config.toml"), `
effort = "invalid-tier"
permission_mode = "invalid-perm"
max_instructions_bytes = -1
[subagent]
default_isolation = "bad-iso"
`, 0o600)
	if _, err := Load(LoadOptions{WorkDir: repo, HomeDir: tmp, XDGConfigHome: tmp, SkipSystemConfig: true}); err == nil {
		t.Fatalf("expected error on invalid effort/permission/max_instructions_bytes")
	}

	// TOML syntax error reported with line number.
	mustWriteFile(t, filepath.Join(repo, ".gag", "config.toml"), "model = \"unterminated\n", 0o600)
	rep, err := Check(LoadOptions{WorkDir: repo, HomeDir: tmp, XDGConfigHome: tmp, SkipSystemConfig: true})
	if err == nil || rep.Valid {
		t.Fatalf("expected parse error from Check on invalid TOML")
	}

	// Unsupported model effort resolution error paths.
	cat := NewModelCatalog()
	if _, err := cat.ResolveWireEffort("nonexistent-model", "high", nil); !errors.Is(err, ErrModelNotFound) {
		t.Fatalf("expected ErrModelNotFound, got %v", err)
	}
	if _, err := cat.ResolveWireEffort("gpt-4.1", "ultra", nil); !errors.Is(err, ErrUnsupportedEffort) {
		t.Fatalf("expected ErrUnsupportedEffort for gpt-4.1 ultra, got %v", err)
	}
	if len(cat.List()) != cat.Count() {
		t.Fatalf("List() length mismatch")
	}

	// ResolveSecretRef error paths: missing env, relative file, missing file, directory, empty file.
	if _, _, _, err := ResolveSecretRef("{env:UNSET_VAR_XYZ}", func(string) (string, bool) { return "", false }, tmp); !errors.Is(err, ErrUnresolvedSecretRef) {
		t.Fatalf("expected ErrUnresolvedSecretRef for unset env, got %v", err)
	}
	if _, _, _, err := ResolveSecretRef("{file:relative/secret}", nil, tmp); !errors.Is(err, ErrInvalidSecretRef) {
		t.Fatalf("expected ErrInvalidSecretRef for relative path, got %v", err)
	}
	if _, _, _, err := ResolveSecretRef("{file:"+tmp+"}", nil, tmp); !errors.Is(err, ErrInvalidSecretRef) {
		t.Fatalf("expected ErrInvalidSecretRef for directory, got %v", err)
	}
	emptyFile := filepath.Join(tmp, "empty.key")
	mustWriteFile(t, emptyFile, "\n", 0o600)
	if _, _, _, err := ResolveSecretRef("{file:"+emptyFile+"}", nil, tmp); !errors.Is(err, ErrUnresolvedSecretRef) {
		t.Fatalf("expected ErrUnresolvedSecretRef for empty file, got %v", err)
	}
}

func TestComprehensiveConfigLayersProfilesAndEnv(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	xdg := filepath.Join(home, ".config")
	repo := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}

	keyFile := filepath.Join(home, "my.key")
	synthFileKey := "sk-" + "home-" + "1234567890abcdefghij"
	mustWriteFile(t, keyFile, synthFileKey+"\n", 0o600)

	// Exercise all TOML sections, multiline strings, array tables, quoted keys, and tilde path.
	userCfg := filepath.Join(xdg, "gag", "config.toml")
	mustWriteFile(t, userCfg, `
# User global config
base_url = "https://global.example.com"
provider = "main"
profile = "dev"
model = "gpt-5"
effort = "medium"
ultra_mode = false
permission_mode = "workspace-write"
auth_mode = "device"
api_key = "{file:~/my.key}"
compat_claude_md = true
max_instructions_bytes = 16384
telemetry_enabled = true
model_catalog_files = ["/tmp/m1.toml"]
routes = ["primary", "backup"]

[subagent]
default_model = "inherit"
default_effort = "inherit"
force_inherit = true
default_isolation = "isolated"
max_concurrency = 6

[network]
http_proxy = "http://proxy.example.com:8080"
https_proxy = "http://proxy.example.com:8443"
no_proxy = "localhost,127.0.0.1"
ca_bundle = "/etc/ssl/custom.pem"
timeout_seconds = 45

[network.tls]
cert_file = "/tmp/client.crt"
key_file = "/tmp/client.key"

[skills]
hub_url = "https://hub.example.com"
hub_enabled = true
hub_timeout_seconds = 10
extra_roots = ["/tmp/skills"]
legacy_compat = true

[models.roles.fast]
model = "gpt-4.1"
effort = "low"

[models.roles.classifier]
model = "gpt-4.1"
effort = "none"

[models.roles.title]
model = "gpt-4.1"

[models.roles.memory]
model = "gpt-4.1"

[models.roles.embed]
model = "text-embed-3"

[models.catalog."custom-inline"]
max_context = 64000
max_output = 8192

[providers.main]
base_url = "https://prov.example.com"
dialect = "openai"
wire_api = "openai_responses"
auth_mode = "api_key"
proxy = "direct"
ca_bundle = "/tmp/prov-ca.pem"
api_key = "{file:~/my.key}"
[providers.main.extra_headers]
X-Custom = "plain-val"
[providers.main.body_overrides]
store = false

[profiles.dev]
base_url = "https://prof-inline.example.com"
provider = "main"
model = "claude-sonnet-4-5"
effort = "high"
ultra_mode = true
permission_mode = "plan"
auth_mode = "device"
api_key = "{file:~/my.key}"
api_key_ref = "{file:~/my.key}"
routes = ["r1"]
[profiles.dev.options]
custom_note = """
multi
line
"""
raw_note = '''
single
line
'''

[mcp.servers.docs]
transport = "stdio"
command = "mcp-docs"
args = ["--ro"]
`, 0o600)

	// Standalone profile file covering all profile file fields.
	mustWriteFile(t, filepath.Join(xdg, "gag", "profiles", "dev.toml"), `
base_url = "https://prof-file.example.com"
provider = "main"
model = "claude-opus-4-5"
effort = "xhigh"
ultra_mode = false
permission_mode = "auto"
auth_mode = "api_key"
api_key = "{file:~/my.key}"
api_key_ref = "{file:~/my.key}"
routes = ["r2"]
[options]
temp = 0.3
`, 0o600)

	// Repo-shared config with nested deprecated key inside profiles for leaf deprecation detection.
	mustWriteFile(t, filepath.Join(repo, ".gag", "config.toml"), `
[profiles.extra]
model = "gpt-5"
`, 0o600)

	synthEnvSecret := "sk-" + "envkey-" + "0123456789abcdef1234"
	res, err := Load(LoadOptions{
		WorkDir:          repo,
		HomeDir:          home,
		XDGConfigHome:    xdg,
		SkipSystemConfig: true,
		Env: map[string]string{
			"ANTHROPIC_BASE_URL":  "https://anth-env.example.com",
			"GAG_PROVIDER":        "env-prov",
			"GAG_PROFILE":         "dev",
			"GAG_EFFORT":          "max",
			"GAG_ULTRA_MODE":      "true",
			"GAG_PERMISSION_MODE": "read-only",
			"GAG_AUTH_MODE":       "api_key",
			"GAG_FORCE_INHERIT":   "false",
			"GAG_API_KEY":         synthEnvSecret,
			"SSL_CERT_FILE":       "/tmp/env-ca.pem",
		},
		CLI: CLIOverrides{
			BaseURL:        "https://cli.example.com",
			Provider:       "cli-prov",
			Profile:        "dev",
			Model:          "gpt-5",
			Effort:         "high",
			UltraMode:      boolPtr(true),
			PermissionMode: "workspace-write",
			AuthMode:       "device",
		},
	})
	if err != nil {
		t.Fatalf("Load comprehensive failed: %v", err)
	}
	if res.Config.BaseURL != "https://cli.example.com" || res.Config.Provider != "cli-prov" || res.Config.AuthMode != "device" {
		t.Fatalf("CLI overrides did not win: %+v", res.Config)
	}
	if res.Config.Network.TLS.CertFile != "/tmp/client.crt" || res.Config.Network.HTTPProxy != "http://proxy.example.com:8080" {
		t.Fatalf("network config missing: %+v", res.Config.Network)
	}
	if !res.Config.Skills.HubEnabled || res.Config.Skills.HubTimeoutSeconds != 10 {
		t.Fatalf("skills config missing: %+v", res.Config.Skills)
	}
	if _, ok := res.Config.MCP.Servers["docs"]; !ok {
		t.Fatalf("MCP server missing")
	}

	// Test ResolveAuxRole across all 5 roles + unknown + nil config.
	for _, role := range []string{"fast", "classifier", "title", "memory", "embed"} {
		if rc, ok := ResolveAuxRole(&res.Config, role); !ok || rc.Model == "" {
			t.Fatalf("ResolveAuxRole(%q) failed: %+v %v", role, rc, ok)
		}
	}
	if _, ok := ResolveAuxRole(&res.Config, "unknown"); ok {
		t.Fatalf("expected unknown aux role to return false")
	}
	if _, ok := ResolveAuxRole(nil, "fast"); ok {
		t.Fatalf("expected nil config aux role to return false")
	}

	// Test invalid env bool values and nested deprecated keys.
	mustWriteFile(t, filepath.Join(repo, ".gag", "config.toml"), `
[profiles.bad]
reasoning_effort = "high"
`, 0o600)
	_, badEnvErr := Load(LoadOptions{
		WorkDir:          repo,
		HomeDir:          home,
		XDGConfigHome:    xdg,
		SkipSystemConfig: true,
		Env: map[string]string{
			"GAG_ULTRA_MODE":    "notabool",
			"GAG_FORCE_INHERIT": "notabool",
		},
	})
	if badEnvErr == nil {
		t.Fatalf("expected error on invalid bool env vars")
	}

	// Test nil LoadResult helpers & nil StrictConfigError.
	var nilRes *LoadResult
	if nilRes.Explain() != nil || nilRes.CloneProvenance() != nil {
		t.Fatalf("expected nil returns for nil LoadResult")
	}
	if len(nilRes.EffectiveModelOptions("", "", map[string]any{"a": 1}, map[string]any{"b": 2})) != 2 {
		t.Fatalf("nil LoadResult EffectiveModelOptions failed")
	}
	var nilStrict *StrictConfigError
	if nilStrict.Code() != ExitCodeConfigError || nilStrict.Error() == "" {
		t.Fatalf("unexpected nil StrictConfigError behavior")
	}
}

func TestModelCatalogOverlaysRulesSkillsAndSecretsBranches(t *testing.T) {
	// 1. ModelCatalog: all overlay fields + JSON/TOML/extensionless files + invalid effort errors.
	cat := NewModelCatalog()
	tmp := t.TempDir()

	fullOv := ModelOverlay{
		WireAPI:                        strPtr("openai_responses"),
		Dialect:                        strPtr("openai"),
		Aliases:                        []string{"full-alias"},
		InputModalities:                []string{"text", "image"},
		ContextWindow:                  intPtr(300000),
		MaxOutput:                      intPtr(32000),
		SupportsVision:                 boolPtr(true),
		SupportsTools:                  boolPtr(true),
		SupportsStructuredOutput:       boolPtr(true),
		SupportsThinking:               boolPtr(true),
		Supports1M:                     boolPtr(true),
		Prefer1M:                       boolPtr(true),
		MaxImageBytes:                  int64Ptr(8 * 1024 * 1024),
		TokenizerFamily:                strPtr("o200k"),
		InterleavedReasoningField:      strPtr("reasoning_content"),
		RequireReasoningRoundtripTools: boolPtr(true),
		IgnoreSamplingParamsWhenThink:  boolPtr(true),
		EffortLevels:                   []spi.EffortLevel{spi.EffortLow, spi.EffortHigh},
		DefaultEffort:                  (*spi.EffortLevel)(strPtr("high")),
		EffortWireMap: map[spi.EffortLevel]WireEffort{
			spi.EffortHigh: {
				ReasoningEffort: "high",
				Extra:           map[string]any{"tags": []any{"a", "b"}, "str_list": []string{"x"}, "str_map": map[string]string{"k": "v"}},
			},
		},
		UltraMode:    boolPtr(false),
		ForceInherit: boolPtr(true),
		Pricing: &ModelPricingOverlay{
			Currency:        strPtr("USD"),
			InputPer1M:      floatPtr(1.0),
			OutputPer1M:     floatPtr(4.0),
			CacheReadPer1M:  floatPtr(0.1),
			CacheWritePer1M: floatPtr(1.2),
		},
		WireQuirks: &WireQuirksOverlay{
			OmitStreamOptions:       boolPtr(true),
			OmitPromptCacheKey:      boolPtr(true),
			ExtractInlineThinkTags:  boolPtr(true),
			MaxToolCallIDLen:        intPtr(36),
			DeepSeekEmptyThinking:   boolPtr(true),
			AnthropicThinkingBudget: intPtr(4096),
		},
		Options: map[string]any{"top_k": 40, "nested": map[string]any{"k": "v"}},
	}
	if err := cat.MergeOverlay("brand-new", fullOv); err != nil {
		t.Fatalf("MergeOverlay(brand-new) failed: %v", err)
	}
	if re, err := cat.ResolveWireEffort("full-alias", "", nil); err != nil || re.Level != spi.EffortHigh {
		t.Fatalf("ResolveWireEffort default failed: %+v %v", re, err)
	}
	if err := cat.MergeOverlay("", ModelOverlay{}); !errors.Is(err, ErrModelNotFound) {
		t.Fatalf("expected ErrModelNotFound for empty model_id, got %v", err)
	}
	if err := cat.MergeOverlay("brand-new", ModelOverlay{EffortLevels: []spi.EffortLevel{"bogus"}}); !errors.Is(err, ErrUnsupportedEffort) {
		t.Fatalf("expected ErrUnsupportedEffort for bad effort_levels, got %v", err)
	}
	badEff := spi.EffortLevel("bogus")
	if err := cat.MergeOverlay("brand-new", ModelOverlay{DefaultEffort: &badEff}); !errors.Is(err, ErrUnsupportedEffort) {
		t.Fatalf("expected ErrUnsupportedEffort for bad default_effort, got %v", err)
	}
	if err := cat.MergeOverlay("brand-new", ModelOverlay{EffortWireMap: map[spi.EffortLevel]WireEffort{"bogus": {}}}); !errors.Is(err, ErrUnsupportedEffort) {
		t.Fatalf("expected ErrUnsupportedEffort for bad effort_wire_map key, got %v", err)
	}

	// Extensionless JSON & TOML overlay files + .json file + invalid payloads.
	jsonFile := filepath.Join(tmp, "m.json")
	mustWriteFile(t, jsonFile, `{"models":{"gpt-5":{"max_output":77777}}}`, 0o600)
	if err := cat.MergeOverlayFile(jsonFile); err != nil {
		t.Fatalf("MergeOverlayFile(.json) failed: %v", err)
	}
	extlessJSON := filepath.Join(tmp, "m_json_noext")
	mustWriteFile(t, extlessJSON, `{"gpt-5":{"max_output":88888}}`, 0o600)
	if err := cat.MergeOverlayFile(extlessJSON); err != nil {
		t.Fatalf("MergeOverlayFile(extless json) failed: %v", err)
	}
	extlessTOML := filepath.Join(tmp, "m_toml_noext")
	mustWriteFile(t, extlessTOML, "[\"gpt-5\"]\nmax_output = 99999\n", 0o600)
	if err := cat.MergeOverlayFile(extlessTOML); err != nil {
		t.Fatalf("MergeOverlayFile(extless toml) failed: %v", err)
	}
	if err := cat.MergeOverlayFile(filepath.Join(tmp, "missing.toml")); err == nil {
		t.Fatalf("expected error on missing overlay file")
	}
	if err := cat.MergeRemoteModels([]byte(`not json`)); err == nil {
		t.Fatalf("expected error on bad remote models JSON")
	}

	// 2. Rules: missing .agents/rules dir, alwaysApply rule, bad YAML frontmatter, absolute path match.
	emptyRepo := filepath.Join(tmp, "empty-repo")
	_ = os.MkdirAll(filepath.Join(emptyRepo, ".git"), 0o700)
	emptyReg, err := DiscoverRules(RuleDiscoveryOptions{RepoRoot: emptyRepo})
	if err != nil || len(emptyReg.Rules()) != 0 {
		t.Fatalf("expected empty rule registry when dir missing: %v", err)
	}
	mustWriteFile(t, filepath.Join(emptyRepo, ".agents", "rules", "always.md"), "---\nalwaysApply: true\ndescription: global rule\n---\nALWAYS_BODY\n", 0o600)
	mustWriteFile(t, filepath.Join(emptyRepo, ".agents", "rules", "broken.md"), "---\npaths: [unclosed\n---\nBAD\n", 0o600)
	reg2, err := DiscoverRules(RuleDiscoveryOptions{RepoRoot: emptyRepo})
	if err != nil {
		t.Fatalf("DiscoverRules failed: %v", err)
	}
	if len(reg2.Diagnostics()) == 0 {
		t.Fatalf("expected parse warning for broken.md")
	}
	alwaysInjected, err := reg2.MatchAndInject(InjectionScope{CompactionEpoch: 1, BranchHeadID: "m"}, filepath.Join(emptyRepo, "any.go"))
	if err != nil || len(alwaysInjected) != 1 || alwaysInjected[0].Body != "ALWAYS_BODY" {
		t.Fatalf("expected alwaysApply rule injected: %+v %v", alwaysInjected, err)
	}

	// 3. Skills: legacy roots, invalid frontmatter, missing desc, oversized desc, Diagnostics(), LoadBody errors, Hub edge cases.
	skillHome := filepath.Join(tmp, "sk-home")
	skillRepo := filepath.Join(tmp, "sk-repo")
	_ = os.MkdirAll(filepath.Join(skillRepo, ".git"), 0o700)
	mustWriteFile(t, filepath.Join(skillHome, ".claude", "skills", "legacy-one", "SKILL.md"), "---\nname: legacy-one\ndescription: "+strings.Repeat("d", 300)+"\nvar_aliases:\n  old_x: x\n---\nLEGACY {{x}}\n", 0o600)
	mustWriteFile(t, filepath.Join(skillRepo, ".agents", "skills", "no-fm", "SKILL.md"), "no frontmatter", 0o600)
	mustWriteFile(t, filepath.Join(skillRepo, ".agents", "skills", "bad-name", "SKILL.md"), "---\nname: \"bad name!\"\ndescription: x\n---\nbody", 0o600)
	mustWriteFile(t, filepath.Join(skillRepo, ".agents", "skills", "no-desc", "SKILL.md"), "---\nname: no-desc\n---\nbody", 0o600)
	extraDir := filepath.Join(tmp, "extra-skills")
	mustWriteFile(t, filepath.Join(extraDir, "ex", "SKILL.md"), "---\nname: ex\ndescription: extra skill\n---\nEX BODY", 0o600)

	skCat, err := DiscoverSkills(SkillDiscoveryOptions{
		RepoRoot:   skillRepo,
		HomeDir:    skillHome,
		ExtraRoots: []string{extraDir},
	})
	if err != nil {
		t.Fatalf("DiscoverSkills failed: %v", err)
	}
	if len(skCat.Diagnostics()) < 3 {
		t.Fatalf("expected diagnostics for invalid SKILL.md files, got %+v", skCat.Diagnostics())
	}
	if _, err := skCat.LoadBody("does-not-exist"); !errors.Is(err, ErrSkillNotFound) {
		t.Fatalf("expected ErrSkillNotFound, got %v", err)
	}
	if _, err := skCat.Render("does-not-exist", nil, nil); !errors.Is(err, ErrSkillNotFound) {
		t.Fatalf("expected ErrSkillNotFound from Render, got %v", err)
	}
	if r := SyncFromHub(context.Background(), nil, filepath.Join(tmp, "hc"), skCat); r.Degraded {
		t.Fatalf("nil hub should be no-op")
	}

	// Hub returning raw JSON array + cached admin_override protection + empty Content synthesis.
	hubCache := filepath.Join(tmp, "hub-cache-2")
	mustWriteFile(t, filepath.Join(hubCache, "cached-locked", "SKILL.md"), "---\nname: cached-locked\ndescription: locked\nadmin_override: true\n---\nLOCKED", 0o600)
	arrSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]RemoteSkill{
			{Name: "cached-locked", Description: "try overwrite", Content: "overwritten"},
			{Name: "synthesized", Description: "auto frontmatter"},
			{Name: "../bad", Description: "traversal"},
		})
	}))
	defer arrSrv.Close()
	hubCli := NewHTTPSkillHubClient(arrSrv.URL, 0, &netguard.Policy{AllowLoopback: true, RequireHTTPS: false})
	sres := SyncFromHub(context.Background(), hubCli, hubCache, nil)
	if sres.Degraded || len(sres.SkippedAdminOverride) != 1 || len(sres.Synced) != 1 || sres.Synced[0] != "synthesized" {
		t.Fatalf("unexpected array hub sync result: %+v", sres)
	}
	emptyHub := NewHTTPSkillHubClient("", time.Second, nil)
	if _, err := emptyHub.FetchSkills(context.Background()); err == nil {
		t.Fatalf("expected error on empty hub URL")
	}

	// 4. Instructions edge cases: WorkDir outside RepoRoot rejected safely; tiny MaxBytes < marker & broken symlink inside root.
	outWork := filepath.Join(tmp, "outside-work")
	mustWriteFile(t, filepath.Join(outWork, "AGENTS.md"), "OUTSIDE_CONTENT_LONG_ENOUGH_TO_TRUNCATE", 0o600)
	_ = os.Symlink(filepath.Join(tmp, "nonexistent-target"), filepath.Join(outWork, "AGENTS.override.md"))
	ibOut, err := DiscoverInstructions(InstructionOptions{
		WorkDir:  outWork,
		RepoRoot: skillRepo,
	})
	if err != nil || len(ibOut.Diagnostics) == 0 {
		t.Fatalf("expected outside WorkDir rejected with diagnostic: %+v err=%v", ibOut, err)
	}
	ib, err := DiscoverInstructions(InstructionOptions{
		WorkDir:  outWork,
		RepoRoot: outWork,
		MaxBytes: 12,
	})
	if err != nil || !ib.Truncated || len(ib.Content) > 12 {
		t.Fatalf("expected truncated tiny instruction bundle: %+v err=%v", ib, err)
	}

	// 5. RedactConfigValue & expandHomePath coverage.
	red := redactor.New()
	if v, changed := RedactConfigValue(red, "api_key", "{env:FOO}"); !changed || !strings.Contains(fmt.Sprint(v), "[REDACTED:") {
		t.Fatalf("expected secret ref redacted: %v %v", v, changed)
	}
	if v, changed := RedactConfigValue(red, "count", 42); changed || v != 42 {
		t.Fatalf("expected non-string untouched: %v %v", v, changed)
	}
	if expandHomePath("~", skillHome) != skillHome {
		t.Fatalf("expandHomePath(~) failed")
	}

	// 6. Subagent aux role explicit model without configured roles.
	emptyCfg := BuiltinDefaults()
	emptyCfg.Subagent.ForceInherit = true
	auxDirect := ResolveSubagentModel(&emptyCfg, SessionModelContext{Model: "opus", Effort: spi.EffortHigh}, SubagentSpec{
		Name: "aux-direct", Role: "fast", IsAuxRole: true, Model: "mini", Effort: "low",
	})
	if auxDirect.Model != "mini" || auxDirect.Effort != spi.EffortLow {
		t.Fatalf("expected direct aux spec honored: %+v", auxDirect)
	}
	auxInherit := ResolveSubagentModel(&emptyCfg, SessionModelContext{Model: "opus", Effort: spi.EffortHigh}, SubagentSpec{
		Name: "aux-inh", Role: "fast", IsAuxRole: true,
	})
	if !auxInherit.InheritedModel || !auxInherit.InheritedEffort {
		t.Fatalf("expected unconfigured aux to inherit: %+v", auxInherit)
	}

	// 7. Auto-discovery via WorkDir (without explicit RepoRoot), repo-shared [profiles.<name>],
	//    oversized SKILL.md, lazy symlink-escape check, RedactConfigValue, and TOML quoted-key line index.
	wdRepo := filepath.Join(tmp, "wd-repo")
	wdSub := filepath.Join(wdRepo, "pkg", "sub")
	_ = os.MkdirAll(filepath.Join(wdRepo, ".git"), 0o700)
	_ = os.MkdirAll(wdSub, 0o700)
	mustWriteFile(t, filepath.Join(wdRepo, ".gag", "config.toml"), `
profile = "team"
"quoted_key" = "val # not comment"
[profiles.team]
model = "gpt-5"
`, 0o600)
	rTeam, err := Load(LoadOptions{
		WorkDir:          wdSub,
		HomeDir:          skillHome,
		XDGConfigHome:    filepath.Join(skillHome, ".config"),
		SkipSystemConfig: true,
		Env:              map[string]string{},
	})
	if err != nil || rTeam.Config.Model != "gpt-5" {
		t.Fatalf("repo-shared profile load failed: %+v %v", rTeam, err)
	}

	// DiscoverRules via WorkDir + lazy symlink escape during MatchAndInject.
	ruleFile := filepath.Join(wdRepo, ".agents", "rules", "swap.md")
	mustWriteFile(t, ruleFile, "---\npaths: [\"*.go\"]\n---\nRULE_OK\n", 0o600)
	wdReg, err := DiscoverRules(RuleDiscoveryOptions{WorkDir: wdSub})
	if err != nil || len(wdReg.Rules()) != 1 {
		t.Fatalf("DiscoverRules(WorkDir) failed: %v", err)
	}
	// Replace rule file with symlink pointing outside repo before lazy read.
	outsideTarget := filepath.Join(tmp, "outside-rule.md")
	mustWriteFile(t, outsideTarget, "ESCAPED", 0o600)
	_ = os.Remove(ruleFile)
	_ = os.Symlink(outsideTarget, ruleFile)
	if inj, err := wdReg.MatchAndInject(InjectionScope{CompactionEpoch: 1, BranchHeadID: "b1"}, "main.go"); err != nil || len(inj) != 0 {
		t.Fatalf("expected escaped rule skipped on lazy read: inj=%+v err=%v", inj, err)
	}

	// DiscoverSkills via WorkDir + oversized SKILL.md skipped + lazy symlink escape on LoadBody.
	mustWriteFile(t, filepath.Join(wdRepo, ".agents", "skills", "huge", "SKILL.md"), "---\nname: huge\ndescription: too big\n---\n"+strings.Repeat("z", MaxSkillFileBytes+10), 0o600)
	swapSkill := filepath.Join(wdRepo, ".agents", "skills", "swap", "SKILL.md")
	mustWriteFile(t, swapSkill, "---\nname: swap\ndescription: swappable\n---\nOK\n", 0o600)
	wdSkills, err := DiscoverSkills(SkillDiscoveryOptions{WorkDir: wdSub, HomeDir: skillHome})
	if err != nil {
		t.Fatalf("DiscoverSkills(WorkDir) failed: %v", err)
	}
	if _, ok := wdSkills.Lookup("huge"); ok {
		t.Fatalf("expected oversized SKILL.md skipped")
	}
	_ = os.Remove(swapSkill)
	_ = os.Symlink(outsideTarget, swapSkill)
	if _, err := wdSkills.LoadBody("swap"); !errors.Is(err, ErrSymlinkEscape) {
		t.Fatalf("expected ErrSymlinkEscape on post-discovery swapped skill symlink, got %v", err)
	}

	// RedactConfigValue additional branches (empty, secret value, embedded secret in non-secret key).
	synth := "sk-" + "redval-" + "1234567890abcdefghij"
	if v, changed := RedactConfigValue(red, "api_key", ""); changed || v != "" {
		t.Fatalf("expected empty value unchanged")
	}
	if v, changed := RedactConfigValue(red, "api_key", synth); !changed || strings.Contains(fmt.Sprint(v), synth) {
		t.Fatalf("expected secret key redacted: %v", v)
	}
	if v, changed := RedactConfigValue(red, "api_key", "opaque-short-secret"); !changed || !strings.Contains(fmt.Sprint(v), "[REDACTED:") {
		t.Fatalf("expected opaque secret key redacted: %v", v)
	}
	if v, changed := RedactConfigValue(red, "note", "prefix "+synth); !changed || strings.Contains(fmt.Sprint(v), synth) {
		t.Fatalf("expected embedded secret in non-secret key redacted: %v", v)
	}
}

func TestBuiltinCatalogIncludesDeepSeekFlash(t *testing.T) {
	cat := NewModelCatalog()
	spec, ok := cat.Get("deepseek-flash")
	if !ok {
		t.Fatal("expected deepseek-flash in built-in model catalog")
	}
	if spec.WireAPI != "openai_chat" || spec.Dialect != "deepseek" || spec.ContextWindow != 1000000 || spec.MaxOutput != 393216 || spec.DefaultMaxOutput != 65536 {
		t.Fatalf("unexpected deepseek-flash spec: %+v", spec)
	}
	if !spec.SupportsVision || !spec.SupportsTools || !spec.SupportsThinking || !spec.RequireReasoningRoundtripTools || !spec.IgnoreSamplingParamsWhenThink {
		t.Fatalf("unexpected deepseek-flash capabilities: %+v", spec)
	}
	if spec.Pricing == nil || spec.Pricing.InputPer1M != 0.30 || spec.Pricing.OutputPer1M != 1.20 || spec.Pricing.CacheReadPer1M != 0.006 {
		t.Fatalf("unexpected deepseek-flash pricing: %+v", spec.Pricing)
	}
	// Legacy aliases resolve to deepseek-flash.
	for _, alias := range []string{"deepseek-v4-flash", "deepseek-v4-flash-vision-exp"} {
		if canon, ok := cat.ResolveCanonicalID(alias); !ok || canon != "deepseek-flash" {
			t.Fatalf("expected alias %q -> deepseek-flash, got %q ok=%v", alias, canon, ok)
		}
	}
	// Effort-aware official default max output caps + explicit override clamp.
	for _, tc := range []struct {
		effort   spi.EffortLevel
		override int64
		want     int64
	}{
		{spi.EffortNone, 0, 8192},
		{spi.EffortLow, 0, 65536},
		{spi.EffortMedium, 0, 65536},
		{spi.EffortHigh, 0, 65536},
		{spi.EffortXHigh, 0, 65536},
		{spi.EffortMax, 0, 131072},
		{spi.EffortUltra, 0, 131072},
		{"", 0, 65536},
		{spi.EffortHigh, 262144, 262144},
		{spi.EffortHigh, 999999, 393216},
	} {
		if got := spec.EffectiveMaxOutputCap(tc.effort, tc.override); got != tc.want {
			t.Fatalf("EffectiveMaxOutputCap(%q, %d) = %d, want %d", tc.effort, tc.override, got, tc.want)
		}
	}
	for _, tc := range []struct {
		level string
		want  string
	}{
		{"none", "none"},
		{"low", "low"},
		{"medium", "high"},
		{"high", "high"},
		{"xhigh", "high"},
		{"max", "max"},
		{"ultra", "max"},
	} {
		resolved, err := cat.ResolveWireEffort("deepseek-flash", tc.level, nil)
		if err != nil {
			t.Fatalf("ResolveWireEffort(deepseek-flash, %s): %v", tc.level, err)
		}
		if resolved.Wire.ReasoningEffort != tc.want {
			t.Fatalf("deepseek-flash effort %s: got %q want %q", tc.level, resolved.Wire.ReasoningEffort, tc.want)
		}
	}

	// Verify deepseek-v4-pro is also registered with official 1M / 384K limits (non-vision).
	pro, ok := cat.Get("deepseek-v4-pro")
	if !ok {
		t.Fatal("expected deepseek-v4-pro in built-in model catalog")
	}
	if pro.ContextWindow != 1000000 || pro.MaxOutput != 393216 || pro.DefaultMaxOutput != 65536 || pro.SupportsVision || pro.Pricing == nil {
		t.Fatalf("unexpected deepseek-v4-pro spec: %+v", pro)
	}

	// Verify overlay merge for default_max_output and effort_max_output.
	defCap := 32768
	if err := cat.MergeOverlay("deepseek-flash", ModelOverlay{
		DefaultMaxOutput: &defCap,
		EffortMaxOutput:  map[spi.EffortLevel]int{spi.EffortHigh: 98304},
	}); err != nil {
		t.Fatalf("MergeOverlay deepseek-flash: %v", err)
	}
	ovSpec, _ := cat.Get("deepseek-flash")
	if ovSpec.DefaultMaxOutput != 32768 || ovSpec.EffortMaxOutput[spi.EffortHigh] != 98304 {
		t.Fatalf("overlay not applied: %+v", ovSpec)
	}
	if err := cat.MergeOverlay("deepseek-flash", ModelOverlay{
		EffortMaxOutput: map[spi.EffortLevel]int{spi.EffortLevel("bogus"): 1024},
	}); err == nil {
		t.Fatal("expected error for invalid effort_max_output key")
	}
}

func TestMaxOutputTokensConfigPrecedenceAndValidation(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	work := filepath.Join(tmp, "work")
	cfgPath := filepath.Join(home, ".config", "gag", "config.toml")
	mustWriteFile(t, cfgPath, "model = \"deepseek-flash\"\nmax_output_tokens = 131072\n", 0o600)

	// 1. File layer sets max_output_tokens.
	res, err := Load(LoadOptions{WorkDir: work, HomeDir: home, XDGConfigHome: filepath.Join(home, ".config"), SkipSystemConfig: true, Env: map[string]string{}})
	if err != nil || res.Config.MaxOutputTokens != 131072 {
		t.Fatalf("file max_output_tokens: got %d err=%v", res.Config.MaxOutputTokens, err)
	}
	// 2. Env layer overrides file.
	resEnv, err := Load(LoadOptions{WorkDir: work, HomeDir: home, XDGConfigHome: filepath.Join(home, ".config"), SkipSystemConfig: true, Env: map[string]string{"GAG_MAX_OUTPUT_TOKENS": "262144"}})
	if err != nil || resEnv.Config.MaxOutputTokens != 262144 {
		t.Fatalf("env max_output_tokens: got %d err=%v", resEnv.Config.MaxOutputTokens, err)
	}
	// 3. CLI flag overrides env.
	cliVal := 393216
	resCLI, err := Load(LoadOptions{WorkDir: work, HomeDir: home, XDGConfigHome: filepath.Join(home, ".config"), SkipSystemConfig: true, Env: map[string]string{"GAG_MAX_OUTPUT_TOKENS": "262144"}, CLI: CLIOverrides{MaxOutputTokens: &cliVal}})
	if err != nil || resCLI.Config.MaxOutputTokens != 393216 {
		t.Fatalf("cli max_output_tokens: got %d err=%v", resCLI.Config.MaxOutputTokens, err)
	}
	// 4. Negative values fail under strict mode across file, env, and CLI.
	mustWriteFile(t, cfgPath, "max_output_tokens = -1\n", 0o600)
	if _, err := Load(LoadOptions{WorkDir: work, HomeDir: home, XDGConfigHome: filepath.Join(home, ".config"), SkipSystemConfig: true, Strict: true, Env: map[string]string{}}); err == nil {
		t.Fatal("expected strict error for negative file max_output_tokens")
	}
	mustWriteFile(t, cfgPath, "model = \"deepseek-flash\"\n", 0o600)
	if _, err := Load(LoadOptions{WorkDir: work, HomeDir: home, XDGConfigHome: filepath.Join(home, ".config"), SkipSystemConfig: true, Strict: true, Env: map[string]string{"GAG_MAX_OUTPUT_TOKENS": "-5"}}); err == nil {
		t.Fatal("expected strict error for negative env GAG_MAX_OUTPUT_TOKENS")
	}
	negCLI := -10
	if _, err := Load(LoadOptions{WorkDir: work, HomeDir: home, XDGConfigHome: filepath.Join(home, ".config"), SkipSystemConfig: true, Strict: true, Env: map[string]string{}, CLI: CLIOverrides{MaxOutputTokens: &negCLI}}); err == nil {
		t.Fatal("expected strict error for negative CLI max_output_tokens")
	}
}

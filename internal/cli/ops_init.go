package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
)

type initResult struct {
	RootDir        string   `json:"root_dir"`
	Created        []string `json:"created"`
	Skipped        []string `json:"skipped"`
	GitignoreAdded []string `json:"gitignore_added"`
}

var requiredGitignoreEntries = []string{
	".gag/local/",
	".gag/sessions/",
	".gag/*.secret*",
}

func (a *cliApp) newInitCmd() *cobra.Command {
	var (
		nonInteractive bool
		force          bool
		provider       string
		profile        string
		baseURL        string
		asJSON         bool
	)

	cmd := &cobra.Command{
		Use:   "init",
		Short: "Idempotently scaffold .gag/config.toml, AGENTS.md, .gag/policy.toml, and .gitignore guardrails",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, _, _, _, workDir, repoRoot := a.resolvePaths()
			root := repoRoot
			if root == "" {
				root = workDir
			}
			if root == "" {
				return usageError("cannot determine project root directory")
			}

			res := initResult{
				RootDir:        root,
				Created:        make([]string, 0),
				Skipped:        make([]string, 0),
				GitignoreAdded: make([]string, 0),
			}

			gagDir := filepath.Join(root, ".gag")
			if err := os.MkdirAll(gagDir, 0o755); err != nil {
				return fmt.Errorf("create .gag directory: %w", err)
			}

			files := []struct {
				rel     string
				content string
			}{
				{
					rel:     filepath.Join(".gag", "config.toml"),
					content: renderStarterConfigTOML(provider, profile, baseURL),
				},
				{
					rel:     "AGENTS.md",
					content: starterAgentsMD,
				},
				{
					rel:     filepath.Join(".gag", "policy.toml"),
					content: starterPolicyTOML,
				},
			}

			for _, f := range files {
				full := filepath.Join(root, f.rel)
				if !force {
					if _, err := os.Stat(full); err == nil {
						res.Skipped = append(res.Skipped, f.rel)
						continue
					}
				}
				if err := atomicWriteFile(full, []byte(f.content), 0o644); err != nil {
					return fmt.Errorf("write %s: %w", f.rel, err)
				}
				res.Created = append(res.Created, f.rel)
			}

			added, err := ensureGitignoreGuardrails(filepath.Join(root, ".gitignore"))
			if err != nil {
				return fmt.Errorf("update .gitignore: %w", err)
			}
			res.GitignoreAdded = added
			_ = nonInteractive

			if asJSON || a.flags.JSON {
				return a.writeJSONOut(res)
			}
			_, _ = fmt.Fprintf(a.io.Out, "initialized gag workspace in %s (created=%d, skipped=%d, gitignore_added=%d)\n",
				root, len(res.Created), len(res.Skipped), len(res.GitignoreAdded))
			return nil
		},
	}

	cmd.Flags().BoolVar(&nonInteractive, "non-interactive", false, "run without interactive prompts")
	cmd.Flags().BoolVar(&force, "force", false, "overwrite existing scaffold files")
	cmd.Flags().StringVar(&provider, "provider", "", "optional default provider name")
	cmd.Flags().StringVar(&profile, "profile", "", "optional default profile name")
	cmd.Flags().StringVar(&baseURL, "base-url", "", "optional explicit upstream base_url (left empty by default)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON summary")
	return cmd
}

func renderStarterConfigTOML(provider, profile, baseURL string) string {
	var b strings.Builder
	b.WriteString("# Project-shared gag configuration (safe to commit; never store plaintext secrets here).\n")
	if strings.TrimSpace(baseURL) != "" {
		fmt.Fprintf(&b, "base_url = %q\n", strings.TrimSpace(baseURL))
	} else {
		b.WriteString("# base_url = \"https://api.example.com\"\n")
	}
	if strings.TrimSpace(provider) != "" {
		fmt.Fprintf(&b, "provider = %q\n", strings.TrimSpace(provider))
	}
	if strings.TrimSpace(profile) != "" {
		fmt.Fprintf(&b, "profile = %q\n", strings.TrimSpace(profile))
	}
	b.WriteString("effort = \"medium\"\n")
	b.WriteString("permission_mode = \"workspace-write\"\n")
	return b.String()
}

const starterAgentsMD = `# Repository Agent Guidelines

## Conventions
- Keep changes scoped, tested, and verified before handoff.
- Never commit secrets, tokens, or local state directories under .gag/local/ or .gag/sessions/.
- Prefer deterministic unit tests and reproducible commands.
`

const starterPolicyTOML = `# Repository permission policy (non-weakening layer).
# Default mode is workspace-write; add explicit allow/ask/deny rules below.

[policy]
default_mode = "workspace-write"
`

func ensureGitignoreGuardrails(gitignorePath string) ([]string, error) {
	existingBytes, err := os.ReadFile(gitignorePath)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	existing := string(existingBytes)
	lineSet := make(map[string]struct{})
	for _, line := range strings.Split(existing, "\n") {
		lineSet[strings.TrimSpace(line)] = struct{}{}
	}

	var missing []string
	for _, entry := range requiredGitignoreEntries {
		if _, ok := lineSet[entry]; !ok {
			missing = append(missing, entry)
		}
	}
	if len(missing) == 0 {
		return nil, nil
	}

	var b strings.Builder
	b.WriteString(existing)
	if existing != "" && !strings.HasSuffix(existing, "\n") {
		b.WriteByte('\n')
	}
	if !strings.Contains(existing, "# gag local state & secrets guardrail") {
		if existing != "" {
			b.WriteByte('\n')
		}
		b.WriteString("# gag local state & secrets guardrail\n")
	}
	for _, entry := range missing {
		b.WriteString(entry)
		b.WriteByte('\n')
	}
	if err := atomicWriteFile(gitignorePath, []byte(b.String()), 0o644); err != nil {
		return nil, err
	}
	return missing, nil
}

package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/peter061112/gag/pkg/config"
)

var reCLISkillName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func (a *cliApp) newSkillCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "skill",
		Short: "List, inspect, validate, install, and remove local skills",
	}

	cmd.AddCommand(
		a.newSkillListCmd(),
		a.newSkillInfoCmd(),
		a.newSkillValidateCmd(),
		a.newSkillInstallCmd(),
		a.newSkillRemoveCmd(),
	)
	return cmd
}

func (a *cliApp) discoverSkillCatalog() (*config.SkillCatalog, error) {
	homeDir, _, _, _, workDir, repoRoot := a.resolvePaths()
	cfg := a.loadConfigBestEffort()
	legacy := cfg.Skills.LegacyCompat
	return config.DiscoverSkills(config.SkillDiscoveryOptions{
		RepoRoot:     repoRoot,
		WorkDir:      workDir,
		HomeDir:      homeDir,
		ExtraRoots:   cfg.Skills.ExtraRoots,
		LegacyCompat: &legacy,
	})
}

func (a *cliApp) newSkillListCmd() *cobra.Command {
	var asJSON bool

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List discovered skills across project, user, and extra roots",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cat, err := a.discoverSkillCatalog()
			if err != nil {
				return err
			}
			entries := cat.IndexEntries()
			if asJSON || a.flags.JSON {
				return a.writeJSONOut(entries)
			}
			if len(entries) == 0 {
				_, _ = fmt.Fprintln(a.io.Out, "no skills discovered")
				return nil
			}
			for _, sk := range entries {
				_, _ = fmt.Fprintf(a.io.Out, "%-24s  %-14s  %s\n", sk.Name, sk.Scope, sk.Description)
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	return cmd
}

func (a *cliApp) newSkillInfoCmd() *cobra.Command {
	var asJSON bool

	cmd := &cobra.Command{
		Use:               "info <name>",
		Short:             "Show detailed metadata and body of a discovered skill",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: a.completeSkillNames,
		RunE: func(cmd *cobra.Command, args []string) error {
			name := strings.TrimSpace(args[0])
			cat, err := a.discoverSkillCatalog()
			if err != nil {
				return err
			}
			sk, ok := cat.Lookup(name)
			if !ok {
				return fmt.Errorf("%w: %q", config.ErrSkillNotFound, name)
			}
			body, err := cat.LoadBody(sk.Name)
			if err != nil {
				return err
			}

			if asJSON || a.flags.JSON {
				return a.writeJSONOut(map[string]any{
					"summary": sk,
					"body":    body,
				})
			}
			_, _ = fmt.Fprintf(a.io.Out, "Name:        %s\n", sk.Name)
			_, _ = fmt.Fprintf(a.io.Out, "Scope:       %s\n", sk.Scope)
			_, _ = fmt.Fprintf(a.io.Out, "Path:        %s\n", sk.FilePath)
			_, _ = fmt.Fprintf(a.io.Out, "Description: %s\n", sk.Description)
			if len(sk.Aliases) > 0 {
				_, _ = fmt.Fprintf(a.io.Out, "Aliases:     %s\n", strings.Join(sk.Aliases, ", "))
			}
			if body != "" {
				_, _ = fmt.Fprintf(a.io.Out, "\n%s\n", body)
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	return cmd
}

type skillValidationReport struct {
	Valid       bool     `json:"valid"`
	Path        string   `json:"path"`
	Name        string   `json:"name,omitempty"`
	Description string   `json:"description,omitempty"`
	SizeBytes   int64    `json:"size_bytes"`
	Errors      []string `json:"errors,omitempty"`
}

func (a *cliApp) newSkillValidateCmd() *cobra.Command {
	var asJSON bool

	cmd := &cobra.Command{
		Use:   "validate <path>",
		Short: "Validate SKILL.md YAML frontmatter, size cap, and security hygiene",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			rep := validateSkillPath(args[0], a.red)
			if asJSON || a.flags.JSON {
				if err := a.writeJSONOut(rep); err != nil {
					return err
				}
				if !rep.Valid {
					return silentExit(ExitCodeUsage, fmt.Errorf("skill validation failed: %s", strings.Join(rep.Errors, "; ")))
				}
				return nil
			}
			if !rep.Valid {
				for _, msg := range rep.Errors {
					a.writeRedactedErr("error: %s\n", msg)
				}
				return silentExit(ExitCodeUsage, fmt.Errorf("skill validation failed"))
			}
			_, _ = fmt.Fprintf(a.io.Out, "skill valid: %s (%d bytes)\n", rep.Name, rep.SizeBytes)
			return nil
		},
	}

	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	return cmd
}

func validateSkillPath(rawPath string, red interface{ RedactString(string) (string, int) }) skillValidationReport {
	path := strings.TrimSpace(rawPath)
	rep := skillValidationReport{Path: path}

	fi, err := os.Stat(path)
	if err != nil {
		rep.Errors = append(rep.Errors, fmt.Sprintf("cannot access %q: %v", path, err))
		return rep
	}
	if fi.IsDir() {
		path = filepath.Join(path, "SKILL.md")
		rep.Path = path
		fi, err = os.Stat(path)
		if err != nil {
			rep.Errors = append(rep.Errors, fmt.Sprintf("SKILL.md not found in directory: %v", err))
			return rep
		}
	}
	rep.SizeBytes = fi.Size()
	if fi.Size() > config.MaxSkillFileBytes {
		rep.Errors = append(rep.Errors, fmt.Sprintf("SKILL.md size %d exceeds %d byte cap", fi.Size(), config.MaxSkillFileBytes))
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		rep.Errors = append(rep.Errors, fmt.Sprintf("read SKILL.md: %v", err))
		return rep
	}

	fmText, hasFM := extractYAMLFrontmatter(string(raw))
	if !hasFM {
		rep.Errors = append(rep.Errors, "SKILL.md missing YAML frontmatter (--- ... ---)")
		return rep
	}

	var fm struct {
		Name        string `yaml:"name"`
		Description string `yaml:"description"`
	}
	if err := yaml.Unmarshal([]byte(fmText), &fm); err != nil {
		rep.Errors = append(rep.Errors, fmt.Sprintf("invalid YAML frontmatter: %v", err))
		return rep
	}

	rep.Name = strings.TrimSpace(fm.Name)
	rep.Description = strings.TrimSpace(fm.Description)
	if !reCLISkillName.MatchString(rep.Name) {
		rep.Errors = append(rep.Errors, fmt.Sprintf("invalid skill name %q", rep.Name))
	}
	if rep.Description == "" {
		rep.Errors = append(rep.Errors, "missing required description in YAML frontmatter")
	}
	if red != nil {
		if _, hits := red.RedactString(fmText); hits > 0 {
			rep.Errors = append(rep.Errors, "sensitive credential literal detected in skill frontmatter")
		}
	}

	rep.Valid = len(rep.Errors) == 0
	return rep
}

func extractYAMLFrontmatter(content string) (string, bool) {
	norm := strings.ReplaceAll(content, "\r\n", "\n")
	if !strings.HasPrefix(norm, "---\n") {
		return "", false
	}
	rest := norm[len("---\n"):]
	idx := strings.Index(rest, "\n---\n")
	if idx < 0 {
		if strings.HasSuffix(rest, "\n---") {
			return rest[:len(rest)-len("\n---")], true
		}
		return "", false
	}
	return rest[:idx], true
}

func (a *cliApp) newSkillInstallCmd() *cobra.Command {
	var (
		scope string
		force bool
	)

	cmd := &cobra.Command{
		Use:   "install <source>",
		Short: "Install a validated local skill directory or SKILL.md into project or user skills root",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			src := strings.TrimSpace(args[0])
			rep := validateSkillPath(src, a.red)
			if !rep.Valid {
				return usageError("cannot install invalid skill: %s", strings.Join(rep.Errors, "; "))
			}

			rootDir, err := a.resolveSkillScopeDir(scope)
			if err != nil {
				return err
			}
			destDir := filepath.Join(rootDir, rep.Name)
			if !force {
				if _, err := os.Stat(destDir); err == nil {
					return fmt.Errorf("skill %q already installed at %s (pass --force to overwrite)", rep.Name, destDir)
				}
			}
			if err := os.MkdirAll(destDir, 0o755); err != nil {
				return err
			}

			raw, err := os.ReadFile(rep.Path)
			if err != nil {
				return err
			}
			destFile := filepath.Join(destDir, "SKILL.md")
			if err := atomicWriteFile(destFile, raw, 0o644); err != nil {
				return err
			}

			_, _ = fmt.Fprintf(a.io.Out, "installed skill %q to %s\n", rep.Name, destFile)
			return nil
		},
	}

	cmd.Flags().StringVar(&scope, "scope", "project", "installation scope (project|user)")
	cmd.Flags().BoolVar(&force, "force", false, "overwrite existing skill")
	return cmd
}

func (a *cliApp) newSkillRemoveCmd() *cobra.Command {
	var scope string

	cmd := &cobra.Command{
		Use:               "remove <name>",
		Short:             "Remove an installed skill from project or user skills root",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: a.completeSkillNames,
		RunE: func(cmd *cobra.Command, args []string) error {
			name := strings.TrimSpace(args[0])
			if !reCLISkillName.MatchString(name) {
				return usageError("invalid skill name %q", name)
			}
			rootDir, err := a.resolveSkillScopeDir(scope)
			if err != nil {
				return err
			}
			destDir := filepath.Join(rootDir, name)
			absRoot, _ := filepath.Abs(rootDir)
			absDest, _ := filepath.Abs(destDir)
			if !strings.HasPrefix(absDest, absRoot+string(filepath.Separator)) {
				return usageError("refusing to remove path outside skills root")
			}
			if _, err := os.Stat(destDir); err != nil {
				return fmt.Errorf("%w: %q in %s", config.ErrSkillNotFound, name, rootDir)
			}
			if err := os.RemoveAll(destDir); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(a.io.Out, "removed skill %q from %s\n", name, rootDir)
			return nil
		},
	}

	cmd.Flags().StringVar(&scope, "scope", "project", "target scope (project|user)")
	return cmd
}

func (a *cliApp) resolveSkillScopeDir(scope string) (string, error) {
	homeDir, _, _, _, _, repoRoot := a.resolvePaths()
	switch strings.ToLower(strings.TrimSpace(scope)) {
	case "", "project":
		return filepath.Join(repoRoot, ".agents", "skills"), nil
	case "user":
		if homeDir == "" {
			return "", usageError("cannot determine home directory for user scope")
		}
		return filepath.Join(homeDir, ".agents", "skills"), nil
	default:
		return "", usageError("invalid --scope %q (want project or user)", scope)
	}
}

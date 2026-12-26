package cli

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"
	"github.com/spf13/cobra"

	"github.com/peter061112/gag/pkg/config"
)

func (a *cliApp) newConfigCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "config",
		Short: "Inspect, validate, explain, and safely update gag configuration",
	}

	cmd.AddCommand(
		a.newConfigCheckCmd(),
		a.newConfigShowCmd(),
		a.newConfigGetCmd(),
		a.newConfigSetCmd(),
	)
	return cmd
}

func (a *cliApp) newConfigCheckCmd() *cobra.Command {
	var (
		explain       bool
		showEffective bool
		asJSON        bool
	)

	cmd := &cobra.Command{
		Use:   "check",
		Short: "Validate all 7 config layers with file:line coordinates and optional fail-closed --strict-config",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			strict := a.flags.StrictConfig
			jsonOut := asJSON || a.flags.JSON
			opts := a.buildLoadOptions(strict)

			// Strictly runs BEFORE any auth store read or network I/O!
			report, checkErr := config.Check(opts)

			// Emit warnings/errors to stderr with file:line coordinates.
			if report != nil && !jsonOut {
				for _, d := range report.Diagnostics {
					a.writeRedactedErr("%s\n", d.String())
				}
			}

			if jsonOut {
				if report == nil {
					report = &config.CheckReport{Valid: false, Strict: strict}
				}
				if wErr := a.writeJSONOut(report); wErr != nil {
					return wErr
				}
				if checkErr != nil {
					return silentExit(ClassifyExitCode(checkErr), checkErr)
				}
				return nil
			}

			if checkErr != nil {
				return checkErr
			}

			if explain || showEffective {
				a.renderProvenanceTable(report.Effective, true)
				return nil
			}

			if len(report.Diagnostics) == 0 {
				_, _ = fmt.Fprintf(a.io.Out, "config check: OK (%d files checked, 0 warnings)\n", len(report.LoadedFiles))
			} else {
				_, _ = fmt.Fprintf(a.io.Out, "config check: %d warning(s) across %d file(s)\n", len(report.Diagnostics), len(report.LoadedFiles))
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&explain, "explain", false, "show per-key provenance layer and file:line coordinates")
	cmd.Flags().BoolVar(&showEffective, "show-effective", false, "alias for --explain showing effective merged values and sources")
	cmd.Flags().BoolVar(&asJSON, "json", false, "output structured JSON report")
	return cmd
}

func (a *cliApp) newConfigShowCmd() *cobra.Command {
	var (
		effective bool
		redact    bool
		explain   bool
		asJSON    bool
	)

	cmd := &cobra.Command{
		Use:   "show",
		Short: "Show effective merged configuration with source provenance and automatic redaction",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			jsonOut := asJSON || a.flags.JSON
			opts := a.buildLoadOptions(a.flags.StrictConfig)
			report, err := config.Check(opts)
			if err != nil {
				return err
			}

			entries := report.Effective
			if redact {
				for i := range entries {
					redVal, wasRedacted := config.RedactConfigValue(a.red, entries[i].Key, entries[i].Value)
					entries[i].Value = redVal
					if wasRedacted {
						entries[i].Redacted = true
					}
				}
			}

			if jsonOut {
				return a.writeJSONOut(map[string]any{
					"effective":    entries,
					"loaded_files": report.LoadedFiles,
					"redacted":     redact,
				})
			}

			_ = effective
			a.renderProvenanceTable(entries, explain || true)
			return nil
		},
	}

	cmd.Flags().BoolVar(&effective, "effective", true, "show effective merged configuration across all layers")
	cmd.Flags().BoolVar(&redact, "redact", true, "redact sensitive credential values (enabled by default)")
	cmd.Flags().BoolVar(&explain, "explain", false, "include exact winning layer and file:line coordinates")
	cmd.Flags().BoolVar(&asJSON, "json", false, "output structured JSON")
	return cmd
}

func (a *cliApp) newConfigGetCmd() *cobra.Command {
	var asJSON bool

	cmd := &cobra.Command{
		Use:   "get <key>",
		Short: "Get the effective value of a single dotted configuration key",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			key := strings.TrimSpace(args[0])
			opts := a.buildLoadOptions(a.flags.StrictConfig)
			report, err := config.Check(opts)
			if err != nil {
				return err
			}
			for _, entry := range report.Effective {
				if entry.Key == key {
					redVal, wasRedacted := config.RedactConfigValue(a.red, entry.Key, entry.Value)
					entry.Value = redVal
					if wasRedacted {
						entry.Redacted = true
					}
					if asJSON || a.flags.JSON {
						return a.writeJSONOut(entry)
					}
					_, _ = fmt.Fprintf(a.io.Out, "%v\n", entry.Value)
					return nil
				}
			}
			return &ExitError{Code: ExitCodeError, Err: fmt.Errorf("config key %q not found", key)}
		},
	}

	cmd.Flags().BoolVar(&asJSON, "json", false, "output structured JSON")
	return cmd
}

func (a *cliApp) newConfigSetCmd() *cobra.Command {
	var scope string

	cmd := &cobra.Command{
		Use:   "set <key> <value>",
		Short: "Set a configuration key in user, project, or local scope (hard-blocks plaintext secrets)",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			key := strings.TrimSpace(args[0])
			rawVal := args[1]
			if key == "" {
				return usageError("config key must not be empty")
			}

			// Hard security gate: refuse writing plaintext API keys, tokens, passwords, or high-entropy secrets!
			if err := config.RejectPlaintextSecretWrite(key, rawVal); err != nil {
				a.writeRedactedErr("error: %v\n", err)
				a.writeRedactedErr("hint: use {env:VAR_NAME}, {file:/path/to/secret} (0600), or run `gag login` instead.\n")
				return silentExit(ExitCodeUsage, err)
			}

			targetPath, err := a.resolveConfigScopePath(scope)
			if err != nil {
				return err
			}
			if err := writeTOMLConfigKey(targetPath, key, parseTypedConfigValue(key, rawVal)); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(a.io.Out, "set %s in %s\n", key, targetPath)
			return nil
		},
	}

	cmd.Flags().StringVar(&scope, "scope", "project", "configuration layer scope (user|project|local)")
	return cmd
}

func (a *cliApp) renderProvenanceTable(entries []config.ProvenanceEntry, showSource bool) {
	for _, e := range entries {
		val := fmt.Sprintf("%v", e.Value)
		if a.red != nil {
			val, _ = a.red.RedactString(val)
		}
		if showSource {
			src := e.Source
			if src == "" {
				src = string(e.Layer)
			}
			if e.RawRef != "" {
				_, _ = fmt.Fprintf(a.io.Out, "%-30s = %-28s [layer=%s source=%s ref=%s]\n", e.Key, val, e.Layer, src, e.RawRef)
			} else {
				_, _ = fmt.Fprintf(a.io.Out, "%-30s = %-28s [layer=%s source=%s]\n", e.Key, val, e.Layer, src)
			}
		} else {
			_, _ = fmt.Fprintf(a.io.Out, "%s = %s\n", e.Key, val)
		}
	}
}

func (a *cliApp) resolveConfigScopePath(scope string) (string, error) {
	_, _, configDir, _, _, repoRoot := a.resolvePaths()
	switch strings.ToLower(strings.TrimSpace(scope)) {
	case "user":
		if configDir == "" {
			return "", errors.New("cannot resolve user config directory")
		}
		return filepath.Join(configDir, "config.toml"), nil
	case "", "project":
		return filepath.Join(repoRoot, ".gag", "config.toml"), nil
	case "local":
		return filepath.Join(repoRoot, ".gag", "local", "config.toml"), nil
	default:
		return "", usageError("invalid --scope %q (want user, project, or local)", scope)
	}
}

func parseTypedConfigValue(key, raw string) any {
	trimmed := strings.TrimSpace(raw)
	switch strings.ToLower(trimmed) {
	case "true":
		return true
	case "false":
		return false
	}
	switch key {
	case "max_instructions_bytes", "network.timeout_seconds", "subagent.max_concurrency", "skills.hub_timeout_seconds":
		if n, err := strconv.Atoi(trimmed); err == nil {
			return n
		}
	}
	return raw
}

func readTOMLMap(path string) (map[string]any, error) {
	doc := make(map[string]any)
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return doc, nil
		}
		return nil, err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return doc, nil
	}
	if _, err := toml.Decode(string(raw), &doc); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return doc, nil
}

func writeTOMLMap(path string, doc map[string]any) error {
	var buf bytes.Buffer
	enc := toml.NewEncoder(&buf)
	if err := enc.Encode(doc); err != nil {
		return fmt.Errorf("encode toml: %w", err)
	}
	if err := ensureSecureDir(filepath.Dir(path)); err != nil {
		return err
	}
	return atomicWriteFile(path, buf.Bytes(), 0o600)
}

func writeTOMLConfigKey(path, dottedKey string, value any) error {
	doc, err := readTOMLMap(path)
	if err != nil {
		return err
	}
	parts := strings.Split(dottedKey, ".")
	cur := doc
	for i := 0; i < len(parts)-1; i++ {
		seg := strings.TrimSpace(parts[i])
		if seg == "" {
			return usageError("invalid config key %q", dottedKey)
		}
		next, ok := cur[seg].(map[string]any)
		if !ok {
			next = make(map[string]any)
			cur[seg] = next
		}
		cur = next
	}
	leaf := strings.TrimSpace(parts[len(parts)-1])
	if leaf == "" {
		return usageError("invalid config key %q", dottedKey)
	}
	cur[leaf] = value
	return writeTOMLMap(path, doc)
}

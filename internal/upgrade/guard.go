package upgrade

import (
	"context"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const defaultProbeTimeout = 2 * time.Second

// UpgradeCommandForManager returns the canonical upgrade command for a package manager.
func UpgradeCommandForManager(pm PackageManager) string {
	switch pm {
	case PackageManagerHomebrew:
		return "brew upgrade gag"
	case PackageManagerDPKG:
		return "apt upgrade gag"
	case PackageManagerRPM:
		return "dnf upgrade gag"
	default:
		return ""
	}
}

// PackageProber checks whether an executable path is owned by a system package manager.
type PackageProber interface {
	Probe(ctx context.Context, path string) (PackageManager, string, bool)
}

// PackageProberFunc adapts a function to PackageProber.
type PackageProberFunc func(ctx context.Context, path string) (PackageManager, string, bool)

// Probe invokes the underlying function.
func (f PackageProberFunc) Probe(ctx context.Context, path string) (PackageManager, string, bool) {
	if f == nil {
		return "", "", false
	}
	return f(ctx, path)
}

// SystemPackageProber queries dpkg (-S) and rpm (-qf) to detect OS-managed binaries.
type SystemPackageProber struct {
	Timeout  time.Duration
	LookPath func(file string) (string, error)
	RunCmd   func(ctx context.Context, name string, args ...string) ([]byte, error)
}

// DefaultPackageProber returns the default system package prober using dpkg and rpm.
func DefaultPackageProber() PackageProber {
	return &SystemPackageProber{
		Timeout: defaultProbeTimeout,
	}
}

// Probe runs dpkg -S and rpm -qf against path when those tools are installed.
func (p *SystemPackageProber) Probe(ctx context.Context, path string) (PackageManager, string, bool) {
	if strings.TrimSpace(path) == "" {
		return "", "", false
	}
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = defaultProbeTimeout
	}
	lookPath := p.LookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	runCmd := p.RunCmd
	if runCmd == nil {
		runCmd = func(c context.Context, name string, args ...string) ([]byte, error) {
			return exec.CommandContext(c, name, args...).Output()
		}
	}

	if _, err := lookPath("dpkg"); err == nil {
		probeCtx, cancel := context.WithTimeout(ctx, timeout)
		out, cmdErr := runCmd(probeCtx, "dpkg", "-S", path)
		cancel()
		if cmdErr == nil && strings.TrimSpace(string(out)) != "" {
			return PackageManagerDPKG, UpgradeCommandForManager(PackageManagerDPKG), true
		}
	}

	if _, err := lookPath("rpm"); err == nil {
		probeCtx, cancel := context.WithTimeout(ctx, timeout)
		out, cmdErr := runCmd(probeCtx, "rpm", "-qf", path)
		cancel()
		if cmdErr == nil && strings.TrimSpace(string(out)) != "" {
			return PackageManagerRPM, UpgradeCommandForManager(PackageManagerRPM), true
		}
	}

	return "", "", false
}

// CheckManagedPath enforces Gate 1 (Package-Manager Managed Path Guard).
// It inspects both the raw path and its symlink-resolved path for Homebrew
// Cellar/Prefix markers, and probes the system package manager (dpkg/rpm or
// injected PackageProber). If managed, it returns a *ManagedPathError with
// ExitCode == 2 and the exact upgrade command.
func CheckManagedPath(ctx context.Context, execPath string, prober PackageProber) error {
	cleaned := filepath.Clean(strings.TrimSpace(execPath))
	if cleaned == "" || cleaned == "." {
		return nil
	}

	resolved := cleaned
	if eval, err := filepath.EvalSymlinks(cleaned); err == nil && eval != "" {
		resolved = filepath.Clean(eval)
	}

	candidates := []string{cleaned}
	if resolved != cleaned {
		candidates = append(candidates, resolved)
	}

	// Check well-known Homebrew Cellar / Prefix locations first.
	for _, candidate := range candidates {
		if detail, ok := matchHomebrewPath(candidate); ok {
			return &ManagedPathError{
				Path:           cleaned,
				ResolvedPath:   resolved,
				Manager:        PackageManagerHomebrew,
				UpgradeCommand: UpgradeCommandForManager(PackageManagerHomebrew),
				ExitCode:       ExitCodeManagedPath,
				Detail:         detail,
			}
		}
	}

	if prober == nil {
		prober = DefaultPackageProber()
	}

	for _, candidate := range candidates {
		if pm, cmd, ok := prober.Probe(ctx, candidate); ok {
			if strings.TrimSpace(cmd) == "" {
				cmd = UpgradeCommandForManager(pm)
			}
			return &ManagedPathError{
				Path:           cleaned,
				ResolvedPath:   resolved,
				Manager:        pm,
				UpgradeCommand: cmd,
				ExitCode:       ExitCodeManagedPath,
				Detail:         "owned by system package database",
			}
		}
	}

	return nil
}

func matchHomebrewPath(path string) (string, bool) {
	slash := filepath.ToSlash(path)
	lower := strings.ToLower(slash)

	if strings.Contains(lower, "/cellar/") {
		return "Homebrew Cellar path", true
	}
	if strings.Contains(lower, "/caskroom/") {
		return "Homebrew Caskroom path", true
	}
	if strings.HasPrefix(lower, "/opt/homebrew/") || strings.Contains(lower, "/opt/homebrew/") {
		return "Homebrew Apple Silicon prefix", true
	}
	if strings.Contains(lower, "/home/linuxbrew/.linuxbrew/") {
		return "Homebrew Linuxbrew prefix", true
	}
	return "", false
}

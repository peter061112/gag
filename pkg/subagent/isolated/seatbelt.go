package isolated

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// SeatbeltConfig configures macOS Seatbelt (sandbox-exec) filesystem, network,
// and rlimit isolation for an isolated subagent.
type SeatbeltConfig struct {
	CloneDir            string   `json:"clone_dir"`
	TmpDir              string   `json:"tmp_dir"`
	HomeDir             string   `json:"home_dir"`
	AllowLoopback       bool     `json:"allow_loopback"`
	AllowProxySocket    string   `json:"allow_proxy_socket,omitempty"`
	DenyExternalNetwork bool     `json:"deny_external_network"`
	MaxMemoryBytes      int64    `json:"max_memory_bytes,omitempty"`
	MaxOpenFiles        uint64   `json:"max_open_files,omitempty"`
	MaxProcs            uint64   `json:"max_procs,omitempty"`
	ExtraDenySubpaths   []string `json:"extra_deny_subpaths,omitempty"`
}

// validateSeatbeltPath rejects characters that could break SBPL string literals.
func validateSeatbeltPath(p string) (string, error) {
	cleaned := filepath.Clean(strings.TrimSpace(p))
	if cleaned == "" || cleaned == "." || !filepath.IsAbs(cleaned) {
		return "", fmt.Errorf("isolated: seatbelt path must be absolute, got %q", p)
	}
	if strings.ContainsAny(cleaned, "\"\\()\n\r\x00") {
		return "", fmt.Errorf("isolated: seatbelt path contains unsafe SBPL characters: %q", p)
	}
	return cleaned, nil
}

// GenerateSeatbeltProfile renders a macOS Seatbelt SBPL (.sb) profile that:
// - Denies default access
// - Explicitly denies reading/writing host $HOME and credential directories
//   (.ssh, .aws, .kube, .gnupg, .secrets-fixture, Library/Keychains)
// - Allows read+write strictly inside CloneDir and TmpDir
// - Blocks outbound external network while allowing localhost loopback for tests
//   and an optional local UDS proxy socket.
func GenerateSeatbeltProfile(cfg SeatbeltConfig) (string, error) {
	cloneDir, err := validateSeatbeltPath(cfg.CloneDir)
	if err != nil {
		return "", fmt.Errorf("clone_dir: %w", err)
	}
	tmpDir, err := validateSeatbeltPath(cfg.TmpDir)
	if err != nil {
		return "", fmt.Errorf("tmp_dir: %w", err)
	}

	var homeDir string
	if strings.TrimSpace(cfg.HomeDir) != "" {
		homeDir, err = validateSeatbeltPath(cfg.HomeDir)
		if err != nil {
			return "", fmt.Errorf("home_dir: %w", err)
		}
	}

	var b strings.Builder
	b.WriteString("(version 1)\n")
	b.WriteString("(deny default)\n")
	b.WriteString("(allow process-exec process-fork signal (target self))\n")
	b.WriteString("(allow sysctl-read mach-lookup)\n")
	b.WriteString("(allow file-read* (subpath \"/usr/lib\") (subpath \"/usr/bin\") (subpath \"/bin\") (subpath \"/System/Library\") (literal \"/dev/null\") (literal \"/dev/urandom\"))\n")
	b.WriteString("(allow file-write* (literal \"/dev/null\"))\n")

	// Allow strictly the isolated clone directory and dedicated temp directory.
	fmt.Fprintf(&b, "(allow file-read* file-write* (subpath \"%s\") (subpath \"%s\"))\n", cloneDir, tmpDir)

	// Explicitly deny host $HOME and generic OSS credential directories (placed after allows so Seatbelt last-match wins).
	if homeDir != "" {
		denyPaths := []string{
			homeDir,
			filepath.Join(homeDir, ".ssh"),
			filepath.Join(homeDir, ".aws"),
			filepath.Join(homeDir, ".kube"),
			filepath.Join(homeDir, ".gnupg"),
			filepath.Join(homeDir, ".secrets-fixture"),
			filepath.Join(homeDir, "Library", "Keychains"),
		}
		for _, extra := range cfg.ExtraDenySubpaths {
			if p, perr := validateSeatbeltPath(extra); perr == nil {
				denyPaths = append(denyPaths, p)
			}
		}
		for _, dp := range denyPaths {
			fmt.Fprintf(&b, "(deny file-read* file-write* (subpath \"%s\"))\n", dp)
		}
	}

	// Network isolation: deny external egress; optionally permit localhost loopback & local UDS proxy.
	if cfg.DenyExternalNetwork {
		b.WriteString("(deny network-outbound)\n")
		b.WriteString("(deny network-inbound)\n")
	}
	if cfg.AllowLoopback {
		b.WriteString("(allow network-bind network-inbound network-outbound (local ip \"localhost:*\"))\n")
		b.WriteString("(allow network-outbound (remote ip \"localhost:*\"))\n")
	}
	if strings.TrimSpace(cfg.AllowProxySocket) != "" {
		sockPath, err := validateSeatbeltPath(cfg.AllowProxySocket)
		if err != nil {
			return "", fmt.Errorf("allow_proxy_socket: %w", err)
		}
		fmt.Fprintf(&b, "(allow network-outbound (literal \"%s\"))\n", sockPath)
	}
	return b.String(), nil
}

// WriteSeatbeltProfile writes a 0600 Seatbelt .sb profile file to path.
func WriteSeatbeltProfile(path string, cfg SeatbeltConfig) (string, error) {
	profile, err := GenerateSeatbeltProfile(cfg)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	if err := os.WriteFile(path, []byte(profile), 0o600); err != nil {
		return "", err
	}
	return profile, nil
}

// BuildSeatbeltCommand wraps workerCmd with `sandbox-exec -f <profilePath> -- <cmd...>`
// using Setpgid=true for clean process-group teardown and a zero-secret worker environment.
func BuildSeatbeltCommand(profilePath string, workerCmd []string, workerEnv []string, workDir string) (*exec.Cmd, error) {
	cleanProfile := strings.TrimSpace(profilePath)
	if cleanProfile == "" || strings.ContainsRune(cleanProfile, '\x00') {
		return nil, fmt.Errorf("isolated: invalid seatbelt profile path %q", profilePath)
	}
	if len(workerCmd) == 0 {
		return nil, fmt.Errorf("isolated: empty worker command")
	}
	args := make([]string, 0, len(workerCmd)+3)
	args = append(args, "-f", cleanProfile, "--")
	args = append(args, workerCmd...)
	cmd := exec.Command("sandbox-exec", args...)
	cmd.Dir = workDir
	cmd.Env = workerEnv
	setProcessGroup(cmd)
	return cmd, nil
}

// TeardownSeatbeltProcessGroup performs verified (pid, pgid, starttime) process-group
// cleanup for macOS Seatbelt sandboxes without ever using pkill/killall.
func TeardownSeatbeltProcessGroup(cleaner *ProcessCleaner, identity ProcIdentity, grace time.Duration) (bool, error) {
	if cleaner == nil {
		cleaner = NewProcessCleaner(nil)
	}
	if grace > 0 {
		cleaner.GracePeriod = grace
	}
	return cleaner.TerminateVerifiedGroup(identity, identity.StartTimeTicks)
}

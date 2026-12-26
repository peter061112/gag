//go:build !linux && !darwin

package isolated

import (
	"errors"
	"os/exec"
	"strings"
)

func probeLinuxUserNS() error {
	return errors.New("linux user namespaces unsupported on this platform")
}

// buildPlatformIsolatedCommand constructs the worker *exec.Cmd on platforms
// without Linux namespaces or macOS Seatbelt, failing closed under strict isolation.
func buildPlatformIsolatedCommand(
	rt *SandboxRuntime,
	command []string,
	workerEnv []string,
	workDir string,
	strict bool,
) (*exec.Cmd, error) {
	if rt != nil && strings.TrimSpace(rt.SeatbeltPath) != "" {
		return BuildSeatbeltCommand(rt.SeatbeltPath, command, workerEnv, workDir)
	}
	if strict {
		return nil, &CodedError{
			Code:    CodeSandboxPrereqUnavailable,
			Message: "strict OS kernel isolation is unavailable on this platform",
		}
	}
	cmd := exec.Command(command[0], command[1:]...)
	cmd.Dir = workDir
	cmd.Env = workerEnv
	setProcessGroup(cmd)
	return cmd, nil
}

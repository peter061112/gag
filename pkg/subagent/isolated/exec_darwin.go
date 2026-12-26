//go:build darwin

package isolated

import (
	"errors"
	"os/exec"
	"strings"
)

func probeLinuxUserNS() error {
	return errors.New("linux user namespaces unsupported on darwin")
}

// buildPlatformIsolatedCommand constructs the macOS Seatbelt-isolated *exec.Cmd
// using sandbox-exec when rt.SeatbeltPath is configured.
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
			Message: "strict macOS Seatbelt isolation requires a generated Seatbelt profile path",
		}
	}
	cmd := exec.Command(command[0], command[1:]...)
	cmd.Dir = workDir
	cmd.Env = workerEnv
	setProcessGroup(cmd)
	return cmd, nil
}

//go:build windows

package diskcrypt

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
)

// ReadBitLocker asks Windows about its BitLocker volumes. PowerShell is
// run from the system folder as Windows reports it (not searched for), with
// no profile and a time limit. It runs elevated when clavesight does, so
// neither it nor what it loads may come from a place the user can write to
// without that (see bitLockerScript and powerShellEnvironment).
func ReadBitLocker() (Result, error) {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return Result{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, filepath.Join(system, `WindowsPowerShell\v1.0\powershell.exe`),
		"-NoProfile", "-NonInteractive", "-Command", bitLockerScript)
	command.Env = powerShellEnvironment(os.Environ())
	output, err := command.Output()
	if err != nil {
		return Result{}, errors.New("PowerShell could not be run to ask about BitLocker: " + err.Error())
	}
	return parseBitLocker(output)
}

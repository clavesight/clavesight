// Package packages asks the machine's own package manager which packages
// are installed and which package each library file came from. rpm (the Red Hat family, rpm.go),
// dpkg (Debian and Ubuntu, dpkg.go), apk (Alpine, apk.go)
// and FreeBSD's pkg (pkg.go) are supported so far, all through the Manager
// interface (manager.go).
//
// The package manager is a program that clavesight runs, which is
// something it otherwise avoids. So it is run carefully (run below):
// only from fixed system folders, never through a shell, with a time
// limit and a fixed language, and not at all on macOS.
package packages

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// systemFolders are the only places package manager programs are run
// from. Searching the PATH instead would let a program called "rpm" in
// the current folder, or anywhere a user can write, be run, perhaps as
// root. /usr/local is left out for the same reason: an ordinary account
// can write there on some systems (the staff group on Debian, Homebrew on
// a Mac). FreeBSD's pkg, which does live there, has a path of its own
// (realPkg).
var systemFolders = []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin"}

// timeLimit stops a package manager that hangs (for example on a locked
// database) from stopping the whole scan.
const timeLimit = 60 * time.Second

// findProgram returns the full path of a program in the system folders,
// or "" if it is not installed.
func findProgram(name string) string {
	for _, folder := range systemFolders {
		path := filepath.Join(folder, name)
		if isProgram(path) {
			return path
		}
	}
	return ""
}

// isProgram says whether a path is a file that can be run.
func isProgram(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode()&0o111 != 0
}

// errExitCode is returned, with the output, when a program ran but ended
// with an error code. Some answers are given that way: "rpm -qf" ends
// with code 1 for a file no package owns.
var errExitCode = errors.New("the program ended with an error code")

// run runs a program found by findProgram with the given arguments and
// returns what it printed. The arguments are passed as a list, never
// through a shell, so file names with spaces or odd characters cannot be
// misread. LC_ALL=C makes the output English and in a fixed format.
func run(program string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeLimit)
	defer cancel()

	command := exec.CommandContext(ctx, program, args...)
	command.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin:/usr/sbin:/sbin"}
	var output, messages bytes.Buffer
	command.Stdout = &output
	command.Stderr = &messages
	err := command.Run()

	if ctx.Err() != nil {
		return nil, fmt.Errorf("%s did not finish within %s", filepath.Base(program), timeLimit)
	}
	var exitError *exec.ExitError
	if errors.As(err, &exitError) {
		return output.Bytes(), fmt.Errorf("%w: %s", errExitCode, firstLine(messages.String()))
	}
	if err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}

// firstLine keeps the first line of a message.
func firstLine(text string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(text), "\n")
	return line
}

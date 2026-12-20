package main

// Where a report is written. Reports go to standard output, but a web page or
// Markdown is made to be opened or sent, not read as it scrolls past: when
// standard output is the screen, either is saved to a new file instead.
// Redirected or piped, it is written there like any other report.

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"

	"golang.org/x/term"

	"github.com/clavesight/clavesight/internal/util/privatefile"
)

// onScreen says whether standard output is a terminal. It is a variable so
// that tests can say that it is.
var onScreen = func() bool { return term.IsTerminal(int(os.Stdout.Fd())) }

// reportWriter takes one report to where it belongs. Close it when the report
// is written.
type reportWriter struct {
	name      string // what the report is of, for the file's name
	extension string // ".html" or ".md"; "" to write to standard output

	file   *os.File // made at the first write, so a report of nothing leaves none
	failed bool     // no file could be made, so the screen it is
}

// newReportWriter gives the writer for a report in this format of the thing
// called name (a machine, "example.com 443", "readiness").
func newReportWriter(format, name string) *reportWriter {
	w := &reportWriter{name: name}
	if onScreen() {
		w.extension = map[string]string{formatHTML: ".html", formatMarkdown: ".md"}[format]
	}
	return w
}

func (w *reportWriter) Write(p []byte) (int, error) {
	if w.extension == "" || w.failed {
		return os.Stdout.Write(p)
	}
	if w.file == nil {
		file, err := createNew(w.name, w.extension)
		if err != nil {
			// The scan may have taken minutes: the report is not lost.
			fmt.Fprintf(stderr, "warning: cannot save the report to a file (%v), so it is written here.\n", err)
			w.failed = true
			return os.Stdout.Write(p)
		}
		w.file = file
	}
	return w.file.Write(p)
}

// Close closes the file, if the report went to one, and says where it is.
func (w *reportWriter) Close() error {
	if w.file == nil {
		return nil
	}
	path := w.file.Name()
	if err := w.file.Close(); err != nil {
		return fmt.Errorf("could not save the report to %s: %w", path, err)
	}
	fmt.Fprintf(stderr, "Saved the report to %s. (To send it elsewhere, add > FILE to the command.)\n", path)
	return nil
}

// createNew makes a file in the current folder named after name, adding a
// number rather than writing over a file that is there. Only its owner can
// read it, as it says what is weak about a machine (package privatefile: on
// Windows, a file made the ordinary way would take its folder's permissions).
func createNew(name, extension string) (*os.File, error) {
	base := fileName(name)
	for number := 1; number <= 1000; number++ {
		path := base + extension
		if number > 1 {
			path = base + "-" + strconv.Itoa(number) + extension
		}
		// A link left under this name is refused too.
		file, err := privatefile.Create(path)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err == nil {
			giveToSudoUser(file)
		}
		return file, err
	}
	return nil, fmt.Errorf("there are already 1000 files named %s*%s", base, extension)
}

// giveToSudoUser hands a file made under sudo to the person who ran it, who
// could not otherwise open their own web page. It is left to root if that
// cannot be done.
func giveToSudoUser(file *os.File) {
	if os.Geteuid() != 0 {
		return
	}
	user, userErr := strconv.Atoi(os.Getenv("SUDO_UID"))
	group, groupErr := strconv.Atoi(os.Getenv("SUDO_GID"))
	if userErr == nil && groupErr == nil {
		_ = file.Chown(user, group)
	}
}

// fileName makes a safe file name from what a report is of. That can come
// from the network (a client's address) or the command line, so only plain
// characters are kept.
func fileName(name string) string {
	safe := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_':
			return r
		}
		return '-'
	}, name)
	for strings.Contains(safe, "--") {
		safe = strings.ReplaceAll(safe, "--", "-")
	}
	if len(safe) > 100 {
		safe = safe[:100]
	}
	// No leading dot (a hidden file) or dash (read as an option).
	if safe = strings.Trim(safe, ".-"); safe == "" {
		return "report"
	}
	return safe
}

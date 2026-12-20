package main

// Everything Clavesight says to the person running it, apart from the
// reports, goes through the writers here (or destination.messages), which
// remove control characters: a message can quote a machine that was
// scanned. messages_test.go fails if a file writes to os.Stderr itself.

import (
	"io"
	"os"

	"github.com/clavesight/clavesight/internal/render/output"
	"golang.org/x/term"
)

var (
	// stderr takes errors, warnings, progress and usage text.
	stderr = output.Terminal(standard{&os.Stderr})
	// stdout takes lines that are not a report or a file's contents.
	stdout = output.Terminal(standard{&os.Stdout})
)

// watched says whether a person can see the messages as they appear: standard
// error is a terminal. It is a variable so that tests can say that it is.
var watched = func() bool { return term.IsTerminal(int(os.Stderr.Fd())) }

// redraw writes text over the line the cursor is on, which must be on a
// terminal (see watched). Only the return to the start of the line is written
// as it is: the text is cleaned like any message.
func redraw(text string) {
	_, _ = io.WriteString(standard{&os.Stderr}, "\r")
	_, _ = io.WriteString(stderr, text)
}

// standard writes to whichever file os.Stdout or os.Stderr is at the time,
// not at start-up, so that a test can redirect them.
type standard struct{ file **os.File }

func (s standard) Write(p []byte) (int, error) { return (*s.file).Write(p) }

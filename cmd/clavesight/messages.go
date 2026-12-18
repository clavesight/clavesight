package main

// Everything Clavesight says to the person running it, apart from the
// reports, goes through the writers here (or destination.messages), which
// remove control characters: a message can quote a machine that was
// scanned. messages_test.go fails if a file writes to os.Stderr itself.

import (
	"os"

	"github.com/clavesight/clavesight/internal/render/output"
)

var (
	// stderr takes errors, warnings, progress and usage text.
	stderr = output.Terminal(standard{&os.Stderr})
	// stdout takes lines that are not a report or a file's contents.
	stdout = output.Terminal(standard{&os.Stdout})
)

// standard writes to whichever file os.Stdout or os.Stderr is at the time,
// not at start-up, so that a test can redirect them.
type standard struct{ file **os.File }

func (s standard) Write(p []byte) (int, error) { return (*s.file).Write(p) }

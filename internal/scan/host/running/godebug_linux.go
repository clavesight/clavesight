//go:build linux

package running

// The GODEBUG setting of a program written in Go, read from its environment.
// A Go program's TLS depends on its GODEBUG settings (a program built with
// "tlsmlkem=0" offers no ML-KEM, unless it is run with GODEBUG=tlsmlkem=1),
// and the defaults built into the program (package goprog) are not what it
// does when it runs with the variable set.
//
// An environment can hold passwords and keys, so this is deliberately narrow:
//
//   - only the environment of a program that is a Go program (it has Go's
//     build information) is opened;
//   - it is read through a small buffer and every entry but GODEBUG is dropped
//     as soon as it has been looked at, so nothing else is kept;
//   - what is kept of GODEBUG is only its well-formed "name=value" settings,
//     in a short string, so that nothing else can be carried into a report
//     by being written there;
//   - reading it needs root: without it, another user's environment cannot
//     be opened and the program is judged by its defaults.

import (
	"bufio"
	"bytes"
	"debug/buildinfo"
	"io"
	"os"
	"regexp"
	"strings"
)

// maxGODEBUG is the most of a GODEBUG setting that is kept. Real settings are
// a few dozen bytes.
const maxGODEBUG = 512

// maxEnvironment is the most of one environment that is read, to stop on a
// process that has a strange one.
const maxEnvironment = 8 << 20

// godebugSetting is one setting as Go writes them: a name and a value of
// letters, digits and a few signs.
var godebugSetting = regexp.MustCompile(`^[A-Za-z0-9_]+=[A-Za-z0-9_.+-]*$`)

// isGoProgram says whether the program a /proc folder runs was built with Go,
// as Go's build information says, which is read without running it.
func isGoProgram(folder string) bool {
	file, err := os.Open(folder + "/exe")
	if err != nil {
		return false
	}
	defer file.Close()
	_, err = buildinfo.Read(file)
	return err == nil
}

// readGODEBUG gives the GODEBUG setting in the environment of the process in a
// /proc folder, or "" if there is none. It first checks that the process runs
// a Go program; unread means it does, and its environment could not be opened.
func readGODEBUG(folder string) (setting string, unread bool) {
	if !isGoProgram(folder) {
		return "", false
	}
	file, err := os.Open(folder + "/environ")
	if err != nil {
		return "", true
	}
	defer file.Close()
	return godebugOf(io.LimitReader(file, maxEnvironment)), false
}

// godebugOf reads an environment (entries ended by a zero byte) and gives the
// settings of its first GODEBUG entry, as the Go program itself takes the
// first. Every other entry is read past and forgotten: only a small buffer of
// the environment is held at a time, and none of it is kept.
func godebugOf(environment io.Reader) string {
	entries := bufio.NewScanner(environment)
	// The system allows 128 KiB for one entry. A longer one is not an
	// environment of a normal program: nothing is taken from it.
	entries.Buffer(make([]byte, 0, 4096), maxEntry)
	entries.Split(splitAtZero)
	for entries.Scan() {
		if value, ok := strings.CutPrefix(entries.Text(), "GODEBUG="); ok {
			return cleanGODEBUG(value)
		}
	}
	return ""
}

// maxEntry is the longest entry of an environment that is looked at.
const maxEntry = 256 << 10

// splitAtZero is a bufio.SplitFunc for entries ended by a zero byte, the last
// of which may have none.
func splitAtZero(data []byte, atEOF bool) (advance int, token []byte, err error) {
	if atEOF && len(data) == 0 {
		return 0, nil, nil
	}
	if i := bytes.IndexByte(data, 0); i >= 0 {
		return i + 1, data[:i], nil
	}
	if atEOF {
		return len(data), data, nil
	}
	return 0, nil, nil
}

// cleanGODEBUG keeps the well-formed settings of a GODEBUG value, in order
// and no more than maxGODEBUG bytes of them: anything else (which Go would
// ignore) is dropped, so that nothing but settings reaches a report.
func cleanGODEBUG(value string) string {
	var kept []string
	size := 0
	for _, item := range strings.Split(value, ",") {
		item = strings.TrimSpace(item)
		if !godebugSetting.MatchString(item) {
			continue
		}
		if size += len(item) + 1; size > maxGODEBUG {
			break
		}
		kept = append(kept, item)
	}
	return strings.Join(kept, ",")
}

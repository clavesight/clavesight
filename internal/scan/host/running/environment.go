package running

// The environment of a running program, where it can change what the program
// does with cryptography (runtime.go says which variables). First among them
// is the GODEBUG setting of a program written in Go. A Go program's TLS depends on its GODEBUG settings (a
// program built with "tlsmlkem=0" offers no ML-KEM, unless it is run with
// GODEBUG=tlsmlkem=1), and the defaults built into the program (package
// goprog) are not what it does when it runs with the variable set.
//
// An environment can hold passwords and keys, so this is deliberately narrow:
//
//   - only the environment of a program that has such a variable to read (a
//     Go program, a Java one, one that uses OpenSSL) is opened;
//   - every other entry is dropped as soon as it has been looked at;
//   - of Java's options only the properties named in runtime.go are kept;
//   - what is kept of GODEBUG is only its well-formed "name=value" settings,
//     in a short string, so that nothing else can be carried into a report
//     by being written there.
//
// How the environment is got differs: a /proc file on Linux
// (godebug_linux.go), the kernel's copy on FreeBSD (godebug_freebsd.go) and
// the process's own memory on Windows (godebug_windows.go). Reading another
// user's needs root or administrator rights.

import (
	"bufio"
	"bytes"
	"debug/buildinfo"
	"io"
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

// isGoFile says whether a program file was built with Go, as Go's build
// information says, which is read without running it.
func isGoFile(path string) bool {
	_, err := buildinfo.ReadFile(path)
	return err == nil
}

// environmentValues reads an environment (entries ended by a zero byte) and
// gives the values of the wanted variables, each from its first entry, as
// programs themselves take the first. Every other entry is read past and
// forgotten, and none of it is kept. anyCase matches names in any case, as
// Windows does.
func environmentValues(environment io.Reader, anyCase bool, wanted []string) map[string]string {
	values := map[string]string{}
	entries := bufio.NewScanner(environment)
	// The system allows 128 KiB for one entry. A longer one is not an
	// environment of a normal program: nothing is taken from it.
	entries.Buffer(make([]byte, 0, 4096), maxEntry)
	entries.Split(splitAtZero)
	for len(values) < len(wanted) && entries.Scan() {
		name, value, ok := strings.Cut(entries.Text(), "=")
		if !ok {
			continue
		}
		for _, want := range wanted {
			if _, have := values[want]; !have && (name == want || anyCase && strings.EqualFold(name, want)) {
				values[want] = value
			}
		}
	}
	return values
}

// godebugOf gives the settings of an environment's GODEBUG.
func godebugOf(environment io.Reader, anyCase bool) string {
	return cleanGODEBUG(environmentValues(environment, anyCase, []string{"GODEBUG"})["GODEBUG"])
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

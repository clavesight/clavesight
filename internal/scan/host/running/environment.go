package running

// The environment of a running program, where it can change what the program
// does with cryptography (GODEBUG=tlsmlkem=0 switches ML-KEM off in a program
// written in Go).
//
// An environment can hold passwords and keys, so this is deliberately narrow:
//
//   - only the environment of a program that takes notice of a setting some
//     check asked for (processreport.StartSetting) is opened;
//   - every other entry is dropped as soon as it has been looked at.
//
// How the environment is got differs: a /proc file on Linux
// (environment_linux.go), the kernel's copy on FreeBSD
// (environment_freebsd.go) and the process's own memory on Windows
// (environment_windows.go). Reading another user's needs root or
// administrator rights.

import (
	"bufio"
	"bytes"
	"io"
	"strings"
)

// maxEnvironment is the most of one environment that is read, to stop on a
// process that has a strange one.
const maxEnvironment = 8 << 20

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

//go:build linux

package running

import (
	"io"
	"os"
	"strings"
)

// linuxEnvironment opens the environment of the process in a /proc folder.
func linuxEnvironment(folder string) environmentOpener {
	return func() (io.Reader, func(), error) {
		file, err := os.Open(folder + "/environ")
		if err != nil {
			return nil, nil, err
		}
		return file, func() { file.Close() }, nil
	}
}

// startFolder is the folder a process was started in, "" if it cannot be told.
func startFolder(folder string) string {
	cwd, _ := os.Readlink(folder + "/cwd")
	if !strings.HasPrefix(cwd, "/") {
		return ""
	}
	return cwd
}

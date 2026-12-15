// Package version says which release of clavesight is running.
//
// A release build has its version stamped in when it is built:
//
//	go build -ldflags "-X github.com/clavesight/clavesight/internal/util/version.Version=v0.1.0" ...
//
// (the GitHub workflow does this for a tag). Without that, Go itself may know
// the version (a program installed with "go install ...@v0.1.0"), and
// otherwise this is a development build, shown with the git commit if Go
// recorded one.
package version

import (
	"runtime"
	"runtime/debug"
	"strings"
)

// Version is set when the program is built (see above). It is empty in a
// development build.
var Version = ""

// String returns the version: "v0.1.0", or "dev" for a development build,
// with the commit when it is known ("dev (commit 1a2b3c4d5e6f, modified)").
func String() string {
	if Version != "" {
		return Version
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "dev"
	}
	// Go gives a build from a git checkout a made-up version that starts
	// "v0.0.0-"; that is a development build, shown with its commit below.
	if v := info.Main.Version; v != "" && v != "(devel)" && !strings.HasPrefix(v, "v0.0.0-") {
		return v
	}
	commit, modified := "", false
	for _, setting := range info.Settings {
		switch setting.Key {
		case "vcs.revision":
			commit = setting.Value
		case "vcs.modified":
			modified = setting.Value == "true"
		}
	}
	if commit == "" {
		return "dev"
	}
	if len(commit) > 12 {
		commit = commit[:12]
	}
	if modified {
		return "dev (commit " + commit + ", modified)"
	}
	return "dev (commit " + commit + ")"
}

// Full is the line printed by "clavesight -version": the version, then the
// Go version and system the program was built for.
func Full() string {
	return "clavesight " + String() + " (" + runtime.Version() + " " + runtime.GOOS + "/" + runtime.GOARCH + ")"
}

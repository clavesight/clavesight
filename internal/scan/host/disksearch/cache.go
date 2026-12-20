package disksearch

// This file decides which folders are caches, which the disk search leaves
// out unless --include-caches is given.
//
// A cache holds copies a program keeps to save time: downloaded modules,
// build results, thumbnails. They are not installed software, nothing is
// run from them as a service, and the program that made them can make them
// again. On a developer's machine they can hold hundreds of old programs
// (Go's module cache keeps every Go toolchain ever downloaded), which
// would bury what is really installed. Home folders themselves are still
// searched: services and tools are run from them too (an application
// under /home/app, an editor's server).

import (
	"path/filepath"
	"strings"
)

// cacheReason says whether a folder is a cache, and if so the reason
// shown in the report's list of folders left out.
func cacheReason(path string) (string, bool) {
	// Compare with forward slashes and, for Windows and macOS, without
	// caring about upper or lower case.
	folder := strings.ToLower(filepath.ToSlash(path))
	name := folder[strings.LastIndex(folder, "/")+1:]

	reason := ""
	switch {
	case name == ".cache":
		// Linux and the BSDs (XDG), holding Go's build cache, pip's,
		// and most others.
		reason = "a cache"
	case strings.HasSuffix(folder, "/go/pkg/mod"):
		// Go's module cache ($GOPATH/pkg/mod), with every downloaded
		// module and Go toolchain.
		reason = "Go's module cache"
	case strings.HasSuffix(folder, "/library/caches"):
		// macOS: each user's caches, and the system's.
		reason = "a cache"
	case strings.HasSuffix(folder, "/appdata/local/temp"),
		strings.HasSuffix(folder, "/appdata/local/go-build"),
		strings.HasSuffix(folder, "/appdata/local/pip/cache"),
		strings.HasSuffix(folder, "/appdata/local/npm-cache"):
		// Windows: each user's temporary folder and the usual caches.
		reason = "a cache"
	default:
		return "", false
	}
	return reason + ": --include-caches searches it", true
}

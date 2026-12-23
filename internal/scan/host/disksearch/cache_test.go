package disksearch

import (
	"strings"
	"testing"
)

// TestCacheReason: the usual caches of each system are known by the ends of
// their paths, in any capitals, and folders with names like theirs are not.
func TestCacheReason(t *testing.T) {
	const other = "a cache: --include-caches searches it"
	for path, want := range map[string]string{
		"/home/user/.cache":                     other,
		"/home/user/go/pkg/mod":                 "Go's module cache: --include-caches searches it",
		"/Users/user/Library/Caches":            other,
		"C:/Users/user/AppData/Local/Temp":      other,
		"C:/Users/user/AppData/Local/go-build":  other,
		"C:/Users/user/AppData/Local/pip/Cache": other,
		"C:/Users/user/AppData/Local/npm-cache": other,
		"/home/user/cache":                      "",
		"/home/user/pkg/mod":                    "",
		"/usr/library":                          "",
		"C:/Users/user/AppData/Local":           "",
		"C:/Temp":                               "",
	} {
		if got, is := cacheReason(path); got != want || is != (want != "") {
			t.Errorf("%s: %q (%v), want %q", path, got, is, want)
		}
		if got, _ := cacheReason(strings.ToUpper(path)); got != want {
			t.Errorf("%s in capitals: %q, want %q", path, got, want)
		}
	}
}

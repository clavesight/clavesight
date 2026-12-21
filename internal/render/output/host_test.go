package output

import (
	"strings"
	"testing"
)

// TestSkippedTextCountsCaches checks that many cache folders are counted
// while other folders, and a lone cache, are named.
func TestSkippedTextCountsCaches(t *testing.T) {
	cache := func(path string) string { return path + " (a cache: --include-caches searches it)" }
	got := skippedText([]string{cache("/a/.cache"), cache("/b/.cache"), cache("/c/.cache"), "/srv (left out with --skip-path)"})
	want := "/srv (left out with --skip-path); 3 caches (`--include-caches` searches them)"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if got := skippedText([]string{cache("/a/.cache")}); !strings.Contains(got, "/a/.cache") {
		t.Errorf("a lone cache was not named: %q", got)
	}
}

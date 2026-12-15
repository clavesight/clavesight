package libraries

import (
	"strconv"
	"strings"
	"testing"
)

// A library's users are counted, with the first ten named.
func TestLinkedByText(t *testing.T) {
	if got := linkedByText(nil); got != "" {
		t.Errorf("none: %q", got)
	}
	paths := []string{}
	for i := range 12 {
		paths = append(paths, "/usr/bin/p"+strconv.Itoa(i))
	}
	got := linkedByText(paths)
	if !strings.HasPrefix(got, "12 programs or modules: /usr/bin/p0, ") || !strings.HasSuffix(got, "/usr/bin/p9, ...") {
		t.Errorf("twelve: %q", got)
	}
}

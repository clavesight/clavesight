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

// AWS-LC offers ML-KEM by itself from 1.68.0, but not in its FIPS branches.
func TestAWSLCOffersMLKEM(t *testing.T) {
	for version, want := range map[string]bool{"1.36.0": false, "1.67.0": false, "1.68.0": true, "2.0.18": false, "3.0.0": false, "4.0.0": true, "5.14.0": true, "": false} {
		if awsLCOffersMLKEM(version) != want {
			t.Errorf("%q", version)
		}
	}
}

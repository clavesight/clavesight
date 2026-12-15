package java

import "testing"

// TestNewerVersion checks the version order used for Java installations.
func TestNewerVersion(t *testing.T) {
	for _, test := range []struct {
		a, b  string
		newer bool
	}{{"27.0.1", "21.0.13.1", true}, {"21.0.13.1", "21.0.13", true}, {"1.8.0_481", "1.8.0_471", true},
		{"17.0.19", "21.0.1", false}, {"", "11", false}} {
		if got := newerVersion(test.a, test.b); got != test.newer {
			t.Errorf("newerVersion(%q, %q) = %v", test.a, test.b, got)
		}
	}
}

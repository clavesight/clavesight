package output

import "testing"

// TestFindingLevels: each line of the compliant findings gets the level of
// the verdict it ends with, and on a web page only that verdict word is
// coloured, never a bracket that is part of a name.
func TestFindingLevels(t *testing.T) {
	cases := []struct {
		line, level, html string
	}{
		{"Key exchange group: secp256r1 (P-256) (recommended)", levelGood,
			`Key exchange group: secp256r1 (P-256) (<span class="good">recommended</span>)`},
		{"2 key exchanges: a, b (acceptable; sntrup761: post-quantum, but not NIST-standardised)", levelFair,
			`2 key exchanges: a, b (<span class="fair">acceptable</span>; sntrup761: post-quantum, but not NIST-standardised)`},
	}
	for _, c := range cases {
		if got := compliantLevel(c.line); got != c.level {
			t.Errorf("compliantLevel(%q) = %q, want %q", c.line, got, c.level)
		}
		if got := htmlText(markFindingVerdict(c.level, c.line)); got != c.html {
			t.Errorf("marked %q\n got %s\nwant %s", c.line, got, c.html)
		}
	}
	// A non-compliant line has no verdict word, so nothing is marked.
	line := "5 key exchanges: a, b (quantum-vulnerable)"
	if got := markFindingVerdict(levelBad, line); got != line {
		t.Errorf("a non-compliant line was changed: %q", got)
	}
}

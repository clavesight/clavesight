package mdtext

import "testing"

func TestEscape(t *testing.T) {
	for text, want := range map[string]string{
		"10.0.0.1:443 (www.example.org) a-b": "10.0.0.1:443 (www.example.org) a-b", // left readable
		"[a](b) ![c](d)":                     `\[a\](b) \!\[c\](d)`,
		"<b>x</b> & `y`":                     "\\<b\\>x\\</b\\> \\& \\`y\\`",
		"a|b *c* _d_ ~e~ #f":                 `a\|b \*c\* \_d\_ \~e\~ \#f`,
		`back\slash`:                         `back\\slash`,
		"two\nlines\x1b[2J":                  `two lines \[2J`,
	} {
		if got := Escape(text); got != want {
			t.Errorf("Escape(%q) = %q, want %q", text, got, want)
		}
	}
}

// TestEscapeLineStart: text that starts a line must not become a bullet, a
// rule, a numbered item or a code block.
func TestEscapeLineStart(t *testing.T) {
	for text, want := range map[string]string{
		"- item":         `\- item`,
		"+ item":         `\+ item`,
		"---":            `\---`,
		"===":            `\===`,
		"1. one":         `1\. one`,
		"12) twelve":     `12\) twelve`,
		"    code":       "code",
		"-1 is a number": `\-1 is a number`,
		"10.0.0.1":       "10.0.0.1", // an address is not a numbered item
		"3.5.10 is ok":   "3.5.10 is ok",
		"a - b":          "a - b",
	} {
		if got := Escape(text); got != want {
			t.Errorf("Escape(%q) = %q, want %q", text, got, want)
		}
	}
}

// TestEscapeUnderscores: an underscore inside a word is left alone, as it
// cannot start emphasis; one at the edge of a word is escaped.
func TestEscapeUnderscores(t *testing.T) {
	for text, want := range map[string]string{
		"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
		"_start end_ a__b":                      `\_start end\_ a\_\_b`,
		"_emphasis_":                            `\_emphasis\_`,
		`a\_b`:                                  `a\\\_b`,
	} {
		if got := Escape(text); got != want {
			t.Errorf("Escape(%q) = %q, want %q", text, got, want)
		}
	}
}

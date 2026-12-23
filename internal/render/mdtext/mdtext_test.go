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

// TestEscapeWithCode: a pair of backticks round tame text is a code span;
// anything else is escaped as Escape does.
func TestEscapeWithCode(t *testing.T) {
	for text, want := range map[string]string{
		"run `update-crypto-policies` now":        "run `update-crypto-policies` now",
		"set `ssl_groups = 'X25519MLKEM768'` now": "set `ssl_groups = 'X25519MLKEM768'` now",
		"line 12 (`ssl_ecdh_curve prime256v1`)":   "line 12 (`ssl_ecdh_curve prime256v1`)",
		"two `a` and `b_c` spans":                 "two `a` and `b_c` spans",
		"`first` at the start":                    "`first` at the start",
		"`  padded  ` span":                       "`padded` span",
		// Not tame: not a span, so escaped.
		"a `[click](javascript:x)` b": "a \\`\\[click\\](javascript:x)\\` b",
		"set `a|b` in <x>":            "set \\`a\\|b\\` in \\<x\\>",
		"a `*bold*` b":                "a \\`\\*bold\\*\\` b",
		"a `_lead` b":                 "a \\`\\_lead\\` b",
		"a `two\nlines` span":         "a \\`two lines\\` span",
		"lone ` backtick":             "lone \\` backtick",
		"empty `` pair":               "empty \\`\\` pair",
		"`   ` blank is not a span":   "\\`   \\` blank is not a span",
		// A backtick in scanned text must not pair with another across the
		// words between them, and a later pair still can.
		"evil `code | cell [x](y) <b> evil `code | cell and `ok`": "evil \\`code \\| cell \\[x\\](y) \\<b\\> evil \\`code \\| cell and `ok`",
		"forged \uE0F00\uE0F1 and `real`":                         "forged 0 and `real`",
		"- `x` is not a bullet":                                   `\- ` + "`x`" + " is not a bullet",
	} {
		if got := EscapeWithCode(text); got != want {
			t.Errorf("EscapeWithCode(%q) = %q, want %q", text, got, want)
		}
	}
}

// TestEscapeEdges: the ends of each range and of the text, where a rule is
// most easily one character out.
func TestEscapeEdges(t *testing.T) {
	for text, want := range map[string]string{
		"a\x7fb\u009bc\u00a0d é": "a b c\u00a0d é", // delete and the C1 controls go; what follows them stays
		"1.":                     `1\.`,            // a numbered item with nothing in it
		"09. x":                  `09\. x`,
		"90) x":                  `90\) x`,
		"1.x":                    "1.x",
		"1: x":                   "1: x",
		". x":                    ". x",
		"12":                     "12",
		":1. x":                  ":1. x",
		"a_z_A_Z_0_9_a":          "a_z_A_Z_0_9_a",
		"a_{_a":                  `a\_{\_a`,
		"_":                      `\_`,
	} {
		if got := Escape(text); got != want {
			t.Errorf("Escape(%q) = %q, want %q", text, got, want)
		}
	}
	for text, want := range map[string]string{
		"`a__b`": "\\`a\\_\\_b\\`", // not tame, though each _ is inside the word
		"`a_`":   "\\`a\\_\\`",
		"`_`":    "\\`\\_\\`",
		"none":   "none",
		"":       "",
	} {
		if got := EscapeWithCode(text); got != want {
			t.Errorf("EscapeWithCode(%q) = %q, want %q", text, got, want)
		}
	}
}

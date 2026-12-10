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

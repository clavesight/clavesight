package serviceconf

import (
	"slices"
	"strings"
	"testing"
)

func TestJoinBackslashed(t *testing.T) {
	lines := strings.Split("SSLProtocol all \\\r\n  -SSLv3 \\\n  -TLSv1\nListen 443\nlast \\", "\n")
	joinBackslashed(lines)
	want := []string{"SSLProtocol all  -SSLv3 -TLSv1", "", "", "Listen 443", "last "}
	if !slices.Equal(lines, want) {
		t.Errorf("got %q, want %q", lines, want)
	}
}

func TestJoinCommas(t *testing.T) {
	lines := strings.Split("a.test, # first\n\n# between\n  b.test,\nc.test {\nx\nlast,", "\n")
	joinCommas(lines)
	want := []string{"a.test, b.test, c.test {", "", "# between", "", "", "x", "last,"}
	if !slices.Equal(lines, want) {
		t.Errorf("got %q, want %q", lines, want)
	}
}

func TestJoinContinued(t *testing.T) {
	lines := strings.Split(" starts\na = b,\n# note\n\n c\n\td\ne", "\n")
	joinContinued(lines)
	want := []string{" starts", "a = b, c d", "# note", "", "", "", "e"}
	if !slices.Equal(lines, want) {
		t.Errorf("got %q, want %q", lines, want)
	}
}

func TestJoinFolded(t *testing.T) {
	lines := strings.Split(" starts\nname: a\r\n b\n  c\nother: d", "\n")
	joinFolded(lines)
	want := []string{" starts", "name: ab c", "", "", "other: d"}
	if !slices.Equal(lines, want) {
		t.Errorf("got %q, want %q", lines, want)
	}
}

func TestJoinFirstWords(t *testing.T) {
	for line, want := range map[string]string{
		"tls certfile = /a b": "tls_certfile = /a b", "workgroup = A B": "workgroup = A B", "a=b c d": "a=b c d",
		"# tls certfile = /a": "# tls certfile = /a", "; tls certfile = /a": "; tls certfile = /a", "one two": "one two",
	} {
		if got := joinFirstWords(line); got != want {
			t.Errorf("%q: %q, want %q", line, got, want)
		}
	}
}

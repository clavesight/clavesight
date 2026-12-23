package certinfo

import (
	"crypto/x509/pkix"
	"testing"
)

// TestShortName: the common name is taken whole, with the characters that a
// name written as text has to escape put back.
func TestShortName(t *testing.T) {
	for _, c := range []struct{ name, want string }{
		{"CN=web.example,O=Example", "web.example"},
		{"O=Example,CN=web.example", "web.example"},
		{pkix.Name{CommonName: "Example, Inc. Root", Organization: []string{"Example"}}.String(), "Example, Inc. Root"},
		{pkix.Name{CommonName: `a+b "c" \d`, Organization: []string{"Example"}}.String(), `a+b "c" \d`},
		{"OU=Web+CN=web.example,O=Example", "web.example"}, // two parts at one level
		{`O=Made\,CN=up,OU=x`, `O=Made\,CN=up,OU=x`},       // the comma is part of the organisation's name
		{"O=Example,OU=x", "O=Example,OU=x"},
		{"web.example", "web.example"},
		{`CN=ends with \`, `ends with \`},
		{"", ""},
	} {
		if got := ShortName(c.name); got != c.want {
			t.Errorf("ShortName(%q) = %q, want %q", c.name, got, c.want)
		}
	}
}

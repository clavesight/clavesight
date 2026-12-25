package gnutlsrules

import (
	"strings"
	"testing"
)

// As gnutls-cli --list of 3.8.10 answered.
func TestPriority(t *testing.T) {
	for value, want := range map[string][2]bool{
		"":                                  {true, true},
		"NORMAL":                            {false, true},
		"SECURE256":                         {false, true},
		"SUITEB128":                         {false, false},
		"NORMAL:+GROUP-ALL":                 {false, true},
		"normal:+group-x25519-mlkem768":     {true, true},
		"NORMAL:-GROUP-X25519-MLKEM768":     {false, true},
		"NORMAL:-VERS-TLS-ALL:+VERS-TLS1.2": {false, false},
		"NORMAL:!VERS-TLS1.3":               {false, false},
		"NORMAL:-VERS-ALL:+VERS-TLS1.3:+GROUP-X25519-MLKEM768": {true, true},
		"NONE:+VERS-TLS1.3:+GROUP-X25519-MLKEM768":             {true, true},
		"@SYSTEM":                          {true, true},
		"@SYSTEM,NORMAL":                   {true, true},
		"@SYSTEM:-VERS-TLS1.3":             {true, false},
		"@SYSTEM:-GROUP-ALL:+GROUP-X25519": {false, true},
	} {
		if mlKEM, tls13 := Priority(value); mlKEM != want[0] || tls13 != want[1] {
			t.Errorf("%q: ML-KEM %v, TLS 1.3 %v", value, mlKEM, tls13)
		}
	}
}

// As gnutls-serv of 3.8.14 answered, on Fedora (first) and on Arch, but for those
// marked so. "" is a file that lets it offer a post-quantum key exchange.
func TestFile(t *testing.T) {
	const with, without = "NORMAL:+GROUP-X25519-MLKEM768", "asks for no ML-KEM group"
	const noList, noTLS13 = "has no list `@SYSTEM`", "TLS 1.3"
	allow := []string{"override-mode = allowlist", "enabled-version = TLS1.3", "tls-enabled-group = GROUP-X25519"}
	for name, test := range map[string]struct {
		settings     []string
		fedora, arch string
	}{
		"nothing":                 {nil, noList, without},
		"a default":               {[]string{"default-priority-string = " + with}, "", ""},
		"a classical default":     {[]string{"default-priority-string = NORMAL"}, without, without},
		"a default by name":       {[]string{"default-priority-string = @SYSTEM", "@SYSTEM = " + with}, "", ""},
		"the system's list":       {[]string{"@SYSTEM = " + with}, "", without},
		"a classical one":         {[]string{"@SYSTEM = NORMAL"}, without, without},
		"the group off":           {[]string{"default-priority-string = " + with, "tls-disabled-group = GROUP-X25519-MLKEM768"}, "disables", "disables"},
		"TLS 1.3 off":             {[]string{"default-priority-string = " + with, "disabled-version = TLS1.3"}, noTLS13, noTLS13},
		"a list without it":       {allow, without, without},
		"a list with it":          {append(allow[:3:3], "tls-enabled-group = GROUP-X25519-MLKEM768"), "", ""},
		"a list without TLS 1.3":  {[]string{allow[0], "enabled-version = TLS1.2", "tls-enabled-group = GROUP-X25519-MLKEM768"}, noTLS13, noTLS13},
		"enabled but no list":     {[]string{"tls-enabled-group = GROUP-X25519-MLKEM768"}, noList, without},
		"twice, classical last":   {[]string{"default-priority-string = " + with, "default-priority-string = NORMAL"}, without, without},
		"twice, classical first":  {[]string{"default-priority-string = NORMAL", "default-priority-string = " + with}, "", ""},
		"an old version off":      {[]string{"default-priority-string = " + with, "disabled-version = TLS1.0"}, "", ""},                                           // not tried
		"one group of two off":    {[]string{"default-priority-string = " + with + ":+GROUP-SECP256R1-MLKEM768", "tls-disabled-group = X25519-MLKEM768"}, "", ""}, // not tried
		"another list if missing": {[]string{"default-priority-string = @OWN,NORMAL:+GROUP-X25519-MLKEM768"}, "", ""},                                             // not tried
	} {
		for i, want := range []string{test.fedora, test.arch} {
			got := File(test.settings, i == 0)
			if got.Offers != (want == "") || !strings.Contains(got.Why, want) || got.Everyone != (name == "TLS 1.3 off") {
				t.Errorf("%s (system default %v): %+v, want %q", name, i == 0, got, want)
			}
		}
	}
}

package opensslrules

import (
	"strings"
	"testing"
)

// A list has ML-KEM if it names a group with it, or OpenSSL's own list, and does not
// take it out again.
func TestAllowsMLKEM(t *testing.T) {
	for list, want := range map[string]bool{
		"":                                    false,
		"X25519:P-256":                        false,
		"X25519MLKEM768:X25519":               true,
		"*?x25519mlkem768/X25519":             true,
		"DEFAULT":                             true,
		"auto":                                true,
		"DEFAULT:-X25519MLKEM768":             false,
		"-X25519MLKEM768:DEFAULT":             true,
		"DEFAULT:?-X25519MLKEM768:X448":       false,
		"SecP256r1MLKEM768:-X25519MLKEM768":   true,
		"X25519 X25519MLKEM768 (not a group)": true,
	} {
		if got := AllowsMLKEM(list); got != want {
			t.Errorf("%q: %v", list, got)
		}
	}
}

// The first setting that rules post-quantum key exchange out is named, with what to do.
func TestRestricts(t *testing.T) {
	for name, test := range map[string]struct {
		settings []string
		want     string // the setting, "" for none
		fix      string
	}{
		"nothing set":             {nil, "", ""},
		"groups":                  {[]string{"MinProtocol = TLSv1.2", "Groups = X25519"}, "Groups = X25519", "X25519MLKEM768"},
		"the older name":          {[]string{"Curves = P-256"}, "Curves = P-256", "X25519MLKEM768"},
		"a name used twice":       {[]string{"TLS.MaxProtocol = TLSv1.2"}, "TLS.MaxProtocol = TLSv1.2", "TLSv1.3"},
		"TLS 1.3 as the highest":  {[]string{"MaxProtocol = TLSv1.3"}, "", ""},
		"a variable":              {[]string{"Groups = $ENV::GROUPS"}, "", ""},
		"no value":                {[]string{"Groups"}, "", ""},
		"Protocol without it":     {[]string{"Protocol = ALL, -TLSv1.3"}, "Protocol = ALL, -TLSv1.3", "TLSv1.3"},
		"Protocol with it again":  {[]string{"Protocol = -ALL, TLSv1.3"}, "", ""},
		"Protocol, other version": {[]string{"Protocol = TLSv1.2"}, "", ""},
	} {
		got, found := Restricts(test.settings)
		if found != (test.want != "") || got.Setting != test.want || !strings.Contains(got.Fix, test.fix) || found && !strings.Contains(got.Why, test.want) {
			t.Errorf("%s: %+v, found %v", name, got, found)
		}
	}
}

// Which lists have ML-KEM groups and no other.
func TestOnlyMLKEM(t *testing.T) {
	for list, want := range map[string]bool{
		"X25519MLKEM768": true, "x25519mlkem768 SecP256r1MLKEM768": true, "*X25519MLKEM768/?SecP384r1MLKEM1024:MLKEM768": true,
		"X25519MLKEM768:X25519": false, "X25519": false, "": false, "auto": false, "DEFAULT": false,
		"X25519MLKEM768:-X25519MLKEM768": false, "X25519MLKEM768:$more": false,
	} {
		if OnlyMLKEM(list) != want {
			t.Errorf("OnlyMLKEM(%q) is not %v", list, want)
		}
	}
}

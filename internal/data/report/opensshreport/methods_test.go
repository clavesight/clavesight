package opensshreport

import "testing"

// TestMethodsTakeKeys: the values are ones that "sshd -T" of OpenSSH 10.2 takes.
func TestMethodsTakeKeys(t *testing.T) {
	for value, want := range map[string]bool{
		"":                             false,
		"any":                          true,
		"publickey":                    true,
		"password":                     false,
		"publickey,password password":  true,
		"password\tpassword,publickey": true,
		`password" "publickey`:         true, // each in quotes, of which the first and last are gone
		"publickey:x":                  true,
		"keyboard-interactive:pam":     false,
		"hostbased,password":           false,
	} {
		if got := MethodsTakeKeys(value); got != want {
			t.Errorf("%q: %v", value, got)
		}
	}
}

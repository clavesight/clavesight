package servicesettings

import "testing"

// As gnutls-cli --list of 3.8.10 answered.
func TestGnuTLSPriority(t *testing.T) {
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
		if mlKEM, tls13 := gnuTLSPriority(value); mlKEM != want[0] || tls13 != want[1] {
			t.Errorf("%q: ML-KEM %v, TLS 1.3 %v", value, mlKEM, tls13)
		}
	}
}

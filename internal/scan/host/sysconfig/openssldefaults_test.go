package sysconfig

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/opensslrules"
)

// openssl.cnf is judged by the section its chain of names leads to.
func TestOpenSSLRestriction(t *testing.T) {
	chain := "openssl_conf = a\n[a]\nssl_conf = b\n[b]\nsystem_default = c\n[c]\n"
	for name, test := range map[string]struct{ text, want string }{
		"groups without ML-KEM": {chain + "Groups = X25519:P-256\n", "allows no ML-KEM group"},
		"groups with it":        {chain + "Groups = X25519MLKEM768:X25519\n", ""},
		"the default list":      {chain + "Groups = DEFAULT\n", ""},
		"TLS 1.3 off":           {chain + "MaxProtocol = TLSv1.2\n", "switches TLS 1.3 off"},
		"nothing leads to it":   {"[other]\nGroups = X25519\n", ""},
		"commented out":         {chain + "# Groups = X25519\n", ""},
		"a variable":            {chain + "Groups = $ENV::GROUPS\n", ""},
	} {
		folder := t.TempDir()
		if err := os.WriteFile(filepath.Join(folder, "openssl.cnf"), []byte(test.text), 0o600); err != nil {
			t.Fatal(err)
		}
		config, err := ReadOpenSSLConfig("", folder)
		if err != nil || config == nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got, found := opensslrules.Restricts(SettingTexts(config.Defaults)); found != (test.want != "") || !strings.Contains(got.Why, test.want) || found != (got.Fix != "") {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

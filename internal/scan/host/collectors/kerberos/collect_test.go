package kerberos

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
)

// The policy's own list is left to the policy, and a list with no type in it is left out.
func TestCollect(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	for name, text := range map[string]string{
		"etc/krb5.conf":                   "includedir /etc/krb5.conf.d/\n[libdefaults]\ndefault_tkt_enctypes = DEFAULT -aes -camellia -des3\ndefault_tgs_enctypes = nonsense\n",
		"etc/krb5.conf.d/crypto-policies": "[libdefaults]\npermitted_enctypes = aes256-cts\n",
		"etc/krb5kdc/kdc.conf":            "[realms]\nA = {\nsupported_enctypes = aes256-sha2:normal\n}\n",
	} {
		full := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	report := &hostreport.Report{}
	Collector{}.Collect(report, root, nil)
	if len(report.Kerberos) != 2 {
		t.Fatalf("got %+v", report.Kerberos)
	}
	login, keys := report.Kerberos[0], report.Kerberos[1]
	if login.Name != "default_tkt_enctypes" || len(login.Types) != 1 || login.Types[0].Name != "arcfour-hmac" || login.Types[0].Primitives[0] != "RC4" {
		t.Errorf("login: %+v", login)
	}
	if keys.Realm != "A" || len(keys.Types) != 1 || keys.Types[0].Name != "aes256-cts-hmac-sha384-192" {
		t.Errorf("keys: %+v", keys)
	}
	if login.Server || !keys.Server || login.Container != "" {
		t.Errorf("whose they are: %+v %+v", login, keys)
	}
	collectFrom(report, root, "Docker container kdc")
	if len(report.Kerberos) != 4 || report.Kerberos[3].Container != "Docker container kdc" {
		t.Errorf("a container's: %+v", report.Kerberos)
	}
}

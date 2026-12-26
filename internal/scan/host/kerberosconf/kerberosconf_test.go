package kerberosconf

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func write(t testing.TB, root, name, text string) {
	t.Helper()
	full := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Each was tried with MIT Kerberos itself, 2026-12-26.
func TestRead(t *testing.T) {
	t.Parallel()
	const lib, aes256, aes128 = "[libdefaults]\n", "permitted_enctypes = aes256-cts\n", "permitted_enctypes = aes128-cts\n"
	const own = "/etc/krb5.conf"
	for name, test := range map[string]struct {
		files map[string]string
		want  string // name, file, realm and text of each
	}{
		"nothing":               {map[string]string{own: lib + "default_realm = A\n"}, ""},
		"first counts":          {map[string]string{own: lib + aes256 + "[realms]\n" + lib + aes128}, "permitted_enctypes /etc/krb5.conf  aes256-cts|"},
		"all three":             {map[string]string{own: lib + "default_tgs_enctypes=rc4\n\tdefault_tkt_enctypes = \"aes des3\" x\r\n" + aes256}, "permitted_enctypes /etc/krb5.conf  aes256-cts|default_tkt_enctypes /etc/krb5.conf  aes des3|default_tgs_enctypes /etc/krb5.conf  rc4|"},
		"comments":              {map[string]string{own: lib + "#" + aes128 + " ;" + aes128 + "permitted_enctypes = aes256-cts # x\n"}, "permitted_enctypes /etc/krb5.conf  aes256-cts # x|"},
		"final":                 {map[string]string{own: "[libdefaults]*\npermitted_enctypes* = aes\n"}, "permitted_enctypes /etc/krb5.conf  aes|"},
		"no section yet":        {map[string]string{own: aes256 + "  [libdefaults]\n" + aes256}, ""},
		"another section":       {map[string]string{own: "[realms]\nA = {\n" + aes256 + "}\n"}, ""},
		"in a group":            {map[string]string{own: lib + "x = {\n" + aes256 + "}\n" + aes128}, "permitted_enctypes /etc/krb5.conf  aes128-cts|"},
		"other capitals":        {map[string]string{own: lib + "Permitted_Enctypes = aes\n"}, ""},
		"folder":                {map[string]string{own: "includedir /d\n" + lib + aes256, "/d/b.conf": lib + aes256, "/d/a": lib + aes128, "/d/A.bak": lib + aes256, "/d/.a.conf": lib + aes256}, "permitted_enctypes /d/a  aes128-cts|"},
		"include in a section":  {map[string]string{own: lib + "include /z\n" + aes256, "/z": lib + aes128}, "permitted_enctypes /z  aes128-cts|"},
		"included, no section":  {map[string]string{own: lib + "include /z\n" + aes256, "/z": aes128}, "permitted_enctypes /etc/krb5.conf  aes256-cts|"},
		"include after a space": {map[string]string{own: "\tinclude /z\n" + lib + aes256, "/z": lib + aes128}, "permitted_enctypes /etc/krb5.conf  aes256-cts|"},
		"brings itself in":      {map[string]string{own: "include /etc/krb5.conf\ninclude /etc/krb5.conf\n" + lib + aes256}, "permitted_enctypes /etc/krb5.conf  aes256-cts|"},
		"server": {map[string]string{"/etc/krb5kdc/kdc.conf": "[kdcdefaults]\n supported_enctypes = rc4:normal\n[realms]\n A = {\n  supported_enctypes = aes128-cts:normal\n  supported_enctypes = rc4-hmac:normal\n }\n B = {\n  master_key_type = aes256-sha2\n  #supported_enctypes = x\n }\n"},
			"supported_enctypes /etc/krb5kdc/kdc.conf A rc4-hmac:normal server|master_key_type /etc/krb5kdc/kdc.conf B aes256-sha2 server|"},
		"server, and krb5.conf wins": {map[string]string{
			"/etc/krb5kdc/kdc.conf": "[realms]\nA = {\nsupported_enctypes = aes256-cts:normal\nmaster_key_type = aes256-cts\n}\n",
			own:                     "[realms]\nA = {\nsupported_enctypes = rc4-hmac:normal\n}\nOTHER = {\nsupported_enctypes = des3:normal\n}\n"},
			"supported_enctypes /etc/krb5.conf A rc4-hmac:normal server|master_key_type /etc/krb5kdc/kdc.conf A aes256-cts server|"},
		"server, the default realm": {map[string]string{
			"/etc/krb5kdc/kdc.conf": "[kdcdefaults]\nkdc_ports = 88\n", own: lib + "default_realm = B\n[realms]\nB = {\nmaster_key_type = rc4\n}\n"},
			"master_key_type /etc/krb5.conf B rc4 server|"},
		"no server": {map[string]string{own: lib + "default_realm = B\n[realms]\nB = {\nsupported_enctypes = rc4-hmac:normal\n}\n"}, ""},
		"server's own list": {map[string]string{"/etc/krb5kdc/kdc.conf": lib + aes128 + "default_tkt_enctypes = rc4\n", own: lib + aes256},
			"permitted_enctypes /etc/krb5.conf  aes256-cts|permitted_enctypes /etc/krb5kdc/kdc.conf  aes128-cts server|"},
		"server of FreeBSD's package": {map[string]string{"/usr/local/var/krb5kdc/kdc.conf": "[realms]\nA = {\nkdc_ports = 88\n}\n",
			own: "[realms]\nA = {\nmaster_key_type = rc4\n}\n", "/usr/local/etc/krb5.conf": "[realms]\nA = {\nmaster_key_type = aes128-cts\n}\n"},
			"master_key_type /usr/local/etc/krb5.conf A aes128-cts server|"},
		"FreeBSD's package": {map[string]string{"/usr/local/etc/krb5.conf": lib + aes128, own: lib + aes256}, "permitted_enctypes /etc/krb5.conf  aes256-cts|permitted_enctypes /usr/local/etc/krb5.conf  aes128-cts|"},
	} {
		root := t.TempDir()
		for file, text := range test.files {
			write(t, root, file, text)
		}
		got := ""
		for _, value := range Read(root) {
			got += fmt.Sprintf("%s %s %s %s", value.Name, value.File, value.Realm, value.Text)
			if value.Server {
				got += " server"
			}
			got += "|"
		}
		if got != test.want {
			t.Errorf("%s:\n got %s\nwant %s", name, got, test.want)
		}
	}
}

// A server's own list is not the one the machine goes by.
func TestPermits(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	write(t, root, ServerFiles[1], "[libdefaults]\npermitted_enctypes = aes\n")
	if got := Permits(root); got != "" {
		t.Errorf("a server's own: %s", got)
	}
	write(t, root, ClientFiles[0], "[libdefaults]\npermitted_enctypes = aes\n")
	if got := Permits(root); got != ClientFiles[0] {
		t.Errorf("got %s", got)
	}
}

func FuzzRead(f *testing.F) {
	f.Add([]byte("include /etc/krb5.conf\n[realms]\nA = {\n supported_enctypes = \"aes\n}\n}\n[libdefaults\npermitted_enctypes = x"))
	f.Fuzz(func(t *testing.T, data []byte) {
		root := t.TempDir()
		write(t, root, ClientFiles[0], string(data))
		write(t, root, ServerFiles[0], string(data))
		Read(root)
	})
}

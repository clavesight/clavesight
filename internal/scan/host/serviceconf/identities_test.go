package serviceconf

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestLoginCertificates(t *testing.T) {
	root := t.TempDir()
	for file, text := range map[string]string{
		// As nmcli 1.52 writes them.
		"/etc/NetworkManager/system-connections/a.nmconnection":           "[connection]\nid=a\n\n[802-1x]\nca-cert=/ca.pem\nclient-cert=/pki/c 1.pem\neap=tls;\nphase2-client-cert=/pki/two.pem\nprivate-key=/pki/k.pem\nprivate-key-password=secret\n",
		"/run/NetworkManager/system-connections/b.nmconnection":           "[802-1x]\nclient-cert=file:///pki/b.p12\nprivate-key=file:///pki/b.p12\n",
		"/run/NetworkManager/system-connections/c.nmconnection":           "[802-1x]\nclient-cert=pkcs11:token=x\nprivate-key=pkcs11:token=x\n",
		"/etc/wpa_supplicant/w.conf":                                      "ctrl_interface=/run\nnetwork={\n ssid=\"a\"\n client_cert=\"/w/a.pem\" # mine\n private_key=\"/w/a.key\"\n}\nnetwork={\n #client_cert=\"/w/no.pem\"\n private_key=\"/w/b.pfx\"\n}\nnetwork={\n private_key=\"/w/c.key\"\n}\n",
		"/etc/krb5.conf":                                                  "[libdefaults]\n pkinit_anchors = FILE:/etc/ca.crt\n pkinit_identities = FILE:/home/%{uid}/x.pem\n[realms]\n A = {\n  pkinit_identities = FILE:/k/me.pem,/k/me.key\n }\n",
		"/etc/NetworkManager/system-connections/old.nmconnection.rpmsave": "[802-1x]\nclient-cert=/pki/old.pem\n",
		"/run/NetworkManager/system-connections/no-ending":                "[802-1x]\nclient-cert=/pki/old.pem\n",
		"/etc/krb5.conf.d/old.rpmsave":                                    "pkinit_identities = FILE:/k/old.pem\n",
		"/etc/krb5.conf.d/x":                                              "pkinit_identities = PKCS11:opensc.so\npkinit_identities = DIR:/k\n#pkinit_identities = /k/no.pem\n",
		"/var/kerberos/krb5kdc/kdc.conf":                                  "[realms]\n A = {\n  pkinit_identity = FILE:/k/kdc.pem,/k/kdc.key\n }\n",
		"/etc/krb5kdc/kdc.conf":                                           "[realms]\n A = {\n  pkinit_identity = /k/both.pem\n }\n",
	} {
		full := filepath.Join(root, filepath.FromSlash(file))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, test := range map[string]struct {
		read func(string) []NamedCertificate
		want []NamedCertificate
	}{
		"NetworkManager": {NetworkManagerCertificates, []NamedCertificate{
			{"/etc/NetworkManager/system-connections/a.nmconnection", "/pki/c 1.pem", "/pki/k.pem"},
			{"/etc/NetworkManager/system-connections/a.nmconnection", "/pki/two.pem", ""},
			{"/run/NetworkManager/system-connections/b.nmconnection", "/pki/b.p12", "/pki/b.p12"}}},
		"wpa_supplicant": {WPASupplicantCertificates, []NamedCertificate{
			{"/etc/wpa_supplicant/w.conf", "/w/a.pem", "/w/a.key"}, {"/etc/wpa_supplicant/w.conf", "/w/b.pfx", "/w/b.pfx"}}},
		"Kerberos server": {KerberosServerCertificates, []NamedCertificate{
			{"/var/kerberos/krb5kdc/kdc.conf", "/k/kdc.pem", "/k/kdc.key"}, {"/etc/krb5kdc/kdc.conf", "/k/both.pem", ""}}},
		"Kerberos client": {KerberosClientCertificates, []NamedCertificate{{"/etc/krb5.conf", "/k/me.pem", "/k/me.key"}}},
	} {
		if got := test.read(root); !slices.Equal(got, test.want) {
			t.Errorf("%s: got %+v, want %+v", name, got, test.want)
		}
	}
}

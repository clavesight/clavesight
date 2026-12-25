package servicesettings

import (
	"reflect"
	"testing"
)

func TestExim(t *testing.T) {
	const config = "/etc/exim/exim.conf"
	for _, test := range []struct {
		name, config string
		want         []string
	}{
		{"nothing set", "tls_dh_max_bits = 4096\n", []string{}},
		{"ciphers", "tls_require_ciphers = ECDSA:RSA\n", []string{"tls_require_ciphers ECDSA:RSA"}},
		{"auto", "tls_eccurve = auto\n", []string{"tls_eccurve auto"}},
		{"classical", "tls_eccurve = prime256v1\n", []string{"tls_eccurve prime256v1 restricts"}},
		{"ML-KEM named", "tls_eccurve = X25519MLKEM768\n", []string{"tls_eccurve X25519MLKEM768 restricts"}},
		{"a macro", "tls_eccurve = MAIN_CURVE\n", []string{"tls_eccurve MAIN_CURVE"}},
		{"TLS 1.3 off", "openssl_options = +no_sslv3 +no_tlsv1_3\n", []string{"openssl_options +no_sslv3 +no_tlsv1_3 restricts"}},
		{"not offered", "tls_advertise_hosts =\ntls_eccurve = prime256v1\n", []string{}},
		{"after begin", "begin transports\ntls_eccurve = prime256v1\n", []string{}},
		{"local only", "local_interfaces = <; 127.0.0.1 ; ::1\ntls_eccurve = prime256v1\n",
			[]string{"tls_eccurve prime256v1 local restricts"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			write(t, root, "/usr/sbin/exim", "")
			write(t, root, config, test.config)
			if got := found(root); !reflect.DeepEqual(got, test.want) {
				t.Errorf("got %q\nwant %q", got, test.want)
			}
		})
	}
}

func TestProFTPD(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/usr/sbin/proftpd", "")
	const config = "/etc/proftpd.conf"
	const settings = "TLSECDHCurve prime256v1\nTLSProtocol ALL -TLSv1.3\n"
	write(t, root, config, settings)
	if got := found(root); len(got) != 0 {
		t.Errorf("got %q with TLS off", got)
	}

	write(t, root, config, "<IfModule mod_tls.c>\n TLSEngine on\n</IfModule>\n"+settings)
	want := []string{"tlsecdhcurve prime256v1 restricts", "tlsprotocol ALL -TLSv1.3 restricts"}
	if got := found(root); !reflect.DeepEqual(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}

	write(t, root, config, "TLSEngine on\nTLSECDHCurve X25519MLKEM768:prime256v1\nTLSProtocol SSLv23\n")
	want = []string{"tlsecdhcurve X25519MLKEM768:prime256v1", "tlsprotocol SSLv23"}
	if got := found(root); !reflect.DeepEqual(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

func TestOpenLDAP(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/usr/local/libexec/slapd", "")
	write(t, root, "/usr/local/etc/openldap/slapd.conf",
		"TLSCertificateFile /x.pem\nTLSECName prime256v1\nTLSProtocolMin 3.3\n")
	want := []string{"tlsecname prime256v1 restricts", "tlsprotocolmin 3.3"}
	if got := found(root); !reflect.DeepEqual(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}

	// The database takes over from slapd.conf; a long value is folded.
	write(t, root, "/etc/openldap/slapd.d/cn=config.ldif",
		"dn: cn=config\nolcTLSCertificateFile: /x.pem\nolcTLSECName: X25519MLKEM768:pri\n me256v1\n")
	want = []string{"olctlsecname X25519MLKEM768:prime256v1"}
	if got := found(root); !reflect.DeepEqual(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

func TestVsftpd(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/usr/local/libexec/vsftpd", "")
	const config = "/usr/local/etc/vsftpd.conf"
	write(t, root, config, "ssl_tlsv13=NO\n")
	if got := found(root); len(got) != 0 {
		t.Errorf("got %q with TLS off", got)
	}

	write(t, root, config, "ssl_enable=YES\nlisten=YES\nssl_tlsv13=NO\nssl_tlsv1=YES\nssl_ciphers=HIGH\n")
	want := []string{"ssl_tlsv13 NO restricts", "ssl_tlsv1 YES", "ssl_ciphers HIGH"}
	if got := found(root); !reflect.DeepEqual(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}

	write(t, root, config, "ssl_enable=YES\nlisten=YES\nlisten_address=127.0.0.1\nssl_tlsv1_3=NO\n")
	want = []string{"ssl_tlsv1_3 NO local restricts"}
	if got := found(root); !reflect.DeepEqual(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

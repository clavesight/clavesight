package servicesettings

// vsftpd. It has no setting for key exchange groups, so only switching TLS
// 1.3 off can rule ML-KEM out; by default it accepts what OpenSSL does (tried
// with 3.0.5).
//
// Builds spell the version switches differently: "ssl_tlsv1_3" (Red Hat's) or
// "ssl_tlsv13" (FreeBSD's, whose manual gives the other). A build refuses to
// start with the spelling it does not know, so both are read as meant.

import (
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

// VsftpdVersions are the settings that switch a version on or off, with the
// version each is for.
var VsftpdVersions = map[string]string{"ssl_sslv2": "SSLv2", "ssl_sslv3": "SSLv3", "ssl_tlsv1": "TLSv1",
	"ssl_tlsv1_1": "TLSv1.1", "ssl_tlsv11": "TLSv1.1", "ssl_tlsv1_2": "TLSv1.2", "ssl_tlsv12": "TLSv1.2",
	"ssl_tlsv1_3": "TLSv1.3", "ssl_tlsv13": "TLSv1.3"}

var vsftpd = service{
	names:   []string{servicereport.Vsftpd},
	ciphers: listIn("ssl_ciphers"),
	restriction: func(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
		if VsftpdVersions[s.Name] == "TLSv1.3" && !IsOn(s.Value) {
			return noTLS13, "set it to `YES`, or remove the line"
		}
		return "", ""
	},
	versions: func(s servicereport.Setting) []string {
		if version, known := VsftpdVersions[s.Name]; known && IsOn(s.Value) {
			return []string{version}
		}
		return nil
	},
}

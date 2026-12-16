package servicesettings

// vsftpd. It has no setting for key exchange groups, so only switching TLS
// 1.3 off can rule ML-KEM out; by default it accepts what OpenSSL does (tried
// with 3.0.5).
//
// Builds spell the version switches differently: "ssl_tlsv1_3" (Red Hat's) or
// "ssl_tlsv13" (FreeBSD's, whose manual gives the other). A build refuses to
// start with the spelling it does not know, so both are read as meant.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

// vsftpdVersions are the settings that switch a version on or off, with the
// version each is for.
var vsftpdVersions = map[string]string{"ssl_sslv2": "SSLv2", "ssl_sslv3": "SSLv3", "ssl_tlsv1": "TLSv1",
	"ssl_tlsv1_1": "TLSv1.1", "ssl_tlsv11": "TLSv1.1", "ssl_tlsv1_2": "TLSv1.2", "ssl_tlsv12": "TLSv1.2",
	"ssl_tlsv1_3": "TLSv1.3", "ssl_tlsv13": "TLSv1.3"}

var vsftpd = service{
	names: []string{serviceconf.Vsftpd.Name},
	read:  readVsftpd,
	restriction: func(s hostreport.ServiceSetting, _ []hostreport.ServiceSetting) (why, fix string) {
		if vsftpdVersions[s.Name] == "TLSv1.3" && !isOn(s.Value) {
			return noTLS13, "set it to YES, or remove the line"
		}
		return "", ""
	},
	versions: func(s hostreport.ServiceSetting) []string {
		if version, known := vsftpdVersions[s.Name]; known && isOn(s.Value) {
			return []string{version}
		}
		return nil
	},
}

// readVsftpd gives the TLS settings of a vsftpd that has TLS on.
func readVsftpd(root string) []hostreport.ServiceSetting {
	found := []hostreport.ServiceSetting{}
	layout := serviceconf.Vsftpd
	if !installed(root, layout.Programs) {
		return found
	}
	for _, config := range layout.Open(root) {
		values := effective{}
		values.add(config, func(word string) string { return word })
		if !isOn(values["ssl_enable"].Value) {
			continue // no TLS, the default
		}
		local := vsftpdLocalOnly(values)
		names := []string{}
		for name := range values {
			if _, version := vsftpdVersions[name]; version || name == "ssl_ciphers" || name == "ssl_ciphersuites" {
				names = append(names, name)
			}
		}
		slices.SortFunc(names, func(a, b string) int { return values[a].Line - values[b].Line })
		for _, name := range names {
			s := values[name]
			s.Service, s.Programs, s.LocalOnly = layout.Name, layout.Programs, local
			found = append(found, s)
		}
	}
	return found
}

// vsftpdLocalOnly says whether every protocol it listens on by itself is kept
// to this machine. Started by inetd, it says nothing about that.
func vsftpdLocalOnly(values effective) bool {
	listens := false
	for listen, address := range map[string]string{"listen": "listen_address", "listen_ipv6": "listen_address6"} {
		if !isOn(values[listen].Value) {
			continue
		}
		listens = true
		if a := strings.TrimSpace(values[address].Value); a == "" || !localOnly(a) {
			return false
		}
	}
	return listens
}

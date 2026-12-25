package servicesettings

// Dovecot. Its own defaults leave ML-KEM to OpenSSL, so only what is written
// can rule it out.

import (
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

var dovecot = service{
	names:   []string{servicereport.Dovecot},
	ciphers: listIn("ssl_cipher_list"),
	groups:  groupsIn("ssl_curve_list"),
	restriction: func(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
		if s.Name == "ssl_curve_list" {
			return groupList(s.Value)
		}
		return "", ""
	},
	versions: func(s servicereport.Setting) []string {
		if s.Name == "ssl_min_protocol" {
			return []string{s.Value}
		}
		return nil
	},
}

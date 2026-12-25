package servicesettings

// OpenVPN, as a server or a client. With no setting it uses OpenSSL's own
// lists, so only what is written can rule ML-KEM out. Tried with 2.7.10 on
// FreeBSD (OpenSSL 3.5), a server and a client of each kind:
//
//   - "tls-groups" and "tls-version-max" decide for the side they are on,
//     whichever that is. Given twice, the last counts.
//   - "ecdh-curve" does nothing with OpenSSL 3 (it says so when it starts).

import (
	"slices"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

var openVPN = service{
	names:   []string{servicereport.OpenVPN},
	ciphers: listIn("tls-cipher"),
	groups:  groupsIn("tls-groups"),
	oneSet:  true,
	restriction: func(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
		switch s.Name {
		case "tls-groups":
			return groupList(s.Value)
		case "tls-version-max":
			if slices.Contains(belowTLS13, "tlsv"+s.Value) || s.Value == "1.0" {
				return noTLS13, "set it to `1.3`, or remove the line"
			}
		}
		return "", ""
	},
	versions: func(s servicereport.Setting) []string {
		if s.Name == "tls-version-min" {
			return []string{"TLSv" + s.Value}
		}
		return nil
	},
}

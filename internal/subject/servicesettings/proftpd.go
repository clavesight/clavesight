package servicesettings

// ProFTPD. Its defaults leave ML-KEM to OpenSSL.

import (
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

var proFTPD = service{
	names:   []string{servicereport.ProFTPD},
	ciphers: listIn("tlsciphersuite"),
	groups:  groupsIn("tlsecdhcurve"),
	restriction: func(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
		switch s.Name {
		case "tlsecdhcurve":
			return groupList(s.Value)
		case "tlsprotocol":
			return versionList(s.Value, proftpdVersions)
		}
		return "", ""
	},
	versions: func(s servicereport.Setting) []string {
		if s.Name == "tlsprotocol" {
			return proftpdVersions(s.Value)
		}
		return nil
	},
}

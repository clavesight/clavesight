package servicesettings

// OpenLDAP. A setting's name starts with "olc" in its own database (cn=config), and
// not in slapd.conf.

import (
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

var openLDAP = service{
	names:   []string{servicereport.OpenLDAP},
	ciphers: listIn("tlsciphersuite", "olctlsciphersuite"), // in GnuTLS's form where it is built with that, as Debian 12's is
	groups:  groupsIn("tlsecname", "olctlsecname"),
	restriction: func(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
		// "olc" starts the names in the configuration database.
		if strings.TrimPrefix(s.Name, "olc") == "tlsecname" {
			return groupList(s.Value)
		}
		return "", ""
	},
	versions: func(s servicereport.Setting) []string {
		if strings.TrimPrefix(s.Name, "olc") == "tlsprotocolmin" {
			return []string{openldapVersions[s.Value]}
		}
		return nil
	},
}

// openldapVersions are what TLSProtocolMin's numbers stand for.
var openldapVersions = map[string]string{"3.0": "SSLv3", "3.1": "TLSv1", "3.2": "TLSv1.1",
	"3.3": "TLSv1.2", "3.4": "TLSv1.3"}

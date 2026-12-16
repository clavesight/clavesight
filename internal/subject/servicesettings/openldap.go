package servicesettings

// OpenLDAP. It is configured either in its own database (cn=config) or in
// slapd.conf; where the database is there, slapd.conf is not used. The
// addresses it listens on are given when it is started, not in either, so it
// always counts.

import (
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

var openLDAP = service{
	names: []string{serviceconf.SlapdFile.Name},
	read:  readOpenLDAP,
	restriction: func(s hostreport.ServiceSetting, _ []hostreport.ServiceSetting) (why, fix string) {
		// "olc" starts the names in the configuration database.
		if strings.TrimPrefix(s.Name, "olc") == "tlsecname" {
			return groupList(s.Value)
		}
		return "", ""
	},
	versions: func(s hostreport.ServiceSetting) []string {
		if strings.TrimPrefix(s.Name, "olc") == "tlsprotocolmin" {
			return []string{openldapVersions[s.Value]}
		}
		return nil
	},
}

// openldapVersions are what TLSProtocolMin's numbers stand for.
var openldapVersions = map[string]string{"3.0": "SSLv3", "3.1": "TLSv1", "3.2": "TLSv1.1",
	"3.3": "TLSv1.2", "3.4": "TLSv1.3"}

// readOpenLDAP gives the TLS settings of a slapd that has a certificate.
func readOpenLDAP(root string) []hostreport.ServiceSetting {
	found := []hostreport.ServiceSetting{}
	layout, prefix := serviceconf.SlapdDatabase, "olc"
	if !installed(root, layout.Programs) {
		return found
	}
	configs := layout.Open(root)
	if len(configs) == 0 {
		layout, prefix = serviceconf.SlapdFile, ""
		configs = layout.Open(root)
	}
	for _, config := range configs {
		values := effective{}
		values.add(config, func(word string) string { return word })
		if values[prefix+"tlscertificatefile"].Value == "" {
			continue // no TLS
		}
		for _, name := range []string{"tlsecname", "tlsprotocolmin", "tlsciphersuite"} {
			if s, set := values[prefix+name]; set && s.Value != "" {
				s.Service, s.Programs = layout.Name, layout.Programs
				found = append(found, s)
			}
		}
	}
	return found
}

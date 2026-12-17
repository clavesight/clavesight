package servicesettings

// ProFTPD. Its defaults leave ML-KEM to OpenSSL. Settings in any virtual
// server count.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

var proFTPD = service{
	names: []string{serviceconf.ProFTPD.Name},
	read:  readProFTPD,
	restriction: func(s hostreport.ServiceSetting, _ []hostreport.ServiceSetting) (why, fix string) {
		switch s.Name {
		case "tlsecdhcurve":
			return groupList(s.Value)
		case "tlsprotocol":
			return versionList(s.Value, proftpdVersions)
		}
		return "", ""
	},
	versions: func(s hostreport.ServiceSetting) []string {
		if s.Name == "tlsprotocol" {
			return proftpdVersions(s.Value)
		}
		return nil
	},
}

// proftpdSettings are the settings that are kept.
var proftpdSettings = []string{"tlsecdhcurve", "tlsprotocol", "tlsciphersuite"}

// readProFTPD gives the TLS settings of a ProFTPD that has TLS on somewhere.
func readProFTPD(root string) []hostreport.ServiceSetting {
	found := []hostreport.ServiceSetting{}
	layout := serviceconf.ProFTPD
	if !installed(root, layout.Programs) {
		return found
	}
	for _, config := range layout.Open(root) {
		settings, on := []hostreport.ServiceSetting{}, false
		config.Read(func(file string, lines []serviceconf.Line) {
			for _, line := range lines {
				value := strings.Join(line.Values, " ")
				switch {
				case line.Word == "tlsengine":
					on = on || isOn(value)
				case slices.Contains(proftpdSettings, line.Word) && value != "":
					settings = append(settings, hostreport.ServiceSetting{Service: layout.Name,
						Programs: layout.Programs, File: file, Line: line.Number, Name: line.Word, Value: value})
				}
			}
		})
		if on {
			found = append(found, settings...)
		}
	}
	return found
}

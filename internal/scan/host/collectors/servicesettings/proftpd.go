package servicesettings

// ProFTPD. Settings in any virtual server count.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
	"github.com/clavesight/clavesight/internal/subject/servicesettings"
)

// proftpdSettings are the settings that are kept.
var proftpdSettings = []string{"tlsecdhcurve", "tlsprotocol", "tlsciphersuite"}

// readProFTPD gives the TLS settings of a ProFTPD that has TLS on somewhere.
func readProFTPD(root string) []servicereport.Setting {
	found := []servicereport.Setting{}
	layout := serviceconf.ProFTPD
	if !installed(root, layout.Programs) {
		return found
	}
	for _, config := range layout.Open(root) {
		settings, on := []servicereport.Setting{}, false
		config.Read(func(file string, lines []serviceconf.Line) {
			for _, line := range lines {
				value := strings.Join(line.Values, " ")
				switch {
				case line.Word == "tlsengine":
					on = on || servicesettings.IsOn(value)
				case slices.Contains(proftpdSettings, line.Word) && value != "":
					settings = append(settings, servicereport.Setting{Service: layout.Name,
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

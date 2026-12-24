package servicesettings

// Apache.

import (
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

// readApache lists the settings of Apache, in any virtual host.
func readApache(root string) []servicereport.Setting {
	return webServer{layout: serviceconf.Apache, settings: []string{"sslprotocol", "sslciphersuite"},
		command: "sslopensslconfcmd"}.read(root)
}

package servicesettings

// Samba as a domain controller, whose directory (LDAP) uses TLS. As a plain file
// server it has none: SMB has encryption of its own.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

const sambaPriority = "tls priority"

// sambaControllers are the values of "server role" that make it a domain
// controller with a directory.
var sambaControllers = []string{"active directory domain controller", "domain controller", "dc"}

// readSamba gives the TLS setting of a domain controller.
func readSamba(root string) []servicereport.Setting {
	found := []servicereport.Setting{}
	programs := []string{"samba"} // the domain controller; smbd is the file server
	if !installed(root, programs) {
		return found
	}
	for _, config := range serviceconf.Samba.Open(root) {
		values := effective{}
		values.add(config, nil)
		role := strings.ToLower(values["server_role"].Value)
		if !slices.Contains(sambaControllers, role) || isOff(values["tls_enabled"].Value) {
			continue
		}
		s, set := values["tls_priority"]
		if !set {
			s = servicereport.Setting{File: config.Main, Value: servicereport.SambaDefault, Default: true}
		}
		s.Service, s.Programs, s.Name = servicereport.Samba, programs, sambaPriority
		found = append(found, s)
	}
	return found
}

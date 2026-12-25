package servicesettings

// ejabberd, a chat (XMPP) server. "c2s_" settings are for clients and "s2s_" for other
// servers, for all domains or for one in host_config; "protocol_options" and
// "ciphers" are a listener's own.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

// readEjabberd gives the TLS settings of an installed ejabberd. "ejabberdctl" starts
// it; its own installer and image put that in a folder with the version in its name.
func readEjabberd(root string) []servicereport.Setting {
	found := []servicereport.Setting{}
	if !installed(root, []string{"ejabberdctl"}) && len(rootfs.Glob(root, "/opt/ejabberd*/bin/ejabberdctl")) == 0 {
		return found
	}
	wanted := []string{"c2s_protocol_options", "s2s_protocol_options", "c2s_ciphers", "s2s_ciphers"}
	for _, config := range serviceconf.EjabberdConfigs(root) {
		for _, s := range config.Settings {
			last := s.Keys[len(s.Keys)-1]
			listeners := s.Keys[0] == "listen" && (last == "protocol_options" || last == "ciphers")
			if !slices.Contains(wanted, last) && !listeners {
				continue
			}
			found = append(found, servicereport.Setting{Service: servicereport.Ejabberd, Programs: serviceconf.Ejabberd.Programs,
				File: config.Path, Line: s.Line, Name: strings.Join(s.Keys, "."), Value: strings.Join(s.Values, " ")})
		}
	}
	return found
}

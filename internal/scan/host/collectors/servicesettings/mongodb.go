package servicesettings

// MongoDB. Its settings count only where TLS is switched on, and it is open to this
// machine alone unless told otherwise.

import (
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
	"github.com/clavesight/clavesight/internal/subject/servicesettings"
)

// readMongoDB gives the TLS settings of each file that switches TLS on.
func readMongoDB(root string) []servicereport.Setting {
	found := []servicereport.Setting{}
	layout := serviceconf.MongoDB
	if !installed(root, layout.Programs) {
		return found
	}
	for _, config := range serviceconf.MongoDBConfigs(root) {
		if !config.UsesTLS() {
			continue
		}
		// It listens on this machine only, unless told otherwise.
		all, addresses := config.Settings["net.bindipall"], config.Settings["net.bindip"]
		local := !servicesettings.IsOn(all.Value) && localOnly(addresses.Value)
		add := func(s serviceconf.MongoSetting, set bool) {
			if set {
				found = append(found, servicereport.Setting{Service: layout.Name, Programs: layout.Programs, File: config.Path, Line: s.Line,
					Name: s.Name, Value: s.Value, LocalOnly: local})
			}
		}
		add(config.Get("disabledProtocols", "disabledProtocols"))
		for _, name := range []string{"setparameter.opensslcipherconfig", "setparameter.opensslciphersuiteconfig"} {
			s, set := config.Settings[name]
			add(s, set)
		}
	}
	return found
}

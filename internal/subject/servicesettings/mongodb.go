package servicesettings

// MongoDB. It uses OpenSSL's own list of groups and has no setting for them.
//
// Tried 2026-12-24 with the official image of 9.0.9: X25519MLKEM768 is accepted, and
// "disabledProtocols: TLS1_3" leaves TLS 1.2 alone.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

var mongoDB = service{
	names: []string{serviceconf.MongoDB.Name},
	read:  readMongoDB,
	restriction: func(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
		off := strings.FieldsFunc(s.Value, func(r rune) bool { return r == ',' || r == ' ' })
		if strings.HasSuffix(strings.ToLower(s.Name), ".disabledprotocols") && slices.Contains(off, "TLS1_3") {
			return noTLS13, "take `TLS1_3` out of it, or remove the line"
		}
		return "", ""
	},
	// The versions named are those switched off.
	versions: func(servicereport.Setting) []string { return nil },
}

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
		local := !isOn(all.Value) && localOnly(addresses.Value)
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

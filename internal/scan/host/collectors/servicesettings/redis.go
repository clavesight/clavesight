package servicesettings

// Redis, and Valkey, the open fork of it. TLS is off unless a "tls-port" is
// given, or the traffic between servers is told to use it.

import (
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
	"github.com/clavesight/clavesight/internal/subject/servicesettings"
)

// redisSettings are the settings kept.
var redisSettings = []string{"tls-protocols", "tls-groups", "tls-ciphers", "tls-ciphersuites"}

// readRedis gives the TLS settings of each configuration that uses TLS. The
// last of a setting given twice counts.
func readRedis(root string, layout serviceconf.Layout) []servicereport.Setting {
	found := []servicereport.Setting{}
	if len(programFilesOf(root, layout)) == 0 {
		return found
	}
	for _, config := range layout.Open(root) {
		values := effective{}
		values.add(config, nil)
		port := values["tls-port"].Value
		listens := port != "" && port != "0"
		sends := servicesettings.IsOn(values["tls-replication"].Value) || servicesettings.IsOn(values["tls-cluster"].Value)
		if !listens && !sends {
			continue
		}
		// What goes between servers leaves the machine, whatever it listens on.
		bind, bound := values["bind"]
		local := !sends && bound && localRedis(bind.Value)
		for _, name := range redisSettings {
			if s, set := values[name]; set {
				s.Service, s.Programs, s.LocalOnly = layout.Name, layout.Programs, local
				found = append(found, s)
			}
		}
	}
	return found
}

// localRedis says whether the addresses of a "bind" line are all this
// machine's. A "-" before one says that it may be missing.
func localRedis(addresses string) bool {
	words := strings.Fields(addresses)
	for i := range words {
		words[i] = strings.TrimPrefix(words[i], "-")
	}
	return len(words) > 0 && localOnly(strings.Join(words, " "))
}

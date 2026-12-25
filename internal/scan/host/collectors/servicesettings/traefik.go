package servicesettings

// Traefik: its TLS options, in the files of its dynamic configuration (see
// serviceconf/traefikoptions.go).
//
// The files can be named when Traefik is started, as is usual in a container: see
// started.go.
//
// Not read: options made by Kubernetes or a key-value store, which are not files
// (Docker labels cannot make any: they only name them).

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

// readTraefik gives the settings of each of Traefik's TLS options.
func readTraefik(root string) []servicereport.Setting {
	found := []servicereport.Setting{}
	layout := serviceconf.Traefik
	if !installed(root, layout.Programs) {
		return found
	}
	options, local := serviceconf.TraefikOptions(root)
	return traefikSettings(options, local)
}

// traefikSettings puts the options in the report's form. local says that Traefik takes
// connections from this machine only.
func traefikSettings(options []serviceconf.TraefikOption, local bool) []servicereport.Setting {
	layout := serviceconf.Traefik
	found := []servicereport.Setting{}
	for _, option := range options {
		local := local
		if option.Onward {
			local = len(option.Servers) > 0 && !slices.ContainsFunc(option.Servers, func(server string) bool { return !localServer(server) })
		}
		found = append(found, servicereport.Setting{Service: layout.Name, Programs: layout.Programs, File: option.Path, Line: option.Line,
			Name: option.Name, Value: strings.Join(option.Values, " "), LocalOnly: local})
	}
	return found
}

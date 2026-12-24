package servicesettings

// Traefik: its TLS options, in the files of its dynamic configuration (see
// serviceconf/traefikoptions.go).
//
// Tried with 3.7.23 (FreeBSD 15.1): it accepts ML-KEM with nothing set.
// "curvePreferences" rules it out when it names none, and so does "maxVersion".
// An empty list is the same as none, and a version it does not know
// ("versiontls12", "TLS12") is ignored without a word. Traefik knows
// X25519MLKEM768 from 3.5 (its source); a site whose options hold a name it does
// not know is not served.
//
// The file or folder with the options can be named on the command line instead of
// in a settings file, as is usual in a container: see started.go.
//
// Not read: options made by Kubernetes or a key-value store, which are not files
// (Docker labels cannot make any: they only name them),
// and those for the servers behind Traefik ("serversTransports").

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
	"github.com/clavesight/clavesight/internal/scan/host/sysconfig"
)

// traefikVersions are Traefik's names for the versions.
var traefikVersions = map[string]string{"VersionTLS10": "TLSv1.0", "VersionTLS11": "TLSv1.1", "VersionTLS12": "TLSv1.2", "VersionTLS13": "TLSv1.3"}

var traefik = service{
	names: []string{serviceconf.Traefik.Name},
	read:  readTraefik,
	restriction: func(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
		if strings.Contains(s.Value, "{{") {
			return "", "" // a template, known only when Traefik runs
		}
		switch s.Name {
		case "curvePreferences":
			if s.Value != "" && !sysconfig.AllowsMLKEM(s.Value) {
				return noMLKEM, "remove the setting, or add `X25519MLKEM768` to it if Traefik is 3.5 or later (an older one does not serve a site with that name)"
			}
		case "maxVersion":
			if version := traefikVersions[s.Value]; slices.Contains([]string{"TLSv1.0", "TLSv1.1", "TLSv1.2"}, version) {
				return noTLS13, "remove the setting"
			}
		}
		return "", ""
	},
	versions: func(s servicereport.Setting) []string {
		if s.Name == "minVersion" {
			return []string{traefikVersions[s.Value]}
		}
		return nil
	},
}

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

// traefikSettings puts the options in the report's form.
func traefikSettings(options []serviceconf.TraefikOption, local bool) []servicereport.Setting {
	layout := serviceconf.Traefik
	found := []servicereport.Setting{}
	for _, option := range options {
		found = append(found, servicereport.Setting{Service: layout.Name, Programs: layout.Programs, File: option.Path, Line: option.Line,
			Name: option.Name, Value: strings.Join(option.Values, " "), LocalOnly: local})
	}
	return found
}

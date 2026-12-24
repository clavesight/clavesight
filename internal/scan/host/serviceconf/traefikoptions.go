package serviceconf

// Traefik's TLS options, which are in its dynamic configuration:
//
//	tls:
//	  options:
//	    default:
//	      minVersion: VersionTLS12
//	      curvePreferences: [X25519MLKEM768, X25519]
//
// A router uses "default" unless it names another. Which are used is not worked
// out: every one is given.

import (
	"net"
	"path"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

// Traefik is what the settings are listed as.
var Traefik = Layout{Name: servicereport.Traefik, Programs: []string{"traefik"}}

// TraefikOption is one setting of one of the TLS options.
type TraefikOption struct {
	Path   string
	Line   int
	Name   string // "curvePreferences", as Traefik's guide writes it
	Values []string
}

// traefikOptionNames are the settings that are kept. Traefik takes them in any
// capitals.
var traefikOptionNames = []string{"minVersion", "maxVersion", "curvePreferences", "cipherSuites"}

// TraefikOptions gives the TLS options in Traefik's YAML and TOML files, and
// whether all of Traefik's entry points take connections from this machine only.
func TraefikOptions(root string) (options []TraefikOption, localOnly bool) {
	static, dynamic := traefikTexts(root)
	return optionsIn(append(static, dynamic...)), traefikLocalOnly(static)
}

// TraefikOptionsFrom is TraefikOptions for the settings file that --configFile
// names, which Traefik uses in place of any other. found is false if the file
// cannot be read: Traefik then goes on as if it had not been named.
func TraefikOptionsFrom(root, file string) (options []TraefikOption, localOnly, found bool) {
	static, dynamic := traefikTextsIn(root, []string{file}, nil)
	return optionsIn(append(static, dynamic...)), traefikLocalOnly(static), len(static) > 0
}

// TraefikOptionsAt gives the TLS options in the file or folder that Traefik was
// started with (--providers.file.filename, --providers.file.directory, or their
// variables). There are none if Traefik has a settings file of its own, as it
// then ignores those.
func TraefikOptionsAt(root, name string) []TraefikOption {
	for _, file := range traefikOwnFiles {
		if _, ok := proxyFile(root, file); ok {
			return nil
		}
	}
	return optionsIn(proxyFileOrFolder(root, name))
}

// optionsIn gives the TLS options in these files.
func optionsIn(files []textFile) (options []TraefikOption) {
	for _, file := range files {
		settings := yamlSettings
		switch strings.ToLower(path.Ext(file.path)) {
		case ".toml":
			settings = tomlSettings
		case ".json":
			continue
		}
		for _, s := range settings(file.text) {
			if s.unread || len(s.keys) != 4 || !strings.EqualFold(s.keys[0], "tls") || !strings.EqualFold(s.keys[1], "options") {
				continue
			}
			for _, name := range traefikOptionNames {
				if strings.EqualFold(s.keys[3], name) {
					options = append(options, TraefikOption{Path: file.path, Line: s.line, Name: name, Values: s.values})
				}
			}
		}
	}
	return options
}

// traefikLocalOnly says whether the static files have entry points, and each is
// at an address of this machine alone.
func traefikLocalOnly(static []textFile) bool {
	found := false
	for _, file := range static {
		for _, match := range traefikAddress.FindAllStringSubmatch(file.text, -1) {
			address, _, _ := strings.Cut(match[1], "/")
			host, _, err := net.SplitHostPort(address)
			if ip := net.ParseIP(host); err != nil || host != "localhost" && !ip.IsLoopback() {
				return false
			}
			found = true
		}
	}
	return found
}

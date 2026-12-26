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
//
// The connections to the servers behind Traefik have the same settings elsewhere, in
// recent versions (3.7 and later; see traefikonward.go).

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

	// Onward says that it is for the servers behind Traefik. The name then starts with
	// where it is: "serversTransports.maxVersion".
	Onward bool
	// Servers are the addresses of those servers, if all are known.
	Servers []string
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

// traefikGivenNames are the options that can be on Traefik's own command line: those for the
// servers behind it, for a service that names no transport of its own.
var traefikGivenNames = func() (names []string) {
	for _, prefix := range []string{"serversTransport.", "tcpServersTransport.tls."} {
		for _, name := range traefikOptionNames {
			names = append(names, prefix+name)
		}
	}
	return names
}()

// optionsIn gives the TLS options in these files.
func optionsIn(files []textFile) (options []TraefikOption) {
	servers := traefikServers{}
	for _, file := range files {
		settings := yamlSettings
		switch strings.ToLower(path.Ext(file.path)) {
		case ".toml":
			settings = tomlSettings
		case ".json":
			continue
		}
		for _, s := range settings(file.text) {
			servers.read(file.path, s)
			if s.unread || len(s.keys) < 2 {
				continue
			}
			for _, name := range traefikOptionNames {
				if !strings.EqualFold(s.keys[len(s.keys)-1], name) {
					continue
				}
				option := TraefikOption{Path: file.path, Line: s.line, Name: name, Values: s.values}
				if keysAre(s.keys[:len(s.keys)-1], "tls", "options", "*") {
					options = append(options, option)
				} else if transport, onward := transportOf(s.keys[:len(s.keys)-1]); onward {
					option.Name, option.Onward = transport.prefix+name, true
					options = append(options, option)
					servers.wanted(len(options)-1, transport)
				}
			}
		}
	}
	servers.fill(options)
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

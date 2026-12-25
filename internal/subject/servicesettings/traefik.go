package servicesettings

// Traefik: its TLS options.
//
// Tried with 3.7.23 (FreeBSD 15.1): it accepts ML-KEM with nothing set.
// "curvePreferences" rules it out when it names none, and so does "maxVersion".
// An empty list is the same as none, and a version it does not know
// ("versiontls12", "TLS12") is ignored without a word. Traefik knows
// X25519MLKEM768 from 3.5 (its source); a site whose options hold a name it does
// not know is not served.
//
// The settings for the servers behind it act the same (tried 2026-12-25 with 3.8.3), except
// that Traefik ignores all those of a transport if one has a value it does not know.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/opensslrules"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

// traefikVersions are Traefik's names for the versions.
var traefikVersions = map[string]string{"VersionTLS10": "TLSv1.0", "VersionTLS11": "TLSv1.1", "VersionTLS12": "TLSv1.2", "VersionTLS13": "TLSv1.3"}

var traefik = service{
	names: []string{servicereport.Traefik},
	groups: func(s servicereport.Setting) string {
		if word, _ := traefikWord(s.Name); word == "curvePreferences" {
			return s.Value
		}
		return ""
	},
	suitesNeedGroup: true,
	ciphers: func(s servicereport.Setting) string {
		if word, _ := traefikWord(s.Name); word == "cipherSuites" {
			return s.Value
		}
		return ""
	},
	restriction: func(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
		if strings.Contains(s.Value, "{{") {
			return "", "" // a template, known only when Traefik runs
		}
		switch word, onward := traefikWord(s.Name); word {
		case "curvePreferences":
			if s.Value != "" && !opensslrules.AllowsMLKEM(s.Value) {
				if onward { // every Traefik with this setting has ML-KEM
					return noMLKEM, "remove the setting, or add `X25519MLKEM768` to it"
				}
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
		if word, _ := traefikWord(s.Name); word == "minVersion" {
			return []string{traefikVersions[s.Value]}
		}
		return nil
	},
}

// traefikWord is the last part of a setting's name, which says what it sets. onward says
// that it is for the servers behind Traefik: "serversTransports.maxVersion".
func traefikWord(name string) (word string, onward bool) {
	dot := strings.LastIndex(name, ".")
	return name[dot+1:], dot >= 0
}

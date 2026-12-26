package servicesettings

// RabbitMQ. Its TLS is not OpenSSL's but that of Erlang, the language it is written
// in, so what it accepts depends on the Erlang it runs on.
//
// Tried 2026-12-24 with the official images:
//
//   - 3.13 to 4.3, on Erlang 26 and 27 (ssl 11.1 and 11.2): classical groups only.
//   - 4.4.2 on Erlang 29 (ssl 11.8): X25519MLKEM768 is accepted.
//   - "supported_groups" came with 4.3: an older one does not start with it. A name
//     that Erlang does not know is passed over (x25519mlkem768 on Erlang 27).
//
// Asking Erlang itself for its default groups: 27 (ssl 11.2) and 28.0 (11.3) have no
// ML-KEM, 28.1 and 28.2 (11.4) have it only on its own (mlkem768, which hardly any
// client offers), 28.3 (11.5) has x25519mlkem768 last, and 29.0 (11.7) has it first.
//
// All of that is for an Erlang built with OpenSSL 3.5 or later. With an older one
// even Erlang 29 has classical groups only (libfiles/erlang.go).

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/opensslrules"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

// rabbitVersions are the settings that list TLS versions.
var rabbitVersions = []string{servicereport.RabbitVersions, servicereport.RabbitPageVersions, servicereport.RabbitPrometheusVersions, servicereport.RabbitWebMQTTVersions, servicereport.RabbitWebSTOMPVersions}

var rabbitMQ = service{
	names:   []string{servicereport.RabbitMQ},
	groups:  groupsIn(servicereport.RabbitGroups),
	builtIn: map[string]string{servicereport.ErlangLibrary: ""},
	restriction: func(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
		switch s.Name {
		case servicereport.ErlangLibrary:
			return "has no hybrid group, such as X25519MLKEM768", "run RabbitMQ on Erlang 29 or later, built with OpenSSL 3.5 or later"
		case servicereport.RabbitGroups:
			if !opensslrules.AllowsMLKEM(s.Value) {
				return noMLKEM, "add `x25519mlkem768` to the list, or remove it, with Erlang 29 or later (an older one may not have that group)"
			}
		default: // rabbitVersions
			if slices.Contains(rabbitVersions, s.Name) && !slices.Contains(strings.Fields(s.Value), "tlsv1.3") {
				return noTLS13, "add `tlsv1.3` to the list, or remove it"
			}
		}
		return "", ""
	},
	versions: func(s servicereport.Setting) []string {
		if slices.Contains(rabbitVersions, s.Name) {
			return strings.Fields(s.Value)
		}
		return nil
	},
}

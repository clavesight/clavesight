package servicesettings

// Redis, and Valkey, the open fork of it. TLS is off unless a "tls-port" is
// given, or the traffic between servers is told to use it.
//
// Tried with Redis 8.10.3 (FreeBSD 15.1) and Valkey 8.1.13 (AlmaLinux 10):
// both accept ML-KEM with no setting, and "tls-protocols" without TLS 1.3 rules
// it out. Valkey's own sample file also has "tls-groups".

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

var (
	redis  = redisLike(serviceconf.Redis)
	valkey = redisLike(serviceconf.Valkey)
)

// redisSettings are the settings kept.
var redisSettings = []string{"tls-protocols", "tls-groups", "tls-ciphers", "tls-ciphersuites"}

// redisLike is what is known about either program.
func redisLike(layout serviceconf.Layout) service {
	return service{
		names: []string{layout.Name},
		read:  func(root string) []servicereport.Setting { return readRedis(root, layout) },
		restriction: func(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
			switch s.Name {
			case "tls-groups":
				if s.Value != "" { // set to nothing, the library's own list
					return groupList(s.Value)
				}
			case "tls-protocols":
				named := slices.ContainsFunc(strings.Fields(s.Value), func(v string) bool { return strings.EqualFold(v, "TLSv1.3") })
				if s.Value != "" && !named {
					return noTLS13, "add `TLSv1.3` to it, or remove the line"
				}
			}
			return "", ""
		},
		versions: func(s servicereport.Setting) []string {
			if s.Name == "tls-protocols" {
				return strings.Fields(s.Value)
			}
			return nil
		},
	}
}

// readRedis gives the TLS settings of each configuration that uses TLS. The
// last of a setting given twice counts.
func readRedis(root string, layout serviceconf.Layout) []servicereport.Setting {
	found := []servicereport.Setting{}
	if !installed(root, layout.Programs) {
		return found
	}
	for _, config := range layout.Open(root) {
		values := effective{}
		values.add(config, nil)
		port := values["tls-port"].Value
		listens := port != "" && port != "0"
		sends := isOn(values["tls-replication"].Value) || isOn(values["tls-cluster"].Value)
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

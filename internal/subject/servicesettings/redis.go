package servicesettings

// Redis, and Valkey, the open fork of it.
//
// Tried with Redis 8.10.3 (FreeBSD 15.1) and Valkey 8.1.13 (AlmaLinux 10):
// both accept ML-KEM with no setting, and "tls-protocols" without TLS 1.3 rules
// it out. Valkey's own sample file also has "tls-groups".

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

var (
	redis  = redisLike(servicereport.Redis)
	valkey = redisLike(servicereport.Valkey)
)

// redisLike is what is known about either program.
func redisLike(name string) service {
	return service{
		ciphers: listIn("tls-ciphers"),
		names:   []string{name},
		groups:  groupsIn("tls-groups"),
		oneSet:  true,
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

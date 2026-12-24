package servicesettings

// How the services are put together. Each program has a file of its own with
// everything known about it: which settings are read, what rules post-quantum
// key exchange out and how to change that, and which TLS versions a setting
// switches on. It is listed in services below, and nothing else needs to
// change to add one. Judging is worked out from the settings as written, each
// time, so that better rules reach saved results.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

// service is what is known about one program.
type service struct {
	// names are the Service values its settings have in a report.
	names []string
	// builtIn is the name under which something the program has built in,
	// with no setting for it, is listed as one; "" if there is none.
	builtIn string
	// read lists its settings under root, if it is installed.
	read func(root string) []servicereport.Setting
	// restriction says what one of its settings rules out, and how to
	// change it; "" for a setting that does not. all is every setting in
	// the report from the same machine or container, for a program whose
	// settings are judged together.
	restriction func(s servicereport.Setting, all []servicereport.Setting) (why, fix string)
	// versions are the TLS versions a setting switches on by name, as
	// written.
	versions func(s servicereport.Setting) []string
}

// services are the programs whose settings are read, in the report's order.
var services = []service{nginx, apache, postgreSQL, mySQL, postfix, dovecot, haproxy, exim, proFTPD, vsftpd, openLDAP, openVPN, stunnel,
	lighttpd, squid, redis, valkey, coturn, caddy, traefik, envoy, mongoDB, rabbitMQ, prosody, ejabberd, samba, cups}

// serviceOf is the program a setting is from; nil if it is not one of ours.
func serviceOf(s servicereport.Setting) *service {
	for i := range services {
		if slices.Contains(services[i].names, s.Service) {
			return &services[i]
		}
	}
	return nil
}

// isBuiltIn says whether a listed setting is something built in.
func isBuiltIn(s servicereport.Setting) bool {
	of := serviceOf(s)
	return of != nil && of.builtIn != "" && s.Name == of.builtIn
}

// Read lists the TLS settings of the installed services under root.
func Read(root string) []servicereport.Setting {
	found := []servicereport.Setting{}
	for _, s := range services {
		found = append(found, s.read(root)...)
	}
	return found
}

// Restriction is a setting that rules post-quantum key exchange out.
type Restriction struct {
	Setting servicereport.Setting
	Why     string // what it does
	Fix     string // what to change
}

// Counts says whether it counts against the machine: a service that takes
// local connections only has no traffic that can be recorded on the way.
func (r Restriction) Counts() bool { return !r.Setting.LocalOnly }

// Restrictions lists the settings in the report that rule it out. Which
// server or virtual host block wins is not worked out: each counts.
func Restrictions(report *hostreport.Report) []Restriction {
	found := []Restriction{}
	together := map[string][]servicereport.Setting{} // by container, "" for the machine's own
	for _, s := range report.ServiceSettings {
		together[s.Container] = append(together[s.Container], s)
	}
	for _, s := range report.ServiceSettings {
		of := serviceOf(s)
		if of == nil {
			continue
		}
		if why, fix := of.restriction(s, together[s.Container]); why != "" {
			found = append(found, Restriction{Setting: s, Why: why, Fix: fix})
		}
	}
	return found
}

// policyNames are the TLS versions as the policy knows them.
var policyNames = map[string]string{"sslv2": "SSL 2.0", "sslv3": "SSL 3.0", "tlsv1": "TLS 1.0",
	"tlsv1.0": "TLS 1.0", "tlsv1.1": "TLS 1.1", "tlsv1.2": "TLS 1.2", "tlsv1.3": "TLS 1.3"}

// VersionsNamed lists the TLS versions a setting switches on by name, as the
// policy knows them ("TLS 1.1").
func VersionsNamed(s servicereport.Setting) []string {
	names := []string{}
	if of := serviceOf(s); of != nil {
		for _, word := range of.versions(s) {
			if name, known := policyNames[strings.ToLower(word)]; known {
				names = append(names, name)
			}
		}
	}
	return names
}

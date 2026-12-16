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
)

// service is what is known about one program.
type service struct {
	// names are the Service values its settings have in a report.
	names []string
	// builtIn is the name under which something the program has built in,
	// with no setting for it, is listed as one; "" if there is none.
	builtIn string
	// read lists its settings under root, if it is installed.
	read func(root string) []hostreport.ServiceSetting
	// restriction says what one of its settings rules out, and how to
	// change it; "" for a setting that does not. all is every setting in
	// the report, for a program whose settings are judged together.
	restriction func(s hostreport.ServiceSetting, all []hostreport.ServiceSetting) (why, fix string)
	// needsUpgrade says, of a setting that rules ML-KEM out, whether only a
	// newer version of the service can change that; nil if a setting always
	// can.
	needsUpgrade func(s hostreport.ServiceSetting) bool
	// versions are the TLS versions a setting switches on by name, as
	// written.
	versions func(s hostreport.ServiceSetting) []string
}

// services are the programs whose settings are read, in the report's order.
var services = []service{nginx, apache, postgreSQL, mySQL, postfix, dovecot, haproxy, exim, proFTPD, vsftpd, openLDAP}

// serviceOf is the program a setting is from; nil if it is not one of ours.
func serviceOf(s hostreport.ServiceSetting) *service {
	for i := range services {
		if slices.Contains(services[i].names, s.Service) {
			return &services[i]
		}
	}
	return nil
}

// isBuiltIn says whether a listed setting is something built in.
func isBuiltIn(s hostreport.ServiceSetting) bool {
	of := serviceOf(s)
	return of != nil && of.builtIn != "" && s.Name == of.builtIn
}

// Read lists the TLS settings of the installed services under root.
func Read(root string) []hostreport.ServiceSetting {
	found := []hostreport.ServiceSetting{}
	for _, s := range services {
		found = append(found, s.read(root)...)
	}
	return found
}

// Restriction is a setting that rules post-quantum key exchange out.
type Restriction struct {
	Setting hostreport.ServiceSetting
	Why     string // what it does
	Fix     string // what to change
	// NeedsUpgrade says no setting of this version of the service will do.
	NeedsUpgrade bool
}

// Counts says whether it counts against the machine: a service that takes
// local connections only has no traffic that can be recorded on the way.
func (r Restriction) Counts() bool { return !r.Setting.LocalOnly }

// Restrictions lists the settings in the report that rule it out. Which
// server or virtual host block wins is not worked out: each counts.
func Restrictions(report *hostreport.Report) []Restriction {
	found := []Restriction{}
	for _, s := range report.ServiceSettings {
		of := serviceOf(s)
		if of == nil {
			continue
		}
		if why, fix := of.restriction(s, report.ServiceSettings); why != "" {
			upgrade := of.needsUpgrade != nil && of.needsUpgrade(s)
			found = append(found, Restriction{Setting: s, Why: why, Fix: fix, NeedsUpgrade: upgrade})
		}
	}
	return found
}

// policyNames are the TLS versions as the policy knows them.
var policyNames = map[string]string{"sslv2": "SSL 2.0", "sslv3": "SSL 3.0", "tlsv1": "TLS 1.0",
	"tlsv1.0": "TLS 1.0", "tlsv1.1": "TLS 1.1", "tlsv1.2": "TLS 1.2", "tlsv1.3": "TLS 1.3"}

// versionsNamed lists the TLS versions a setting switches on by name, as the
// policy knows them ("TLS 1.1").
func versionsNamed(s hostreport.ServiceSetting) []string {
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

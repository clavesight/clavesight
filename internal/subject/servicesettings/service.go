package servicesettings

// How the services are put together. Each program has a file of its own with
// what is known about its settings: which rule post-quantum key exchange out and how
// to change that, and which TLS versions a setting switches on. It is listed in
// services below. Reading the settings is a file of the same name in
// scan/host/collectors/servicesettings; to add a program takes both. Judging is worked out from the settings as written, each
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
	// builtIn has the names under which something the program has built in, with no
	// setting for it, is listed as one. The value is what that is for ("HTTP/3"), or ""
	// if it is for all the program does.
	builtIn map[string]string
	// restriction says what one of its settings rules out, and how to
	// change it; "" for a setting that does not. all is every setting in
	// the report from the same machine or container, for a program whose
	// settings are judged together.
	restriction func(s servicereport.Setting, all []servicereport.Setting) (why, fix string)
	// remark says what a setting that holds nothing back does, as the end of a sentence
	// about it, where that is worth telling; "" for any other. only is true if the setting
	// allows post-quantum key exchange and nothing else. nil: see onlyMLKEM.
	remark func(s servicereport.Setting, all []servicereport.Setting) (text string, only bool)
	// versions are the TLS versions a setting switches on by name, as
	// written.
	versions func(s servicereport.Setting) []string
	// ciphers is the setting's list of cipher suites for TLS 1.2 and older, in
	// OpenSSL's form, "" if it is another setting; nil for a program with none.
	ciphers func(s servicereport.Setting) string
	// groups is the setting's list of key exchange groups, "" if it is another setting; nil
	// for a program with none. (See groups.go.)
	groups func(s servicereport.Setting) string
	// suitesNeedGroup says that every cipher suite the program uses, unless it is told
	// others, takes its key exchange from the list of groups.
	suitesNeedGroup bool
	// oneSet says that the settings of a file are all for the same connections.
	oneSet bool
	// onward gives what a setting's name starts with if it is for the servers behind the
	// program, "" for one about its own clients; nil for a program with none.
	onward func(name string) string
}

// services are the programs whose settings are read.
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
	if of == nil {
		return false
	}
	_, is := of.builtIn[s.Name]
	return is
}

// Restriction is a setting that rules post-quantum key exchange out.
type Restriction struct {
	Setting servicereport.Setting
	Why     string // what it does
	Fix     string // what to change
}

// Counts says whether it counts against the machine: a service that takes
// local connections only has no traffic that can be recorded on the way, and a
// setting that is not used holds nothing back.
func (r Restriction) Counts() bool { return counts(r.Setting) }

func counts(s servicereport.Setting) bool { return !s.LocalOnly && s.Unused == "" }

// Restrictions lists the settings in the report that rule it out. Which
// server or virtual host block wins is not worked out: each counts.
func Restrictions(report *hostreport.Report) []Restriction {
	found, together := []Restriction{}, byContainer(report)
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

// byContainer gives the settings that are from the same machine or container, "" for the
// machine's own.
func byContainer(report *hostreport.Report) map[string][]servicereport.Setting {
	together := map[string][]servicereport.Setting{}
	for _, s := range report.ServiceSettings {
		together[s.Container] = append(together[s.Container], s)
	}
	return together
}

// remarkOn is what a program's remark says about a setting, "" for nothing.
func remarkOn(s servicereport.Setting, all []servicereport.Setting) (text string, only bool) {
	if of := serviceOf(s); of != nil && of.remark != nil {
		return of.remark(s, all)
	}
	return onlyMLKEM(s, all)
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

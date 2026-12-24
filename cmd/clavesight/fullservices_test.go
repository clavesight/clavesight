package main

// The services of two made-up machines and their settings, under each built-in
// policy, compared with stored copies as in fullreport_test.go (which says how
// to write them again). Between them the services have every cause the report
// can give for one that is not ready.

import (
	"fmt"
	"testing"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/javareport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/data/report/windowsreport"
	"github.com/clavesight/clavesight/internal/judge/policy"
)

// answeredWith is what a service accepted: TLS versions, oldest first, and the TLS 1.3
// groups in its own order.
func answeredWith(versions []string, groups ...string) *tlsreport.Report {
	r := &tlsreport.Report{ProtocolVersions: []tlsreport.VersionReport{{Version: "SSL 3.0"}}} // tried, not accepted
	for _, v := range versions {
		r.ProtocolVersions = append(r.ProtocolVersions, tlsreport.VersionReport{Version: v, Supported: true, Primitives: []string{"TLS-" + v[len("TLS "):]}})
	}
	r.KeyExchange.TLS13GroupsPreference = tlsreport.PreferenceServer
	for _, name := range groups {
		_, primitives, _ := tlsreport.GroupByName(name)
		r.KeyExchange.TLS13Groups = append(r.KeyExchange.TLS13Groups, tlsreport.GroupReport{Name: name, Primitives: primitives})
	}
	return r
}

var tls13, tls12 = []string{"TLS 1.3"}, []string{"TLS 1.2"}

// linuxServices is a Linux machine with a service for each cause.
func linuxServices() *hostreport.Report {
	r := emptyHost()
	r.Machine.OS, r.Machine.Administrator = "linux", scalar.No
	library := func(name, version string, capabilities ...string) softwarereport.Library {
		return softwarereport.Library{Name: name, UpstreamVersion: version, Path: "/lib/" + name + "-" + version, FoundBy: "library folder", Primitives: []string{}, Capabilities: capabilities,
			LibraryEvidence: softwarereport.LibraryEvidence{LookedFor: []string{catalogue.MLKEM}, FoundInFile: capabilities}}
	}
	able, unable, bySettings, unknown := library("OpenSSL", "3.5.1", catalogue.MLKEM), library("OpenSSL", "3.0.2"), library("GnuTLS", "3.8.14", catalogue.MLKEM), library("Botan", "3.7.1", catalogue.MLKEM)
	r.Libraries = []softwarereport.Library{able, unable, bySettings, unknown}
	r.ReadinessFacts = &hostreport.ReadinessFacts{}
	uses := func(program string, libraries ...softwarereport.Library) {
		for _, l := range libraries {
			r.ReadinessFacts.Files = append(r.ReadinessFacts.Files, hostreport.FileUse{Path: l.Path, Programs: []string{program}})
		}
	}
	uses("nginx", able)
	uses("haproxy", able)
	uses("old", unable)
	uses("gnu", bySettings)
	uses("botan", unknown)
	uses("two-unknown", able, unknown)
	uses("mixed", able, unable)

	weak := answeredWith([]string{"TLS 1.0", "TLS 1.2"})
	weak.CipherSuites = []tlsreport.CipherSuiteListing{{Version: "TLS 1.2", Suites: []tlsreport.CipherSuiteReport{{ID: "0x000A", Name: "TLS_RSA_WITH_3DES_EDE_CBC_SHA", KeyExchange: "RSA", Primitives: []string{"RSA-key-transport", "3DES", "CBC", "HMAC-SHA-1"}},
		{ID: "0xFFFE", Name: "MADE_UP", Primitives: []string{"Made-up-cipher"}}}}}
	weak.Notes, weak.Problems = []string{"A note."}, []string{"A problem."}
	service := func(port int, program string, tls *tlsreport.Report) servicereport.Service {
		return servicereport.Service{Port: port, Address: "127.0.0.1", Programs: []string{program}, Service: "HTTPS", TLS: tls}
	}
	sites := service(443, "nginx", answeredWith(tls13, "X25519MLKEM768", "x25519"))
	sites.Sites = []servicereport.SiteResult{{Name: "old.example", TLS: answeredWith(tls12)}}
	sites.NamesSkipped = []string{"*.example: a wildcard", "more: too many names"}
	container := service(8080, "nginx", answeredWith(tls13, "x25519"))
	container.Container = "Podman container web"
	silent := service(8081, "nginx", nil)
	silent.Container, silent.NotChecked, silent.Service = "Podman container web", "no answer", ""
	other := service(9000, processreport.UnknownProgram, nil)
	other.NotChecked, other.Service = "no answer", ""
	r.ServiceCheck = &servicereport.Check{Services: []servicereport.Service{
		sites, container, silent, other,
		service(1001, "haproxy", answeredWith(tls12)), service(1002, "old", weak), service(1003, "gnu", answeredWith(tls13, "x25519")), service(1004, "botan", answeredWith(tls13, "x25519")),
		service(1005, "two-unknown", answeredWith(tls13, "x25519")), service(1006, "mixed", answeredWith(tls13, "x25519")), service(1007, "nothing-known", answeredWith(tls13, "x25519")),
		service(3306, "mysqld", answeredWith(tls13, "x25519")), service(5432, "postgres", answeredWith(tls13, "x25519")),
		service(1008, "strict", answeredWith(tls13, "X25519MLKEM768"))}}

	setting := func(service, program, file string, line int, name, value string) servicereport.Setting {
		return servicereport.Setting{Service: service, Programs: []string{program}, File: file, Line: line, Name: name, Value: value}
	}
	unset := func(s servicereport.Setting, version string, local bool) servicereport.Setting {
		s.Default, s.Version, s.LocalOnly = true, version, local
		return s
	}
	const proxy = "/etc/haproxy/haproxy.cfg"
	localBind := setting("HAProxy", "haproxy", proxy, 9, "bind curves", "prime256v1")
	localOld := setting("HAProxy", "haproxy", proxy, 10, "bind ssl-min-ver", "TLSv1.1")
	localBind.LocalOnly, localOld.LocalOnly = true, true
	r.ServiceSettings = []servicereport.Setting{
		setting("nginx", "nginx", "/etc/nginx/nginx.conf", 5, "ssl_protocols", "TLSv1 TLSv1.2"),
		setting("nginx", "nginx", "/etc/nginx/sites/new", 6, "ssl_protocols", "TLSv1.2 TLSv1.3"),
		setting("nginx", "nginx", "/etc/nginx/sites/new", 7, "ssl_ecdh_curve", ""),
		// The lowest version: TLS 1.3 is on too, so TLS 1.2 is a fallback.
		setting("Dovecot", "dovecot", "/etc/dovecot/dovecot.conf", 11, "ssl_min_protocol", "TLSv1.2"),
		setting("Caddy", "caddy", "/etc/caddy/Caddyfile", 4, "curves", "x25519"),
		// Three settings on one line, of which one names an old version.
		setting("HAProxy", "haproxy", proxy, 8, "bind curves", "X25519MLKEM768:X25519"),
		setting("HAProxy", "haproxy", proxy, 8, "bind ssl-min-ver", "TLSv1.0"),
		setting("HAProxy", "haproxy", proxy, 8, "bind no-tlsv13", ""),
		localBind, localOld,
		unset(setting("PostgreSQL", "postgres", "/etc/postgresql/16/main", 0, "ssl_ecdh_curve", "prime256v1"), "16", false),
		unset(setting("PostgreSQL", "postgres", "/etc/postgresql/17/main", 0, "ssl_ecdh_curve", "prime256v1"), "17", true),
		unset(setting("MySQL", "mysqld", "/usr/sbin/mysqld", 0, "key_exchange_groups", "X25519:P-256"), "8.0.40", false),
	}
	return r
}

// windowsServices is a Windows machine whose services use Windows' own TLS,
// but for a Java server.
func windowsServices() *hostreport.Report {
	r := emptyHost()
	r.Machine.OS, r.Machine.Administrator = "windows", scalar.Yes
	r.SChannel = &windowsreport.SChannel{WindowsBuild: 20348, DLL: `C:\Windows\System32\schannel.dll`, Groups: []windowsreport.SChannelEntry{{Name: "curve25519", Primitives: []string{"X25519"}, Status: windowsreport.StatusEnabled}}}
	r.Java = []javareport.Installation{{Path: `C:\jdk`, Version: "17.0.1", Vendor: "Example"}}
	r.ReadinessFacts = &hostreport.ReadinessFacts{Files: []hostreport.FileUse{{Path: `C:\jdk`, Programs: []string{"java.exe"}}}}
	r.ServiceCheck = &servicereport.Check{Services: []servicereport.Service{
		{Port: 443, Address: "127.0.0.1", Programs: []string{"System"}, Service: "HTTPS", TLS: answeredWith(tls13, "x25519")},
		{Port: 8443, Address: "127.0.0.1", Programs: []string{"java.exe"}, Application: "Tomcat", Service: "HTTPS", TLS: answeredWith(tls12)}}}
	return r
}

// quietServices is a machine where nothing answered with TLS.
func quietServices() *hostreport.Report {
	r := emptyHost()
	r.Machine.OS, r.Machine.Administrator = "linux", scalar.No
	r.ServiceCheck = &servicereport.Check{Services: []servicereport.Service{{Port: 80, Programs: []string{"nginx"}, NotChecked: "no TLS"}}}
	return r
}

func TestFullServices(t *testing.T) {
	for name, machine := range map[string]func() *hostreport.Report{"linux": linuxServices, "windows": windowsServices, "quiet": quietServices} {
		for _, use := range []string{policy.Standard, policy.Strict} {
			compareUnderPolicy(t, fmt.Sprintf("services-%s-%s.txt", name, use), machine(), use)
		}
	}
}

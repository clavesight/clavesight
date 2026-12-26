package servicesettings

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

// A list with ML-KEM alone is "PQ only" where nothing beside it leaves TLS 1.2 another key
// exchange (see the measurements in groups.go).
func TestOnlyMLKEM(t *testing.T) {
	const kem = "X25519MLKEM768"
	type setting struct {
		name, value string
		line        int
		ports       []int
	}
	web := []int{443}
	for _, test := range []struct {
		what, service string
		settings      []setting // the first is the list
		want          string    // "only", "TLS 1.3" or "" for no remark
	}{
		{"alone", "nginx", []setting{{"ssl_ecdh_curve", kem, 1, web}}, "TLS 1.3"},
		{"with a classical group", "nginx", []setting{{"ssl_ecdh_curve", kem + ":X25519", 1, web}, {"ssl_protocols", "TLSv1.3", 2, web}}, ""},
		{"OpenSSL's own list", "nginx", []setting{{"ssl_ecdh_curve", "auto", 1, web}, {"ssl_protocols", "TLSv1.3", 2, web}}, ""},
		{"a variable", "nginx", []setting{{"ssl_ecdh_curve", kem + ":$more", 1, web}, {"ssl_protocols", "TLSv1.3", 2, web}}, ""},
		{"TLS 1.3 alone", "nginx", []setting{{"ssl_ecdh_curve", kem, 1, web}, {"ssl_protocols", "TLSv1.3", 2, web}}, "only"},
		{"TLS 1.2 too", "nginx", []setting{{"ssl_ecdh_curve", kem, 1, web}, {"ssl_protocols", "TLSv1.2 TLSv1.3", 2, web}}, "TLS 1.3"},
		{"TLS 1.3 alone on another port", "nginx", []setting{{"ssl_ecdh_curve", kem, 1, web}, {"ssl_protocols", "TLSv1.3", 2, []int{8443}}}, "TLS 1.3"},
		{"TLS 1.3 alone to the servers behind it", "nginx", []setting{{"ssl_ecdh_curve", kem, 1, web}, {"proxy_ssl_protocols", "TLSv1.3", 2, web}}, "TLS 1.3"},
		{"suites that need a group", "nginx", []setting{{"ssl_ecdh_curve", kem, 1, web}, {"ssl_ciphers", "ECDHE+AESGCM", 2, web}}, "only"},
		{"and one that does not", "nginx", []setting{{"ssl_ecdh_curve", kem, 1, web}, {"ssl_ciphers", "ECDHE+AESGCM:DHE-RSA-AES128-GCM-SHA256", 2, web}}, "TLS 1.3"},
		{"suites not known", "nginx", []setting{{"ssl_ecdh_curve", kem, 1, web}, {"ssl_ciphers", "PROFILE=SYSTEM", 2, web}}, "TLS 1.3"},
		{"two lists", "nginx", []setting{{"ssl_ecdh_curve", kem, 1, web}, {"ssl_conf_command", "Groups X25519", 2, web}, {"ssl_protocols", "TLSv1.3", 3, web}}, ""},
		{"a command", "nginx", []setting{{"ssl_conf_command", "Groups " + kem, 1, web}, {"ssl_protocols", "TLSv1.3", 2, web}}, "only"},
		{"Apache", "Apache", []setting{{"sslopensslconfcmd", "Groups " + kem, 1, web}, {"sslprotocol", "-all +TLSv1.3", 2, web}}, "only"},
		{"lighttpd", "lighttpd", []setting{{servicereport.LighttpdCommand, "Groups " + kem, 1, web}, {servicereport.LighttpdCommand, "MinProtocol TLSv1.3", 1, web}}, "only"},
		{"on the same line", "HAProxy", []setting{{"bind curves", kem, 4, nil}, {"bind ssl-min-ver", "TLSv1.3", 4, nil}}, "only"},
		{"on another line", "HAProxy", []setting{{"bind curves", kem, 4, nil}, {"bind ssl-min-ver", "TLSv1.3", 5, nil}}, "TLS 1.3"},
		{"HAProxy's servers", "HAProxy", []setting{{"server curves", kem, 4, nil}, {"server ciphers", "ECDHE+AESGCM", 4, nil}}, "only"},
		{"one set of settings", "PostgreSQL", []setting{{"ssl_groups", kem, 1, nil}, {"ssl_min_protocol_version", "TLSv1.3", 9, nil}}, "only"},
		{"which allows TLS 1.2", "PostgreSQL", []setting{{"ssl_groups", kem, 1, nil}, {"ssl_min_protocol_version", "TLSv1.2", 9, nil}}, "TLS 1.3"},
		{"Valkey", "Valkey", []setting{{"tls-groups", kem, 1, nil}, {"tls-protocols", "TLSv1.3", 9, nil}}, "only"},
		{"OpenVPN", "OpenVPN", []setting{{"tls-groups", kem, 1, nil}, {"tls-version-min", "1.3", 9, nil}}, "only"},
		{"settings for each service", "stunnel", []setting{{"curves", kem, 1, nil}, {"sslversionmin", "TLSv1.3", 9, nil}}, "TLS 1.3"},
		{"its own suites need a group", "Caddy", []setting{{"curves", "x25519mlkem768", 1, nil}}, "only"},
		{"and for the servers behind it", "Caddy", []setting{{"tls_curves", "x25519mlkem768", 1, nil}}, "only"},
		{"Traefik", "Traefik", []setting{{"curvePreferences", kem, 1, nil}}, "only"},
		{"Traefik with an RSA suite", "Traefik", []setting{{"curvePreferences", kem, 1, nil}, {"cipherSuites", "TLS_RSA_WITH_AES_128_GCM_SHA256", 9, nil}}, "TLS 1.3"},
		{"Traefik with ECDHE suites", "Traefik", []setting{{"curvePreferences", kem, 1, nil}, {"cipherSuites", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", 9, nil}}, "only"},
		{"Envoy", "Envoy", []setting{{"ecdh_curves", kem, 1, nil}}, "only"},
		{"Envoy with an RSA suite", "Envoy", []setting{{"ecdh_curves", kem, 1, nil}, {"cipher_suites", "AES128-GCM-SHA256", 2, nil}}, "TLS 1.3"},
		{"Erlang's TLS 1.2", "RabbitMQ", []setting{{servicereport.RabbitGroups, "x25519mlkem768", 1, nil}}, "TLS 1.3"},
		{"Prosody", "Prosody", []setting{{"ssl.curveslist", kem, 1, nil}}, "TLS 1.3"},
		{"GnuTLS", "Samba", []setting{{"tls priority", "NORMAL:-GROUP-ALL:+GROUP-X25519-MLKEM768", 1, nil}}, "TLS 1.3"},
		{"GnuTLS with TLS 1.3 alone", "Samba", []setting{{"tls priority", "NORMAL:-VERS-ALL:+VERS-TLS1.3:-GROUP-ALL:+GROUP-X25519-MLKEM768", 1, nil}}, "only"},
		{"Samba's own", "Samba", []setting{{"tls priority", servicereport.SambaDefault, 1, nil}}, ""},
		{"Exim with GnuTLS", "Exim", []setting{{"transport tls_require_ciphers", "SECURE128:-KX-ALL:+ECDHE-RSA:-GROUP-ALL:+GROUP-X25519-MLKEM768", 1, nil}}, "only"},
		{"Exim with OpenSSL", "Exim", []setting{{"tls_require_ciphers", "ECDHE+AESGCM", 1, nil}}, ""},
		{"another setting", "PostgreSQL", []setting{{"ssl_min_protocol_version", "TLSv1.3", 1, nil}, {"ssl_groups", kem, 2, nil}}, ""},
	} {
		all := []servicereport.Setting{}
		for _, s := range test.settings {
			all = append(all, servicereport.Setting{Service: test.service, Name: s.name, Value: s.value, File: "/f", Line: s.line, Ports: s.ports})
		}
		text, only := remarkOn(all[0], all)
		got := ""
		switch {
		case only:
			got = "only"
		case strings.Contains(text, "TLS 1.2, where it is on"):
			got = "TLS 1.3"
		case text != "":
			got = text
		}
		if got != test.want {
			t.Errorf("%s (%s): %q, want %q", test.what, test.service, got, test.want)
		}
	}
}

// Another file can take the place of what one says, so it can only take the label away.
func TestOnlyMLKEMInTwoFiles(t *testing.T) {
	setting := func(file, name, value string) servicereport.Setting {
		return servicereport.Setting{Service: "PostgreSQL", Name: name, Value: value, File: file, Line: 1}
	}
	list, minimum := setting("/a.conf", "ssl_groups", "X25519MLKEM768"), setting("/a.conf", "ssl_min_protocol_version", "TLSv1.3")
	for _, test := range []struct {
		other servicereport.Setting
		only  bool
	}{
		{setting("/b.conf", "ssl_min_protocol_version", "TLSv1.3"), true},
		{setting("/b.conf", "ssl_min_protocol_version", "TLSv1.2"), false},
		{setting("/b.conf", "ssl_groups", "X25519"), false},
	} {
		if _, only := remarkOn(list, []servicereport.Setting{list, minimum, test.other}); only != test.only {
			t.Errorf("beside %s %s: %v", test.other.Name, test.other.Value, only)
		}
	}
	if _, only := remarkOn(list, []servicereport.Setting{list, setting("/b.conf", "ssl_min_protocol_version", "TLSv1.3")}); only {
		t.Error("the other file alone was believed")
	}
}

// A cipher list goes unused beside TLS 1.3 alone, in a program whose settings are one set.
func TestCipherListUnusedInOneSet(t *testing.T) {
	for _, test := range []struct{ service, list, minimum, tls12, tls13 string }{
		{"PostgreSQL", "ssl_ciphers", "ssl_min_protocol_version", "TLSv1.2", "TLSv1.3"},
		{"Redis", "tls-ciphers", "tls-protocols", "TLSv1.2 TLSv1.3", "TLSv1.3"},
		{"OpenVPN", "tls-cipher", "tls-version-min", "1.2", "1.3"},
	} {
		list := servicereport.Setting{Service: test.service, Name: test.list, Value: "AES128-SHA256", File: "/f", Line: 1}
		for value, want := range map[string]bool{test.tls12: false, test.tls13: true} {
			minimum := servicereport.Setting{Service: test.service, Name: test.minimum, Value: value, File: "/f", Line: 2}
			if onlyTLS13(list, []servicereport.Setting{list, minimum}) != want {
				t.Errorf("%s with %s %s: not %v", test.service, test.minimum, value, want)
			}
		}
	}
}

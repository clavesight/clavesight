package servicesettings

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

func TestRestrictions(t *testing.T) {
	for _, test := range []struct {
		name, value string
		restricts   bool
	}{
		{"ssl_ecdh_curve", "X25519:prime256v1", true},
		{"ssl_ecdh_curve", "auto", false},
		{"ssl_ecdh_curve", "X25519MLKEM768:X25519", false},
		{"ssl_ecdh_curve", "?*X25519MLKEM768 / X25519", false},
		{"ssl_ecdh_curve", "DEFAULT:-X25519", false},
		{"ssl_ecdh_curve", "DEFAULT:-X25519MLKEM768", true},
		{"ssl_ecdh_curve", "DEFAULT:-?X25519MLKEM768:secp384r1", true},
		{"ssl_ecdh_curve", "DEFAULT:-X25519MLKEM768:SecP256r1MLKEM768", false},
		{"ssl_ecdh_curve", "-X25519MLKEM768:DEFAULT", false},
		{"ssl_ecdh_curve", "-X25519MLKEM768:X25519", true},
		{"ssl_ecdh_curve", "$curves", false},
		{"ssl_conf_command", "Groups secp384r1", true},
		{"sslopensslconfcmd", "Curves SecP256r1MLKEM768", false},
		{"sslopensslconfcmd", "MaxProtocol TLSv1.2", true},
		{"sslopensslconfcmd", "MinProtocol TLSv1.2", false},
		{"ssl_protocols", "TLSv1.2", true},
		{"ssl_protocols", "TLSv1.2 TLSv1.3", false},
		{"sslprotocol", "all -SSLv3", false},
		{"sslprotocol", "all -TLSv1.3", true},
		{"sslprotocol", "-all +TLSv1.2", true},
		{"sslprotocol", "tlsv1.3", false},
		{"sslciphersuite", "HIGH", false},
	} {
		// The names that start "ssl_" are nginx's here, the rest Apache's.
		service := "Apache"
		if strings.HasPrefix(test.name, "ssl_") {
			service = "nginx"
		}
		why, fix := "", ""
		setting := servicereport.Setting{Service: service, Name: test.name, Value: test.value}
		for _, r := range Restrictions(&hostreport.Report{ServiceSettings: []servicereport.Setting{setting}}) {
			why, fix = r.Why, r.Fix
		}
		if (why != "") != test.restricts || (why != "") != (fix != "") {
			t.Errorf("%s %s: why %q, fix %q", test.name, test.value, why, fix)
		}
	}
}

// TestCommonVersion has the settings of a service's installations: one version
// is the service's, two are said with each setting.
func TestCommonVersion(t *testing.T) {
	for _, test := range []struct {
		versions []string
		want     string
	}{
		{nil, ""}, {[]string{"", ""}, ""}, {[]string{"", "16", "", "16"}, "16"}, {[]string{"16", "17"}, ""}, {[]string{"16", "17", "16"}, ""},
	} {
		settings := []servicereport.Setting{}
		for _, version := range test.versions {
			settings = append(settings, servicereport.Setting{Version: version})
		}
		if got := commonVersion(settings); got != test.want {
			t.Errorf("%q: %q, want %q", test.versions, got, test.want)
		}
	}
}

// TestRowName has the names of rows: which container a setting is from is said, as the
// same file can be in two.
func TestRowName(t *testing.T) {
	for want, s := range map[string]servicereport.Setting{
		"Traefik setting `maxVersion` in one":                           {Service: servicereport.Traefik, Name: "maxVersion", Container: "one"},
		"MySQL 9.1 key exchange groups":                                 {Service: servicereport.MySQL, Version: "9.1", Name: servicereport.MySQLGroups},
		"MySQL key exchange groups for group replication over XCom":     {Service: servicereport.MySQL, Name: servicereport.MySQLXComGroups},
		"Envoy key exchange groups for HTTP/3":                          {Service: servicereport.Envoy, Name: servicereport.EnvoyHTTP3Groups},
		"Envoy key exchange groups for HTTP/3 to the servers behind it": {Service: servicereport.Envoy, Name: servicereport.EnvoyUpstreamHTTP3Groups},
	} {
		if got := rowName(s); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

// A setting that is not used holds nothing back, and its row says why.
func TestUnusedSetting(t *testing.T) {
	for unused, want := range map[string]string{
		servicereport.UnusedNoTLS:       "line 3 (`ssl_ecdh_curve P-256`) has no effect: it is in a site that takes no TLS connections",
		servicereport.UnusedOtherSite:   "line 3 (`ssl_ecdh_curve P-256`) has no effect: several sites share the port, and nginx takes this setting from the first (default) one only",
		servicereport.UnusedNotImported: "line 3 (`ssl_ecdh_curve P-256`) has no effect: it is in a piece that no site imports",
		servicereport.UnusedPlace:       "line 3 (`ssl_ecdh_curve P-256`) has no effect: nginx ignores this setting there",
		servicereport.UnusedReplaced:    "line 3 (`ssl_ecdh_curve P-256`) has no effect: other settings take its place",
	} {
		report := &hostreport.Report{ServiceSettings: []servicereport.Setting{
			{Service: servicereport.Nginx, File: "/f", Line: 3, Name: "ssl_ecdh_curve", Value: "P-256", Unused: unused}}}
		if parts := (Subject{}).Stacks(report); len(parts) != 0 {
			t.Errorf("%s: counted: %+v", unused, parts)
		}
		if rows := (Subject{}).extraRows(report); len(rows) != 1 || rows[0].Reason != want {
			t.Errorf("%s: got %+v, want %q", unused, rows, want)
		}
	}
}

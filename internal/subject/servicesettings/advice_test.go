package servicesettings

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

// No fix may tell someone to add an ML-KEM name without saying what it needs:
// an older library does not know it, and some servers then do not start.
func TestAdviceSaysWhatItNeeds(t *testing.T) {
	for _, s := range services {
		for _, setting := range everyKind() {
			setting.Service = s.names[0]
			_, fix := s.restriction(setting, nil)
			needs := "3.5" // OpenSSL's version, and by chance Traefik's
			switch setting.Service {
			case servicereport.Caddy:
				needs = "2.10"
			case servicereport.Samba:
				needs = "GnuTLS is 3.8.8"
			}
			if strings.Contains(strings.ToUpper(fix), "MLKEM") && !strings.Contains(fix, needs) {
				t.Errorf("%s %s: %q", setting.Service, setting.Name, fix)
			}
		}
	}
}

// everyKind is a setting of each name that can restrict, with a value that
// does.
func everyKind() []servicereport.Setting {
	found := []servicereport.Setting{}
	for _, name := range []string{"ssl_ecdh_curve", "ssl_groups", "ssl_curve_list", "tlsecdhcurve", "tlsecname",
		"olctlsecname", "ssl-default-bind-curves", "bind curves", "tls-groups", "curves", "tls_curves", "curvePreferences", servicereport.PostfixCurves} {
		for _, version := range []string{"", "3.8.5", "3.8.8", "3.11.0", "16", "18"} {
			found = append(found, servicereport.Setting{Name: name, Value: "prime256v1", Version: version})
		}
	}
	for _, command := range []string{"ssl_conf_command", "sslopensslconfcmd"} {
		found = append(found, servicereport.Setting{Name: command, Value: "Groups prime256v1"})
	}
	return append(found, servicereport.Setting{Name: "curves", Value: "prime256v1", Default: true})
}

// A setting that MySQL saved itself has no line to remove.
func TestAdviceForMySQLSaved(t *testing.T) {
	setting := servicereport.Setting{Service: servicereport.MySQL, Name: "tls_version", Value: "TLSv1.2", File: "/etc/my.cnf"}
	if _, fix := mySQL.restriction(setting, nil); strings.Contains(fix, "PERSIST") {
		t.Errorf("in a file: %q", fix)
	}
	setting.File = "/var/lib/mysql/mysqld-auto.cnf"
	if _, fix := mySQL.restriction(setting, nil); !strings.Contains(fix, "`RESET PERSIST tls_version`") {
		t.Errorf("saved: %q", fix)
	}
	setting.Value = "TLSv1.2,TLSv1.3"
	if why, fix := mySQL.restriction(setting, nil); why+fix != "" {
		t.Errorf("nothing wrong: %q, %q", why, fix)
	}
}

// Every Traefik that has a setting for groups towards the servers behind it knows ML-KEM, so
// the advice for that one names no version.
func TestAdviceForTraefikServers(t *testing.T) {
	setting := servicereport.Setting{Service: servicereport.Traefik, Name: "serversTransports.curvePreferences", Value: "X25519"}
	if why, fix := traefik.restriction(setting, nil); why != noMLKEM || !strings.Contains(fix, "X25519MLKEM768") || strings.Contains(fix, "3.5") {
		t.Errorf("%q, %q", why, fix)
	}
}

// Moving a replication group off XCom only helps from the release that has ML-KEM.
func TestAdviceForMySQLXCom(t *testing.T) {
	for version, upgrade := range map[string]bool{"8.4.13": true, "9.7.4": true, "26.7.0": false, "": false} {
		why, fix := mySQL.restriction(servicereport.Setting{Service: servicereport.MySQL, Name: servicereport.MySQLXComGroups, Version: version, Default: true}, nil)
		if why == "" || !strings.Contains(fix, "`group_replication_communication_stack = MYSQL`") || strings.Contains(fix, "upgrade") != upgrade {
			t.Errorf("%q: %q, %q", version, why, fix)
		}
	}
}

// A setting from a command line is in no file, and has no line to name or to remove.
func TestWordsForTheCommandLine(t *testing.T) {
	report := &hostreport.Report{ServiceSettings: []servicereport.Setting{{Service: "PostgreSQL", File: "the command line", Name: "ssl_max_protocol_version", Value: "TLSv1.2"}}}
	parts := Subject{}.Stacks(report)
	if len(parts) != 1 {
		t.Fatalf("got %+v", parts)
	}
	if why := parts[0].Why; !strings.Contains(strings.ToLower(why), "the setting (`ssl_max_protocol_version tlsv1.2`)") || strings.Contains(why, "ine 0") || strings.Contains(why, "remove the line") {
		t.Errorf("got %s", why)
	}
	if where := Where(report.ServiceSettings[0]); where != "the command line" {
		t.Errorf("where: %s", where)
	}
}

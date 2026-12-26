package opensslsettings

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/cryptopolicyreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/opensslreport"
)

func TestPresent(t *testing.T) {
	bad := []string{"MaxProtocol = TLSv1.2"}
	for name, test := range map[string]struct {
		report hostreport.Report
		want   bool
	}{
		"nothing":                   {hostreport.Report{}, false},
		"a file that is no trouble": {hostreport.Report{OpenSSLConfigs: []opensslreport.Config{{}}}, false},
		"one that is":               {hostreport.Report{OpenSSLConfigs: []opensslreport.Config{{}, {DefaultSettings: bad}}}, true},
		"one of a program's":        {hostreport.Report{RunningOpenSSLConfigs: []opensslreport.RunningConfig{{}}}, true},
	} {
		if got := (Subject{}).Present(&test.report); got != test.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestExtraRows(t *testing.T) {
	const start = "named by `OPENSSL_CONF`"
	for name, test := range map[string]struct {
		config opensslreport.RunningConfig
		policy bool
		want   string // "" for no row
	}{
		"not read":            {opensslreport.RunningConfig{}, true, start + ", and could not be read"},
		"nothing in it":       {opensslreport.RunningConfig{Read: true}, false, start + ": nothing seen that holds it back"},
		"the usual file":      {opensslreport.RunningConfig{Read: true, NamedBy: IncludeVariable}, false, "read with the files that `OPENSSL_CONF_INCLUDE` leads to: nothing seen that holds it back"},
		"settings":            {opensslreport.RunningConfig{Read: true, Settings: []string{"a", "b"}}, false, start + ": nothing seen that holds it back (a; b)"},
		"without the policy":  {opensslreport.RunningConfig{Read: true}, true, start + ": nothing seen that holds it back. It does not bring in the system's crypto policy"},
		"with the policy":     {opensslreport.RunningConfig{Read: true, UsesCryptoPolicy: true}, true, start + ": nothing seen that holds it back"},
		"one that is trouble": {opensslreport.RunningConfig{Read: true, DefaultSettings: []string{"MaxProtocol = TLSv1.2"}}, false, ""},
	} {
		report := &hostreport.Report{RunningOpenSSLConfigs: []opensslreport.RunningConfig{test.config}}
		if test.policy {
			report.CryptoPolicy = &cryptopolicyreport.Policy{}
		}
		got := ""
		for _, row := range (Subject{}).extraRows(report) {
			got += row.Reason
		}
		if got != test.want {
			t.Errorf("%s: %q, want %q", name, got, test.want)
		}
	}
}

// The file to change is the one that has the setting, and the reason names the
// configuration that includes it.
func TestIncludedSettingIsPlaced(t *testing.T) {
	included := []opensslreport.IncludedSetting{{Setting: "Groups = X25519", Path: "/etc/ssl/openssl.conf.d/a.cnf"}, {Setting: "MinProtocol = TLSv1.2", Path: "/other.cnf"}}
	bad := []string{"Groups = X25519"}
	report := &hostreport.Report{
		OpenSSLConfigs: []opensslreport.Config{{Path: "/etc/ssl/openssl.cnf", DefaultSettings: bad, IncludedSettings: included}},
		RunningOpenSSLConfigs: []opensslreport.RunningConfig{{Path: "/srv/run.cnf", Programs: []string{"app"}, Read: true, DefaultSettings: bad, IncludedSettings: included},
			{Path: "/etc/ssl/openssl.cnf", Programs: []string{"web"}, Read: true, NamedBy: IncludeVariable, DefaultSettings: bad, IncludedSettings: included}},
	}
	parts := Subject{}.Stacks(report)
	if len(parts) != 3 {
		t.Fatalf("parts: %+v", parts)
	}
	for i, want := range []string{"included by `/etc/ssl/openssl.cnf`: `Groups = X25519` allows no", "included by `/srv/run.cnf`, which `OPENSSL_CONF` names: `Groups = X25519` allows no",
		"included by `/etc/ssl/openssl.cnf`, by way of `OPENSSL_CONF_INCLUDE`: `Groups = X25519` allows no"} {
		if parts[i].Path != "/etc/ssl/openssl.conf.d/a.cnf" || !strings.HasPrefix(parts[i].Why, want) {
			t.Errorf("part %d: %s: %s", i, parts[i].Path, parts[i].Why)
		}
	}
}

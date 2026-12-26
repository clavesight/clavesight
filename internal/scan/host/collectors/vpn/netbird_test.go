package vpn

import (
	"slices"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/data/report/vpnreport"
	"github.com/clavesight/clavesight/internal/subject"
)

func TestNetBirdSetting(t *testing.T) {
	t.Parallel()
	setting := Collector{}.StartSettings()[0]
	for value, want := range map[string]string{"": "", "true": "on", " On ": "on", "1": "on", "T": "on", "FALSE": "off", "off": "off", "0": "off", "yes": "", "secret": ""} {
		if got := setting.Value(processreport.Start{Variables: map[string]string{netBirdMLKEM: value}}); got != want {
			t.Errorf("%q: %q, want %q", value, got, want)
		}
	}
	if !setting.UsedBy(processreport.Program{Name: "netbird"}) || setting.UsedBy(processreport.Program{Name: "tailscaled"}) {
		t.Error("asked of the wrong programs")
	}

	running := func(program, value string) processreport.Process {
		return processreport.Process{Program: program, Settings: map[string]string{netBirdMLKEM: value}}
	}
	unread := processreport.Process{Program: "/usr/bin/netbird", EnvironmentUnread: true}
	for _, test := range []struct {
		name      string
		processes []processreport.Process
		want      string
		missed    []string
	}{
		{"on", []processreport.Process{running("/usr/bin/netbird", "on"), running("/usr/bin/netbird", "")}, "on", nil},
		{"off", []processreport.Process{running("/usr/bin/netbird", "off")}, "off", nil},
		{"two that differ", []processreport.Process{running("/usr/bin/netbird", "on"), running("/usr/bin/netbird", "off")}, "", nil},
		{"another program", []processreport.Process{running("/usr/bin/other", "on")}, "", nil},
		{"unread", []processreport.Process{unread}, "", []string{"`NB_ENABLE_PQ_MLKEM`"}},
		{"not running", nil, "", nil},
	} {
		report := &hostreport.Report{VPNSoftware: []vpnreport.Program{{Name: "Tailscale"}, {Name: "NetBird"}}}
		missed := Collector{}.MarkStarted(report, subject.StartedPrograms{Result: &processreport.Result{Processes: test.processes}})
		if got := report.VPNSoftware[1].MLKEMSetting; got != test.want || !slices.Equal(missed, test.missed) || report.VPNSoftware[0].MLKEMSetting != "" {
			t.Errorf("%s: got %q, missed %q", test.name, got, missed)
		}
	}
	if missed := (Collector{}).MarkStarted(&hostreport.Report{}, subject.StartedPrograms{Result: &processreport.Result{Processes: []processreport.Process{unread}}}); missed != nil {
		t.Errorf("no NetBird listed, and missed %q", missed)
	}
}

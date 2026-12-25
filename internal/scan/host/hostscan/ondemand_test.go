package hostscan

import (
	"slices"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/opensshreport"
	"github.com/clavesight/clavesight/internal/scan/host/running"
)

// TestOnDemand: what listens for a server that is only started when somebody
// connects.
func TestOnDemand(t *testing.T) {
	const program = "/usr/sbin/sshd"
	starter := func(path string, ports ...int) running.Process { return running.Process{Program: path, Ports: ports} }
	for name, test := range map[string]struct {
		ports     []int // that sshd_config names
		processes []running.Process
		want      []int
	}{
		"Ubuntu before a login": {processes: []running.Process{starter("/usr/lib/systemd/systemd", 22, 22, 9090)}, want: []int{22}},
		"macOS":                 {processes: []running.Process{starter("/sbin/launchd", 22, 445)}, want: []int{22}},
		"a port of its own":     {ports: []int{2222}, processes: []running.Process{starter("/usr/lib/systemd/systemd", 2222)}, want: []int{2222}},
		"other services only":   {processes: []running.Process{starter("/usr/lib/systemd/systemd", 9090)}},
		"another program":       {processes: []running.Process{starter("/usr/bin/honeypot", 22)}},
		"a server has the port": {processes: []running.Process{starter("/usr/lib/systemd/systemd", 22), starter("/usr/local/sbin/sshd", 22)}},
	} {
		report := &hostreport.Report{SSHServers: []opensshreport.Server{{Program: program, Ports: test.ports}, {}}}
		got := onDemand(report, test.processes)
		if !slices.Equal(got[program].Ports, test.want) || len(got) > 1 {
			t.Errorf("%s: %+v, want %v", name, got, test.want)
		}
	}
}

package machinecerts

import (
	"slices"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/certreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/subject"
)

// TestMarkUse checks that each certificate's service is marked as
// listening, running or not seen, from the running programs.
func TestMarkUse(t *testing.T) {
	services := func(names ...string) (certificates []certreport.MachineCertificate, kept *state) {
		kept = &state{}
		for _, name := range names {
			certificates = append(certificates, certreport.MachineCertificate{UsedBy: []certreport.Service{{Service: name}}})
			kept.signs = append(kept.signs, []serviceSigns{{programs: []string{name}}})
		}
		return certificates, kept
	}
	processes := &processreport.Result{Processes: []processreport.Process{
		{Program: "/usr/sbin/nginx", Ports: []int{8443, 443}},
		{Program: "/usr/sbin/slapd"},
	}}

	for _, test := range []struct {
		name, administrator string
		processes           *processreport.Result
		want                []string // the use of nginx, slapd and postgres
	}{
		{"everything seen", "yes", processes, []string{hostreport.UseListening, hostreport.UseRunning, hostreport.UseNotSeen}},
		{"not an administrator, so not seen says nothing", "no", processes, []string{hostreport.UseListening, hostreport.UseRunning, ""}},
		{"running programs not read", "yes", nil, []string{"", "", ""}},
	} {
		t.Run(test.name, func(t *testing.T) {
			report := &hostreport.Report{Machine: hostreport.Machine{Administrator: scalar.ParseTri(test.administrator)}}
			var kept *state
			report.Certificates, kept = services("nginx", "slapd", "postgres")
			work := subject.NewWorkspace()
			stateSlot.Keep(work, kept)
			Collector{}.MarkUse(report, work, test.processes)
			for i, want := range test.want {
				service := report.Certificates[i].UsedBy[0]
				if service.Use != want {
					t.Errorf("%s: use %q, want %q", service.Service, service.Use, want)
				}
			}
			if ports := report.Certificates[0].UsedBy[0].Ports; test.processes != nil && !slices.Equal(ports, []int{443, 8443}) {
				t.Errorf("nginx: ports %v", ports)
			}
		})
	}
}

// TestMarkUseOther has the services told in other ways: by their port, as
// they have no program of their own (one a program holds, one the kernel does,
// as Windows' does for IIS), and those in a container, judged by what runs in
// that container. Without every process seen, "not seen" is not said.
func TestMarkUseOther(t *testing.T) {
	certificate := func(container string) certreport.MachineCertificate {
		return certreport.MachineCertificate{Container: container, UsedBy: []certreport.Service{{}}}
	}
	report := &hostreport.Report{Machine: hostreport.Machine{Administrator: scalar.Yes},
		Certificates: []certreport.MachineCertificate{certificate(""), certificate(""), certificate(""), certificate("web"), certificate("web"), certificate("partly seen"), certificate("not read")}}
	program := func(name string) []serviceSigns { return []serviceSigns{{programs: []string{name}}} }
	kept := &state{
		signs: [][]serviceSigns{{{port: 3389}}, {{port: 443}}, {{port: 8443}}, program("nginx"), program("sshd"), program("nginx"), program("nginx")},
		containerRuns: map[string]*processreport.Result{
			"web":         {Processes: []processreport.Process{{Program: "/usr/sbin/nginx"}}},
			"partly seen": {Hidden: 1},
		}}
	host := &processreport.Result{Processes: []processreport.Process{{Program: "/usr/sbin/sshd", Ports: []int{22, 3389}}}, KernelPorts: []int{443}}
	work := subject.NewWorkspace()
	stateSlot.Keep(work, kept)
	Collector{}.MarkUse(report, work, host)
	for i, want := range []certreport.Service{
		{Use: hostreport.UseListening, Ports: []int{3389}},
		{Use: hostreport.UseListening, Ports: []int{443}},
		{Use: hostreport.UseNotSeen},
		{Use: hostreport.UseRunning},
		{Use: hostreport.UseNotSeen}, // the host's sshd is not the container's
		{},
		{},
	} {
		if got := report.Certificates[i].UsedBy[0]; got.Use != want.Use || !slices.Equal(got.Ports, want.Ports) {
			t.Errorf("certificate %d: %q on %v, want %q on %v", i, got.Use, got.Ports, want.Use, want.Ports)
		}
	}

	// With processes hidden, a service that was not seen may still run.
	report.Certificates, kept.signs = []certreport.MachineCertificate{certificate("")}, [][]serviceSigns{program("nginx")}
	host.Hidden = 3
	Collector{}.MarkUse(report, work, host)
	if got := report.Certificates[0].UsedBy[0].Use; got != "" {
		t.Errorf("with hidden processes: %q, want nothing", got)
	}
	// Something with neither a program nor a port cannot be looked for, even if all was seen.
	host.Hidden, kept.signs = 0, [][]serviceSigns{{{}}}
	Collector{}.MarkUse(report, work, host)
	if got := report.Certificates[0].UsedBy[0].Use; got != "" {
		t.Errorf("with nothing to know it by: %q, want nothing", got)
	}
	// Nothing was collected: nothing to mark.
	Collector{}.MarkUse(report, subject.NewWorkspace(), host)
}

// TestMarkUseOthersPort: a service with a program of its own is told by that
// program. Another program on its port is not it.
func TestMarkUseOthersPort(t *testing.T) {
	report := &hostreport.Report{Machine: hostreport.Machine{Administrator: scalar.Yes}, Certificates: []certreport.MachineCertificate{{UsedBy: []certreport.Service{{Service: "nginx"}}}}}
	work := subject.NewWorkspace()
	stateSlot.Keep(work, &state{signs: [][]serviceSigns{{{programs: []string{"nginx"}, port: 443}}}})
	Collector{}.MarkUse(report, work, &processreport.Result{Processes: []processreport.Process{{Program: "/usr/sbin/httpd", Ports: []int{443}}}, KernelPorts: []int{443}})
	if got := report.Certificates[0].UsedBy[0]; got.Use != hostreport.UseNotSeen || len(got.Ports) != 0 {
		t.Errorf("%+v", got)
	}
}

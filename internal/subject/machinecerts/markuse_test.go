package machinecerts

import (
	"slices"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/certreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
)

// keptOnly is a subject.Workspace that holds what Collect keeps for MarkUse.
type keptOnly struct{ value any }

func (keptOnly) Notes(string) []string { return nil }
func (keptOnly) Keep(string, any)      {}
func (k keptOnly) Kept(key string) any {
	if key == stateKey {
		return k.value
	}
	return nil
}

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
			Subject{}.MarkUse(report, keptOnly{kept}, test.processes)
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

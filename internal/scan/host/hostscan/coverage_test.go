package hostscan

import (
	"slices"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/coverage"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
)

func TestHostCoverage(t *testing.T) {
	report := &hostreport.Report{
		Machine: hostreport.Machine{Administrator: scalar.Yes},
		Running: &hostreport.RunningPrograms{Complete: true},
	}
	got := hostCoverage(report, Options{})
	if !got.Complete || len(got.Incomplete) != 0 {
		t.Errorf("a finished scan: %+v", got)
	}
	if !slices.Contains(got.NotLookedAt, "service_check") {
		t.Errorf("services were not asked for, but not looked at is %v", got.NotLookedAt)
	}

	// Asked to probe the services, and could not: not the same as not asked.
	report.Machine.Administrator = scalar.No
	report.Problems = []string{"something"}
	got = hostCoverage(report, Options{ProbeServices: true})
	want := []string{coverage.NotAdministrator, coverage.ServiceCheckFailed, coverage.Problems}
	if got.Complete || !slices.Equal(got.Incomplete, want) {
		t.Errorf("incomplete %v, want %v", got.Incomplete, want)
	}
	if slices.Contains(got.NotLookedAt, "service_check") || !got.Options.ProbeServices {
		t.Errorf("an asked-for service check: %+v", got)
	}
}

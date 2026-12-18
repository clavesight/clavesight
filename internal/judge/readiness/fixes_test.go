package readiness

import (
	"slices"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// Only the parts that count towards the answers say what is to be fixed: not
// an unused library on the disk, and not data at rest.
func TestFixesOfCountedParts(t *testing.T) {
	part := func(protocol, fix, use string) hostreport.PQPart {
		return hostreport.PQPart{Protocol: protocol, PostQuantum: hostreport.ReadyNo, Fix: fix, Use: use}
	}
	parts := []hostreport.PQPart{
		part("TLS", hostreport.FixSettings, hostreport.UseRunning),
		part("TLS", hostreport.FixSoftware, hostreport.UseNotSeen),
		part("Disk", "", ""),
	}
	if got := fixes(list.All(), parts, true); !slices.Equal(got, []string{hostreport.FixSettings}) {
		t.Errorf("all programs seen: %v", got)
	}
	// Where not every program could be seen, everything counts.
	if got := fixes(list.All(), parts, false); !slices.Equal(got, []string{hostreport.FixSettings, hostreport.FixSoftware}) {
		t.Errorf("not all seen: %v", got)
	}
}

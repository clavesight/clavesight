package dotnet

import (
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/dotnetreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
)

func TestReadiness(t *testing.T) {
	d := &dotnetreport.Framework{Version: "4.8", Settings: []dotnetreport.Setting{
		{Runtime: "v4.0.30319", Programs: "64-bit"},
		{Runtime: "v4.0.30319", Programs: "32-bit", SystemDefaultTLSVersions: "1"},
	}}
	report := &hostreport.Report{DotNet: d}
	if parts := (Subject{}).Stacks(report); len(parts) != 0 {
		t.Errorf("not set is a note, not a part: %+v", parts)
	}
	if notes := dotNetNotes(d); len(notes) != 1 {
		t.Errorf("notes: %v", notes)
	}
	d.Settings[1].SystemDefaultTLSVersions, d.Version35 = "0", true
	if parts := (Subject{}).Stacks(report); len(parts) != 2 || parts[0].PostQuantum != hostreport.ReadyNo {
		t.Errorf("parts: %+v", parts)
	}
}

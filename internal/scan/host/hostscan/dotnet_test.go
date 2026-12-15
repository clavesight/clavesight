package hostscan

import (
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"testing"
)

func TestDotNetReadiness(t *testing.T) {
	d := &hostreport.DotNetFramework{Version: "4.8", Settings: []hostreport.DotNetSetting{
		{Runtime: "v4.0.30319", Programs: "64-bit"},
		{Runtime: "v4.0.30319", Programs: "32-bit", SystemDefaultTLSVersions: "1"},
	}}
	if parts := dotNetParts(d); len(parts) != 0 {
		t.Errorf("not set is a note, not a part: %+v", parts)
	}
	if notes := dotNetNotes(d); len(notes) != 1 {
		t.Errorf("notes: %v", notes)
	}
	d.Settings[1].SystemDefaultTLSVersions, d.Version35 = "0", true
	if parts := dotNetParts(d); len(parts) != 2 || parts[0].PostQuantum != hostreport.ReadyNo {
		t.Errorf("parts: %+v", parts)
	}
}

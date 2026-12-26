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
	// 4.8 still gives TLS 1.3 to programs with strong cryptography.
	d.Settings[1].SystemDefaultTLSVersions, d.Version35 = "0", true
	if parts := (Subject{}).Stacks(report); len(parts) != 1 || parts[0].Version != "3.5" {
		t.Errorf("parts: %+v", parts)
	}
	const all = " for 32-bit programs, so they do not use TLS 1.3"
	d.Settings[1].SchUseStrongCrypto = "0"
	if parts := (Subject{}).Stacks(report); len(parts) != 2 || parts[0].PostQuantum != hostreport.ReadyNo || parts[0].Why != "`SystemDefaultTlsVersions` and `SchUseStrongCrypto` are 0"+all {
		t.Errorf("both off: %+v", parts)
	}
	d.Version, d.Settings[1].SchUseStrongCrypto = "4.7.2", ""
	if parts := (Subject{}).Stacks(report); len(parts) != 2 || parts[0].Why != "`SystemDefaultTlsVersions` is 0"+all {
		t.Errorf("4.7.2: %+v", parts)
	}
}

// The machine's AppContext switch counts where the registry's value is not set.
func TestAppContextSwitches(t *testing.T) {
	setting := dotnetreport.Setting{Runtime: "v4.0.30319", Programs: "64-bit", SchUseStrongCrypto: "0", AppContextSystemDefault: "0"}
	report := &hostreport.Report{DotNet: &dotnetreport.Framework{Version: "4.8", Settings: []dotnetreport.Setting{setting}}}
	if parts := (Subject{}).Stacks(report); len(parts) != 1 {
		t.Errorf("switched off: %+v", parts)
	}
	report.DotNet.Settings[0].SystemDefaultTLSVersions = "1"
	if parts := (Subject{}).Stacks(report); len(parts) != 0 {
		t.Errorf("the registry's value goes first: %+v", parts)
	}
}

package dotnet

import (
	"strings"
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

// The notes name the newest programs that stay below TLS 1.3.
func TestNotes(t *testing.T) {
	for _, test := range []struct{ version, system, strong, want string }{
		{"4.8", "", "", "built for 4.5.2 or older"},
		{"4.8", "0", "", "built for 4.5.2 or older"},
		{"4.8", "", "1", ""},
		{"4.8", "1", "", ""},
		{"4.8", "", "0", "built for 4.6.2 or older|allowing weak cryptography"},
		{"4.8", "0", "0", "allowing weak cryptography"},
		{"4.7.2", "", "1", "built for 4.6.2 or older"},
		{"4.7.2", "0", "1", ""},
	} {
		notes := dotNetNotes(&dotnetreport.Framework{Version: test.version, Settings: []dotnetreport.Setting{
			{Runtime: "v4.0.30319", Programs: "64-bit", SystemDefaultTLSVersions: test.system, SchUseStrongCrypto: test.strong}, {Runtime: "v2.0.50727", SchUseStrongCrypto: "0"}}})
		want := strings.FieldsFunc(test.want, func(r rune) bool { return r == '|' })
		ok := len(notes) == len(want)
		for i := range want {
			ok = ok && strings.Contains(notes[i], want[i])
		}
		if !ok {
			t.Errorf("%+v: %q", test, notes)
		}
	}
}

func TestOlder(t *testing.T) {
	for version, want := range map[string]bool{"3.5 or older": true, "2.0": true, "4.0": true, "4.6.2": true, "4.7": false, "4.8.1": false, "5.0": false, "": false, "4": false, "4.x": false, "x.1": false} {
		if Older(version, 7) != want {
			t.Errorf("%q older than 4.7: %v", version, !want)
		}
	}
}

package vpn

import (
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"runtime"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/scan/host/sysconfig"
)

// TestSoftwareParts checks each version rule: strongSwan has ML-KEM from
// 6.0, Libreswan from 5.4 (safely from 5.4.2), and not in FIPS mode.
func TestSoftwareParts(t *testing.T) {
	tests := []struct {
		name, version, answer string
		fips                  bool
		fix                   string
	}{
		{"strongSwan", "5.9.14", hostreport.ReadyNo, false, hostreport.FixSoftware},
		{"strongSwan", "6.0.0", hostreport.ReadyYes, false, ""},
		{"strongSwan", "6.0.6", hostreport.ReadyYes, true, ""}, // strongSwan accepts ML-KEM in FIPS mode
		{"strongSwan", "", hostreport.ReadyUnknown, false, ""},
		{"Libreswan", "4.12", hostreport.ReadyNo, false, hostreport.FixSoftware},
		{"Libreswan", "5.4.1", hostreport.ReadyNo, false, hostreport.FixSoftware},
		{"Libreswan", "5.4.2", hostreport.ReadyYes, false, ""},
		{"Libreswan", "5.4.2", hostreport.ReadyNo, true, ""}, // FIPS mode is wanted: no fix to offer
		{"Libreswan", "", hostreport.ReadyUnknown, false, ""},
	}
	for _, test := range tests {
		mode := sysconfig.FIPSOff
		if test.fips {
			mode = sysconfig.FIPSOn
		}
		report := &hostreport.Report{FIPSMode: scalar.ParseTri(mode), VPNSoftware: []hostreport.VPNProgram{{Name: test.name, Version: test.version, Program: "/usr/lib/ipsec/x"}}}
		parts := softwareParts(report)
		if len(parts) != 1 {
			t.Fatalf("%s %s: %d parts", test.name, test.version, len(parts))
		}
		part := parts[0]
		if part.Protocol != "VPN" || part.PostQuantum != test.answer || part.Fix != test.fix || part.File != "/usr/lib/ipsec/x" {
			t.Errorf("%s %s (FIPS %v): %+v, want %s fixed by %q", test.name, test.version, test.fips, part, test.answer, test.fix)
		}
	}
}

// TestCollectSoftware: a program or a package is enough to find the
// software, and the version comes from the package.
func TestCollectSoftware(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the VPN software is looked for on Linux and FreeBSD")
	}
	root := t.TempDir()
	writeFile(t, root, "/usr/lib/ipsec/charon", "")
	report := &hostreport.Report{Packages: []hostreport.Package{
		{Manager: "dpkg", Name: "strongswan", Version: "1:6.0.1+dfsg-2ubuntu1"},
		{Manager: "dpkg", Name: "libreswan", Version: "4.12-1"}, // the package only: no program
	}}
	collectSoftware(report, root)
	want := []hostreport.VPNProgram{
		{Name: "Libreswan", Version: "4.12"},
		{Name: "strongSwan", Version: "6.0.1", Program: "/usr/lib/ipsec/charon"},
	}
	if len(report.VPNSoftware) != len(want) {
		t.Fatalf("found %+v", report.VPNSoftware)
	}
	for i := range want {
		if report.VPNSoftware[i] != want[i] {
			t.Errorf("%d: %+v, want %+v", i, report.VPNSoftware[i], want[i])
		}
	}

	// A program built from source has no package, so no version.
	report = &hostreport.Report{}
	collectSoftware(report, root)
	if len(report.VPNSoftware) != 1 || report.VPNSoftware[0].Version != "" {
		t.Errorf("no package: %+v", report.VPNSoftware)
	}

	// Nothing found: nothing recorded.
	report = &hostreport.Report{}
	collectSoftware(report, t.TempDir())
	if len(report.VPNSoftware) != 0 {
		t.Errorf("software found on an empty disk: %+v", report.VPNSoftware)
	}
}

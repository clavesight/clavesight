package vpn

import (
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/goreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/data/report/vpnreport"
)

// TestSoftwareParts checks each version rule: strongSwan has ML-KEM from
// 6.0, Libreswan from 5.4 (safely from 5.4.2), and not in FIPS mode.
func TestSoftwareParts(t *testing.T) {
	tests := []struct {
		name, version, answer string
		fips                  bool
	}{
		{"strongSwan", "5.9.14", hostreport.ReadyNo, false},
		{"strongSwan", "6.0.0", hostreport.ReadyYes, false},
		{"strongSwan", "6.0.6", hostreport.ReadyYes, true}, // strongSwan accepts ML-KEM in FIPS mode
		{"strongSwan", "", hostreport.ReadyUnknown, false},
		{"Libreswan", "4.12", hostreport.ReadyNo, false},
		{"Libreswan", "5.4.1", hostreport.ReadyNo, false},
		{"Libreswan", "5.4.2", hostreport.ReadyYes, false},
		{"Libreswan", "5.4.2", hostreport.ReadyNo, true}, // FIPS mode rules it out
		{"Libreswan", "", hostreport.ReadyUnknown, false},
		{"Tailscale", "1.104.2", hostreport.ReadyNo, false},
		{"Tailscale", "1.106.6", hostreport.ReadyYes, false},
		{"Tailscale", "", hostreport.ReadyUnknown, false},
		{"NetBird", "0.84.1", hostreport.ReadyNo, false},
		{"NetBird", "0.85.2", hostreport.ReadyUnknown, false}, // off unless switched on
	}
	for _, test := range tests {
		mode := scalar.No
		if test.fips {
			mode = scalar.Yes
		}
		report := &hostreport.Report{FIPSMode: mode, VPNSoftware: []vpnreport.Program{{Name: test.name, Version: test.version, Program: "/usr/lib/ipsec/x"}}}
		parts := softwareParts(report)
		if len(parts) != 1 {
			t.Fatalf("%s %s: %d parts", test.name, test.version, len(parts))
		}
		part := parts[0]
		if part.Protocol != "VPN" || part.PostQuantum != test.answer || part.File != "/usr/lib/ipsec/x" {
			t.Errorf("%s %s (FIPS %v): %+v, want %s", test.name, test.version, test.fips, part, test.answer)
		}
	}
}

// NetBird's ML-KEM has a switch, which counts only in a version that has ML-KEM.
func TestNetBirdSwitch(t *testing.T) {
	for _, test := range []struct{ version, setting, answer string }{
		{"0.85.2", vpnreport.On, hostreport.ReadyYes},
		{"0.85.2", vpnreport.Off, hostreport.ReadyNo},
		{"0.85.2", "", hostreport.ReadyUnknown},
		{"0.84.1", vpnreport.On, hostreport.ReadyNo},
	} {
		parts := softwareParts(&hostreport.Report{VPNSoftware: []vpnreport.Program{{Name: "NetBird", Version: test.version, MLKEMSetting: test.setting}}})
		if len(parts) != 1 || parts[0].PostQuantum != test.answer {
			t.Errorf("%+v: got %+v", test, parts)
		}
	}
}

// A package that brought a Go program is listed with that program only.
func TestPackageVersionOfGoProgram(t *testing.T) {
	report := &hostreport.Report{Packages: []softwarereport.Package{{Name: "openssl", Version: "3.5"}},
		GoPrograms: []goreport.Program{{Path: "/usr/bin/other"}, {Path: "/usr/bin/netbird", Package: &softwarereport.Package{Name: "netbird", Version: "0.85.2-1"}}}}
	if version, found := PackageVersion(report, "netbird"); version != "0.85.2" || !found {
		t.Errorf("got %q, %v", version, found)
	}
	if _, found := PackageVersion(report, "tailscale"); found {
		t.Error("found a package that is not there")
	}
}

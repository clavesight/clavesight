package vpn

import (
	"runtime"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/data/report/vpnreport"
)

// TestCollectSoftware: a program or a package is enough to find the
// software, and the version comes from the package.
func TestCollectSoftware(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the VPN software is looked for on Linux and FreeBSD")
	}
	root := t.TempDir()
	writeFile(t, root, "/usr/lib/ipsec/charon", "")
	writeFile(t, root, "/usr/sbin/tailscaled", "")
	report := &hostreport.Report{Packages: []softwarereport.Package{
		{Manager: "dpkg", Name: "strongswan", Version: "1:6.0.1+dfsg-2ubuntu1"},
		{Manager: "dpkg", Name: "tailscale", Version: "1.106.6"},
		{Manager: "dpkg", Name: "netbird", Version: "0.85.2"},
		{Manager: "dpkg", Name: "libreswan", Version: "4.12-1"}, // the package only: no program
	}}
	collectSoftware(report, root)
	want := []vpnreport.Program{
		{Name: "Libreswan", Version: "4.12"},
		{Name: "strongSwan", Version: "6.0.1", Program: "/usr/lib/ipsec/charon"},
		{Name: "Tailscale", Version: "1.106.6", Program: "/usr/sbin/tailscaled"},
		{Name: "NetBird", Version: "0.85.2"},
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
	if len(report.VPNSoftware) != 2 || report.VPNSoftware[0].Version != "" || report.VPNSoftware[1].Version != "" {
		t.Errorf("no package: %+v", report.VPNSoftware)
	}

	// Nothing found: nothing recorded.
	report = &hostreport.Report{}
	collectSoftware(report, t.TempDir())
	if len(report.VPNSoftware) != 0 {
		t.Errorf("software found on an empty disk: %+v", report.VPNSoftware)
	}
}

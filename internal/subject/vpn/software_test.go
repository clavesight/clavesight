package vpn

import (
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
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

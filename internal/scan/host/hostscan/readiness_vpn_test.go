package hostscan

import (
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/list"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
)

// TestReadinessVPNSoftware: the VPN answer is made of the software found
// and the connections' settings together, and software with no settings
// still gives an answer.
func TestReadinessVPNSoftware(t *testing.T) {
	old := hostreport.VPNProgram{Name: "strongSwan", Version: "5.9.13", Program: "/usr/lib/ipsec/charon"}
	current := hostreport.VPNProgram{Name: "Libreswan", Version: "5.4.2", Program: "/usr/libexec/ipsec/pluto"}
	ready := hostreport.IPsecConnection{Software: "Libreswan", Name: "pq", File: "/etc/ipsec.conf",
		IKEVersion: "IKEv2", Proposals: "aes_gcm256-sha2_256-dh19;addke1=ml_kem_768"}

	tests := []struct {
		name     string
		software []hostreport.VPNProgram
		vpn      *hostreport.VPNSettings
		want     string
	}{
		{"nothing found", nil, nil, ""},
		{"old software, no settings", []hostreport.VPNProgram{old}, nil, hostreport.ReadyNo},
		{"current software, no settings", []hostreport.VPNProgram{current}, nil, hostreport.ReadyYes},
		{"current software and a ready connection", []hostreport.VPNProgram{current},
			&hostreport.VPNSettings{IPsec: []hostreport.IPsecConnection{ready}}, hostreport.ReadyYes},
		{"old software beside current", []hostreport.VPNProgram{old, current}, nil, hostreport.ReadyPartly},
		{"a ready connection, software not known", nil,
			&hostreport.VPNSettings{IPsec: []hostreport.IPsecConnection{ready}}, hostreport.ReadyYes},
	}
	for _, test := range tests {
		report := &hostreport.Report{FIPSMode: scalar.No, VPNSoftware: test.software, VPN: test.vpn}
		if got := Assess(report).VPN; got != test.want {
			t.Errorf("%s: VPN %q, want %q", test.name, got, test.want)
		}
	}
}

// TestReadinessVPNSoftwareInUse: when every running program was seen, an
// old copy that nothing runs does not spoil a machine whose running VPN
// software is ready, as for a library.
func TestReadinessVPNSoftwareInUse(t *testing.T) {
	report := &hostreport.Report{FIPSMode: scalar.No, VPNSoftware: []hostreport.VPNProgram{
		{Name: "strongSwan", Version: "5.9.13", Program: "/usr/lib/ipsec/charon"},
		{Name: "Libreswan", Version: "5.4.2", Program: "/usr/libexec/ipsec/pluto"},
	}}
	parts := []readinessPart{}
	for _, part := range stackParts(vpnSubject(t), report) {
		parts = append(parts, part)
	}
	parts[0].Use, parts[1].Use = hostreport.UseNotSeen, hostreport.UseRunning
	if got := overall(reportParts(parts), "VPN", true); got != hostreport.ReadyYes {
		t.Errorf("complete: %s", got)
	}
	if got := overall(reportParts(parts), "VPN", false); got != hostreport.ReadyPartly {
		t.Errorf("incomplete: %s", got)
	}
}

// vpnSubject finds the VPN subject in the list of host subjects.
func vpnSubject(t *testing.T) subject.Host {
	t.Helper()
	for _, s := range list.All().Hosts {
		if s.Name() == "vpn" {
			return s
		}
	}
	t.Fatal("no vpn subject")
	return nil
}

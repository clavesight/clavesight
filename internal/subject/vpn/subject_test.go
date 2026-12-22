package vpn_test

// Tests of the VPN settings as a subject, in an outside test package
// because they use the policy, which uses the list of subjects, which
// holds this subject.

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/ikereport"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
	"github.com/clavesight/clavesight/internal/data/report/vpnreport"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// TestJudgeKeyExchanges checks that the key exchanges of an IPsec
// connection and a WireGuard tunnel are judged, with the names the policy
// uses for the protocol and the use (the vpn package spells them out, since
// it cannot import the policy).
func TestJudgeKeyExchanges(t *testing.T) {
	report := &hostreport.Report{VPN: &vpnreport.Settings{
		IPsec: []vpnreport.IPsecConnection{{
			Software: "strongSwan", Name: "office", ProposalsSetIn: "/etc/swanctl/swanctl.conf",
			KeyExchange: []ikereport.AlgorithmReport{ikereport.DescribeKeyExchange(14)}, // MODP-2048
		}},
		WireGuard: []vpnreport.WireGuardTunnel{{
			Name: "wg0", File: "/etc/wireguard/wg0.conf",
			KeyExchange: []settingreport.Algorithm{{Name: "X25519", Primitives: []string{"X25519"}}},
		}},
	}}
	verdicts := policy.Default(list.All()).JudgeHost(report)

	if got := verdicts.Of(vpnreport.PartVPNKex, "MODP-2048").Classification; got == "" {
		t.Errorf("the IPsec key exchange was not judged")
	}
	if got := verdicts.Of(vpnreport.PartWireGuardKex, "X25519").Classification; got == "" {
		t.Errorf("WireGuard's X25519 was not judged")
	}
	found := false
	for _, line := range append(append([]string{}, verdicts.NonCompliant...), verdicts.NotCovered...) {
		found = found || strings.Contains(line, "/etc/swanctl/swanctl.conf allows strongSwan key exchange: ")
	}
	if !found {
		t.Errorf("no summary line for the IPsec key exchange: %v %v", verdicts.NonCompliant, verdicts.NotCovered)
	}
}

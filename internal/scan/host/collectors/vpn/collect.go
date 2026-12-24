// Package vpn reads the machine's own IPsec (strongSwan, Libreswan) and
// WireGuard: which software it has (software.go) and what its settings say
// (vpnconfig/), and puts them in the report (this file). They are judged from the
// report, by subject/vpn.
package vpn

import (
	"runtime"
	"slices"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/ikereport"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
	"github.com/clavesight/clavesight/internal/data/report/vpnreport"
	"github.com/clavesight/clavesight/internal/scan/host/collectors/vpn/vpnconfig"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/vpn/ikeproposal"
	"github.com/clavesight/clavesight/internal/util/wording"
)

// Collector reads the VPN software and its settings. It holds nothing.
type Collector struct{}

var _ subject.Collecting = Collector{}

// Collect finds the IPsec software and reads the settings. It needs the
// packages, so it runs after they are in the report.
func (Collector) Collect(report *hostreport.Report, root string, _ *subject.Workspace) {
	collectSoftware(report, root)
	collectVPN(report, root)
}

// collectVPN reads the VPN settings of a Linux or FreeBSD machine. Nothing
// is recorded when there are none.
func collectVPN(report *hostreport.Report, root string) {
	if runtime.GOOS == "windows" {
		return
	}
	vpn := &vpnreport.Settings{IPsec: []vpnreport.IPsecConnection{}, WireGuard: []vpnreport.WireGuardTunnel{}}

	connections := []vpnconfig.IKEConnection{}
	for _, path := range []string{"/etc/swanctl/swanctl.conf", "/etc/strongswan/swanctl/swanctl.conf", "/usr/local/etc/swanctl/swanctl.conf"} {
		if result := vpnconfig.ReadSwanctl(root, path); result != nil {
			connections = append(connections, result.Connections...)
			vpn.NotRead = append(vpn.NotRead, result.NotRead...)
		}
	}
	ipsecFiles := map[string]string{"/etc/strongswan/ipsec.conf": "strongSwan"} // Red Hat's strongSwan
	for _, path := range []string{"/etc/ipsec.conf", "/usr/local/etc/ipsec.conf"} {
		switch {
		case libreswan.program(root) != "":
			ipsecFiles[path] = "Libreswan"
		case strongSwan.program(root) != "":
			ipsecFiles[path] = "strongSwan"
		}
	}
	for _, path := range sortedKeys(ipsecFiles) {
		if result := vpnconfig.ReadIPsecConf(root, path, ipsecFiles[path]); result != nil {
			connections = append(connections, result.Connections...)
			vpn.NotRead = append(vpn.NotRead, result.NotRead...)
		}
	}
	for _, c := range connections {
		vpn.IPsec = append(vpn.IPsec, describeIPsec(c))
	}

	wireGuard := vpnconfig.ReadWireGuard(root)
	vpn.NotRead = append(vpn.NotRead, wireGuard.NotRead...)
	if n := wireGuard.NetworkManagerNotRead; n > 0 {
		report.Notes = append(report.Notes, wording.Count(n, "NetworkManager connection")+" could not be read (only root may): a WireGuard tunnel among them would not be in VPN SETTINGS")
	}
	for _, t := range wireGuard.Tunnels {
		vpn.WireGuard = append(vpn.WireGuard, describeWireGuard(t))
	}

	if len(vpn.IPsec)+len(vpn.WireGuard)+len(vpn.NotRead) > 0 {
		report.VPN = vpn
	}
}

// describeIPsec turns a connection into its report entry (its answer is
// worked out from that, by subject/vpn).
func describeIPsec(c vpnconfig.IKEConnection) vpnreport.IPsecConnection {
	entry := vpnreport.IPsecConnection{Software: c.Software, Name: c.Name, File: c.File, IKEVersion: c.IKEVersion,
		Proposals: c.Proposals, AddsDefault: c.AddsDefault, ESPProposals: c.ESPProposals, KeyExchange: []ikereport.AlgorithmReport{}}
	if c.Proposals != "" {
		entry.ProposalsSetIn = c.ProposalsFile
	}
	for _, name := range ikeproposal.AllKeyExchanges(c.Parsed) {
		id, _ := ikeproposal.KeyExchangeID(name)
		entry.KeyExchange = append(entry.KeyExchange, ikereport.DescribeKeyExchange(id))
	}
	return entry
}

// describeWireGuard turns a tunnel into its report entry (its answer is
// worked out from that, by subject/vpn).
func describeWireGuard(t vpnconfig.WireGuardTunnel) vpnreport.WireGuardTunnel {
	return vpnreport.WireGuardTunnel{Name: t.Name, File: t.File, Source: t.Source, Peers: t.Peers,
		PeersWithPresharedKey: t.WithPresharedKey, PeersKeyElsewhere: t.PresharedKeyUnknown,
		KeyExchange: []settingreport.Algorithm{{Name: "X25519", Primitives: []string{"X25519"}}}}
}

// sortedKeys gives a map's keys in order, so the report's order is fixed.
func sortedKeys(m map[string]string) []string {
	keys := []string{}
	for key := range m {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

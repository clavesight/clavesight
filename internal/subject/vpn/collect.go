package vpn

// This file collects the VPN settings and answers (see subject.go). It reports the machine's VPN settings (vpnconfig/) and answers
// "VPN" in the post-quantum readiness: will traffic recorded today stay
// secret once quantum computers exist?
//
// A network scan sees a VPN only where it listens. A machine that only
// connects out (a branch office's gateway, a road-warrior laptop) shows
// nothing to it, yet its traffic is as exposed. Reading the settings
// covers both ends.
//
//   - IPsec (strongSwan, Libreswan): a connection is ready only if every
//     proposal it allows requires ML-KEM. ML-KEM that is offered but
//     optional is not enough: a peer without it is still accepted, the
//     same rule as for an IKE client in listening mode. A connection
//     without proposals uses the program's default ones, which have no
//     ML-KEM (strongSwan 6.0.6 seen on the wire, Libreswan 5.4.2 with
//     "ipsec algparse"; Red Hat's crypto policy adds none for Libreswan
//     either). IKEv1 has no ML-KEM at all. In FIPS mode Libreswan
//     (5.4.2) refuses ML-KEM and does not load the connection, while
//     strongSwan (using OpenSSL 3.5's FIPS provider) accepts it.
//     Libreswan has ML-KEM only from 5.4 (4.12 refuses the connection),
//     and 5.4 and 5.4.1 let a peer skip an additional key exchange
//     (CVE-2026-115846, fixed in 5.4.2), so for Libreswan the installed
//     version, from its package, is checked too.
//   - WireGuard: always X25519, so ready only if every peer has a
//     pre-shared key, which is mixed into the keys.
//
// The ESP (traffic) proposals are listed but do not change the answer: the
// traffic's keys come from the IKE exchange's keys.

import (
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/ikereport"
	"github.com/clavesight/clavesight/internal/subject/vpn/vpnconfig"
	"github.com/clavesight/clavesight/internal/util/wording"
)

// collectVPN reads the VPN settings of a Linux or FreeBSD machine. Nothing
// is recorded when there are none.
func collectVPN(report *hostreport.Report, root string) {
	if runtime.GOOS == "windows" {
		return
	}
	vpn := &hostreport.VPNSettings{IPsec: []hostreport.IPsecConnection{}, WireGuard: []hostreport.WireGuardTunnel{}}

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
		case libreswanSoftware.program(root) != "":
			ipsecFiles[path] = "Libreswan"
		case strongSwanSoftware.program(root) != "":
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

// describeIPsec turns a connection into its report entry (its answer comes
// from answerIPsec).
func describeIPsec(c vpnconfig.IKEConnection) hostreport.IPsecConnection {
	entry := hostreport.IPsecConnection{Software: c.Software, Name: c.Name, File: c.File, IKEVersion: c.IKEVersion,
		Proposals: c.Proposals, AddsDefault: c.AddsDefault, ESPProposals: c.ESPProposals, KeyExchange: []ikereport.AlgorithmReport{}}
	if c.Proposals != "" {
		entry.ProposalsSetIn = c.ProposalsFile
	}
	for _, name := range vpnconfig.AllKeyExchanges(c.Parsed) {
		id, _ := vpnconfig.KeyExchangeID(name)
		entry.KeyExchange = append(entry.KeyExchange, ikereport.DescribeKeyExchange(id))
	}
	return entry
}

// answerIPsec fills in an entry's answer and fix, from what the entry
// records: its proposals are parsed again as they were when it was read.
func answerIPsec(entry *hostreport.IPsecConnection, fips bool, libreswan string) {
	c := vpnconfig.IKEConnection{Software: entry.Software, IKEVersion: entry.IKEVersion,
		Proposals: entry.Proposals, AddsDefault: entry.AddsDefault,
		Parsed: vpnconfig.ParseProposals(entry.Software, entry.Proposals)}
	entry.PostQuantum, entry.Why = ipsecAnswer(c, fips, libreswan)
	entry.Fix = ""
	if entry.PostQuantum == hostreport.ReadyNo {
		entry.Fix = ipsecFix(c, fips, libreswan)
	}
}

// ipsecAnswer works out whether a connection's key exchange always
// includes ML-KEM. libreswan is the installed Libreswan's version, "" if
// not known.
func ipsecAnswer(c vpnconfig.IKEConnection, fips bool, libreswan string) (answer, why string) {
	requires, offers, everyOffers := len(c.Parsed) > 0, false, len(c.Parsed) > 0
	needsAdditional := false // some proposal relies on an additional round
	mlkem := []string{}
	for _, p := range c.Parsed {
		requires = requires && p.RequiresMLKEM()
		offers = offers || p.OffersMLKEM()
		everyOffers = everyOffers && p.OffersMLKEM()
		needsAdditional = needsAdditional || !p.RequiresMLKEMFirst()
	}
	isLibreswan := c.Software == "Libreswan" && libreswan != ""
	for _, name := range vpnconfig.AllKeyExchanges(c.Parsed) {
		if id, _ := vpnconfig.KeyExchangeID(name); vpnconfig.IsMLKEM(id) {
			mlkem = append(mlkem, ikereport.DescribeKeyExchange(id).Name)
		}
	}
	switch {
	case c.IKEVersion == "IKEv1":
		return hostreport.ReadyNo, "IKEv1, which has no post-quantum key exchange"
	case c.Proposals == "":
		return hostreport.ReadyNo, "no proposals set, so " + c.Software + "'s default ones apply, which have no ML-KEM"
	case c.Software == "Libreswan" && fips && offers:
		return hostreport.ReadyNo, "names " + strings.Join(mlkem, ", ") + ", but in FIPS mode Libreswan refuses ML-KEM and does not load the connection"
	case isLibreswan && offers && versionBelow(libreswan, 5, 4, 0):
		return hostreport.ReadyNo, "names " + strings.Join(mlkem, ", ") + ", but Libreswan " + libreswan + " has no ML-KEM (it came in 5.4), so it does not load the connection"
	case isLibreswan && requires && needsAdditional && versionBelow(libreswan, 5, 4, 2):
		return hostreport.ReadyNo, "requires " + strings.Join(mlkem, ", ") + ", but Libreswan " + libreswan + " lets a peer skip the additional key exchange (CVE-2026-115846, fixed in 5.4.2)"
	case requires && c.AddsDefault:
		return hostreport.ReadyNo, "requires " + strings.Join(mlkem, ", ") + " in its own proposals, but strongSwan adds its default ones (without ML-KEM) because the ike= list does not end with \"!\""
	case requires && c.IKEVersion == "IKEv1 or IKEv2":
		return hostreport.ReadyNo, "requires " + strings.Join(mlkem, ", ") + " with IKEv2, but also accepts IKEv1, which has none"
	case requires:
		return hostreport.ReadyYes, "requires " + strings.Join(mlkem, ", ")
	case everyOffers:
		return hostreport.ReadyNo, "offers " + strings.Join(mlkem, ", ") + " only as an option, so a peer without it is still accepted"
	case offers:
		return hostreport.ReadyNo, "offers " + strings.Join(mlkem, ", ") + " in some proposals only, so a peer can agree one without it"
	}
	return hostreport.ReadyNo, "no ML-KEM in its proposals"
}

// ipsecFix says what it takes for a connection that does not require
// ML-KEM to require it: the cases are ipsecAnswer's. A connection that
// names ML-KEM, and whose software can use it, needs its settings changed.
// One that names none may or may not have software that knows it, which is
// known only for Libreswan, by its version.
func ipsecFix(c vpnconfig.IKEConnection, fips bool, libreswan string) string {
	offers := false
	for _, p := range c.Parsed {
		offers = offers || p.OffersMLKEM()
	}
	isLibreswan := c.Software == "Libreswan" && libreswan != ""
	switch {
	case c.Software == "Libreswan" && fips:
		return "" // in FIPS mode it refuses ML-KEM
	case isLibreswan && versionBelow(libreswan, 5, 4, 2):
		return hostreport.FixSoftware
	case offers || isLibreswan:
		return hostreport.FixSettings
	}
	return ""
}

// wireGuardFix says what a tunnel that is not ready needs: a pre-shared key,
// which is a setting.
func wireGuardFix(answer string) string {
	if answer == hostreport.ReadyNo {
		return hostreport.FixSettings
	}
	return ""
}

// describeWireGuard turns a tunnel into its report entry (its answer comes
// from answerWireGuard).
func describeWireGuard(t vpnconfig.WireGuardTunnel) hostreport.WireGuardTunnel {
	return hostreport.WireGuardTunnel{Name: t.Name, File: t.File, Source: t.Source, Peers: t.Peers,
		PeersWithPresharedKey: t.WithPresharedKey, PeersKeyElsewhere: t.PresharedKeyUnknown,
		KeyExchange: []hostreport.Algorithm{{Name: "X25519", Primitives: []string{"X25519"}}}}
}

// answerWireGuard fills in a tunnel's answer, from its peer counts. A
// tunnel with no peers carries no traffic, and has no answer.
func answerWireGuard(entry *hostreport.WireGuardTunnel) {
	without := entry.Peers - entry.PeersWithPresharedKey - entry.PeersKeyElsewhere
	entry.PostQuantum = ""
	switch {
	case entry.Peers == 0:
		entry.Why = "no peers"
	case without == 0 && entry.PeersKeyElsewhere == 0:
		entry.PostQuantum, entry.Why = hostreport.ReadyYes, "every peer has a pre-shared key, which is mixed into X25519's keys"
	case without == 0:
		entry.PostQuantum, entry.Why = hostreport.ReadyUnknown, "the pre-shared key of "+wording.Count(entry.PeersKeyElsewhere, "peer")+" is kept outside the file"
	case without == entry.Peers:
		entry.PostQuantum, entry.Why = hostreport.ReadyNo, "no pre-shared key, so X25519 alone protects the traffic"
	default:
		entry.PostQuantum, entry.Why = hostreport.ReadyNo, "no pre-shared key on "+strconv.Itoa(without)+" of "+wording.Count(entry.Peers, "peer")+": X25519 alone protects their traffic"
	}
}

// versionBelow says whether a version ("5.4.1") is older than the one
// given by its three numbers.
func versionBelow(version string, major, minor, patch int) bool {
	numbers := [3]int{}
	for i, part := range strings.SplitN(version, ".", 3) {
		numbers[i], _ = strconv.Atoi(part)
	}
	for i, want := range [3]int{major, minor, patch} {
		if numbers[i] != want {
			return numbers[i] < want
		}
	}
	return false
}

// vpnParts are the "VPN" parts of the readiness summary.
func vpnParts(v *hostreport.VPNSettings) []hostreport.PQPart {
	parts := []hostreport.PQPart{}
	for _, c := range v.IPsec {
		parts = append(parts, hostreport.PQPart{Protocol: "VPN", What: c.Software + " connection " + c.Name, Path: c.File, PostQuantum: c.PostQuantum, Why: c.Why, Fix: c.Fix})
	}
	for _, t := range v.WireGuard {
		if t.PostQuantum == "" {
			continue // no peers: no traffic
		}
		parts = append(parts, hostreport.PQPart{Protocol: "VPN", What: "WireGuard tunnel " + t.Name + " (" + t.Source + ")", Path: t.File, PostQuantum: t.PostQuantum, Why: t.Why, Fix: wireGuardFix(t.PostQuantum)})
	}
	for _, path := range v.NotRead {
		parts = append(parts, hostreport.PQPart{Protocol: "VPN", What: "VPN settings", Path: path, PostQuantum: hostreport.ReadyUnknown, Why: "not readable: run as root to read them"})
	}
	return parts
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

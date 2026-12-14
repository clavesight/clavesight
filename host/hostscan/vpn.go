package hostscan

// This file reports the machine's VPN settings (host/vpnconfig) and answers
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
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/host/sysconfig"
	"github.com/clavesight/clavesight/host/vpnconfig"
	"github.com/clavesight/clavesight/report/ikereport"
	"github.com/clavesight/clavesight/wording"
)

// VPNSettings is what the machine's VPN settings say.
type VPNSettings struct {
	IPsec     []IPsecConnection `json:"ipsec"`
	WireGuard []WireGuardTunnel `json:"wireguard"`
	// NotRead lists settings files or folders that exist but could not be
	// read (usually because only root may), so some may be missing.
	NotRead []string `json:"not_read,omitempty"`
}

// IPsecConnection is one strongSwan or Libreswan connection.
type IPsecConnection struct {
	Software   string `json:"software"` // "strongSwan" or "Libreswan"
	Name       string `json:"name"`
	File       string `json:"file"`
	IKEVersion string `json:"ike_version"` // "IKEv2", "IKEv1", "IKEv1 or IKEv2"

	// Proposals are the IKE proposals as written; empty if not set, so the
	// program's default ones apply. ProposalsSetIn is the file they come
	// from (Red Hat's crypto policy file, for example).
	Proposals      string `json:"proposals,omitempty"`
	ProposalsSetIn string `json:"proposals_set_in,omitempty"`
	// AddsDefault: strongSwan's ipsec.conf adds its default proposals to a
	// list that does not end with "!".
	AddsDefault  bool     `json:"adds_default_proposals,omitempty"`
	ESPProposals []string `json:"esp_proposals,omitempty"`

	// KeyExchange are the key exchanges the proposals name, classified, as
	// a network scan of IKE reports them (with their IANA number).
	KeyExchange []ikereport.AlgorithmReport `json:"key_exchange"`
	PostQuantum string                      `json:"post_quantum"` // "yes", "no"
	Why         string                      `json:"why"`
}

// WireGuardTunnel is one WireGuard tunnel.
type WireGuardTunnel struct {
	Name   string `json:"name"`
	File   string `json:"file"`
	Source string `json:"source"` // "wg-quick", "systemd-networkd", "NetworkManager"
	Peers  int    `json:"peers"`
	// PeersWithPresharedKey counts the peers with a pre-shared key, and
	// PeersKeyElsewhere those whose key is kept outside the file.
	PeersWithPresharedKey int `json:"peers_with_preshared_key"`
	PeersKeyElsewhere     int `json:"peers_preshared_key_elsewhere,omitempty"`

	KeyExchange []Algorithm `json:"key_exchange"` // X25519, always
	PostQuantum string      `json:"post_quantum"` // "yes", "no", "unknown"; "" with no peers
	Why         string      `json:"why"`
}

// The programs whose presence says who reads /etc/ipsec.conf, which both
// Libreswan and strongSwan's older setup use.
var (
	libreswanPrograms  = []string{"/usr/libexec/ipsec/pluto", "/usr/lib/ipsec/pluto", "/usr/local/libexec/ipsec/pluto"}
	strongSwanPrograms = []string{"/usr/lib/ipsec/starter", "/usr/lib/ipsec/charon", "/usr/libexec/ipsec/starter",
		"/usr/libexec/ipsec/charon", "/usr/local/libexec/ipsec/starter", "/usr/local/libexec/ipsec/charon"}
)

// collectVPN reads the VPN settings of a Linux or FreeBSD machine. Nothing
// is recorded when there are none.
func collectVPN(report *Report, root string) {
	if runtime.GOOS == "windows" {
		return
	}
	vpn := &VPNSettings{IPsec: []IPsecConnection{}, WireGuard: []WireGuardTunnel{}}
	fips := report.FIPSMode == sysconfig.FIPSOn
	libreswan := libreswanVersion(report)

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
		case anyExists(root, libreswanPrograms):
			ipsecFiles[path] = "Libreswan"
		case anyExists(root, strongSwanPrograms):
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
		vpn.IPsec = append(vpn.IPsec, describeIPsec(c, fips, libreswan))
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

// describeIPsec turns a connection into its report entry and answer.
func describeIPsec(c vpnconfig.IKEConnection, fips bool, libreswan string) IPsecConnection {
	entry := IPsecConnection{Software: c.Software, Name: c.Name, File: c.File, IKEVersion: c.IKEVersion,
		Proposals: c.Proposals, AddsDefault: c.AddsDefault, ESPProposals: c.ESPProposals, KeyExchange: []ikereport.AlgorithmReport{}}
	if c.Proposals != "" {
		entry.ProposalsSetIn = c.ProposalsFile
	}
	for _, name := range vpnconfig.AllKeyExchanges(c.Parsed) {
		id, _ := vpnconfig.KeyExchangeID(name)
		entry.KeyExchange = append(entry.KeyExchange, ikereport.DescribeKeyExchange(id))
	}
	entry.PostQuantum, entry.Why = ipsecAnswer(c, fips, libreswan)
	return entry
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
		return ReadyNo, "IKEv1, which has no post-quantum key exchange"
	case c.Proposals == "":
		return ReadyNo, "no proposals set, so " + c.Software + "'s default ones apply, which have no ML-KEM"
	case c.Software == "Libreswan" && fips && offers:
		return ReadyNo, "names " + strings.Join(mlkem, ", ") + ", but in FIPS mode Libreswan refuses ML-KEM and does not load the connection"
	case isLibreswan && offers && versionBelow(libreswan, 5, 4, 0):
		return ReadyNo, "names " + strings.Join(mlkem, ", ") + ", but Libreswan " + libreswan + " has no ML-KEM (it came in 5.4), so it does not load the connection"
	case isLibreswan && requires && needsAdditional && versionBelow(libreswan, 5, 4, 2):
		return ReadyNo, "requires " + strings.Join(mlkem, ", ") + ", but Libreswan " + libreswan + " lets a peer skip the additional key exchange (CVE-2026-115846, fixed in 5.4.2)"
	case requires && c.AddsDefault:
		return ReadyNo, "requires " + strings.Join(mlkem, ", ") + " in its own proposals, but strongSwan adds its default ones (without ML-KEM) because the ike= list does not end with \"!\""
	case requires && c.IKEVersion == "IKEv1 or IKEv2":
		return ReadyNo, "requires " + strings.Join(mlkem, ", ") + " with IKEv2, but also accepts IKEv1, which has none"
	case requires:
		return ReadyYes, "requires " + strings.Join(mlkem, ", ")
	case everyOffers:
		return ReadyNo, "offers " + strings.Join(mlkem, ", ") + " only as an option, so a peer without it is still accepted"
	case offers:
		return ReadyNo, "offers " + strings.Join(mlkem, ", ") + " in some proposals only, so a peer can agree one without it"
	}
	return ReadyNo, "no ML-KEM in its proposals"
}

// describeWireGuard turns a tunnel into its report entry and answer.
func describeWireGuard(t vpnconfig.WireGuardTunnel) WireGuardTunnel {
	entry := WireGuardTunnel{Name: t.Name, File: t.File, Source: t.Source, Peers: t.Peers,
		PeersWithPresharedKey: t.WithPresharedKey, PeersKeyElsewhere: t.PresharedKeyUnknown,
		KeyExchange: []Algorithm{{Name: "X25519", Primitives: []string{"X25519"}}}}
	without := t.Peers - t.WithPresharedKey - t.PresharedKeyUnknown
	switch {
	case t.Peers == 0:
		entry.Why = "no peers"
	case without == 0 && t.PresharedKeyUnknown == 0:
		entry.PostQuantum, entry.Why = ReadyYes, "every peer has a pre-shared key, which is mixed into X25519's keys"
	case without == 0:
		entry.PostQuantum, entry.Why = ReadyUnknown, "the pre-shared key of "+wording.Count(t.PresharedKeyUnknown, "peer")+" is kept outside the file"
	case without == t.Peers:
		entry.PostQuantum, entry.Why = ReadyNo, "no pre-shared key, so X25519 alone protects the traffic"
	default:
		entry.PostQuantum, entry.Why = ReadyNo, "no pre-shared key on "+strconv.Itoa(without)+" of "+wording.Count(t.Peers, "peer")+": X25519 alone protects their traffic"
	}
	return entry
}

// libreswanVersion gives the installed Libreswan's own version ("5.4.2"
// from the package version "5.4.2-1.el10_3", "4.12" from FreeBSD's
// "4.12_4"), or "" if no Libreswan package was found.
func libreswanVersion(report *Report) string {
	for _, p := range report.Packages {
		if p.Name != "libreswan" {
			continue
		}
		version := p.Version
		if _, after, epoch := strings.Cut(version, ":"); epoch {
			version = after
		}
		version, _, _ = strings.Cut(version, "-")
		version, _, _ = strings.Cut(version, "_")
		return version
	}
	return ""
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
func vpnParts(v *VPNSettings) []PQPart {
	parts := []PQPart{}
	for _, c := range v.IPsec {
		parts = append(parts, PQPart{Protocol: "VPN", What: c.Software + " connection " + c.Name, Path: c.File, PostQuantum: c.PostQuantum, Why: c.Why})
	}
	for _, t := range v.WireGuard {
		if t.PostQuantum == "" {
			continue // no peers: no traffic
		}
		parts = append(parts, PQPart{Protocol: "VPN", What: "WireGuard tunnel " + t.Name + " (" + t.Source + ")", Path: t.File, PostQuantum: t.PostQuantum, Why: t.Why})
	}
	for _, path := range v.NotRead {
		parts = append(parts, PQPart{Protocol: "VPN", What: "VPN settings", Path: path, PostQuantum: ReadyUnknown, Why: "not readable: run as root to read them"})
	}
	return parts
}

// anyExists says whether any of the files exists under root.
func anyExists(root string, paths []string) bool {
	return slices.ContainsFunc(paths, func(path string) bool {
		_, err := os.Stat(filepath.Join(root, path))
		return err == nil
	})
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

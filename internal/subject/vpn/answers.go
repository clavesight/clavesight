package vpn

// This file answers "VPN" in the post-quantum readiness, from the settings in
// the report: will traffic recorded today stay secret once quantum computers
// exist?
//
// A network scan sees a VPN only where it listens. A machine that only
// connects out (a branch office's gateway, a road-warrior laptop) shows
// nothing to it, yet its traffic is as exposed. Reading the settings
// covers both ends.
//
//   - IPsec (strongSwan, Libreswan): a connection is ready if its first
//     proposal asks for ML-KEM first, so that a peer that prefers it gets
//     it. It may still accept a peer without ML-KEM, the same rule as for
//     an IKE server scanned over the network. A connection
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
	"slices"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/ikereport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/vpnreport"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/vpn/ikeproposal"
	"github.com/clavesight/clavesight/internal/util/vercmp"
	"github.com/clavesight/clavesight/internal/util/wording"
)

// answerIPsec fills in an entry's answer, from what the entry
// records: its proposals are parsed again as they were when it was read.
// trust is what counts as post-quantum: a connection is not ready if the one it
// asks for first is not trusted.
func answerIPsec(trust judgement.Trust, entry *vpnreport.IPsecConnection, fips bool, libreswan string) {
	proposals := ikeproposal.ParseProposals(entry.Software, entry.Proposals)
	entry.PostQuantum, entry.Why = ipsecAnswer(entry, proposals, fips, libreswan)
	if entry.PostQuantum != hostreport.ReadyYes {
		return
	}
	trusted := func(id int) bool { return trust.HasKEM(ikereport.DescribeKeyExchange(id).Primitives) }
	if !proposals[0].Prefers(trusted) {
		keys := subject.CountKeyExchanges(trust)
		for _, a := range entry.KeyExchange {
			keys.Add(a.Name, a.Primitives)
		}
		entry.PostQuantum, entry.Why = hostreport.ReadyNo, entry.Why+", but "+keys.Refused()
	}
}

// requiresTrusted says whether every exchange a connection allows has a
// post-quantum part that counts, so that its classical ones are never used
// alone.
func requiresTrusted(trust judgement.Trust, entry *vpnreport.IPsecConnection) bool {
	trusted := func(id int) bool { return trust.HasKEM(ikereport.DescribeKeyExchange(id).Primitives) }
	proposals := ikeproposal.ParseProposals(entry.Software, entry.Proposals)
	return entry.PostQuantum == hostreport.ReadyYes && !entry.AddsDefault && entry.IKEVersion == "IKEv2" &&
		!slices.ContainsFunc(proposals, func(p ikeproposal.Proposal) bool { return !p.Requires(trusted) })
}

// ipsecAnswer works out whether a peer that prefers ML-KEM gets it from a
// connection. proposals are its proposals, parsed. libreswan is the installed
// Libreswan's version, "" if not known.
func ipsecAnswer(c *vpnreport.IPsecConnection, proposals []ikeproposal.Proposal, fips bool, libreswan string) (answer, why string) {
	requires, offers := len(proposals) > 0, false
	needsAdditional := false // some proposal relies on an additional round
	mlkem := []string{}
	for _, p := range proposals {
		requires = requires && p.RequiresMLKEM()
		offers = offers || p.OffersMLKEM()
		needsAdditional = needsAdditional || !p.RequiresMLKEMFirst()
	}
	isLibreswan := c.Software == "Libreswan" && libreswan != ""
	for _, name := range ikeproposal.AllKeyExchanges(proposals) {
		if id, _ := ikeproposal.KeyExchangeID(name); ikeproposal.IsMLKEM(id) {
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
	case isLibreswan && offers && !hasMLKEM(c.Software, libreswan):
		return hostreport.ReadyNo, "names " + strings.Join(mlkem, ", ") + ", but Libreswan " + libreswan + " has no ML-KEM (it came in " + catalogue.Since(c.Software, catalogue.MLKEM) + "), so it does not load the connection"
	case !offers:
		return hostreport.ReadyNo, "no ML-KEM in its proposals"
	case !proposals[0].Prefers(ikeproposal.IsMLKEM):
		return hostreport.ReadyNo, "offers " + strings.Join(mlkem, ", ") + ", but puts classical key exchange first"
	case isLibreswan && needsAdditional && vercmp.Before(libreswan, 5, 4, 2):
		// The software is not ready for the same reason (software.go).
		return hostreport.ReadyNo, "asks for " + strings.Join(mlkem, ", ") + " first, but Libreswan " + libreswan + " lets a peer skip the additional key exchange (CVE-2026-115846, fixed in 5.4.2)"
	// From here on a peer that prefers ML-KEM gets it. The reason says which
	// others are let in without it.
	case requires && c.AddsDefault:
		return hostreport.ReadyYes, "asks for " + strings.Join(mlkem, ", ") + " first; strongSwan also adds its default proposals (without ML-KEM) because the `ike=` list does not end with \"!\""
	case requires && c.IKEVersion == "IKEv1 or IKEv2":
		return hostreport.ReadyYes, "requires " + strings.Join(mlkem, ", ") + " with IKEv2, but also accepts IKEv1, which has none"
	case requires:
		return hostreport.ReadyYes, "requires " + strings.Join(mlkem, ", ")
	}
	return hostreport.ReadyYes, "asks for " + strings.Join(mlkem, ", ") + " first, and accepts a peer without it"
}

// answerWireGuard fills in a tunnel's answer, from its peer counts. A
// tunnel with no peers carries no traffic, and has no answer.
func answerWireGuard(entry *vpnreport.WireGuardTunnel) {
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

// vpnParts are the "VPN" parts of the readiness summary.
func vpnParts(v *vpnreport.Settings) []hostreport.PQPart {
	parts := []hostreport.PQPart{}
	for _, c := range v.IPsec {
		parts = append(parts, hostreport.PQPart{Protocol: hostreport.AnswerVPN, Name: c.Software, Item: c.Name, What: c.Software + " connection " + c.Name, Path: c.File, PostQuantum: c.PostQuantum, Why: c.Why})
	}
	for _, t := range v.WireGuard {
		if t.PostQuantum == "" {
			continue // no peers: no traffic
		}
		parts = append(parts, hostreport.PQPart{Protocol: hostreport.AnswerVPN, Name: "WireGuard", Item: t.Name, What: "WireGuard tunnel " + t.Name + " (" + t.Source + ")", Path: t.File, PostQuantum: t.PostQuantum, Why: t.Why})
	}
	for _, path := range v.NotRead {
		parts = append(parts, hostreport.PQPart{Protocol: hostreport.AnswerVPN, What: "VPN settings", Path: path, PostQuantum: hostreport.ReadyUnknown, Why: "not readable: run as root to read them"})
	}
	return parts
}

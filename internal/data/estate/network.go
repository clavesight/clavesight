package estate

// This file answers for what was seen on the network: a server scan, or a
// client that connected in listening mode.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/ikereport"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/data/report/vncreport"
	"github.com/clavesight/clavesight/internal/judge/pqc"
)

// postQuantumGroups names the post-quantum groups in a TLS list.
func postQuantumGroups(groups []tlsreport.GroupReport) []string {
	names := []string{}
	for _, group := range groups {
		if pqc.HasKEM(group.Primitives) {
			names = append(names, group.Name)
		}
	}
	return names
}

// postQuantumSSH names the post-quantum key exchanges in an SSH list.
func postQuantumSSH(algorithms []sshreport.AlgorithmReport) []string {
	names := []string{}
	for _, algorithm := range algorithms {
		if pqc.HasKEM(algorithm.Primitives) {
			names = append(names, algorithm.Name)
		}
	}
	return names
}

// tlsAnswer answers for a TLS server scan.
func tlsAnswer(report *tlsreport.Report) (answer, why string) {
	newest, hasTLS13 := "", false
	for _, version := range report.ProtocolVersions {
		if version.Supported {
			newest = version.Version // the list runs from oldest to newest
			hasTLS13 = hasTLS13 || version.Version == "TLS 1.3"
		}
	}
	groups := report.KeyExchange.TLS13Groups
	if names := postQuantumGroups(groups); len(names) > 0 {
		return Yes, "accepts " + strings.Join(names, ", ")
	}
	for _, problem := range report.Problems {
		if strings.Contains(problem, "SCAN STOPPED EARLY") {
			return Unknown, "the scan stopped early, so the results are incomplete"
		}
	}
	for _, problem := range report.Problems {
		if strings.HasPrefix(problem, tlsreport.UnansweredPostQuantum) {
			return Unknown, "the post-quantum offers got no answer over QUIC"
		}
	}
	switch {
	case newest == "":
		return Unknown, "no TLS version was accepted"
	case !hasTLS13:
		return No, "no TLS 1.3 (newest accepted is " + newest + "), which post-quantum key exchange needs"
	case len(groups) == 0:
		return Unknown, "TLS 1.3 accepted, but its key exchange groups could not be listed"
	}
	return No, "TLS 1.3, but no ML-KEM group accepted"
}

// vncAnswer answers for a VNC server. Only its TLS types can use
// post-quantum key exchange, and a client may choose another type.
func vncAnswer(report *vncreport.Report, throughTLS *tlsreport.Report) (answer, why string) {
	if len(report.SecurityTypes) == 0 {
		return Unknown, "its security types could not be listed"
	}
	if throughTLS == nil {
		for _, t := range report.SecurityTypes {
			if t.Subtype && slices.Contains(t.Primitives, "anonymous") {
				return Unknown, "its anonymous TLS types were not examined"
			}
		}
		return No, "no VNC security type offered has post-quantum key exchange"
	}
	answer, why = tlsAnswer(throughTLS)
	others := []string{}
	for _, t := range report.SecurityTypes {
		if !t.Subtype {
			others = append(others, t.Name)
		}
	}
	if answer == Yes && len(others) > 0 {
		return Partly, why + ", but also offers without it: " + strings.Join(others, ", ")
	}
	return answer, why
}

// sshAnswer answers for an SSH server's key exchange list.
func sshAnswer(algorithms []sshreport.AlgorithmReport) (answer, why string) {
	if names := postQuantumSSH(algorithms); len(names) > 0 {
		return Yes, "offers " + strings.Join(names, ", ")
	}
	if len(algorithms) == 0 {
		return Unknown, "its key exchange list could not be read"
	}
	return No, "no post-quantum key exchange (ML-KEM or sntrup761) offered"
}

// ikeAnswer answers for an IKE (IPsec VPN) server.
func ikeAnswer(report *ikereport.Report) (answer, why string) {
	names := []string{}
	for _, algorithm := range append(append([]ikereport.AlgorithmReport{}, report.KeyExchange...), report.PostQuantumKeyExchange...) {
		if pqc.HasKEM(algorithm.Primitives) {
			names = append(names, algorithm.Name)
		}
	}
	switch {
	case len(names) > 0:
		return Yes, "IKEv2 accepts " + strings.Join(names, ", ")
	case report.IKEv2Supported:
		return No, "IKEv2 accepts no ML-KEM key exchange"
	case report.IKEv1Detected:
		return No, "only IKEv1, which has no post-quantum key exchange"
	}
	return Unknown, "no IKE answer"
}

// clientItem answers for a client, from what it offered.
func clientItem(client *netreport.Client) Item {
	item := Item{Service: strings.ToUpper(client.Protocol)}
	var answer, why string
	switch {
	case client.TLS != nil:
		names := postQuantumGroups(client.TLS.Groups)
		switch {
		case len(names) > 0:
			answer, why = Yes, "offers "+strings.Join(names, ", ")
		case len(client.TLS.ProtocolVersions) == 0:
			answer, why = Unknown, "its offer could not be read"
		default:
			answer, why = No, "offers no ML-KEM group"
		}
		if name := client.TLS.ServerNameRequested; name != "" {
			why += " (asked for " + name + ")"
		}
	case client.SSH != nil:
		answer, why = sshAnswer(client.SSH.KeyExchange)
		item.Service = "SSH " + strings.TrimPrefix(client.SSH.ClientBanner, "SSH-2.0-")
	case client.IKE != nil:
		answer, why = ikeClientAnswer(client.IKE)
	default:
		answer, why = Unknown, "nothing it offered could be read"
	}
	item.Answer, item.Reasons = answer, []string{why}
	return item
}

// ikeClientAnswer looks for ML-KEM in any of an IKE client's proposals.
func ikeClientAnswer(report *ikereport.ClientReport) (answer, why string) {
	for _, proposal := range report.Proposals {
		offered := append([]ikereport.AlgorithmReport{}, proposal.KeyExchange...)
		for _, round := range proposal.AdditionalKeyExchanges {
			offered = append(offered, round.Algorithms...)
		}
		for _, algorithm := range offered {
			if pqc.HasKEM(algorithm.Primitives) {
				return Yes, "offers " + algorithm.Name
			}
		}
	}
	if report.Version == "IKEv1" {
		return No, "IKEv1, which has no post-quantum key exchange"
	}
	return No, "offers no ML-KEM key exchange"
}

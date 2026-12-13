package output

// This file works out the two summary lines at the top of a TLS, SSH, IKE
// or host report, and of a client report (listening mode).
//
//   - "Harvest now, decrypt later" is about key exchange only: traffic an
//     attacker records today can be decrypted by a future quantum computer
//     unless the key exchange is post-quantum.
//   - "Post-quantum status" is the whole picture, certificates included. A
//     classical certificate does not affect harvest now, decrypt later: it
//     can only be attacked by a quantum computer that exists while the
//     connection is being made. So certificates come later in a migration.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/host/hostscan"
	"github.com/clavesight/clavesight/protocols/ikescan"
	"github.com/clavesight/clavesight/protocols/quicscan"
	"github.com/clavesight/clavesight/protocols/sshscan"
	"github.com/clavesight/clavesight/protocols/tlsscan"
	"github.com/clavesight/clavesight/protocols/vncscan"
)

// overview holds the words for the two summary lines.
type overview struct {
	harvest string // protected, partly protected, exposed or unknown
	status  string // PQC safe, PQC capable or not yet
}

// postQuantumGroupNames lists the post-quantum TLS 1.3 groups, and says
// whether a classical group is accepted as well.
func postQuantumGroupNames(groups []tlsscan.GroupReport) (names []string, classical bool) {
	for _, group := range groups {
		if group.IsPostQuantum() {
			names = append(names, group.Name)
		} else {
			classical = true
		}
	}
	return names, classical
}

// oldVersionAccepted is true if the server accepts any version older than
// TLS 1.3 (or DTLS 1.3). Those versions have no post-quantum key exchange,
// so a client that cannot do TLS 1.3 gets a classical one.
func oldVersionAccepted(versions []tlsscan.VersionReport) bool {
	for _, version := range versions {
		if version.Supported && !strings.HasSuffix(version.Version, " 1.3") {
			return true
		}
	}
	return false
}

// summarise works out the two summary lines for a TLS report.
func summarise(report *tlsscan.Report) overview {
	return summariseTLSWith(report, false)
}

// summariseTLSWith is summarise for a TLS report that is one way into a
// server among others: otherWays is true when the server also accepts
// connections that do not go through this TLS (a VNC server's other
// security types), which count as classical key exchange.
func summariseTLSWith(report *tlsscan.Report, otherWays bool) overview {
	names, classicalGroup := postQuantumGroupNames(report.KeyExchange.TLS13Groups)
	post, classicalScheme := signatureKinds(report.SignatureSchemes.TLS13)
	classicalAccepted := classicalGroup || oldVersionAccepted(report.ProtocolVersions) || otherWays

	if len(names) == 0 {
		// The same cases the readiness report calls unknown (see
		// estate's tlsAnswer), so the two never disagree.
		for _, problem := range report.Problems {
			if strings.Contains(problem, "SCAN STOPPED EARLY") {
				return overview{"unknown (the scan stopped early)", "unknown"}
			}
			if strings.HasPrefix(problem, quicscan.UnansweredPostQuantum) {
				return overview{"unknown (the post-quantum offers got no answer over QUIC)", "unknown"}
			}
		}
		if !anyVersionAccepted(report.ProtocolVersions) {
			return overview{"unknown (no TLS version was accepted)", "unknown"}
		}
		return overview{"exposed (no post-quantum key exchange)", "not yet (no post-quantum key exchange)"}
	}

	return decide(names, classicalAccepted, post, classicalScheme, "certificate is classical")
}

// anyVersionAccepted says whether the server accepted any version at all.
func anyVersionAccepted(versions []tlsscan.VersionReport) bool {
	for _, version := range versions {
		if version.Supported {
			return true
		}
	}
	return false
}

// withQUIC combines a web server's summary lines with those of the QUIC
// (HTTP/3) service it advertised. A browser may use either, so both
// count: if the two agree, the TLS lines stay as they are; if not, each
// line takes the weaker word and names both, as the host report does
// ("partly protected (TLS protected, QUIC exposed)").
//
// "Harvest now, decrypt later" mixes as the host report's answers do:
// protected only if both are, partly protected if either is protected
// or partly, exposed if both are exposed (an unknown QUIC answer leaves
// the TLS one partly standing: "partly protected (TLS protected, QUIC
// unknown)"). "Post-quantum status" takes the weaker of the two, unknown
// counting as the weakest, as nothing can be claimed for it.
func withQUIC(tls, quic overview) overview {
	tlsHarvest, quicHarvest := firstWord(tls.harvest), firstWord(quic.harvest)
	tlsStatus, quicStatus := firstWord(tls.status), firstWord(quic.status)

	// A line whose verdict is the same for both stays as the TLS one.
	result := tls
	if tlsHarvest != quicHarvest {
		switch {
		case tlsHarvest == "exposed" && quicHarvest == "unknown",
			quicHarvest == "exposed" && tlsHarvest == "unknown":
			result.harvest = "exposed"
		default:
			result.harvest = "partly protected"
		}
		result.harvest += " (TLS " + tlsHarvest + ", QUIC " + quicHarvest + ")"
	}
	if tlsStatus != quicStatus {
		rank := map[string]int{"PQC safe": 3, "PQC capable": 2, "not yet": 1, "unknown": 0}
		weaker := tlsStatus
		if rank[quicStatus] < rank[tlsStatus] {
			weaker = quicStatus
		}
		result.status = weaker + " (TLS " + tlsStatus + ", QUIC " + quicStatus + ")"
	}
	return result
}

// firstWord gives a summary line's verdict without its reason: "partly
// protected (X25519MLKEM768; ...)" becomes "partly protected", "PQC
// capable (classical still accepted)" becomes "PQC capable".
func firstWord(line string) string {
	word, _, _ := strings.Cut(line, " (")
	return word
}

// summariseVNC works out the two summary lines for a VNC server. Only its
// security types that use TLS with a certificate (VeNCrypt's X509 types)
// go through the TLS the scan examined; every other type (no encryption,
// a password, RSA-AES, anonymous TLS) is a classical way in. A server
// with no TLS at all is exposed.
func summariseVNC(report *vncscan.Report, tls *tlsscan.Report) overview {
	if len(report.SecurityTypes) == 0 {
		return overview{"unknown (no security types were read)", "unknown"}
	}
	if tls == nil {
		return overview{"exposed (no post-quantum key exchange)", "not yet (no post-quantum key exchange)"}
	}
	otherWays := false
	for _, t := range report.SecurityTypes {
		if !vncUsesScannedTLS(t) && !(t.ID == 116 || t.ID == 117) {
			otherWays = true
		}
	}
	return summariseTLSWith(tls, otherWays)
}

// vncUsesScannedTLS says whether a VNC security type is protected by the
// TLS the scan examined: VeNCrypt itself (a wrapper around its subtypes)
// and its subtypes with a certificate (260 to 262). The VeNCrypt markers
// 116 and 117 of UltraVNC are not ways in at all.
func vncUsesScannedTLS(t vncscan.TypeReport) bool {
	return (!t.Subtype && t.ID == 19) || (t.Subtype && t.ID >= 260 && t.ID <= 262)
}

// summariseNoPostQuantum works out the two summary lines for a protocol
// that has no post-quantum key exchange at all (Oracle Net's Native
// Network Encryption, PPTP), once the server has been found.
func summariseNoPostQuantum(found bool, protocol string) overview {
	if !found {
		return overview{"unknown (no " + protocol + " server answered)", "unknown"}
	}
	return overview{"exposed (" + protocol + " has no post-quantum key exchange)", "not yet (no post-quantum key exchange)"}
}

// decide turns the facts into the two lines: the post-quantum key exchanges
// found (at least one), whether classical ones are accepted too, whether
// post-quantum and classical signatures are offered, and what to say when
// only the signatures hold it back ("certificate is classical").
func decide(names []string, classicalAccepted, postSig, classicalSig bool, classicalOnly string) overview {
	list := strings.Join(names, ", ")
	var result overview
	if classicalAccepted {
		result.harvest = "partly protected (" + list + "; classical key exchange still accepted)"
	} else {
		result.harvest = "protected (" + list + ")"
	}
	switch {
	case postSig && !classicalSig && !classicalAccepted:
		result.status = "PQC safe"
	case postSig:
		result.status = "PQC capable (classical still accepted)"
	default:
		result.status = "not yet (" + classicalOnly + ")"
	}
	return result
}

// isPostQuantumKEM says whether an algorithm's primitives include a
// post-quantum key exchange (ML-KEM or sntrup761).
func isPostQuantumKEM(primitives []string) bool {
	for _, primitive := range primitives {
		if strings.HasPrefix(primitive, "ML-KEM") || primitive == "sntrup761" {
			return true
		}
	}
	return false
}

// summariseSSH works out the two summary lines for an SSH report. SSH has
// no post-quantum host keys yet, but they are looked for all the same.
func summariseSSH(report *sshscan.Report) overview {
	names, classicalAccepted := []string{}, false
	for _, kex := range report.KeyExchange {
		if isPostQuantumKEM(kex.Primitives) {
			names = append(names, kex.Name)
		} else {
			classicalAccepted = true
		}
	}
	if len(names) == 0 {
		if len(report.KeyExchange) == 0 {
			return overview{"unknown (no key exchange list was read)", "unknown"}
		}
		return overview{"exposed (no post-quantum key exchange)", "not yet (no post-quantum key exchange)"}
	}
	post, classicalSig := false, false
	for _, algorithm := range report.HostKeyAlgorithms {
		if isPostQuantumSignature(algorithm.Primitives) {
			post = true
		} else {
			classicalSig = true
		}
	}
	return decide(names, classicalAccepted, post, classicalSig, "host key is classical")
}

// summariseIKE works out the two summary lines for an IKE report. In IKEv2 a
// post-quantum key exchange is an additional exchange, run after the
// classical one, and the scan cannot yet tell whether a server insists on it
// or merely accepts it. So the first line never goes beyond "partly
// protected". The scan does not look at what the server authenticates with
// either, so the second line says it was not assessed.
func summariseIKE(report *ikescan.Report) overview {
	names := []string{}
	for _, algorithm := range report.PostQuantumKeyExchange {
		if isPostQuantumKEM(algorithm.Primitives) {
			names = append(names, algorithm.Name)
		}
	}
	switch {
	case len(names) > 0:
		return overview{
			"partly protected (" + strings.Join(names, ", ") + "; the scan does not check whether it is required)",
			"not assessed (the authentication key is not checked)",
		}
	case report.IKEv2Supported:
		return overview{"exposed (IKEv2 accepts no post-quantum key exchange)", "not yet (no post-quantum key exchange)"}
	case report.IKEv1Detected:
		return overview{"exposed (IKEv1 has no post-quantum key exchange)", "not yet (no post-quantum key exchange)"}
	}
	return overview{"unknown (no IKE answer)", "unknown"}
}

// A client report gets the same two lines as a server's, from what the
// client offered. The server picks from that offer, so:
//
//   - "Harvest now, decrypt later" is protected when the client offers only
//     post-quantum key exchange, partly protected when it offers it along
//     with classical ones (a server that cannot do post-quantum still gets a
//     classical connection), exposed when it offers none.
//   - "Post-quantum status" asks whether the client accepts post-quantum
//     certificates or host keys from the server.

// summariseTLSClient works out the two summary lines for a TLS client.
func summariseTLSClient(report *tlsscan.ClientReport) overview {
	names, classicalAccepted := postQuantumGroupNames(report.Groups)
	for _, version := range report.ProtocolVersions {
		if !strings.HasSuffix(version.Version, " 1.3") {
			classicalAccepted = true // TLS 1.2 and older have no post-quantum key exchange
		}
	}
	if len(names) == 0 {
		if len(report.Groups) == 0 && len(report.ProtocolVersions) == 0 {
			return overview{"unknown (no key exchange list was read)", "unknown"}
		}
		return overview{"exposed (no post-quantum key exchange offered)", "not yet (no post-quantum key exchange)"}
	}
	post, classical := signatureKinds(report.SignatureSchemes)
	return decide(names, classicalAccepted, post, classical, "only classical certificates accepted")
}

// summariseSSHClient works out the two summary lines for an SSH client.
func summariseSSHClient(report *sshscan.ClientReport) overview {
	names, classicalAccepted := []string{}, false
	for _, kex := range report.KeyExchange {
		if isPostQuantumKEM(kex.Primitives) {
			names = append(names, kex.Name)
		} else {
			classicalAccepted = true
		}
	}
	if len(names) == 0 {
		if len(report.KeyExchange) == 0 {
			return overview{"unknown (no key exchange list was read)", "unknown"}
		}
		return overview{"exposed (no post-quantum key exchange offered)", "not yet (no post-quantum key exchange)"}
	}
	post, classicalSig := false, false
	for _, algorithm := range report.HostKeyAlgorithms {
		if isPostQuantumSignature(algorithm.Primitives) {
			post = true
		} else {
			classicalSig = true
		}
	}
	return decide(names, classicalAccepted, post, classicalSig, "only classical host keys accepted")
}

// summariseIKEClient works out the two summary lines for an IKE client. A
// client's proposals say whether its additional (post-quantum) key exchange
// is optional, so unlike a server scan this can tell whether it is
// required: protected when every proposal requires one, partly protected
// when some proposal does not. What the client authenticates with is not
// looked at, so the second line says it was not assessed.
func summariseIKEClient(report *ikescan.ClientReport) overview {
	if report.Version == "IKEv1" {
		return overview{"exposed (IKEv1 has no post-quantum key exchange)", "not yet (no post-quantum key exchange)"}
	}
	if report.Version == "" || len(report.Proposals) == 0 {
		return overview{"unknown (no proposals were read)", "unknown"}
	}
	names, required := []string{}, true
	for _, proposal := range report.Proposals {
		requiredHere := false
		for _, round := range proposal.AdditionalKeyExchanges {
			for _, algorithm := range round.Algorithms {
				if isPostQuantumKEM(algorithm.Primitives) {
					if !slices.Contains(names, algorithm.Name) {
						names = append(names, algorithm.Name)
					}
					if !round.Optional {
						requiredHere = true
					}
				}
			}
		}
		required = required && requiredHere
	}
	notAssessed := "not assessed (the authentication key is not checked)"
	switch {
	case len(names) == 0:
		return overview{"exposed (no post-quantum key exchange offered)", "not yet (no post-quantum key exchange)"}
	case required:
		return overview{"protected (" + strings.Join(names, ", ") + ")", notAssessed}
	}
	return overview{"partly protected (" + strings.Join(names, ", ") + "; optional, so a classical exchange alone is still accepted)", notAssessed}
}

// summariseHost works out the two summary lines for a host report, from the
// machine's post-quantum readiness answers (hostscan/readiness.go). A machine
// is many programs rather than one connection, so the words mean:
//
//   - "Harvest now, decrypt later" combines the TLS, SSH and VPN answers:
//     protected when every TLS and SSH stack found can use a post-quantum
//     key exchange (and every VPN connection requires one), partly
//     protected when some can, exposed when none can.
//   - "Post-quantum status" adds the machine's own certificates: PQC safe
//     when the key exchange is protected and every certificate is
//     post-quantum (or there are none), PQC capable when some post-quantum
//     is there but classical is still in use, not yet otherwise.
//
// The reason in brackets gives the answers it was worked out from, so a
// reader can find them in POST-QUANTUM READINESS further down.
func summariseHost(r *hostscan.PQReadiness) overview {
	if r == nil {
		// Reports saved before readiness existed have no answers.
		return overview{"unknown (this report has no readiness answers)", "unknown"}
	}

	// The answers that count: a protocol with nothing found is left out.
	answers, parts := []string{}, []string{}
	for _, protocol := range []struct{ name, answer string }{{"TLS", r.TLS}, {"SSH", r.SSH}, {"VPN", r.VPN}} {
		if protocol.answer == "" || protocol.answer == hostscan.ReadyNone {
			continue
		}
		answers = append(answers, protocol.answer)
		parts = append(parts, protocol.name+" "+hostscan.AnswerWord(protocol.answer))
	}
	reason := " (" + strings.Join(parts, ", ") + ")"

	var harvest string
	switch {
	case len(answers) == 0:
		return overview{"unknown (no TLS, SSH or VPN software found)", "unknown"}
	case allAre(answers, hostscan.ReadyYes):
		harvest = "protected" + reason
	case slices.Contains(answers, hostscan.ReadyYes) || slices.Contains(answers, hostscan.ReadyPartly):
		harvest = "partly protected" + reason
	case slices.Contains(answers, hostscan.ReadyNo):
		harvest = "exposed" + reason
	default:
		return overview{"unknown" + reason, "unknown"}
	}

	var status string
	switch {
	case strings.HasPrefix(harvest, "exposed"):
		status = "not yet (no post-quantum key exchange)"
	case r.Certificates == hostscan.ReadyNo:
		status = "not yet (certificates are classical)"
	case r.Certificates == hostscan.ReadyUnknown:
		status = "not yet (certificates not known)"
	case r.Certificates == hostscan.ReadyPartly:
		status = "PQC capable (classical still in use)"
	case strings.HasPrefix(harvest, "protected"):
		status = "PQC safe" // every certificate post-quantum, or none
	default:
		status = "PQC capable (classical still in use)"
	}
	return overview{harvest, status}
}

// allAre says whether every answer in the list is the given one.
func allAre(answers []string, want string) bool {
	for _, answer := range answers {
		if answer != want {
			return false
		}
	}
	return true
}

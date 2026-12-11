package output

// This file works out the two summary lines at the top of a TLS, SSH, IKE
// or host report.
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
	"github.com/clavesight/clavesight/protocols/sshscan"
	"github.com/clavesight/clavesight/protocols/tlsscan"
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
	names, classicalGroup := postQuantumGroupNames(report.KeyExchange.TLS13Groups)
	post, classicalScheme := signatureKinds(report.SignatureSchemes.TLS13)
	classicalAccepted := classicalGroup || oldVersionAccepted(report.ProtocolVersions)

	if len(names) == 0 {
		for _, problem := range report.Problems {
			if strings.Contains(problem, "SCAN STOPPED EARLY") {
				return overview{"unknown (the scan stopped early)", "unknown"}
			}
		}
		return overview{"exposed (no post-quantum key exchange)", "not yet (no post-quantum key exchange)"}
	}

	return decide(names, classicalAccepted, post, classicalScheme, "certificate")
}

// decide turns the facts into the two lines: the post-quantum key exchanges
// found (at least one), whether classical ones are accepted too, whether
// post-quantum and classical signatures are offered, and what the
// protocol calls the thing that signs ("certificate" or "host key").
func decide(names []string, classicalAccepted, postSig, classicalSig bool, signer string) overview {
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
		result.status = "not yet (" + signer + " is classical)"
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
	return decide(names, classicalAccepted, post, classicalSig, "host key")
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

// summariseHost works out the two summary lines for a host report, from the
// machine's post-quantum readiness answers (hostscan/readiness.go). A machine
// is many programs rather than one connection, so the words mean:
//
//   - "Harvest now, decrypt later" combines the TLS and SSH answers:
//     protected when every TLS and SSH stack found can use a post-quantum
//     key exchange, partly protected when some can, exposed when none can.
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
	for _, protocol := range []struct{ name, answer string }{{"TLS", r.TLS}, {"SSH", r.SSH}} {
		if protocol.answer == "" || protocol.answer == hostscan.ReadyNone {
			continue
		}
		answers = append(answers, protocol.answer)
		parts = append(parts, protocol.name+" "+protocol.answer)
	}
	reason := " (" + strings.Join(parts, ", ") + ")"

	var harvest string
	switch {
	case len(answers) == 0:
		return overview{"unknown (no TLS or SSH software found)", "unknown"}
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

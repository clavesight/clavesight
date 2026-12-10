package output

// This file works out the two summary lines at the top of a TLS report.
//
//   - "Harvest now, decrypt later" is about key exchange only: traffic an
//     attacker records today can be decrypted by a future quantum computer
//     unless the key exchange is post-quantum.
//   - "Post-quantum status" is the whole picture, certificates included. A
//     classical certificate does not affect harvest now, decrypt later: it
//     can only be attacked by a quantum computer that exists while the
//     connection is being made. So certificates come later in a migration.

import (
	"strings"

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

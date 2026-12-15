package policy

// This file checks the names in a policy file's "algorithms" section.
//
// A rule there applies only to an algorithm reported under exactly that name
// ("TLS_AES_128_GCM_SHA256", "mlkem768x25519-sha256"), so a misspelt name
// makes a rule that never applies, and the user would believe it does.
//
// What clavesight can check is limited. A protocol such as SSH lets a server
// offer any name, and a policy may deliberately name one clavesight has never
// seen, so a name that is not known is NOT an error and gets no warning of
// its own. Two things are done instead:
//
//   - a name that matches a known one except for capitals, hyphens,
//     underscores, dots or spaces is renamed to the known one, as for
//     primitives ("tls_aes_128_gcm_sha256"); two names for one in a protocol
//     are an error;
//   - a name that is not known but is one or two characters from a known one
//     gets a warning with the suggestion ("did you mean ...").
//
// The "host" protocol is not checked: its names are the libraries and
// checks the host scan finds, which are not a fixed list.

import (
	"fmt"
	"sort"

	"github.com/clavesight/clavesight/internal/data/report/ikereport"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/data/report/vncreport"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// maxNameDistance is how many characters a name may differ from a known one
// and still be taken for a misspelling of it.
const maxNameDistance = 2

// minNearNameLength: shorter names are not compared, since two or fewer
// letters changed in "RSA" or "DES" give other real names.
const minNearNameLength = 6

// knownAlgorithmNames lists the names clavesight reports for a protocol, or
// nil for a protocol that is not checked.
func knownAlgorithmNames(protocol string) []string {
	switch protocol {
	case ProtocolTLS:
		return tlsreport.AllAlgorithmNames()
	case ProtocolSSH:
		return sshreport.AllAlgorithmNames()
	case ProtocolIKE:
		return ikereport.AllAlgorithmNames()
	case ProtocolVNC:
		return vncreport.AllAlgorithmNames()
	case ProtocolOracle:
		return []string{OracleAlgorithmName}
	}
	// A protocol that is a subject gives its own names.
	if scannable := list.Scannable(protocol); scannable != nil {
		return scannable.AlgorithmNames()
	}
	return nil
}

// spellAlgorithmsProperly renames loosely spelt algorithm names to the known
// ones and returns a warning for each name that looks like a misspelling of
// one. It is an error for two names of one protocol to become the same.
func spellAlgorithmsProperly(file *Policy) (warnings []string, err error) {
	for _, protocol := range sortedProtocols(file.Algorithms) {
		known := knownAlgorithmNames(protocol)
		if len(known) == 0 {
			continue
		}
		exact := map[string]bool{}
		loose := map[string]string{}
		for _, name := range known {
			exact[name] = true
			loose[looseName(name)] = name
		}

		rules := file.Algorithms[protocol]
		fixed := make(map[string]Rule, len(rules))
		wrote := map[string]string{}
		for _, name := range sortedRuleNames(rules) {
			proper := name
			switch {
			case exact[name]:
			case loose[looseName(name)] != "":
				proper = loose[looseName(name)]
			default:
				if near := nearestName(name, known); near != "" {
					warnings = append(warnings, fmt.Sprintf(
						"%s algorithm %q under \"algorithms\" is not a name clavesight reports, so that rule applies only if a server uses exactly that name (did you mean %q?)",
						protocol, name, near))
				}
			}
			if other, clash := wrote[proper]; clash {
				return nil, fmt.Errorf(`"algorithms", %q names %q and %q, which are the same algorithm (%s): keep one`, protocol, other, name, proper)
			}
			wrote[proper] = name
			fixed[proper] = rules[name]
		}
		file.Algorithms[protocol] = fixed
	}
	sort.Strings(warnings)
	return warnings, nil
}

// sortedProtocols lists the protocols of the "algorithms" section in
// alphabetical order, so errors and warnings come in the same order each time.
func sortedProtocols(algorithms map[string]map[string]Rule) []string {
	protocols := make([]string, 0, len(algorithms))
	for protocol := range algorithms {
		protocols = append(protocols, protocol)
	}
	sort.Strings(protocols)
	return protocols
}

// nearestName finds the known name closest to name, if it is within
// maxNameDistance characters, or "" (also for a short name).
func nearestName(name string, known []string) string {
	if len(name) < minNearNameLength {
		return ""
	}
	best, bestDistance := "", maxNameDistance+1
	for _, candidate := range known {
		// Names whose lengths differ too much cannot be close.
		if d := len(candidate) - len(name); d > maxNameDistance || -d > maxNameDistance {
			continue
		}
		distance := editDistance(name, candidate)
		if distance < bestDistance || (distance == bestDistance && candidate < best) {
			best, bestDistance = candidate, distance
		}
	}
	return best
}

// editDistance is the number of single-character changes (add, remove,
// replace) that turn one text into the other.
func editDistance(a, b string) int {
	previous := make([]int, len(b)+1)
	for j := range previous {
		previous[j] = j
	}
	for i := 1; i <= len(a); i++ {
		current := make([]int, len(b)+1)
		current[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			current[j] = min(previous[j]+1, current[j-1]+1, previous[j-1]+cost)
		}
		previous = current
	}
	return previous[len(b)]
}

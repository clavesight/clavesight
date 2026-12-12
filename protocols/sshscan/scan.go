package sshscan

// This file runs the SSH scan. It is the place to start reading.
//
// The steps, in order (see Scan):
//
//  1. Read the server's banner and its KEXINIT message, which lists every
//     key exchange and host key algorithm it supports (see kexinit.go).
//  2. For each host key algorithm, connect again to fetch the actual host
//     key, and describe it (see hostkeys.go).

import (
	"fmt"
	"strings"
	"time"
)

// Scanner holds the settings for scanning one SSH server.
type Scanner struct {
	// Address is the "ip:port" to connect to.
	Address string

	// Timeout is how long to wait for each connection and reply.
	Timeout time.Duration

	// problems collects things that went wrong, for the report.
	problems []string
}

// Scan scans the server and returns the report. Problems along the way are
// listed in the report's "problems" field rather than stopping the scan.
func (s *Scanner) Scan() *Report {
	if s.Timeout == 0 {
		s.Timeout = 5 * time.Second
	}

	report := &Report{
		KeyExchange:        []AlgorithmReport{},
		HostKeyAlgorithms:  []AlgorithmReport{},
		ExtensionMarkers:   []AlgorithmReport{},
		Encryption:         []AlgorithmReport{},
		MAC:                []AlgorithmReport{},
		Compression:        []AlgorithmReport{},
		HostKeys:           []HostKeyReport{},
		NonCompliant:       []string{},
		NotCoveredByPolicy: []string{},
		Notes: []string{
			"Algorithms are listed in the order the server gives them. In SSH the client's own order decides which one is used.",
		},
	}

	// Step 1: the server's algorithm lists.
	banner, kex, err := readServerHello(s.Address, s.Timeout)
	report.ServerBanner = banner
	if err != nil {
		s.addProblem(err.Error())
		report.Problems = s.problems
		return report
	}

	report.KeyExchange, report.HostKeyAlgorithms, report.ExtensionMarkers = describeKexInit(kex)
	report.Encryption, report.MAC, report.Compression = describeSymmetric(kex)
	// Group exchange is explained only when the server offers it.
	for _, method := range report.KeyExchange {
		if strings.HasPrefix(method.Name, "diffie-hellman-group-exchange") {
			report.Notes = append(report.Notes,
				"For diffie-hellman-group-exchange methods the server picks the group size during the connection; clavesight does not measure it.")
			break
		}
	}

	// Step 2: the host keys themselves.
	report.HostKeys = s.collectHostKeys(kex.HostKeyAlgorithms)

	report.Problems = s.problems
	if report.Problems == nil {
		report.Problems = []string{}
	}
	return report
}

// describeKexInit turns the name lists of a KEXINIT message into the
// report's algorithm lists: key exchange methods, host key algorithms and
// extension markers (which appear in the key exchange list but are not
// algorithms). It is used for servers and, in listening mode, clients.
func describeKexInit(kex *kexInit) (keyExchange, hostKeyAlgorithms, markers []AlgorithmReport) {
	keyExchange, hostKeyAlgorithms, markers = []AlgorithmReport{}, []AlgorithmReport{}, []AlgorithmReport{}
	for _, name := range kex.KeyExchangeAlgorithms {
		if description, isMarker := extensionMarkers[name]; isMarker {
			markers = append(markers, AlgorithmReport{Name: name, Description: description})
			continue
		}
		keyExchange = append(keyExchange, AlgorithmReport{
			Name:        name,
			Type:        keyExchangeType(name),
			Description: keyExchangeDetails[name],
			Primitives:  primitivesForKeyExchange(name),
		})
	}
	for _, name := range kex.HostKeyAlgorithms {
		hostKeyAlgorithms = append(hostKeyAlgorithms, AlgorithmReport{
			Name:        name,
			Description: describeHostKeyAlgorithm(name),
			Primitives:  primitivesForHostKeyAlgorithm(name),
		})
	}
	return keyExchange, hostKeyAlgorithms, markers
}

// collectHostKeys fetches the key behind each host key algorithm. Several
// algorithms often share one key (RSA in particular), so each distinct key
// is reported once, with the list of algorithms it serves.
func (s *Scanner) collectHostKeys(algorithms []string) []HostKeyReport {
	keys := []HostKeyReport{}
	usable := libraryHostKeyAlgorithms()

	for _, algorithm := range algorithms {
		if !contains(usable, algorithm) {
			s.addProblem(fmt.Sprintf("host key for algorithm %q not fetched: the SSH library clavesight uses does not support it", algorithm))
			continue
		}

		key, err := fetchHostKey(s.Address, algorithm, s.Timeout)
		if err != nil {
			s.addProblem(fmt.Sprintf("could not fetch host key for algorithm %q: %v", algorithm, err))
			continue
		}

		// Have we seen this key already?
		described := describeHostKey(key)
		found := false
		for i := range keys {
			if keys[i].SHA256Fingerprint == described.SHA256Fingerprint {
				keys[i].UsedFor = append(keys[i].UsedFor, algorithm)
				found = true
				break
			}
		}
		if !found {
			described.UsedFor = []string{algorithm}
			keys = append(keys, described)
		}
	}
	return keys
}

// addProblem notes a problem for the report, once.
func (s *Scanner) addProblem(problem string) {
	if !contains(s.problems, problem) {
		s.problems = append(s.problems, problem)
	}
}

// contains reports whether a list of strings contains the given string.
func contains(list []string, item string) bool {
	for _, existing := range list {
		if existing == item {
			return true
		}
	}
	return false
}

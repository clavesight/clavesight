package ssh

// This file runs the SSH scan. It is the place to start reading.
//
// The steps, in order (see Scan):
//
//  1. Read the server's banner and its KEXINIT message, which lists every
//     key exchange and host key algorithm it supports (see kexinit.go).
//  2. For each host key algorithm, connect again to fetch the actual host
//     key, and describe it (see hostkeys.go).

import (
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/coverage"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/data/sshkey"
	"github.com/clavesight/clavesight/internal/util/connect"
)

// Scanner holds the settings for scanning one SSH server.
type Scanner struct {
	// Address is the "ip:port" to connect to.
	Address string

	// Timeout is how long to wait for each connection and reply.
	Timeout time.Duration

	// Via is how the connections are opened (package connect): nil for the
	// ordinary way, from this machine's own network.
	Via connect.Way

	// problems collects things that went wrong, for the report.
	problems []string

	// incomplete says why the scan did not finish (package coverage).
	incomplete []string
}

// Scan scans the server and returns the report. Problems along the way are
// listed in the report's "problems" field rather than stopping the scan.
func (s *Scanner) Scan() *sshreport.Report {
	if s.Timeout == 0 {
		s.Timeout = 5 * time.Second
	}

	report := &sshreport.Report{
		KeyExchange:       []sshreport.AlgorithmReport{},
		HostKeyAlgorithms: []sshreport.AlgorithmReport{},
		ExtensionMarkers:  []sshreport.AlgorithmReport{},
		Encryption:        []sshreport.AlgorithmReport{},
		MAC:               []sshreport.AlgorithmReport{},
		Compression:       []sshreport.AlgorithmReport{},
		HostKeys:          []sshreport.HostKeyReport{},
		Notes: []string{
			"Algorithms are listed in the order the server gives them. In SSH the client's own order decides which one is used.",
		},
	}

	// Step 1: the server's algorithm lists.
	banner, kex, err := readServerHello(s.Via, s.Address, s.Timeout)
	report.ServerBanner = banner
	if err != nil {
		problem := err.Error()
		if dropped(err) {
			// Not certain: something that is not SSH can hang up too.
			problem += ". The server may be refusing this address. " + sshreport.RefusalAdvice
		}
		s.incomplete = coverage.Add(s.incomplete, coverage.NoHandshake)
		s.addProblem(problem)
		report.Incomplete = s.incomplete
		report.Problems = s.problems
		return report
	}

	report.KeyExchange, report.HostKeyAlgorithms, report.ExtensionMarkers = describeKexInit(kex)
	report.Encryption, report.MAC, report.Compression = describeSymmetric(kex)
	// Group exchange is explained only when the server offers it.
	for _, method := range report.KeyExchange {
		if strings.HasPrefix(method.Name, "diffie-hellman-group-exchange") {
			report.Notes = append(report.Notes,
				"For diffie-hellman-group-exchange methods the server picks the group size during the connection; Clavesight does not measure it.")
			break
		}
	}

	// Step 2: the host keys themselves.
	report.HostKeys = s.collectHostKeys(kex.HostKeyAlgorithms)

	report.Incomplete = s.incomplete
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
func describeKexInit(kex *kexInit) (keyExchange, hostKeyAlgorithms, markers []sshreport.AlgorithmReport) {
	keyExchange, hostKeyAlgorithms, markers = []sshreport.AlgorithmReport{}, []sshreport.AlgorithmReport{}, []sshreport.AlgorithmReport{}
	for _, name := range kex.KeyExchangeAlgorithms {
		if description, isMarker := sshreport.ExtensionMarker(name); isMarker {
			markers = append(markers, sshreport.AlgorithmReport{Name: name, Description: description})
			continue
		}
		keyExchange = append(keyExchange, sshreport.AlgorithmReport{
			Name:        name,
			Type:        sshreport.KeyExchangeType(name),
			Description: sshreport.KeyExchangeDescription(name),
			Primitives:  sshreport.KeyExchangePrimitives(name),
		})
	}
	for _, name := range kex.HostKeyAlgorithms {
		hostKeyAlgorithms = append(hostKeyAlgorithms, sshreport.AlgorithmReport{
			Name:        name,
			Description: sshreport.DescribeHostKeyAlgorithm(name),
			Primitives:  sshreport.HostKeyAlgorithmPrimitives(name),
		})
	}
	return keyExchange, hostKeyAlgorithms, markers
}

// collectHostKeys fetches the key behind each host key algorithm. Several
// algorithms often share one key (RSA in particular), so each distinct key
// is reported once, with the list of algorithms it serves.
func (s *Scanner) collectHostKeys(algorithms []string) []sshreport.HostKeyReport {
	keys := []sshreport.HostKeyReport{}
	usable := libraryHostKeyAlgorithms()
	cutOff := []string{}   // the algorithms whose connection was dropped
	silent := 0            // how many tries in a row ended with nothing coming back
	notTried := []string{} // those left out once there were too many

	for _, algorithm := range algorithms {
		if !contains(usable, algorithm) {
			s.incomplete = coverage.Add(s.incomplete, coverage.HostKeyNotFetched)
			s.addProblem(fmt.Sprintf("host key for algorithm %q not fetched: the SSH library Clavesight uses does not support it", algorithm))
			continue
		}

		if silent >= silentLimit {
			notTried = append(notTried, algorithm)
			continue
		}
		key, err := fetchHostKey(s.Via, s.Address, algorithm, s.Timeout)
		if timedOut(err) {
			silent++
		} else {
			silent = 0
		}
		if dropped(err) {
			cutOff = append(cutOff, algorithm)
			continue
		}
		if err != nil {
			s.incomplete = coverage.Add(s.incomplete, coverage.HostKeyNotFetched)
			s.addProblem(fmt.Sprintf("could not fetch host key for algorithm %q: %v", algorithm, err))
			continue
		}

		// Have we seen this key already?
		described := sshkey.Describe(key)
		found := false
		for i := range keys {
			// A certificate and its key have the same fingerprint, and are listed apart.
			if keys[i].SHA256Fingerprint == described.SHA256Fingerprint && keys[i].KeyType == described.KeyType {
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
	if len(notTried) > 0 {
		s.incomplete = coverage.Add(s.incomplete, coverage.Blocked, coverage.HostKeyNotFetched)
		s.addProblem("the server stopped answering, so the host key for " + strings.Join(notTried, ", ") +
			" was not asked for (the algorithm lists, from the first connection, are complete). " +
			"It, or a firewall in front of it, may be blocking this address for connecting too often: wait a few minutes, then scan again.")
	}
	if len(cutOff) > 0 {
		s.incomplete = coverage.Add(s.incomplete, coverage.HostKeyNotFetched)
		s.addProblem("the server dropped the connections made to fetch the host key for " + strings.Join(cutOff, ", ") +
			", so host keys may be missing from this report (the algorithm lists, from the first connection, are complete). " + sshreport.RefusalAdvice)
	}
	return keys
}

// silentLimit is how many host keys in a row may time out before no more are asked
// for, as each costs the whole timeout.
const silentLimit = 2

// timedOut says whether an error is that nothing came back in time.
func timedOut(err error) bool {
	var network net.Error
	return errors.As(err, &network) && network.Timeout()
}

// dropped says whether an error is the server ending a connection it had
// accepted, rather than not answering or not agreeing.
func dropped(err error) bool {
	var network *net.OpError
	if errors.As(err, &network) {
		return (network.Op == "read" || network.Op == "write") && !network.Timeout()
	}
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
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

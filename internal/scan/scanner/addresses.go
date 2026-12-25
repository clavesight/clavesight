package scanner

// This file settles which address of a host is scanned. A name can have
// several: an IPv6 and an IPv4 one, or one for each of a group of machines. A
// service may be reachable at only some of them. "localhost" is the everyday
// case: Windows and macOS give ::1 first, and many services listen only on
// 127.0.0.1.
//
// The addresses are tried in the order the system gives them, and the first
// that accepts a TCP connection is scanned, every connection going to it. Its
// address is in the report. Working out the protocol connects anyway, so
// trying them in turn costs nothing there while the first one answers.
//
// A protocol over UDP has no connection to try, so the scan itself is the test: it
// is made at the first address, and at the next only if nothing at all came back.
// A refusal is an answer. Silence can mean many things, so the report names the
// addresses that said nothing.

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/coverage"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/util/connect"
	"github.com/clavesight/clavesight/internal/util/hostname"
)

// maxAddresses is the most addresses of one name that are tried, so that a
// name with very many, all silent, does not take minutes to fail.
const maxAddresses = 4

// lookUpName asks the system for the addresses of a name. Only a test
// changes it.
var lookUpName = net.LookupHost

// lookUpHost turns a host name into its IP addresses, at least one, in the
// order the system prefers. An IP address is returned unchanged.
func lookUpHost(host string) ([]string, error) {
	if hostname.IsAddress(host) {
		return []string{host}, nil
	}
	addresses, err := lookUpName(host)
	if err != nil {
		return nil, fmt.Errorf("cannot find host %q: %w", host, err)
	}
	if len(addresses) == 0 {
		return nil, fmt.Errorf("host %q has no addresses", host)
	}
	return addresses[:min(len(addresses), maxAddresses)], nil
}

// scannedAddress is the "ip:port" being scanned.
func scannedAddress(report *netreport.Server, options Options) string {
	return net.JoinHostPort(report.Target.IPAddress, options.Port)
}

// detectAtAnyAddress works out the protocol (see detectProtocol) at the first
// address that can be connected to, and puts that address in the report. If
// none can, the report keeps the address it had, and the error says what
// happened at each.
func detectAtAnyAddress(report *netreport.Server, options Options) (protocol, startTLS, how string, err error) {
	var failures []error
	for _, ip := range options.addresses {
		protocol, startTLS, how, err = detectProtocol(options.Via, net.JoinHostPort(ip, options.Port), options.Port, options.Timeout)
		if !errors.Is(err, errCannotConnect) {
			// Connected: this is the server, even if what it said was not
			// understood.
			report.Target.IPAddress = ip
			return protocol, startTLS, how, err
		}
		failures = append(failures, err)
	}
	return "", "", "", allFailed(failures)
}

// allFailed puts the failures to connect to each address into one error.
func allFailed(failures []error) error {
	whole := failures[0]
	for _, failure := range failures[1:] {
		whole = fmt.Errorf("%w; %w", whole, failure)
	}
	return whole
}

// chooseAddress puts the first address that can be connected to in the
// report, for a protocol that the user chose, so that nothing had to be
// detected. The connection is closed unused. With only one address there is
// nothing to choose, and no connection is made. If none can be connected to,
// the report keeps the first, and the scan says what went wrong there.
func chooseAddress(report *netreport.Server, options Options) {
	if len(options.addresses) < 2 {
		return
	}
	for _, ip := range options.addresses {
		conn, err := connect.Dial(options.Via, "tcp", net.JoinHostPort(ip, options.Port), options.Timeout)
		if err == nil {
			conn.Close()
			report.Target.IPAddress = ip
			return
		}
	}
}

// scannedFirst puts the address already scanned before the host's others, for
// another port of the same server: most likely the same machine, but a service
// there may be reachable only at another address.
func scannedFirst(scanned string, addresses []string) []string {
	order := []string{scanned}
	for _, ip := range addresses {
		if ip != scanned {
			order = append(order, ip)
		}
	}
	return order
}

// usesTCP says whether a protocol chosen by the user is certain to run over
// TCP: TLS, and the protocols that are subjects but name no UDP port. The
// carriers (QUIC, DTLS, OpenVPN) run over UDP, or can.
func usesTCP(protocol string) bool {
	if protocol == ProtocolTLS {
		return true
	}
	scannable := subjects.Scannable(protocol)
	return scannable != nil && len(scannable.UDPPorts()) == 0
}

// overUDP says whether the protocol settled on runs over UDP, or can.
func overUDP(report *netreport.Server) bool {
	return report.StartTLS == "" && !usesTCP(report.Protocol)
}

// scanAtAnyAddress scans a protocol that runs over UDP at each address of the name
// in turn, until one answers. If none does, the report is that of the first, with
// the others named.
func scanAtAnyAddress(report *netreport.Server, options Options) error {
	before := *report // each address starts from here
	var first netreport.Server
	var failures []error
	silent := []string{}
	for i, ip := range options.addresses {
		*report = before
		report.Target.IPAddress = ip
		err := runScan(report, options, scannedAddress(report, options))
		if err == nil && !isSilent(report) {
			if len(silent) > 0 {
				addNote(report, fmt.Sprintf("Nothing answered at %s, so the server at %s was scanned: the name leads to both.", strings.Join(silent, " or "), ip))
			}
			return nil
		}
		if err != nil {
			failures = append(failures, err)
		}
		if i == 0 {
			first = *report
		}
		silent = append(silent, ip)
	}
	*report = first
	if len(failures) > 0 { // (OpenVPN, whose silence is an error)
		return allFailed(failures)
	}
	if len(silent) > 1 {
		addProblem(report, "nothing answered at the other addresses of this name either ("+strings.Join(silent[1:], ", ")+")")
	}
	return nil
}

// isSilent says whether a scan over UDP got nothing back.
func isSilent(report *netreport.Server) bool {
	switch {
	case report.IKE != nil:
		return report.IKE.Silent
	case report.TLS != nil:
		return !acceptedAnyVersion(report.TLS) && !report.TLS.AnsweredWithAlert &&
			// QUIC that answered and then failed. (DTLS gives this for silence too.)
			(report.Protocol != ProtocolQUIC || !slices.Contains(report.TLS.Incomplete, coverage.NoHandshake))
	}
	return false
}

// addNote and addProblem add a sentence to the part of the report that a scan over
// UDP filled in.
func addNote(report *netreport.Server, note string) {
	if report.IKE != nil {
		report.IKE.Notes = append(report.IKE.Notes, note)
	} else if report.TLS != nil {
		report.TLS.Notes = append(report.TLS.Notes, note)
	}
}

func addProblem(report *netreport.Server, problem string) {
	if report.IKE != nil {
		report.IKE.Problems = append(report.IKE.Problems, problem)
	} else if report.TLS != nil {
		report.TLS.Problems = append(report.TLS.Problems, problem)
	}
}

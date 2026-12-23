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
// A protocol over UDP has no connection to try, and silence there can mean
// many things, so for those the first address is always used.

import (
	"errors"
	"fmt"
	"net"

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

// Package carrier says what the scan asks of a protocol that carries TLS inside
// it, such as QUIC: how to find it (Carrier), and which of several to try on a
// port (Set). Each such protocol is a package beside this one, and package
// scanner has the list of them.
package carrier

import (
	"slices"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// Carrier is a protocol clavesight scans whose result is a TLS report
// (report.TLS): QUIC, for example, carries TLS 1.3 inside it. A carrier
// has no part of the report of its own, so it is not a Server subject: the
// TLS subject judges, summarises and draws what it found. It only knows how
// to be found (--protocol) and scanned.
type Carrier interface {
	// Protocol is the name given with --protocol and kept in the report's
	// Protocol field ("quic").
	Protocol() string

	// Service is the readable name of what was scanned, used until the
	// scan has found out better ("QUIC"); port is the port scanned.
	// guess is true if the name is only a guess from the port number.
	Service(port string) (label string, guess bool)

	// FallbackPorts are the UDP ports where the protocol is taken to be
	// there, in automatic mode, when nothing answers over TCP.
	FallbackPorts() []string

	// ProbePorts are the ports where, in automatic mode, the protocol is
	// tried before anything else, since it cannot be told from others by
	// connecting; if it does not answer, that is an error.
	ProbePorts() []string

	// Scan scans the server and puts the TLS report in report.TLS. It may
	// also set report.Service to say what actually answered, and change
	// report.Protocol to the one the report is then read as ("tls" for
	// OpenVPN, which is TLS in its own packets). noAnswer is true when
	// nothing answered at all, so the caller may try another protocol on
	// the same port. err is set when the protocol could not be scanned
	// at all and there is no report.
	Scan(report *netreport.Server, target subject.ScanTarget) (noAnswer bool, err error)

	// Instead is called after another carrier's scan got no answer at all
	// (UDP port 443 is usually QUIC, but may be DTLS). It sends one cheap
	// probe: if the protocol answers, it scans the server, replaces the
	// report's TLS report, protocol and service and returns true. If not
	// it adds what it tried to the problems of report.TLS and returns
	// false. A carrier that is never a second guess just returns false.
	Instead(report *netreport.Server, target subject.ScanTarget) bool
}

// Set is all the carriers a scan knows, in the order they are tried.
type Set []Carrier

// Named gives the carrier that scans the protocol with this name
// (--protocol), or nil if there is none.
func (set Set) Named(protocol string) Carrier {
	for _, c := range set {
		if c.Protocol() == protocol {
			return c
		}
	}
	return nil
}

// OnFallbackPort gives the carrier whose usual UDP port this is, or
// nil. In automatic mode a port that nothing answers on over TCP is taken
// to be that protocol.
func (set Set) OnFallbackPort(port string) Carrier {
	for _, c := range set {
		if slices.Contains(c.FallbackPorts(), port) {
			return c
		}
	}
	return nil
}

// OnProbePort gives the carrier that is tried first on this port in
// automatic mode, or nil.
func (set Set) OnProbePort(port string) Carrier {
	for _, c := range set {
		if slices.Contains(c.ProbePorts(), port) {
			return c
		}
	}
	return nil
}

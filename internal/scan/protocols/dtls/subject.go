package dtls

// This file makes DTLS a carrier (see package carrier): it says how DTLS is
// found with --protocol, guessed from a port, and scanned. The scan itself
// is in scan.go. DTLS has no part of the report of its own, because the
// report it gives is a TLS one: the TLS subject judges, summarises and
// draws it.

import (
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/scan/protocols/carrier"
	"github.com/clavesight/clavesight/internal/subject"
)

// Carrier is DTLS as a carrier. It holds nothing.
type Carrier struct{}

var _ carrier.Carrier = Carrier{}

// Protocol is the name given with --protocol, which the report keeps.
func (Carrier) Protocol() string { return netreport.ProtocolDTLS }

// labels name what is usually found on the UDP ports DTLS services use.
var labels = map[string]string{
	"5684":  "CoAP over DTLS",
	"5683":  "CoAP over DTLS",
	"2083":  "RADIUS over DTLS",
	"10161": "SNMP over DTLS",
}

// Service names what is usually on the port, which is a guess, or else
// plain DTLS.
func (Carrier) Service(port string) (string, bool) {
	if label, found := labels[port]; found {
		return label, true
	}
	return "DTLS (TLS over UDP)", false
}

// FallbackPorts are the UDP ports usually used by DTLS services. In
// automatic mode, one of them that does not answer over TCP is scanned as
// DTLS.
func (Carrier) FallbackPorts() []string { return []string{"5684", "5683", "2083", "10161"} }

// ProbePorts: none.
func (Carrier) ProbePorts() []string { return nil }

// Scan scans the DTLS server. DTLS is always asked for by name or by port,
// so "nothing answered" gives no reason to try another protocol.
func (Carrier) Scan(report *netreport.Server, target subject.ScanTarget) (noAnswer bool, err error) {
	s := &Scanner{Address: target.Address, Via: target.Via, Host: target.Host, ServerName: target.ServerName, Timeout: target.Timeout}
	report.TLS = s.Scan()
	return false, nil
}

// Instead is called when a UDP port expected to be QUIC gave no QUIC
// answer. UDP port 443 is usually QUIC (HTTP/3), and that is what
// nmap-to-list writes for it, but other services use it too, because
// firewalls let it through: a TURN relay for video calls (coturn), for
// example, may speak DTLS there. So one DTLS hello is sent (Answers, which
// costs one timeout); if anything DTLS answers, the port is scanned as DTLS
// and the report says so.
//
// SSL VPNs (Cisco AnyConnect, ocserv, Fortinet) also use DTLS on UDP 443,
// but only for clients that have already logged in over TLS on TCP 443:
// their keys are agreed there, so a scan of the TCP port covers them. They
// do not answer a scanner's DTLS hello, and the report says so.
func (c Carrier) Instead(report *netreport.Server, target subject.ScanTarget) bool {
	s := &Scanner{Address: target.Address, Via: target.Via, Host: target.Host, ServerName: target.ServerName, Timeout: target.Timeout}
	if !s.Answers() {
		report.TLS.Problems = append(report.TLS.Problems,
			"no DTLS answer either (DTLS was tried because UDP ports such as 443 are also used for DTLS). "+
				"An SSL VPN's DTLS channel (Cisco AnyConnect, ocserv, Fortinet) answers only clients that have logged in over TLS, "+
				"and its keys are agreed there: scan the VPN's TCP port")
		return false
	}
	report.Protocol = c.Protocol()
	report.ProtocolDetection += "; there was no QUIC answer, but a DTLS server answered, so it was scanned as DTLS"
	report.Service, _ = c.Service(target.Port)
	report.TLS = s.Scan()
	return true
}

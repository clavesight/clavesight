package scanner

// This file handles a UDP port that was expected to be QUIC but gave no
// QUIC answer. UDP port 443 is usually QUIC (HTTP/3), and that is what
// nmap-to-list writes for it, but other services use it too, because
// firewalls let it through: a TURN relay for video calls (coturn), for
// example, may speak DTLS there. So when nothing answers as QUIC, one
// DTLS hello is sent (dtlsscan.Answers, which costs one timeout); if
// anything DTLS answers, the port is scanned as DTLS and the report says
// so.
//
// SSL VPNs (Cisco AnyConnect, ocserv, Fortinet) also use DTLS on UDP 443,
// but only for clients that have already logged in over TLS on TCP 443:
// their keys are agreed there, so a scan of the TCP port covers them. They
// do not answer a scanner's DTLS hello, and the report says so.
//
// A QUIC service advertised by a web server (http3.go) is not checked
// this way: the server said it is QUIC, so silence means UDP is blocked.

import (
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/scan/protocols/dtlsscan"
)

// dtlsInstead is called when a QUIC scan got no answer at all. It replaces
// the QUIC report with a DTLS one if a DTLS server answers, or adds to the
// problem otherwise. The policy is applied by the caller afterwards.
func dtlsInstead(report *netreport.Server, options Options, address string) {
	s := &dtlsscan.Scanner{Address: address, Host: options.Host, ServerName: options.ServerName, Timeout: options.Timeout}
	if !s.Answers() {
		report.TLS.Problems = append(report.TLS.Problems,
			"no DTLS answer either (DTLS was tried because UDP ports such as 443 are also used for DTLS). "+
				"An SSL VPN's DTLS channel (Cisco AnyConnect, ocserv, Fortinet) answers only clients that have logged in over TLS, "+
				"and its keys are agreed there: scan the VPN's TCP port")
		return
	}
	report.Protocol = ProtocolDTLS
	report.ProtocolDetection += "; there was no QUIC answer, but a DTLS server answered, so it was scanned as DTLS"
	report.Service, _ = serviceLabel(ProtocolDTLS, "", options.Port)
	report.TLS = s.Scan()
}

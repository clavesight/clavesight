// Package dtlsscan scans a DTLS server: TLS over UDP, used by some VPNs
// (their data channels), CoAP, RADIUS and SNMP over DTLS.
//
// The report is the same as for a TLS server (tlsscan.Report), made by the
// TLS scanner itself. It is given a connection that translates between
// the TLS messages it builds and DTLS (conn.go), so every check it makes for
// TLS (versions, cipher suites, curves, signature schemes, certificates) is
// made for DTLS too. Afterwards the versions are renamed to DTLS ones.
//
// What this does not do:
//
//   - DTLS 1.3's certificate is encrypted, so it is not read (the version,
//     cipher suite and group are). No known server offers it yet except
//     wolfSSL's.
//   - Nothing is learned by completing a handshake, as in the TCP scan.
//   - A server that answers a refused offer with silence, not an alert,
//     makes each such check wait for the timeout.
package dtlsscan

import (
	"net"
	"sync/atomic"
	"time"

	"github.com/clavesight/clavesight/protocols/tlsscan"
)

// Scanner holds the settings for scanning one DTLS server.
type Scanner struct {
	// Address is the "ip:port" to send to.
	Address string

	// Host is the host name or IP address the user asked for, and
	// ServerName the name to send (if empty, Host unless it is an address).
	Host       string
	ServerName string

	// Timeout is how long to wait for each answer.
	Timeout time.Duration
}

// Scan scans the server and returns the report. Problems are listed in the
// report rather than stopping the scan.
func (s *Scanner) Scan() *tlsscan.Report {
	if s.Timeout == 0 {
		s.Timeout = 5 * time.Second
	}
	var answered atomic.Bool   // set if any DTLS record comes back
	var roundTrip atomic.Int64 // the shortest time for a reply to come back, shared by all connections
	scanner := &tlsscan.Scanner{
		Address:    s.Address,
		Host:       s.Host,
		ServerName: s.ServerName,
		Timeout:    s.Timeout,
		Datagram:   true,
		Dial: func() (net.Conn, error) {
			udp, err := net.DialTimeout("udp", s.Address, s.Timeout)
			if err != nil {
				return nil, err
			}
			return newConn(udp, &answered, &roundTrip), nil
		},
	}
	report := scanner.Scan()
	tlsscan.ConvertToDTLS(report)

	// A server that answered but accepted nothing is not "no DTLS here".
	if answered.Load() && !anySupported(report) {
		report.Problems = append(report.Problems, "a DTLS server answered, but it accepted none of the offered versions and cipher suites. "+
			"It may need DTLS 1.0/1.2 suites clavesight does not offer, or a DTLS 1.3 handshake it refused")
	}

	// A server whose every cipher suite uses a pre-shared key has no
	// certificate and, with plain PSK suites, no public-key cryptography
	// at all: there is nothing a quantum computer could break in the
	// handshake. (The PSK suites are in the listing, with the PSK
	// primitive, which the policy accepts.)
	if onlyPlainPSK(report) {
		report.Notes = append(report.Notes,
			"This server accepts only pre-shared-key (PSK) cipher suites without a Diffie-Hellman exchange, so it has no public-key cryptography: "+
				"no certificate, and no key exchange that a quantum computer could break. Its security rests on the pre-shared key, "+
				"which this scan cannot see (its length and how it is shared decide how strong it is).")
	}
	return report
}

// onlyPlainPSK is true if the server accepted cipher suites and every one is
// a PSK suite with no Diffie-Hellman part.
func onlyPlainPSK(report *tlsscan.Report) bool {
	found := false
	for _, listing := range report.CipherSuites {
		for _, suite := range listing.Suites {
			if suite.KeyExchange != "PSK" {
				return false
			}
			found = true
		}
	}
	return found
}

func anySupported(report *tlsscan.Report) bool {
	for _, version := range report.ProtocolVersions {
		if version.Supported {
			return true
		}
	}
	return false
}

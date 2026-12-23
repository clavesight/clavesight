// Package dtls scans a DTLS server: TLS over UDP, used by some VPNs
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
package dtls

import (
	"crypto/tls"
	"net"
	"sync/atomic"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/scan/protocols/tlsscan"
	"github.com/clavesight/clavesight/internal/util/connect"
	"github.com/clavesight/clavesight/internal/util/hostname"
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

	// Via is how the connections are opened (package connect): nil for the
	// ordinary way, from this machine's own network.
	Via connect.Way
}

// Scan scans the server and returns the report. Problems are listed in the
// report rather than stopping the scan.
func (s *Scanner) Scan() *tlsreport.Report {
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
			udp, err := connect.Dial(s.Via, "udp", s.Address, s.Timeout)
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
			"It may need DTLS 1.0/1.2 suites Clavesight does not offer, or a DTLS 1.3 handshake it refused")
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

// Answers sends one DTLS 1.2 ClientHello and says whether anything DTLS
// came back: a ServerHello, a request for a cookie or even a refusal (an
// alert). It costs one timeout when nothing is there, where a full scan
// of a silent port waits once for every check. It is used before scanning
// a UDP port that was expected to be QUIC but did not answer as QUIC.
//
// The ClientHello is Go's own (crypto/tls), passed through the same
// translating connection the scan uses (conn.go). No handshake is
// completed: the connection refuses everything after the ClientHello.
func (s *Scanner) Answers() bool {
	if s.Timeout == 0 {
		s.Timeout = 5 * time.Second
	}
	udp, err := connect.Dial(s.Via, "udp", s.Address, s.Timeout)
	if err != nil {
		return false
	}
	defer udp.Close()
	var answered atomic.Bool
	var roundTrip atomic.Int64
	translated := newConn(udp, &answered, &roundTrip)
	serverName := s.ServerName
	if serverName == "" {
		serverName = hostname.ToAskFor(s.Host)
	}
	client := tls.Client(translated, &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true,             // nothing is trusted or sent; only "did it answer?" matters
		MaxVersion:         tls.VersionTLS12, // DTLS 1.2, which almost every DTLS server speaks
	})
	_ = client.SetDeadline(time.Now().Add(s.Timeout))
	_ = client.Handshake() // it always fails: only the answer matters
	return answered.Load()
}

// onlyPlainPSK is true if the server accepted cipher suites and every one is
// a PSK suite with no Diffie-Hellman part.
func onlyPlainPSK(report *tlsreport.Report) bool {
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

func anySupported(report *tlsreport.Report) bool {
	for _, version := range report.ProtocolVersions {
		if version.Supported {
			return true
		}
	}
	return false
}

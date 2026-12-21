// Package quic scans a QUIC server, such as one offering HTTP/3.
//
// QUIC runs over UDP and carries TLS 1.3 inside it, so the report is the
// same as for a TLS server (tlsscan.Report).
//
// # HOW IT WORKS
//
// QUIC's packets are encrypted from the start, so unlike the TLS scanner we
// do not build the messages by hand: Go's own QUIC package makes a complete
// handshake. We make one for each key exchange group, offering only that
// group: if the handshake succeeds, the server accepts it.
//
// This finds less than the TLS scan does. Only the groups Go supports can be
// tested, only the cipher suite the server picks is seen, and signature
// schemes are not listed.
//
// "NO ANSWER" IS NOT "NO"
//
// A server that dislikes an offer says so. Silence means something else: a
// lost packet, or a server that cannot handle the offer's size. An ML-KEM
// offer needs two packets, and a badly set up server (nginx without
// "reuseport", for example) then sometimes fails to answer. So silence is
// tried again, and if it continues it is reported as a problem rather than
// counted as "not supported".
package quic

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/quic"

	"github.com/clavesight/clavesight/internal/data/report/coverage"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/scan/protocols/tlsscan"
	"github.com/clavesight/clavesight/internal/util/connect"
)

// applications are the protocols offered inside QUIC (the "ALPN" names). A
// QUIC server requires one it knows: HTTP/3, DNS over QUIC, or SMB.
var applications = []string{"h3", "doq", "smb"}

// groups are the key exchange groups tested, which are those Go supports.
var groups = []tls.CurveID{
	tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024,
	tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521,
}

// classical are the groups without ML-KEM, whose offers fit in one packet.
var classical = groups[3:]

// attempts is how many times an unanswered offer is made.
const attempts = 2

// Scanner holds the settings for scanning one QUIC server.
type Scanner struct {
	// Address is the "ip:port" to send to.
	Address string

	// Host is the host name or IP address the user asked for, and
	// ServerName the name to send (if empty, Host unless it is an address).
	Host       string
	ServerName string

	// Timeout is how long to wait for each handshake.
	Timeout time.Duration

	// Via is how the connections are opened (package connect): nil for the
	// ordinary way, from this machine's own network.
	Via connect.Way

	// Applications is filled in by Scan: the protocols the server speaks
	// inside QUIC ("h3", "doq", "smb"). Empty if there was no handshake.
	Applications []string

	// NoAnswer is set by Scan when nothing answered at all, so the caller
	// can try something else on the port (UDP 443 may be DTLS, not QUIC).
	NoAnswer bool
}

// Scan scans the server and returns the report. Problems are listed in the
// report rather than stopping the scan.
func (s *Scanner) Scan() *tlsreport.Report {
	if s.Timeout == 0 {
		s.Timeout = 5 * time.Second
	}
	if s.ServerName == "" && net.ParseIP(s.Host) == nil {
		s.ServerName = s.Host
	}

	endpoint, err := s.listen()
	if err != nil {
		report := tlsscan.NewTLS13Report(s.ServerName, false)
		report.Incomplete = coverage.Add(report.Incomplete, coverage.ConnectionFailed)
		report.Problems = append(report.Problems, "could not open a UDP port: "+err.Error())
		return report
	}
	defer func() {
		// Do not wait for connections to wind down.
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_ = endpoint.Close(ctx)
	}()

	// Step 1: is anyone there? Offer every group, and if that gets no
	// answer, only the classical ones (a smaller message).
	state, err := s.handshake(endpoint, applications, groups)
	if errors.Is(err, context.DeadlineExceeded) {
		state, err = s.handshake(endpoint, applications, classical)
	}
	if err != nil {
		report := tlsscan.NewTLS13Report(s.ServerName, false)
		if errors.Is(err, context.DeadlineExceeded) {
			s.NoAnswer = true
			report.Incomplete = coverage.Add(report.Incomplete, coverage.NoAnswer)
			report.Problems = append(report.Problems, "no QUIC answer: the server may not offer QUIC on this port, or UDP may be blocked on the way")
		} else {
			report.Incomplete = coverage.Add(report.Incomplete, coverage.NoHandshake)
			problem := "the server answered but the QUIC handshake failed: " + err.Error()
			if s.ServerName == "" {
				problem += ". Many servers need a host name: give it with `--sni NAME`"
			}
			report.Problems = append(report.Problems, problem)
		}
		return report
	}

	report := tlsscan.NewTLS13Report(s.ServerName, true)
	report.CipherSuites = append(report.CipherSuites, tlsscan.TLS13SuiteListing(state.CipherSuite))
	hostName := ""
	if net.ParseIP(s.Host) == nil {
		hostName = s.Host
	}
	report.Certificates = tlsscan.DescribeChain(state.PeerCertificates, hostName, "QUIC handshake")
	report.SessionFeatures = tlsscan.OneHandshakeFeatures(state)

	// Which services are there? Ask for one at a time: a port can be shared
	// (IIS and SMB on Windows), and offering all of them shows only one.
	// Each may have its own certificate.
	for _, application := range applications {
		other, err := s.handshake(endpoint, []string{application}, groups)
		if err != nil {
			continue
		}
		s.Applications = append(s.Applications, application)
		if len(other.PeerCertificates) > 0 && len(state.PeerCertificates) > 0 && !other.PeerCertificates[0].Equal(state.PeerCertificates[0]) {
			report.Certificates = append(report.Certificates,
				tlsscan.DescribeChain(other.PeerCertificates, hostName, "QUIC handshake for "+application)...)
		}
	}

	// Step 2: key exchange groups, one at a time.
	unanswered, unansweredPostQuantum := []string{}, []string{}
	for _, group := range groups {
		description, _ := tlsscan.DescribeTLS13Group(uint16(group))
		_, err := s.handshake(endpoint, applications, []tls.CurveID{group})
		for attempt := 1; attempt < attempts && errors.Is(err, context.DeadlineExceeded); attempt++ {
			_, err = s.handshake(endpoint, applications, []tls.CurveID{group})
		}
		switch {
		case err == nil:
			report.KeyExchange.TLS13Groups = append(report.KeyExchange.TLS13Groups, description)
		case errors.Is(err, context.DeadlineExceeded):
			if slices.Contains(classical, group) {
				unanswered = append(unanswered, description.Name)
			} else {
				unansweredPostQuantum = append(unansweredPostQuantum, description.Name)
			}
		}
	}
	if len(unansweredPostQuantum) > 0 {
		report.Incomplete = coverage.Add(report.Incomplete, coverage.NoAnswer)
		report.Problems = append(report.Problems, tlsreport.UnansweredPostQuantum+" ("+strings.Join(unansweredPostQuantum, ", ")+
			"), so they may or may not be supported. These offers need two packets: a server or firewall may be mishandling them, which real clients would meet too")
	}
	if len(unanswered) > 0 {
		report.Incomplete = coverage.Add(report.Incomplete, coverage.NoAnswer)
		report.Problems = append(report.Problems, "no answer to the offers of "+strings.Join(unanswered, ", ")+", so they may or may not be supported")
	}

	report.Notes = append(report.Notes,
		"QUIC always uses TLS 1.3.",
		"A QUIC scan tests only the key exchange groups listed in the documentation, shows only the cipher suite the server picked, and does not list signature schemes.")
	return report
}

// listen opens the UDP socket every handshake of the scan is sent from, by
// the scanner's way to connect, and makes it a QUIC endpoint. (quic.Listen
// would always open it on this machine's own network.)
func (s *Scanner) listen() (*quic.Endpoint, error) {
	socket, err := connect.ListenPacket(s.Via)
	if err != nil {
		return nil, err
	}
	endpoint, err := quic.NewEndpoint(socket, nil)
	if err != nil {
		socket.Close()
		return nil, err
	}
	return endpoint, nil
}

// handshake makes one QUIC connection offering the given application
// protocols and key exchange groups, and returns what was agreed. The error is context.DeadlineExceeded if nothing came
// back in time.
func (s *Scanner) handshake(endpoint *quic.Endpoint, offeredApplications []string, offered []tls.CurveID) (tls.ConnectionState, error) {
	config := &quic.Config{TLSConfig: &tls.Config{
		ServerName:         s.ServerName,
		InsecureSkipVerify: true, // the certificate is checked in the report
		NextProtos:         offeredApplications,
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   offered,
	}}
	ctx, cancel := context.WithTimeout(context.Background(), s.Timeout)
	defer cancel()
	conn, err := endpoint.Dial(ctx, "udp", s.Address, config)
	if err != nil {
		if ctx.Err() != nil {
			return tls.ConnectionState{}, context.DeadlineExceeded
		}
		return tls.ConnectionState{}, err
	}
	state := conn.ConnectionState()
	conn.Abort(nil) // close at once, without waiting
	return state, nil
}

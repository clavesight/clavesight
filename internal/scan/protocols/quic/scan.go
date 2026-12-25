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
// counted as "not supported". So is a server that turns a connection away.
package quic

import (
	"context"
	"crypto/tls"
	"errors"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/quic"

	"github.com/clavesight/clavesight/internal/data/report/coverage"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/scan/protocols/tlsscan"
	"github.com/clavesight/clavesight/internal/util/connect"
	"github.com/clavesight/clavesight/internal/util/hostname"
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

// attempts is how many times an offer is made that gets no answer or is
// turned away.
const attempts = 2

// busyWait is how long to leave a server that turned a connection away.
const busyWait = 500 * time.Millisecond

// errTurnedAway means the server refused the connection as a whole
// (CONNECTION_REFUSED, RFC 9000, section 20.1). A busy server does so, and
// Windows does when it serves nothing under the name asked for. It says
// nothing about a key exchange group: an offer the server cannot use is
// refused with a TLS alert instead (CRYPTO_ERROR).
var errTurnedAway = errors.New("the server refused the connection (CONNECTION_REFUSED): it may be busy, or serve nothing under this name")

// undecided says whether an offer of a group was neither accepted nor refused.
func undecided(err error) bool {
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, errTurnedAway)
}

// stoppedEarly is the problem reported when the server went silent for good.
const stoppedEarly = "SCAN STOPPED EARLY, SO THE RESULTS ARE INCOMPLETE: the server stopped answering, though it had answered before. " +
	"It, or a firewall in front of it, may be blocking this address for connecting too often: scan it again in a few minutes"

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

	// answered is set once a handshake succeeded, and cutOff once the server had
	// gone silent for good after that (see offer).
	answered bool
	cutOff   bool
}

// Scan scans the server and returns the report. Problems are listed in the
// report rather than stopping the scan.
func (s *Scanner) Scan() *tlsreport.Report {
	if s.Timeout == 0 {
		s.Timeout = 5 * time.Second
	}
	if s.ServerName == "" {
		s.ServerName = s.Host
	}
	s.ServerName = hostname.ToAskFor(s.ServerName)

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
	working := groups
	state, err := s.handshake(endpoint, applications, groups)
	if errors.Is(err, errTurnedAway) {
		time.Sleep(busyWait)
		state, err = s.handshake(endpoint, applications, groups)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		working = classical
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

	s.answered = true

	report := tlsscan.NewTLS13Report(s.ServerName, true)
	report.CipherSuites = append(report.CipherSuites, tlsscan.TLS13SuiteListing(state.CipherSuite))
	report.Certificates = tlsscan.DescribeChain(state.PeerCertificates, s.ServerName, "QUIC handshake")
	report.SessionFeatures = tlsscan.OneHandshakeFeatures(state)

	// Which services are there? Ask for one at a time: a port can be shared
	// (IIS and SMB on Windows), and offering all of them shows only one.
	// Each may have its own certificate. The offer is the one that was answered
	// above: a server that loses large ones would seem to have no services.
	unansweredServices := []string{}
	for _, application := range applications {
		other, err := s.offer(endpoint, []string{application}, working)
		if err != nil {
			// Being turned away, twice, is a "no" here: the server accepted
			// a connection a moment ago when offered every service.
			if errors.Is(err, context.DeadlineExceeded) {
				unansweredServices = append(unansweredServices, application)
			}
			continue
		}
		s.Applications = append(s.Applications, application)
		if len(other.PeerCertificates) > 0 && len(state.PeerCertificates) > 0 && !other.PeerCertificates[0].Equal(state.PeerCertificates[0]) {
			report.Certificates = append(report.Certificates,
				tlsscan.DescribeChain(other.PeerCertificates, s.ServerName, "QUIC handshake for "+application)...)
		}
	}

	// Step 2: key exchange groups, one at a time.
	unanswered, unansweredPostQuantum, turnedAway := []string{}, []string{}, false
	for _, group := range groups {
		description, _ := tlsscan.DescribeTLS13Group(uint16(group))
		_, err := s.offer(endpoint, applications, []tls.CurveID{group})
		switch {
		case err == nil, undecided(err) && group == state.CurveID: // the first handshake used it
			report.KeyExchange.TLS13Groups = append(report.KeyExchange.TLS13Groups, description)
		case undecided(err):
			turnedAway = turnedAway || errors.Is(err, errTurnedAway)
			if slices.Contains(classical, group) {
				unanswered = append(unanswered, description.Name)
			} else {
				unansweredPostQuantum = append(unansweredPostQuantum, description.Name)
			}
		}
	}
	why := ". These offers need two packets: a server or firewall may be mishandling them, which real clients would meet too"
	if s.cutOff {
		why = "" // it is the next problem
	}
	if len(unansweredPostQuantum) > 0 {
		report.Incomplete = coverage.Add(report.Incomplete, coverage.NoAnswer)
		report.Problems = append(report.Problems, tlsreport.UnansweredPostQuantum+" ("+strings.Join(unansweredPostQuantum, ", ")+
			"), so they may or may not be supported"+why)
	}
	if len(unanswered) > 0 {
		report.Incomplete = coverage.Add(report.Incomplete, coverage.NoAnswer)
		report.Problems = append(report.Problems, tlsreport.UnansweredClassical+" "+strings.Join(unanswered, ", ")+", so they may or may not be supported")
	}

	if len(unansweredServices) > 0 {
		report.Incomplete = coverage.Add(report.Incomplete, coverage.NoAnswer)
		report.Problems = append(report.Problems, "no answer when asked for "+strings.Join(unansweredServices, ", ")+", so the server may or may not offer it")
	}
	if s.cutOff {
		report.Incomplete = coverage.Add(report.Incomplete, coverage.Blocked)
		report.Problems = append(report.Problems, stoppedEarly)
	}
	if turnedAway {
		report.Problems = append(report.Problems, "the server turned some connections away (CONNECTION_REFUSED), as a busy server does: scan it again when it is quieter")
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

// offer is handshake, tried again if the offer was neither accepted nor
// refused. If there is still no answer from a server that has answered before, it is
// sent the classical groups, a small offer that gets an answer of some kind while the
// server is there. If that gets none either, the server is gone, and no more offers
// are made: each would wait the timeout twice.
func (s *Scanner) offer(endpoint *quic.Endpoint, offeredApplications []string, offered []tls.CurveID) (state tls.ConnectionState, err error) {
	if s.cutOff {
		return state, context.DeadlineExceeded
	}
	for range attempts {
		if errors.Is(err, errTurnedAway) {
			time.Sleep(busyWait)
		}
		if state, err = s.handshake(endpoint, offeredApplications, offered); !undecided(err) {
			return state, err
		}
	}
	if s.answered && errors.Is(err, context.DeadlineExceeded) {
		_, control := s.handshake(endpoint, applications, classical)
		s.cutOff = errors.Is(control, context.DeadlineExceeded)
	}
	return state, err
}

// config is the settings for one offer. The time limit is handshake's. The
// package has its own, of 10 seconds unless told otherwise, which must not come
// first: its error looks like a refusal.
func (s *Scanner) config(offeredApplications []string, offered []tls.CurveID) *quic.Config {
	return &quic.Config{HandshakeTimeout: 2 * s.Timeout, TLSConfig: &tls.Config{
		ServerName:         s.ServerName,
		InsecureSkipVerify: true, // the certificate is checked in the report
		NextProtos:         offeredApplications,
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   offered,
	}}
}

// handshake makes one QUIC connection offering the given application
// protocols and key exchange groups, and returns what was agreed. The error is
// context.DeadlineExceeded if nothing came back in time, and errTurnedAway if the
// server turned the connection away.
func (s *Scanner) handshake(endpoint *quic.Endpoint, offeredApplications []string, offered []tls.CurveID) (tls.ConnectionState, error) {
	ctx, cancel := context.WithTimeout(context.Background(), s.Timeout)
	defer cancel()
	conn, err := endpoint.Dial(ctx, "udp", s.Address, s.config(offeredApplications, offered))
	if err != nil {
		if ctx.Err() != nil {
			return tls.ConnectionState{}, context.DeadlineExceeded
		}
		// The package does not export the type of this error.
		if strings.HasPrefix(err.Error(), "peer closed connection: CONNECTION_REFUSED") {
			return tls.ConnectionState{}, errTurnedAway
		}
		return tls.ConnectionState{}, err
	}
	state := conn.ConnectionState()
	conn.Abort(nil) // close at once, without waiting
	return state, nil
}

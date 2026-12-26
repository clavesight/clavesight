package tlsscan

// This file runs the scan. It is the place to start reading.
//
// The idea is simple: we connect many times, and each time we offer the
// server a deliberately narrow choice ("only this group", "only this
// signature scheme"). If the server goes ahead, it supports that thing. If
// it refuses, it does not.
//
// The steps, in order (see Scan):
//
//  1. Which TLS versions does the server accept?
//  2. For TLS 1.2 and older: which cipher suites does it accept? (This also
//     collects certificates and DHE group sizes along the way.)
//  3. Which key exchange groups does it accept, for TLS 1.3 and for older
//     versions?
//  4. Which signature schemes will it sign with, for TLS 1.3 and TLS 1.2?
//  5. Collect and check its certificates.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/coverage"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/scan/protocols/starttls"
	"github.com/clavesight/clavesight/internal/util/connect"
	"github.com/clavesight/clavesight/internal/util/hostname"
)

// PlainHTTPProblem is the problem listed for a port that speaks plain HTTP.
const PlainHTTPProblem = "the server did not accept any TLS handshake: this port speaks plain HTTP, without encryption"

// maxSlowTimeout is the longest a reply is waited for when a server has been
// slow (see scanSlowServer).
const maxSlowTimeout = 30 * time.Second

// Scanner holds the settings for scanning one TLS server.
type Scanner struct {
	// Address is the "ip:port" to connect to. The caller looks the host
	// up once, so that every probe talks to the same machine.
	Address string

	// Host is the host name (or IP address) the user asked for. It is
	// used to check the certificate is issued for this name.
	Host string

	// ServerName is the name sent in the Server Name Indication
	// extension. If empty, Host is used (unless Host is an IP address).
	ServerName string

	// OnlyThisName means that an answer to a client without the name is of no
	// use: a server that refuses ServerName is left at that (see refusedname.go).
	OnlyThisName bool

	// Timeout is how long to wait for each connection and reply.
	Timeout time.Duration

	// Prepare, if set, is run on every new connection before TLS starts.
	// It is used for STARTTLS: services that begin in plain text and
	// switch to TLS on request (see the starttls package). It returns the
	// connection to send TLS on: normally the same one, but SQL Server
	// needs a wrapper (see protocols/starttls/mssql.go).
	Prepare func(conn net.Conn) (net.Conn, error)

	// Via is how the TCP connections are opened (package connect): nil for
	// the ordinary way, from this machine's own network.
	Via connect.Way

	// Dial, if set, opens each connection instead of a TCP one made by Via
	// (OpenVPN, see protocols/openvpn). It chooses its own way to connect.
	Dial func() (net.Conn, error)

	// Datagram is set for DTLS (TLS over UDP, see dtls.go). The ordinary
	// TLS client cannot be used to read a certificate then, and an
	// application protocol name is not asked for.
	Datagram bool

	// alpn is set if the server insists on an application protocol name
	// (see alpn.go).
	alpn []string

	// problems collects things that went wrong, for the report.
	problems []string

	// sawSilence is set when a probe got no reply in time, and plainText
	// when a server answered with something that is not TLS (a greeting).
	sawSilence, plainText bool

	// slowChecked is set once a silent server has been given longer (see
	// scanVersions, which may run more than once): it is not waited for again.
	slowChecked bool

	// nameToCheck is the name that a client would look for in the certificate:
	// ServerName, even when the server would not have it sent (see refusedname.go).
	nameToCheck string

	// refusedTLS12 is why the server refused the TLS 1.2 offer, nil if it did not
	// or gave no reason (see noteStall).
	refusedTLS12 *alertError

	// unrecognizedName is set when a server refused a handshake with the
	// alert that asks for a server name it knows.
	unrecognizedName bool

	// sawAlert is set when a version check was answered with a TLS alert.
	sawAlert bool

	// sentAlert is set when any offer at all was refused with an alert, which over
	// UDP shows that the server does not refuse in silence (see refusesInSilence).
	sentAlert bool

	// plainStart is what the server's text answer began with.
	plainStart []byte

	// slowNote is a note for the report when a slow server was waited for.
	slowNote string

	// answered is set once any probe got a proper TLS answer: from then on a
	// silent or broken connection is a surprise, not the server's usual way.
	answered bool

	// unanswered lists the offers that were still not answered after a second
	// try, though the server had answered others (see probeConfirmed).
	unanswered []string

	// unansweredVersions are the TLS 1.2 and older versions whose offer got no
	// answer, though the server had answered others (see askVersionsAgain).
	unansweredVersions []uint16

	// incomplete says why the scan did not finish (package coverage).
	incomplete []string

	// otherGroup is the group asked for by a server that accepts none of the
	// usual ones, 0 for every other server (see tryOtherGroups).
	otherGroup uint16

	// The rest is for a server that turns us away (see turnedaway.go).
	// answeredOffer is the first offer the server answered, and sawHangUp is
	// set when it hung up on a version check. refusesByHangingUp is set once
	// that is known to be its way of refusing, turnedAway once it is known not
	// to be. pace is the least time between connections (0: none), and
	// lastConnection when the last one was made.
	answeredOffer                             *clientHelloOptions
	sawHangUp, refusesByHangingUp, turnedAway bool
	pace                                      time.Duration
	lastConnection                            time.Time

	// curvesHidden is set when the server would not name any curve besides its
	// certificate's (see scanLegacyCurves).
	curvesHidden bool

	// connected is set once a connection was made, whatever came of it (see redial).
	connected bool

	// blocked is set when the server has blocked us (see connect); every
	// later connection attempt then fails straight away with this error.
	blocked error

	// cutShort names the lists that ended with silence (see probeListed).
	cutShort []string
}

// Scan scans the server and returns the report. Problems along the way are
// listed in the report's "problems" field rather than stopping the scan.
//
// Keep the number of connections low: MySQL and MariaDB block a client after
// 100 part-finished ones (max_connect_errors).
func (s *Scanner) Scan() *tlsreport.Report {
	if s.Timeout == 0 {
		s.Timeout = 5 * time.Second
	}
	if s.ServerName == "" {
		s.ServerName = s.Host
	}
	s.ServerName = hostname.ToAskFor(s.ServerName)
	s.nameToCheck = s.ServerName

	report := &tlsreport.Report{
		ServerNameSent:   s.ServerName,
		ProtocolVersions: []tlsreport.VersionReport{},
		KeyExchange: tlsreport.KeyExchangeReport{
			TLS13Groups:       []tlsreport.GroupReport{},
			LegacyECDHECurves: []tlsreport.GroupReport{},
			LegacyDHEGroups:   []tlsreport.DHEGroupReport{},
		},
		SignatureSchemes: tlsreport.SignatureReport{
			TLS13: []tlsreport.SchemeReport{},
			TLS12: []tlsreport.SchemeReport{},
		},
		CipherSuites: []tlsreport.CipherSuiteListing{},
		Certificates: []tlsreport.CertificateReport{},
		Notes:        []string{},
	}
	certificates := newCertificateCollection()

	// Step 1: protocol versions. Each check's answer is kept, because the
	// cipher suite scan starts with exactly the same offer (see step 2).
	supported, versionAnswers := s.scanVersions()
	if len(supported) == 0 && s.sawHangUp && !s.sawAlert && s.slowNote == "" && !s.Datagram && !s.plainText {
		// Turned away from the start? One that takes seconds to hang up is
		// not that.
		supported, versionAnswers = s.versionsAfterRest()
	}
	if len(supported) == 0 && s.blocked == nil && !s.Datagram && !s.plainText {
		// Perhaps the server needs an application protocol name.
		problemsBefore := len(s.problems)
		s.alpn = commonApplications
		if again, answers := s.scanVersions(); len(again) > 0 {
			supported, versionAnswers = again, answers
			report.Notes = append(report.Notes, alpnNote)
		} else {
			s.alpn = nil
			s.problems = s.problems[:problemsBefore] // do not list them twice
		}
	}
	stalled := s.stalls()
	if (len(supported) == 0 || stalled != nil) && s.ServerName != "" && !s.OnlyThisName && s.blocked == nil && !s.Datagram && !s.plainText {
		// Perhaps the server will not have the name.
		if again, answers, alpnNeeded := s.versionsWithoutName(); len(again) > 0 {
			stalled = nil
			supported, versionAnswers = again, answers
			report.ServerNameSent = ""
			report.Notes = append(report.Notes, refusedNameNote(s.nameToCheck))
			if alpnNeeded {
				report.Notes = append(report.Notes, alpnNote)
			}
		}
	}
	if stalled != nil {
		s.noteStall(stalled)
	}
	if s.slowNote != "" {
		report.Notes = append(report.Notes, s.slowNote)
	}
	for _, version := range tlsreport.AllVersions {
		report.ProtocolVersions = append(report.ProtocolVersions, tlsreport.VersionReport{
			Version:    tlsreport.VersionName(version),
			Supported:  supported[version],
			Primitives: tlsreport.VersionPrimitives(version),
		})
	}

	if !supported[tlsreport.VersionTLS10] && !supported[tlsreport.VersionTLS11] && !supported[tlsreport.VersionTLS12] && !supported[tlsreport.VersionTLS13] && s.blocked == nil {
		s.incomplete = coverage.Add(s.incomplete, coverage.NoHandshake)
		s.addProblem(s.noHandshakeProblem())
	}

	if s.plainText && !(supported[tlsreport.VersionTLS10] || supported[tlsreport.VersionTLS11] ||
		supported[tlsreport.VersionTLS12] || supported[tlsreport.VersionTLS13]) {
		// Nothing more to learn: every later step would fail the same way,
		// each after a wait. The caller may go on from what the server said.
		report.Incomplete = coverage.Add(s.incomplete, coverage.NoHandshake)
		report.PlainTextStart = s.plainStart
		report.AnsweredWithAlert = s.sawAlert
		report.Problems = s.problems
		return report
	}

	// Step 2: cipher suites for each supported version. They are scanned
	// oldest first, and listed in the report newest first (see below), as
	// the groups and signature schemes are.
	dhePrimeSizes := map[int]bool{}
	for _, version := range []uint16{tlsreport.VersionTLS10, tlsreport.VersionTLS11, tlsreport.VersionTLS12} {
		if !supported[version] {
			continue
		}
		listing := s.scanCipherSuites(version, versionAnswers[version], certificates, dhePrimeSizes)
		report.CipherSuites = append(report.CipherSuites, listing)

		for _, suite := range listing.Suites {
			if suite.KeyExchange == "RSA" || suite.KeyExchange == "RSA_EXPORT" {
				report.KeyExchange.LegacyRSAKeyTransport = true
			}
		}
	}
	if supported[tlsreport.VersionTLS13] {
		report.CipherSuites = append(report.CipherSuites, s.scanTLS13CipherSuites(versionAnswers[tlsreport.VersionTLS13]))
	}
	slices.Reverse(report.CipherSuites) // the best (newest) version first
	sizes := []int{}
	for size := range dhePrimeSizes {
		sizes = append(sizes, size)
	}
	sort.Ints(sizes)
	for _, size := range sizes {
		report.KeyExchange.LegacyDHEGroups = append(report.KeyExchange.LegacyDHEGroups, tlsreport.DHEGroupReport{
			Bits:       size,
			Primitives: []string{tlsreport.FFDHPrimitive(size)},
		})
	}

	// Step 3: key exchange groups.
	if supported[tlsreport.VersionTLS13] {
		report.KeyExchange.TLS13Groups, report.KeyExchange.TLS13GroupsPreference = s.scanTLS13Groups()
		report.KeyExchange.TLS13Groups = s.addAnsweredGroup(report.KeyExchange.TLS13Groups, versionAnswers[tlsreport.VersionTLS13])
	}
	newestLegacy := newestLegacyVersion(supported)
	if newestLegacy != 0 {
		report.KeyExchange.LegacyECDHECurves, report.KeyExchange.LegacyECDHECurvesPreference = s.scanLegacyCurves(newestLegacy)
	}

	// Step 4: signature schemes.
	if supported[tlsreport.VersionTLS13] {
		report.SignatureSchemes.TLS13 = s.scanTLS13SignatureSchemes()
		if len(report.SignatureSchemes.TLS13) == 0 && s.blocked == nil {
			s.incomplete = coverage.Add(s.incomplete, coverage.NotTested)
			if stalled == nil { // (that has been said: see noteStall)
				s.addProblem("TLS 1.3 signature schemes could not be determined: the server would not complete a ServerHello " +
					"using x25519, P-256, P-384 or P-521 key exchange")
			}
		}
		report.Notes = append(report.Notes,
			"TLS 1.3 signature schemes: the server went on with the handshake when offered each scheme listed. "+
				"The signature itself is encrypted in TLS 1.3, so it was not verified directly.")
	}
	if supported[tlsreport.VersionTLS12] {
		report.SignatureSchemes.TLS12 = s.scanTLS12SignatureSchemes(certificates)
	}

	// Step 5: certificates.
	standard, standardWorked := s.readCertificates(report, certificates, supported)

	// Step 6: session features (JSON and CBOM only).
	if s.blocked == nil {
		report.SessionFeatures = s.scanSessionFeatures(newestLegacy, versionAnswers[newestLegacy], report.CipherSuites, standard, standardWorked)
	}

	if s.curvesHidden {
		report.Notes = append(report.Notes, curvesHiddenNote)
	}
	if s.turnedAway {
		report.Notes = append(report.Notes, turnedAwayNote)
	}

	// General notes about what this tool can and cannot see.
	report.Notes = append(report.Notes,
		"The line under each cipher suite list says whether the order is the server's own preference or only the order Clavesight offered them in.",
		"Only the cipher suites, groups and signature schemes Clavesight knows about are tested; anything else the server supports is not shown.",
		"SSL 2.0 and SSL 3.0 are not tested.")

	if s.refusesInSilence() {
		s.unanswered, s.unansweredVersions = nil, nil // those were refusals
	}
	if len(s.unanswered) > 0 {
		// The readiness answer is "unknown" for these, not "no".
		s.addProblem(tlsreport.UnansweredPostQuantum + " (" + strings.Join(s.unanswered, ", ") +
			" got no answer, though the server answered other offers; its result may be incomplete)")
	}
	for _, version := range s.unansweredVersions {
		// (For TLS 1.2 the text starts with tlsreport.UnansweredTLS12.)
		s.addProblem("no answer to the " + tlsreport.VersionName(version) + " offer, though the server answered others: " +
			"it may accept that version all the same (unless this server refuses an offer by saying nothing)")
		s.incomplete = coverage.Add(s.incomplete, coverage.NoAnswer)
	}
	if len(s.cutShort) > 0 {
		s.addProblem("the server stopped answering part of the way through " + strings.Join(s.cutShort, ", ") +
			", so more may be accepted than is listed (unless this server refuses an offer by saying nothing)")
		s.incomplete = coverage.Add(s.incomplete, coverage.NoAnswer)
	}
	// DTLS 1.3 certificates are encrypted, and could not be read.
	if s.Datagram && len(report.Certificates) == 0 && supported[tlsreport.VersionTLS13] {
		s.incomplete = coverage.Add(s.incomplete, coverage.CertificateNotRead)
	}
	if len(s.unanswered) > 0 {
		s.incomplete = coverage.Add(s.incomplete, coverage.NoAnswer)
	}
	if errors.Is(s.blocked, errUnreachable) {
		s.incomplete = coverage.Add(s.incomplete, coverage.ConnectionFailed, coverage.NoHandshake)
	} else if s.blocked != nil {
		s.incomplete = coverage.Add(s.incomplete, coverage.Blocked)
	}
	report.Incomplete = s.incomplete
	report.AnsweredWithAlert = s.sawAlert
	report.Problems = s.problems
	if report.Problems == nil {
		report.Problems = []string{}
	}
	return report
}

// noHandshakeProblem says why the server may have accepted no handshake at
// all.
func (s *Scanner) noHandshakeProblem() string {
	plain, httpsOnly := false, false
	if !s.Datagram && !s.unrecognizedName {
		plain, httpsOnly = s.plainOrHTTPSOnly()
	}
	switch {
	case s.Datagram:
		return "the server did not accept any DTLS handshake: nothing may be listening on this UDP port, " +
			"or it is not a DTLS server, or a firewall is dropping the packets, or it is a VPN server that answers only clients that have already logged in (ocserv does)"
	case s.unrecognizedName && s.ServerName != "":
		return fmt.Sprintf("the server refused every handshake with an \"unrecognized name\" alert: it does not know the name %q, "+
			"and does not go on without one either. Give a name it knows with --sni NAME", s.ServerName)
	case s.unrecognizedName:
		return "the server refused every handshake with an \"unrecognized name\" alert: it needs a server name it knows. " +
			"Scanning by IP address sends none, so give the name with --sni NAME"
	case plain:
		return PlainHTTPProblem
	case httpsOnly:
		return "the server did not accept any TLS handshake, yet its web server says this port is for HTTPS: " +
			"it may need a server name (--sni NAME), a client certificate, or settings Clavesight does not offer"
	case s.plainText:
		return fmt.Sprintf("the server answered with text, not TLS (%q): it starts in plain text, so choose "+
			"the protocol with --protocol NAME (such as smtp)", s.plainStart)
	case s.sawSilence:
		return "the server did not accept any TLS handshake, and did not answer in time: it may be slow " +
			"(a mail server looking up this address, for example), so try a longer wait, such as --timeout 30s. If it is a service " +
			"that starts in plain text (mail, LDAP, RDP and so on), choose the protocol with --protocol NAME (such as smtp)" + s.nameHint()
	}
	hint := ""
	if s.sawHangUp && !s.sawAlert {
		hint = " It hung up without saying why: it may be turning this address away for connecting too often, so scan it again in a few minutes."
	}
	return "the server did not accept any TLS handshake." + hint + " If it is a service that starts in plain text " +
		"(mail, LDAP, RDP and so on), choose the protocol with --protocol NAME (such as smtp)" + s.nameHint()
}

// nameHint is added to the reasons for no answer when no site name was sent, as
// some servers insist on one and do not say so.
func (s *Scanner) nameHint() string {
	if s.ServerName != "" {
		return ""
	}
	return ". If it needs a site name, which a scan by IP address does not send, give it with --sni NAME"
}

// readCertificates adds the server's certificates to the report: those the
// cipher suite scan collected, and those of one ordinary connection, which
// catches the certificate of a server that has only TLS 1.3. It gives that
// connection's state, and whether it worked (for the session features).
func (s *Scanner) readCertificates(report *tlsreport.Report, certificates *certificateCollection, supported map[uint16]bool) (standard tls.ConnectionState, standardWorked bool) {
	var chain []*x509.Certificate
	var version uint16
	var err error
	if s.Datagram {
		// Certificates of DTLS 1.2 and older came with the cipher suite
		// scan. DTLS 1.3's are encrypted, and only our own handshake reads them.
		err = errSkipped
	} else {
		standard, err = s.standardTLSTwice()
		chain, version, standardWorked = standard.PeerCertificates, standard.Version, err == nil
	}
	if err == nil {
		certificates.add(chain, "standard connection ("+tlsreport.VersionName(version)+")")
	} else if supported[tlsreport.VersionTLS13] && s.blocked == nil {
		// Go's TLS client cannot get the certificate of a server that
		// signs only with ML-DSA (see tls13fetch.go): try our own.
		own, ownErr := s.fetchCertificatesWithOwnTLS13(report.KeyExchange.TLS13Groups)
		switch {
		case ownErr == nil && s.Datagram:
			certificates.add(own, "DTLS 1.3 handshake read by Clavesight")
		case s.Datagram:
			report.Notes = append(report.Notes, "DTLS 1.3 certificates are encrypted and were not read; "+
				"the certificate shown, if any, came from DTLS 1.2 or older.")
		case ownErr == nil:
			certificates.add(own, "TLS 1.3 handshake read by Clavesight")
			report.Notes = append(report.Notes, "The certificate was read with Clavesight's own TLS 1.3 handshake, because "+
				"Go's TLS client could not complete one with this server (its certificate chain may be signed with ML-DSA or Ed448, "+
				"which Go does not offer). The handshake stops after the Certificate message: the server's signature was not checked.")
			err = nil
		}
	}
	// The certificate must be for the name asked for, as a client would check:
	// with --sni that is not the host connected to.
	report.Certificates = certificates.reports(s.nameToCheck)
	if err != nil && err != errSkipped && s.blocked == nil { // (a block has already been reported)
		// The earlier handshakes may have collected a certificate anyway,
		// for example when the server demands one from the client.
		message := "standard TLS connection failed"
		if len(report.Certificates) == 0 {
			message += ", so no certificate is included"
			s.incomplete = coverage.Add(s.incomplete, coverage.CertificateNotRead)
		}
		s.addProblem(message + ": " + err.Error())
	}
	return standard, standardWorked
}

// ---------------------------------------------------------------------------
// Step 1: protocol versions
// ---------------------------------------------------------------------------

// scanVersions tries each TLS version. It returns the versions accepted, and
// the server's answer for each. An older version whose offer got no answer is
// tried again at the end (see askVersionsAgain).
func (s *Scanner) scanVersions() (map[uint16]bool, map[uint16]*serverResponse) {
	supported := map[uint16]bool{}
	answers := map[uint16]*serverResponse{}
	order := tlsreport.AllVersions
	if s.Datagram {
		// Over UDP a server that refuses an offer stays silent, and the
		// wait for it is short only once an answer has shown how far away
		// the server is. DTLS 1.2 is the likeliest to be answered, so it
		// goes first (see protocols/dtls/conn.go).
		order = []uint16{tlsreport.VersionTLS12, tlsreport.VersionTLS13, tlsreport.VersionTLS11, tlsreport.VersionTLS10}
	}
	unsure := []uint16{}
	for _, version := range order {
		ok, answer, err := s.supportsVersion(version)
		if !ok && !s.Datagram && s.sawSilence && !s.slowChecked && s.slowNote == "" {
			// The first silence: is the server only slow? (See trySlow.)
			s.slowChecked = true
			if s.trySlow() {
				ok, answer, err = s.supportsVersion(version)
			} else if s.plainText {
				break
			}
		}
		if ok {
			supported[version], answers[version] = true, answer
		} else if version != tlsreport.VersionTLS13 && inconclusive(err) {
			unsure = append(unsure, version) // (TLS 1.3 has probeConfirmed)
		}
	}
	if s.Datagram && !supported[tlsreport.VersionTLS13] && len(s.unanswered) > 0 && !s.refusesInSilence() {
		// The TLS 1.3 offer went unanswered, perhaps before an alert showed that this
		// server does not refuse in silence. It decides the post-quantum answer.
		s.unanswered = nil
		if ok, answer, _ := s.supportsVersion(tlsreport.VersionTLS13); ok {
			supported[tlsreport.VersionTLS13], answers[tlsreport.VersionTLS13] = true, answer
		}
	}
	s.askVersionsAgain(unsure, supported, answers)
	return supported, answers
}

// askVersionsAgain offers once more the TLS 1.2 and older versions that got no
// answer, if the server turned out to answer others. A lost packet or a busy
// moment would otherwise read as "not accepted", and a server that has
// post-quantum key exchange in TLS 1.3 as one that accepts nothing else.
//
// The newest goes first. If that gets no answer either, silence is probably how
// this server refuses, so the others are not waited for again. What is still
// not known is noted for the report. Over UDP see refusesInSilence.
func (s *Scanner) askVersionsAgain(unsure []uint16, supported map[uint16]bool, answers map[uint16]*serverResponse) {
	if !s.answered {
		return
	}
	s.unansweredVersions = nil // (the versions may be scanned more than once)
	if s.refusesInSilence() {
		s.unansweredVersions = unsure // counts only if an alert is seen later
		return
	}
	for _, version := range slices.Backward(unsure) {
		if len(s.unansweredVersions) == 0 && s.blocked == nil {
			ok, answer, err := s.supportsVersion(version)
			if ok {
				supported[version], answers[version] = true, answer
			}
			if !inconclusive(err) {
				continue
			}
		}
		s.unansweredVersions = append(s.unansweredVersions, version)
	}
}

// plainOrHTTPSOnly asks (see speaksPlainHTTP) unless a text answer has told
// already: an HTTP reply to a TLS probe is plain HTTP.
func (s *Scanner) plainOrHTTPSOnly() (plain, httpsOnly bool) {
	if s.plainText {
		return bytes.HasPrefix(s.plainStart, []byte("HTTP/")), false
	}
	return s.speaksPlainHTTP()
}

// notePlainText remembers that a server answered with text, and what it
// started with, if err says so.
func (s *Scanner) notePlainText(err error) {
	var text *notTLSError
	if errors.As(err, &text) {
		s.plainText = true
		s.plainStart = text.start
	}
}

// trySlow is called when the first probe got no reply in time. Some servers
// are only slow to answer (a mail server looking this address up before it
// speaks, say). It makes one probe with a longer timeout. If that is answered
// after more than the usual timeout, the server is slow: the longer timeout
// stays for the rest of the scan, with a note in the report, and true is
// returned so that the probe that failed is made again. A server that
// answers at once is not slow (it just ignored that offer), and one that
// stays silent costs only this one wait. A server that answers with plain
// text is not slow TLS: plainText is set, and the scan stops.
func (s *Scanner) trySlow() bool {
	usual := s.Timeout
	slow := min(6*usual, maxSlowTimeout)
	if slow <= usual {
		return false
	}
	problemsBefore := len(s.problems)
	s.Timeout = slow
	started := time.Now()
	_, err := s.probe(s.tls13Options())
	took := time.Since(started)
	s.problems = s.problems[:problemsBefore]
	s.notePlainText(err)
	if isSilence(err) || errors.Is(err, errNotTLS) || took <= usual {
		s.Timeout = usual
		return false
	}
	s.slowNote = fmt.Sprintf("the server was slow to answer, so the scan waited up to %s for each reply (%s was not enough): use --timeout TIME (such as 30s) to set this", slow, usual)
	return true
}

// supportsVersion offers the server everything we know, but only the given
// version, and checks whether it agrees. If it does, the server's answer is
// returned too, so the cipher suite scan can reuse it. If there was no answer,
// the error says why.
func (s *Scanner) supportsVersion(version uint16) (bool, *serverResponse, error) {
	var options clientHelloOptions
	if version == tlsreport.VersionTLS13 {
		options = s.tls13Options()
	} else {
		options = s.legacyOptions(version, s.legacySuiteIDs())
	}

	var response *serverResponse
	var err error
	if version == tlsreport.VersionTLS13 {
		response, err = s.probeConfirmed(options, "the TLS 1.3 offer")
		if err != nil && s.otherGroup == 0 {
			if answer := s.tryOtherGroups(err); answer != nil {
				response, err = answer, nil
			}
		}
	} else {
		response, err = s.probe(options)
	}
	if err != nil {
		s.sawSilence = s.sawSilence || isSilence(err)
		s.sawHangUp = s.sawHangUp || errors.Is(err, errHungUp)
		s.notePlainText(err)
		var alert *alertError
		if errors.As(err, &alert) {
			s.sawAlert = true
			if version == tlsreport.VersionTLS12 {
				s.refusedTLS12 = alert
			}
			s.unrecognizedName = s.unrecognizedName || alert.description == alertUnrecognizedName
		}
		return false, nil, err
	}
	// The server may answer with an older version than we asked for.
	// That means it does not support the one we asked for.
	if response.Hello.Version != version {
		return false, nil, nil
	}
	return true, response, nil
}

// newestLegacyVersion returns the newest supported version below TLS 1.3,
// or 0 if there is none.
func newestLegacyVersion(supported map[uint16]bool) uint16 {
	for _, version := range []uint16{tlsreport.VersionTLS12, tlsreport.VersionTLS11, tlsreport.VersionTLS10} {
		if supported[version] {
			return version
		}
	}
	return 0
}

// ---------------------------------------------------------------------------
// Step 2: cipher suites (TLS 1.0 to 1.2)
// ---------------------------------------------------------------------------

// scanCipherSuites finds every known cipher suite the server accepts for a
// version. It offers all suites, notes which one the server picks, removes
// it from the offer, and repeats until the server refuses.
//
// The first offer (every suite) is the one the version check already made,
// so its answer (firstAnswer) is used instead of asking again. This saves a
// connection, which matters for servers that block clients making many
// (see the MySQL notes in docs/SERVERS.md).
//
// Along the way it collects the certificates the server sends and the size
// of any DHE primes it uses.
func (s *Scanner) scanCipherSuites(version uint16, firstAnswer *serverResponse, certificates *certificateCollection, dhePrimeSizes map[int]bool) tlsreport.CipherSuiteListing {
	listing := tlsreport.CipherSuiteListing{Version: tlsreport.VersionName(version), Suites: []tlsreport.CipherSuiteReport{}}
	all := s.legacySuiteIDs()
	remaining := all
	var firstChosen uint16 // the server's pick from everything we offered

	for len(remaining) > 0 {
		response, err := firstAnswer, error(nil)
		firstAnswer = nil // only for the first round
		if response == nil {
			response, err = s.probeListed(s.legacyOptions(version, remaining), "the "+tlsreport.VersionName(version)+" cipher suites")
		}
		if err != nil || response.Hello.Version != version {
			break // the server accepts none of the remaining suites
		}

		chosen := response.Hello.CipherSuite
		suite, known := tlsreport.FindLegacyCipherSuite(chosen)
		if !known || !containsID(remaining, chosen) {
			// A well-behaved server only picks from what we
			// offered. Stop rather than loop for ever.
			s.addProblem(fmt.Sprintf("%s: server picked cipher suite %s, which was not offered", tlsreport.VersionName(version), tlsreport.HexID(chosen)))
			break
		}
		remaining = removeID(remaining, chosen)
		if len(listing.Suites) == 0 {
			firstChosen = chosen
		}

		listing.Suites = append(listing.Suites, tlsreport.CipherSuiteReport{
			ID:             tlsreport.HexID(suite.ID),
			Name:           suite.Name,
			KeyExchange:    suite.KeyExchange,
			Authentication: suite.Authentication,
			Primitives:     tlsreport.CipherSuitePrimitives(suite),
		})

		// Keep the certificate the server sent with this suite.
		if len(response.Certificates) > 0 {
			when := fmt.Sprintf("%s handshake, %s authentication", tlsreport.VersionName(version), suite.Authentication)
			if err := certificates.addRaw(response.Certificates, when); err != nil {
				s.addProblem("could not read a certificate: " + err.Error())
			}
		}

		// Note the DH prime size for DHE suites.
		if (suite.KeyExchange == "DHE" || suite.KeyExchange == "DHE_EXPORT" || suite.KeyExchange == "DHE_PSK") && response.ServerKeyExchange != nil {
			details, err := parseServerKeyExchange(response.ServerKeyExchange, suite.KeyExchange, version)
			if err != nil {
				s.addProblem(err.Error())
			} else {
				dhePrimeSizes[details.DHPrimeBits] = true
			}
		}
	}
	if len(listing.Suites) >= 2 {
		reversed := reversedIDs(all)
		listing.Preference = s.checkPreference(version, firstChosen, s.legacyOptions(version, reversed))
	}
	return listing
}

// checkPreference finds out whose order a listing is in (see
// CipherSuiteListing.Preference). options offer the same suites as the first
// round, in the reverse order, and firstChosen is what the server picked the
// first time. One more connection is made. If the server does not answer
// usefully the answer is "", not known.
func (s *Scanner) checkPreference(version uint16, firstChosen uint16, options clientHelloOptions) string {
	response, err := s.probe(options)
	if err != nil || response.Hello.Version != version {
		return ""
	}
	if response.Hello.CipherSuite == firstChosen {
		return tlsreport.PreferenceServer
	}
	return tlsreport.PreferenceClient
}

// reversedIDs returns a copy of a list of cipher suite numbers, backwards.
func reversedIDs(ids []uint16) []uint16 {
	reversed := slices.Clone(ids)
	slices.Reverse(reversed)
	return reversed
}

// scanTLS13CipherSuites finds every TLS 1.3 cipher suite the server
// accepts, the same way as scanCipherSuites: offer them all, note the one
// picked, remove it, repeat.
//
// A HelloRetryRequest also names the suite the server picked, so it counts
// as acceptance too. As for older versions, the first round reuses the
// version check's answer (firstAnswer).
func (s *Scanner) scanTLS13CipherSuites(firstAnswer *serverResponse) tlsreport.CipherSuiteListing {
	listing := tlsreport.CipherSuiteListing{Version: tlsreport.VersionName(tlsreport.VersionTLS13), Suites: []tlsreport.CipherSuiteReport{}}
	all := tlsreport.TLS13CipherSuiteIDs()
	remaining := all
	var firstChosen uint16 // the server's pick from everything we offered

	for len(remaining) > 0 {
		response, err := firstAnswer, error(nil)
		firstAnswer = nil // only for the first round
		if response == nil {
			options := s.tls13Options()
			options.CipherSuites = remaining
			response, err = s.probeListed(options, "the TLS 1.3 cipher suites")
		}
		if err != nil || response.Hello.Version != tlsreport.VersionTLS13 {
			break // the server accepts none of the remaining suites
		}

		chosen := response.Hello.CipherSuite
		suite, known := tlsreport.FindTLS13CipherSuite(chosen)
		if !known || !containsID(remaining, chosen) {
			s.addProblem(fmt.Sprintf("TLS 1.3: server picked cipher suite %s, which was not offered", tlsreport.HexID(chosen)))
			break
		}
		remaining = removeID(remaining, chosen)
		if len(listing.Suites) == 0 {
			firstChosen = chosen
		}

		listing.Suites = append(listing.Suites, tlsreport.CipherSuiteReport{
			ID:             tlsreport.HexID(suite.ID),
			Name:           suite.Name,
			KeyExchange:    suite.KeyExchange,
			Authentication: suite.Authentication,
			Primitives:     tlsreport.CipherSuitePrimitives(suite),
		})
	}
	if len(listing.Suites) >= 2 {
		options := s.tls13Options()
		options.CipherSuites = reversedIDs(all)
		listing.Preference = s.checkPreference(tlsreport.VersionTLS13, firstChosen, options)
	}
	return listing
}

// legacySuiteIDs returns the numbers of every TLS 1.0-1.2 suite we offer:
// all the certificate-based ones and, for DTLS only, the pre-shared key
// suites too (see pskCipherSuites).
func (s *Scanner) legacySuiteIDs() []uint16 {
	ids := []uint16{}
	for _, suite := range tlsreport.LegacyCipherSuites {
		ids = append(ids, suite.ID)
	}
	if s.Datagram {
		for _, suite := range tlsreport.PSKCipherSuites {
			ids = append(ids, suite.ID)
		}
	}
	return ids
}

// suiteIDsWhere returns the numbers of the suites we offer with the given key
// exchange methods, leaving out anonymous suites. The pre-shared key suites
// are among them for DTLS (see legacySuiteIDs).
func (s *Scanner) suiteIDsWhere(keyExchanges ...string) []uint16 {
	ids := []uint16{}
	suites := tlsreport.LegacyCipherSuites
	if s.Datagram {
		suites = append(append([]tlsreport.CipherSuiteInfo{}, tlsreport.LegacyCipherSuites...), tlsreport.PSKCipherSuites...)
	}
	for _, suite := range suites {
		if suite.Authentication == "none" {
			continue
		}
		for _, keyExchange := range keyExchanges {
			if suite.KeyExchange == keyExchange {
				ids = append(ids, suite.ID)
			}
		}
	}
	return ids
}

// ---------------------------------------------------------------------------
// Step 3: key exchange groups
// ---------------------------------------------------------------------------

// scanTLS13Groups finds every TLS 1.3 group the server supports, the same
// way as the cipher suites: offer them all, note the one picked, remove it,
// repeat until the server refuses. That takes one connection per supported
// group plus one, rather than one per group we know.
//
// We send no keys at all. The server then answers with a HelloRetryRequest
// asking for a key for the group it picked. That is all we need to know,
// and it saves us from having to create keys for every kind of group,
// including the large post-quantum ones. Only a server that refuses in an odd
// way is asked with keys as well (see oddRefusal).
//
// It also offers the groups once more in the reverse order, to find out
// whose order the server goes by (see CipherSuiteListing.Preference). If it
// is the server's own, the groups are listed in that order (its preference);
// if not, in our usual one. The second result is that answer.
func (s *Scanner) scanTLS13Groups() ([]tlsreport.GroupReport, string) {
	supported := map[uint16]bool{}
	all := tlsreport.GroupIDs(tlsreport.TLS13Groups)
	remaining := all
	picked := []uint16{} // in the order the server picked them
	withKeys := false

	for len(remaining) > 0 {
		options := s.tls13Options()
		options.Groups = remaining
		options.KeyShares = []keyShare{} // deliberately empty, see above
		if withKeys {
			options.KeyShares = postQuantumKeyShares(remaining)
			options.Groups = groupsOf(options.KeyShares)
			if len(options.Groups) == 0 {
				break // no key can be made for those that are left
			}
		}

		response, err := s.probeConfirmed(options, "the TLS 1.3 key exchange groups")
		if !withKeys && s.oddRefusal(err) {
			withKeys = true
			continue
		}
		if err != nil || response.Hello.Version != tlsreport.VersionTLS13 {
			break // the server supports none of the remaining groups (or did not say: see probeConfirmed)
		}
		chosen := response.Hello.KeyShareGroup
		if !containsID(remaining, chosen) {
			s.addProblem(fmt.Sprintf("TLS 1.3: server asked for group %s, which was not offered", tlsreport.HexID(chosen)))
			break
		}
		supported[chosen] = true
		picked = append(picked, chosen)
		remaining = removeID(remaining, chosen)
	}

	preference := ""
	if len(picked) >= 2 {
		options := s.tls13Options()
		options.Groups = reversedIDs(all)
		options.KeyShares = []keyShare{}
		response, err := s.probe(options)
		if err == nil && response.Hello.Version == tlsreport.VersionTLS13 {
			preference = preferenceFrom(response.Hello.KeyShareGroup == picked[0])
		}
	}
	return listGroups(tlsreport.TLS13Groups, supported, picked, preference), preference
}

// preferenceFrom turns "the server picked the same first group or suite when
// the offer was reversed" into the value of a Preference field.
func preferenceFrom(sameFirstPick bool) string {
	if sameFirstPick {
		return tlsreport.PreferenceServer
	}
	return tlsreport.PreferenceClient
}

// listGroups makes the list of accepted groups for the report: in the order
// the server picked them if that is the server's own preference, otherwise in
// our usual order, so that reports are easy to compare.
func listGroups(known []tlsreport.GroupInfo, supported map[uint16]bool, picked []uint16, preference string) []tlsreport.GroupReport {
	accepted := []tlsreport.GroupReport{}
	add := func(group tlsreport.GroupInfo) {
		accepted = append(accepted, tlsreport.GroupReport{ID: tlsreport.HexID(group.ID), Name: group.Name, Type: group.Type, Primitives: group.Primitives})
	}
	if preference == tlsreport.PreferenceServer {
		for _, id := range picked {
			for _, group := range known {
				if group.ID == id {
					add(group)
				}
			}
		}
		return accepted
	}
	for _, group := range known {
		if supported[group.ID] {
			add(group)
		}
	}
	return accepted
}

// curvesHiddenNote is for a server that prefers its certificate's curve and
// refuses an offer without it, as OpenSSL's do.
const curvesHiddenNote = "The server always chose the curve of its own certificate for ECDHE, and refused offers without it, " +
	"so it may accept other curves that are not listed."

// scanLegacyCurves finds every elliptic curve the server supports for ECDHE
// in TLS 1.2 or older: offer them all (with only ECDHE suites), note the one
// used, remove it, repeat until the server refuses. The server's
// ServerKeyExchange message names the curve it used.
//
// Do not change this to offer one curve at a time. The curve list also tells
// the server which certificate curves we can check, so an OpenSSL server with
// an ECDSA certificate refuses an offer of only x25519. (Go's server does not
// apply that rule, so the tests cannot catch the mistake.)
//
// As for the TLS 1.3 groups, the curves are offered once more in reverse to
// find whose order the server goes by (the second result).
func (s *Scanner) scanLegacyCurves(version uint16) ([]tlsreport.GroupReport, string) {
	supported := map[uint16]bool{}
	all := tlsreport.GroupIDs(tlsreport.LegacyCurves)
	remaining := all
	picked := []uint16{} // in the order the server picked them
	// The pre-shared key suites with ECDHE name their curve too.
	ecdheSuites := s.suiteIDsWhere("ECDHE", "ECDHE_PSK")

	// Many servers (OpenSSL's among them) refuse a client whose curve list
	// leaves out the curve of their own ECDSA certificate: the client could
	// not check it. So once that curve is known (from the first answer), it
	// stays in every offer, last, even after it has been found. A server
	// that prefers it will pick it again. Then the rest are offered without
	// it: a server that does not have that rule goes on to its other curves,
	// and with one that does, those cannot be reached.
	var needed uint16 // the certificate's curve, or 0
	keepNeeded := true

	for len(remaining) > 0 {
		options := s.legacyOptions(version, ecdheSuites)
		options.Groups = remaining
		if needed != 0 && keepNeeded && !containsID(remaining, needed) {
			options.Groups = append(append([]uint16{}, remaining...), needed)
		}

		response, err := s.probeListed(options, "the curves of "+tlsreport.VersionName(version))
		if err != nil || response.Hello.Version != version || response.ServerKeyExchange == nil {
			break // the server supports none of the remaining curves
		}
		if needed == 0 {
			needed = certificateCurve(response.Certificates)
		}
		suite, known := tlsreport.FindLegacyCipherSuite(response.Hello.CipherSuite)
		if !known {
			break
		}
		details, err := parseServerKeyExchange(response.ServerKeyExchange, suite.KeyExchange, version)
		if err != nil {
			s.addProblem(err.Error())
			break
		}
		if details.Curve == needed && keepNeeded && !containsID(remaining, needed) {
			keepNeeded = false
			continue
		}
		if !containsID(remaining, details.Curve) {
			// Some servers fall back to a curve that was not
			// offered rather than refusing: we are done.
			break
		}
		supported[details.Curve] = true
		picked = append(picked, details.Curve)
		remaining = removeID(remaining, details.Curve)
	}

	// The last curve found is the certificate's own: were there others?
	s.curvesHidden = !keepNeeded && picked[len(picked)-1] == needed && len(remaining) > 0

	preference := ""
	if len(picked) >= 2 {
		options := s.legacyOptions(version, ecdheSuites)
		options.Groups = reversedIDs(all)
		response, err := s.probe(options)
		if err == nil && response.Hello.Version == version && response.ServerKeyExchange != nil {
			if suite, known := tlsreport.FindLegacyCipherSuite(response.Hello.CipherSuite); known {
				if details, err := parseServerKeyExchange(response.ServerKeyExchange, suite.KeyExchange, version); err == nil {
					preference = preferenceFrom(details.Curve == picked[0])
				}
			}
		}
	}
	return listGroups(tlsreport.LegacyCurves, supported, picked, preference), preference
}

// certificateCurve gives the curve of the server's certificate if it holds an
// ECDSA key on a curve we test, as the number the curve has in TLS (0 if it
// does not).
func certificateCurve(chain [][]byte) uint16 {
	if len(chain) == 0 {
		return 0
	}
	certificate, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return 0
	}
	key, ok := certificate.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return 0
	}
	switch key.Curve.Params().Name {
	case "P-256":
		return 0x0017
	case "P-384":
		return 0x0018
	case "P-521":
		return 0x0019
	}
	return 0
}

// ---------------------------------------------------------------------------
// Step 4: signature schemes
// ---------------------------------------------------------------------------

// scanTLS13SignatureSchemes finds the signature schemes the server accepts
// for TLS 1.3. A server that cannot sign with any scheme offered has to
// refuse the handshake, so a ServerHello means "supported".
//
// Unlike the other scans, we cannot offer everything and see which one the
// server picked: in TLS 1.3 that choice is encrypted. Testing every scheme
// on its own would take one connection each, so instead the schemes are
// tested by family (all RSA-PSS schemes at once, all ECDSA schemes at once,
// and so on). Only if the server accepts a family are its members tested
// one by one. Most servers have one kind of key, so most families are ruled
// out with a single connection.
func (s *Scanner) scanTLS13SignatureSchemes() []tlsreport.SchemeReport {
	// Group the schemes into families, keeping our usual order.
	familyNames := []string{}
	families := map[string][]uint16{}
	for _, scheme := range tlsreport.SignatureSchemes {
		family := signatureSchemeFamily(scheme)
		if families[family] == nil {
			familyNames = append(familyNames, family)
		}
		families[family] = append(families[family], scheme.ID)
	}

	supported := map[uint16]bool{}
	for _, family := range familyNames {
		members := families[family]
		if !s.tls13AcceptsSignatureSchemes(members) {
			continue // the server can use none of this family
		}
		if len(members) == 1 {
			supported[members[0]] = true // already tested on its own
			continue
		}
		for _, id := range members {
			if s.tls13AcceptsSignatureSchemes([]uint16{id}) {
				supported[id] = true
			}
		}
	}

	accepted := []tlsreport.SchemeReport{}
	for _, scheme := range tlsreport.SignatureSchemes {
		if supported[scheme.ID] {
			accepted = append(accepted, tlsreport.SchemeReport{ID: tlsreport.HexID(scheme.ID), Name: scheme.Name, Primitives: scheme.Primitives})
		}
	}
	return accepted
}

// tls13AcceptsSignatureSchemes offers only the given signature schemes in
// TLS 1.3 and says whether the server went ahead.
func (s *Scanner) tls13AcceptsSignatureSchemes(ids []uint16) bool {
	options := s.tls13Options()
	options.SignatureSchemes = ids

	response, err := s.probeListed(options, "the TLS 1.3 signature schemes")
	if err != nil {
		return false
	}
	// A HelloRetryRequest would come before the server chooses its
	// certificate, so it proves nothing here. Only a real ServerHello
	// counts.
	return response.Hello.Version == tlsreport.VersionTLS13 && !response.Hello.IsHelloRetryRequest
}

// signatureSchemeFamily names the family of a signature scheme, by the kind
// of key it needs: "RSA RSA-PSS", "RSA PKCS1-v1.5", "ECDSA", "Ed25519",
// "Ed448", "ML-DSA" or "DSA".
func signatureSchemeFamily(scheme tlsreport.SignatureSchemeInfo) string {
	first := scheme.Primitives[0]
	switch {
	case strings.HasPrefix(first, "ML-DSA"):
		return "ML-DSA"
	case first == "RSA" && len(scheme.Primitives) > 1:
		return "RSA " + scheme.Primitives[1]
	}
	return first
}

// scanTLS12SignatureSchemes finds every signature scheme the server uses in
// TLS 1.2: offer them all, note the one used, remove it, repeat until the
// server refuses. We offer only suites where the server signs its key
// exchange (DHE and ECDHE), so the ServerKeyExchange message names the
// scheme the server used.
//
// In TLS 1.2 the ECDSA schemes named after a curve may be used with a key
// on any curve (see describeTLS12Scheme), so the curve of the key that
// signed is noted for each scheme.
func (s *Scanner) scanTLS12SignatureSchemes(certificates *certificateCollection) []tlsreport.SchemeReport {
	supported := map[uint16]bool{}
	keyCurves := map[uint16]string{} // scheme -> curve of the signing key, if ECDSA
	remaining := tlsreport.SignatureSchemeIDs()
	signedSuites := s.suiteIDsWhere("ECDHE", "DHE")

	for len(remaining) > 0 {
		options := s.legacyOptions(tlsreport.VersionTLS12, signedSuites)
		options.SignatureSchemes = remaining

		response, err := s.probeListed(options, "the TLS 1.2 signature schemes")
		if err != nil || response.Hello.Version != tlsreport.VersionTLS12 || response.ServerKeyExchange == nil {
			break // the server can use none of the remaining schemes
		}
		suite, known := tlsreport.FindLegacyCipherSuite(response.Hello.CipherSuite)
		if !known {
			break
		}
		details, err := parseServerKeyExchange(response.ServerKeyExchange, suite.KeyExchange, tlsreport.VersionTLS12)
		if err != nil {
			s.addProblem(err.Error())
			break
		}
		if !containsID(remaining, details.SignatureScheme) {
			// Some servers fall back to a scheme that was not
			// offered rather than refusing; either way, we are done.
			break
		}
		supported[details.SignatureScheme] = true
		remaining = removeID(remaining, details.SignatureScheme)
		keyCurves[details.SignatureScheme] = leafKeyCurve(response.Certificates)

		// Different schemes may make the server use a different
		// certificate, so keep this one too.
		if len(response.Certificates) > 0 {
			when := "TLS 1.2 handshake, " + suite.Authentication + " authentication"
			if err := certificates.addRaw(response.Certificates, when); err != nil {
				s.addProblem("could not read a certificate: " + err.Error())
			}
		}
	}

	accepted := []tlsreport.SchemeReport{}
	for _, scheme := range tlsreport.SignatureSchemes {
		if supported[scheme.ID] {
			accepted = append(accepted, tlsreport.DescribeTLS12Scheme(scheme, keyCurves[scheme.ID]))
		}
	}
	return accepted
}

// leafKeyCurve gives the curve of the server certificate's key, as Go
// names it ("P-256", "P-384"), when it is an ECDSA key; otherwise "".
// rawChain is the certificate chain the server sent, leaf first.
func leafKeyCurve(rawChain [][]byte) string {
	if len(rawChain) == 0 {
		return ""
	}
	leaf, err := x509.ParseCertificate(rawChain[0])
	if err != nil {
		return "" // reported as a problem when the certificate is collected
	}
	if key, isECDSA := leaf.PublicKey.(*ecdsa.PublicKey); isECDSA {
		return key.Curve.Params().Name
	}
	return ""
}

// ---------------------------------------------------------------------------
// Building offers and sending them
// ---------------------------------------------------------------------------

// legacyOptions returns a ClientHello offer for TLS 1.0, 1.1 or 1.2 with the
// given suites and every group and signature scheme we know. Callers then
// narrow down whatever they are testing.
func (s *Scanner) legacyOptions(version uint16, suites []uint16) clientHelloOptions {
	return clientHelloOptions{
		Version:          version,
		CipherSuites:     suites,
		Groups:           tlsreport.GroupIDs(tlsreport.LegacyCurves),
		SignatureSchemes: tlsreport.SignatureSchemeIDs(),
		ServerName:       s.ServerName,
	}
}

// tls13Options returns a TLS 1.3 ClientHello offer for the scan to narrow
// down.
//
// It sends real public keys for the four common elliptic curve groups and
// offers only those groups. That way the server can answer straight away
// with a real ServerHello. If we offered groups we had sent no key for, many
// servers would ask us to try again (a HelloRetryRequest) with their
// favourite, often a post-quantum group, and the signature scheme scan needs
// a real ServerHello. The group scan replaces this list with its own.
//
// Once the server is known to accept none of the four, the offer is the group
// it asked for (see tryOtherGroups).
func (s *Scanner) tls13Options() clientHelloOptions {
	shares := standardKeyShares()
	if s.otherGroup != 0 {
		shares = postQuantumKeyShare(s.otherGroup)
	}
	groups := groupsOf(shares)
	if len(groups) == 0 { // one we cannot make a key for
		groups = append(groups, s.otherGroup)
	}

	return clientHelloOptions{
		Version:          tlsreport.VersionTLS13,
		CipherSuites:     tlsreport.TLS13CipherSuiteIDs(),
		Groups:           groups,
		KeyShares:        shares,
		SignatureSchemes: tlsreport.SignatureSchemeIDs(),
		ServerName:       s.ServerName,
	}
}

// standardKeyShares makes fresh public keys for x25519, P-256, P-384 and
// P-521. We never use the private halves: we hang up long before they would
// be needed.
func standardKeyShares() []keyShare {
	shares := []keyShare{}
	for _, group := range []uint16{tlsreport.GroupX25519, tlsreport.GroupSecp256r1, tlsreport.GroupSecp384r1, tlsreport.GroupSecp521r1} {
		if key, err := newGroupKey(group); err == nil {
			shares = append(shares, key.share)
		}
	}
	return shares
}

// probe opens a new connection, sends one ClientHello and reads the reply.
// It returns an error if the server refused or did not reply properly; for
// the scan, that means "not supported". Connection failures are also noted
// as problems, because they may mean the results are incomplete.
func (s *Scanner) probe(options clientHelloOptions) (*serverResponse, error) {
	response, err := s.probeOnce(options)
	if s.Datagram && isSilence(err) {
		// Over UDP, silence is how many servers refuse an offer, but a
		// lost packet looks the same. Asking once more makes a wrong "no"
		// much less likely, at the cost of one more wait for each real
		// refusal.
		response, err = s.probeOnce(options)
		if isSilence(err) && s.goneSilent() {
			return nil, &transportError{errGoneSilent}
		}
	}
	if s.mayBeTurnedAway(err) {
		return s.askAgain(options)
	}
	return response, err
}

// isSilence says whether a probe failed because nothing came back in time.
func isSilence(err error) bool {
	var timeout net.Error
	return errors.As(err, &timeout) && timeout.Timeout()
}

// probeOnce makes one connection, sends the offer and reads the answer.
func (s *Scanner) probeOnce(options clientHelloOptions) (*serverResponse, error) {
	options.ALPN = s.alpn
	conn, err := s.connect()
	if err != nil {
		if s.blocked == nil { // a block has already been reported
			s.incomplete = coverage.Add(s.incomplete, coverage.ConnectionFailed)
			s.addProblem("connection failed during scan (results may be incomplete): " + err.Error())
		}
		return nil, &transportError{err}
	}
	defer conn.Close()

	if _, err := conn.Write(buildClientHello(options)); err != nil {
		var network net.Error
		if !errors.As(err, &network) {
			// Not the network's doing: a connection that cannot carry this
			// offer (DTLS has no equivalent of some TLS versions). That
			// is as good as a refusal.
			return nil, errRefused
		}
		// The offer was not even sent: that says nothing about whether the
		// server would have accepted it.
		s.incomplete = coverage.Add(s.incomplete, coverage.ConnectionFailed)
		s.addProblem("connection failed during scan (results may be incomplete): " + err.Error())
		return nil, &transportError{err}
	}

	response, err := readServerResponse(conn)
	if err != nil {
		var alert *alertError
		s.sentAlert = s.sentAlert || errors.As(err, &alert)
		return nil, err
	}
	if response.Hello == nil {
		return nil, errRefused
	}
	s.answered = true
	if s.answeredOffer == nil {
		s.answeredOffer = &options
	}
	return response, nil
}

// transportError is a failure to make the connection or to send the offer: not
// an answer of any kind, so no evidence that the server refuses it.
type transportError struct{ err error }

func (e *transportError) Error() string { return e.err.Error() }
func (e *transportError) Unwrap() error { return e.err }

// inconclusive says whether a failed probe tells nothing about what the
// server accepts: nothing came back in time, or the connection could not be
// made or written to. A refusal (an alert, or the server hanging up) does
// tell: it is how a server says no.
func inconclusive(err error) bool {
	var transport *transportError
	return isSilence(err) || errors.As(err, &transport)
}

// refusesInSilence says whether silence has to be taken as how this server refuses an
// offer. Over UDP it usually is, and each offer has then been made twice (see probe).
// A server that has sent an alert refuses in words, so its silence means that packets
// were lost, as over TCP. The first alert may come late in the scan, so every silence
// is noted when it happens, and what it meant is settled at the end (see Scan).
func (s *Scanner) refusesInSilence() bool {
	return s.Datagram && !s.sentAlert
}

// probeConfirmed is probe for an offer whose refusal would change an answer
// (TLS 1.3, the key exchange groups). If the server had answered other offers
// and this one is inconclusive, it is asked once more, as a lost packet or a
// busy moment looks like a refusal. If that is no better, the offer is noted
// (see Scan) so that the report says "unknown", not "no".
func (s *Scanner) probeConfirmed(options clientHelloOptions, what string) (*serverResponse, error) {
	response, err := s.probe(options)
	if err == nil || !inconclusive(err) || !s.answered || s.blocked != nil {
		return response, err
	}
	if !s.refusesInSilence() {
		response, err = s.probe(options)
	}
	if err != nil && inconclusive(err) && !slices.Contains(s.unanswered, what) {
		s.unanswered = append(s.unanswered, what)
	}
	return response, err
}

// probeListed is probe for the offers that make a list one entry at a time
// (cipher suites, curves, signature schemes), where a refusal is the end of
// the list. A server that says nothing may be busy, so it is asked once more.
// If that is no better the list is noted, so that the report says it may be
// too short. Some servers refuse by saying nothing, so only the first silence
// costs the second wait.
//
// Over UDP see refusesInSilence. Nothing is noted there: some servers (libcoap with
// GnuTLS) refuse a version with an alert and the end of a list in silence, and each
// offer has been made four times, with others answered in between (see goneSilent).
func (s *Scanner) probeListed(options clientHelloOptions, list string) (*serverResponse, error) {
	response, err := s.probe(options)
	if !isSilence(err) || !s.answered || s.blocked != nil {
		return response, err
	}
	if s.Datagram {
		if !s.refusesInSilence() {
			response, err = s.probe(options)
		}
		return response, err
	}
	if len(s.cutShort) == 0 {
		response, err = s.probe(options)
	}
	if isSilence(err) && !slices.Contains(s.cutShort, list) {
		s.cutShort = append(s.cutShort, list)
	}
	return response, err
}

// errSkipped stands for a step that was not made (see Datagram).
var errSkipped = errors.New("not made")

// busyRetryDelays are how long to wait before each new try when a STARTTLS
// server says it is busy. Four tries in all, waiting 1+2+4 seconds at most.
var busyRetryDelays = []time.Duration{1 * time.Second, 2 * time.Second, 4 * time.Second}

// connect opens a new connection, ready for a TLS ClientHello. For STARTTLS
// services it also does the plain-text part (see Prepare).
//
// If a STARTTLS server says it is busy (for example a mail server limiting
// connections per client), connect waits a little and tries again.
func (s *Scanner) connect() (net.Conn, error) {
	// Once a server has blocked us, more attempts would only add to its
	// count of failed connections, so make no more.
	if s.blocked != nil {
		return nil, s.blocked
	}

	for attempt := 0; ; attempt++ {
		s.keepPace()
		dial := s.Dial
		if dial == nil {
			dial = func() (net.Conn, error) { return connect.Dial(s.Via, "tcp", s.Address, s.Timeout) }
		}
		conn, err := dial()
		if err != nil {
			conn, err = s.redial(dial, err)
		}
		if err != nil {
			return nil, err
		}
		s.connected = true

		// Give up on this connection if the server takes too long.
		if err := conn.SetDeadline(time.Now().Add(s.Timeout)); err != nil {
			conn.Close()
			return nil, err
		}
		if s.Prepare == nil {
			return conn, nil
		}

		ready, err := s.Prepare(conn)
		if err == nil {
			return ready, nil
		}
		conn.Close()

		if errors.Is(err, starttls.ErrHostBlocked) {
			s.blocked = err
			s.addProblem("SCAN STOPPED EARLY, SO THE RESULTS ARE INCOMPLETE: " + err.Error())
			return nil, err
		}
		if !errors.Is(err, starttls.ErrServerBusy) || attempt >= len(busyRetryDelays) {
			return nil, err
		}
		time.Sleep(busyRetryDelays[attempt])
	}
}

// addProblem notes a problem for the report, once.
func (s *Scanner) addProblem(problem string) {
	for _, existing := range s.problems {
		if existing == problem {
			return
		}
	}
	s.problems = append(s.problems, problem)
}

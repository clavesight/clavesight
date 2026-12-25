package tlsscan

// Tests of the order a scan goes in, and of what it says when a server stops
// answering, answers in part or cannot be reached.

import (
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/coverage"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
)

const stoppedAnswering = "the server stopped answering part of the way through "

// offers13 and offers12 say which version an offer is for.
func offers13(offer *clientOffer) bool { return offer.version == tlsreport.VersionTLS13 }
func offers12(offer *clientOffer) bool { return offer.version == tlsreport.VersionTLS12 }

// hasNote says whether one of the report's notes contains text.
func hasNote(report *tlsreport.Report, text string) bool {
	return strings.Contains(strings.Join(report.Notes, "\n"), text)
}

// quick gives a scan a short timeout, for tests of silence. The time an
// answer takes on this computer is far less.
func quick(s *Scanner) { s.Timeout = 250 * time.Millisecond }

// TestListsCutShort: a server that goes quiet in the middle of a list may
// accept more than was found, so the report says which list.
func TestListsCutShort(t *testing.T) {
	t.Parallel()
	everyScheme := len(tlsreport.SignatureSchemeIDs())
	everyCurve := len(tlsreport.GroupIDs(tlsreport.LegacyCurves))
	for _, c := range []struct {
		name   string
		modern bool
		quiet  func(*clientOffer) bool
		want   string
	}{
		{"TLS 1.2 suites", false, func(o *clientOffer) bool {
			return offers12(o) && len(o.suites) > 40 && !slices.Contains(o.suites, 0xC02C)
		}, "the TLS 1.2 cipher suites, "},
		{"TLS 1.0 suites", false, func(o *clientOffer) bool { return !offers12(o) && !slices.Contains(o.suites, 0xC02C) }, "the TLS 1.0 cipher suites, "},
		{"curves", false, func(o *clientOffer) bool { return offers12(o) && len(o.groups) < everyCurve }, "the curves of TLS 1.2, "},
		{"TLS 1.2 schemes", false, func(o *clientOffer) bool { return offers12(o) && len(o.schemes) < everyScheme }, "the TLS 1.2 signature schemes, "},
		{"TLS 1.3 suites", true, func(o *clientOffer) bool { return !slices.Contains(o.suites, 0x1303) }, "the TLS 1.3 cipher suites, "},
		{"TLS 1.3 schemes", true, func(o *clientOffer) bool { return len(o.schemes) == 1 }, "the TLS 1.3 signature schemes, "},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			server := oldServer(t)
			if c.modern {
				server = modernServer()
			}
			server.quiet, server.change = c.quiet, quick
			report := server.scan(t)
			if !hasProblem(report, stoppedAnswering+c.want+"so more may be accepted") || !slices.Contains(report.Incomplete, coverage.NoAnswer) {
				t.Errorf("problems %q, incomplete %v", report.Problems, report.Incomplete)
			}
		})
	}
	// Two lists are both named.
	server := oldServer(t)
	server.quiet = func(o *clientOffer) bool { return len(o.suites) > 40 && !slices.Contains(o.suites, 0xC02C) }
	server.change = quick
	if report := server.scan(t); !hasProblem(report, "the TLS 1.0 cipher suites, the TLS 1.2 cipher suites, ") {
		t.Errorf("problems %q", report.Problems)
	}
}

// TestOneSilenceIsForgiven: an offer lost once is made again, and the list is
// whole, with nothing said.
func TestOneSilenceIsForgiven(t *testing.T) {
	t.Parallel()
	for _, modern := range []bool{false, true} {
		var lost atomic.Bool
		server := oldServer(t)
		first := uint16(0x0033)
		if modern {
			server, first = modernServer(), 0x1303
		}
		whole := server.scan(t)
		server.change = quick
		server.quiet = func(o *clientOffer) bool { return !slices.Contains(o.suites, first) && !lost.Swap(true) }
		report := server.scan(t)
		if !lost.Load() || hasProblem(report, stoppedAnswering) {
			t.Errorf("modern %v: problems %q", modern, report.Problems)
		}
		for _, version := range []string{"TLS 1.0", "TLS 1.2", "TLS 1.3"} {
			want, _ := suiteNames(whole, version)
			got, _ := suiteNames(report, version)
			same(t, version, got, want...)
		}
	}
}

// TestRefusingServer: everything the report says of a server that refuses
// every offer with an alert, each thing once.
func TestRefusingServer(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		answer []byte
		alert  bool
	}{"alert": {handshakeFailureAlert, true}, "nonsense": {record(recordApplicationData, []byte{1}), false}} {
		var offers, named atomic.Int64
		server := &scriptedServer{instead: func(o *clientOffer) []byte {
			offers.Add(1)
			if _, asked := o.extensions[extensionALPN]; asked {
				named.Add(1)
			}
			return c.answer
		}}
		report := server.scan(t)
		if len(report.Problems) != 2 || !strings.HasPrefix(report.Problems[0], "the server did not accept any TLS handshake") ||
			!strings.HasPrefix(report.Problems[1], "standard TLS connection failed, so no certificate is included") {
			t.Errorf("%s: problems %q", name, report.Problems)
		}
		if report.AnsweredWithAlert != c.alert || !slices.Equal(report.Incomplete, []string{coverage.NoHandshake, coverage.CertificateNotRead}) || report.SessionFeatures != nil || len(report.Certificates) != 0 {
			t.Errorf("%s: alert %v, incomplete %v, features %+v", name, report.AnsweredWithAlert, report.Incomplete, report.SessionFeatures)
		}
		// Each is made again with application protocols, in case that was
		// why; the last is the ordinary connection's.
		if named.Load() == 0 || offers.Load() != 2*named.Load()+1 {
			t.Errorf("%s: %d offers, %d with application protocols", name, offers.Load(), named.Load())
		}
		if hasNote(report, alpnNote) || hasNote(report, "TLS 1.3 signature schemes") {
			t.Errorf("%s: notes %q", name, report.Notes)
		}
	}
}

// TestPlainTextServer: a greeting ends the scan at once and is handed on, but
// not if the server also accepts TLS.
func TestPlainTextServer(t *testing.T) {
	t.Parallel()
	const greeting = "220 mail.example ESMTP\r\n"
	var offers atomic.Int64
	server := &scriptedServer{instead: func(*clientOffer) []byte { offers.Add(1); return []byte(greeting) }}
	report := server.scan(t)
	if string(report.PlainTextStart) != greeting || !slices.Equal(report.Incomplete, []string{coverage.NoHandshake}) || report.AnsweredWithAlert {
		t.Errorf("start %q, incomplete %v, alert %v", report.PlainTextStart, report.Incomplete, report.AnsweredWithAlert)
	}
	if len(report.Problems) != 1 || !strings.Contains(report.Problems[0], "it starts in plain text") {
		t.Errorf("problems %q", report.Problems)
	}
	if offers.Load() > int64(len(tlsreport.AllVersions)) {
		t.Errorf("%d offers", offers.Load())
	}

	for _, version := range []uint16{tlsreport.VersionTLS10, tlsreport.VersionTLS11, tlsreport.VersionTLS12, tlsreport.VersionTLS13} {
		both := oldServer(t)
		if version == tlsreport.VersionTLS13 {
			both = modernServer()
		}
		both.versions = []uint16{version}
		both.instead = func(o *clientOffer) []byte {
			if o.version != version {
				return []byte(greeting)
			}
			return nil
		}
		report := both.scan(t)
		if report.PlainTextStart != nil || len(report.CipherSuites) != 1 || len(report.CipherSuites[0].Suites) == 0 || hasProblem(report, "did not accept any") {
			t.Errorf("%s: start %q, suites %+v, problems %q", tlsreport.VersionName(version), report.PlainTextStart, report.CipherSuites, report.Problems)
		}
	}

	// One alert among the text is remembered.
	server.instead = func(o *clientOffer) []byte {
		if offers12(o) {
			return handshakeFailureAlert
		}
		return []byte(greeting)
	}
	if report := server.scan(t); !report.AnsweredWithAlert || report.PlainTextStart == nil {
		t.Errorf("alert %v, start %q", report.AnsweredWithAlert, report.PlainTextStart)
	}
}

// TestOldKeyExchange: RSA key transport is reported for its two kinds of
// suite and no other, and the sizes of the DHE primes smallest first.
func TestOldKeyExchange(t *testing.T) {
	t.Parallel()
	export := uint16(0)
	for _, suite := range tlsreport.LegacyCipherSuites {
		if suite.KeyExchange == "RSA_EXPORT" {
			export = suite.ID
		}
	}
	for name, c := range map[string]struct {
		suites []uint16
		want   bool
	}{"none": {[]uint16{0x0033, 0xC02C}, false}, "RSA": {[]uint16{0x0033, 0x002F}, true}, "RSA export": {[]uint16{0x0033, export}, true}} {
		server := oldServer(t)
		server.suites = c.suites
		server.alter = func(r *helloReply) {
			if r.suite == 0x0033 && r.version == tlsreport.VersionTLS10 {
				prime := make([]byte, 64)
				prime[0] = 0x80
				r.keyExchange = slices.Concat(withLength16(prime), withLength16([]byte{2}), withLength16(make([]byte, 64)))
			}
		}
		report := server.scan(t)
		if report.KeyExchange.LegacyRSAKeyTransport != c.want {
			t.Errorf("%s: %v", name, report.KeyExchange.LegacyRSAKeyTransport)
		}
		sizes := []int{}
		for _, group := range report.KeyExchange.LegacyDHEGroups {
			sizes = append(sizes, int(group.Bits))
		}
		if !slices.Equal(sizes, []int{512, 1024}) {
			t.Errorf("%s: sizes %v", name, sizes)
		}
	}
}

// TestSchemesNotFound: a TLS 1.3 server that refuses every narrower offer of
// signature schemes accepts some, so none found is a gap.
func TestSchemesNotFound(t *testing.T) {
	t.Parallel()
	const undetermined = "TLS 1.3 signature schemes could not be determined"
	server := modernServer()
	server.instead = func(o *clientOffer) []byte {
		if len(o.schemes) < len(tlsreport.SignatureSchemeIDs()) {
			return handshakeFailureAlert
		}
		return nil
	}
	report := server.scan(t)
	if !hasProblem(report, undetermined) || !slices.Contains(report.Incomplete, coverage.NotTested) {
		t.Errorf("problems %q, incomplete %v", report.Problems, report.Incomplete)
	}
	report = modernServer().scan(t)
	if hasProblem(report, undetermined) || slices.Contains(report.Incomplete, coverage.NotTested) {
		t.Errorf("schemes found: problems %q, incomplete %v", report.Problems, report.Incomplete)
	}
	if !hasNote(report, "TLS 1.3 signature schemes: the server went on") || !hasNote(report, "the order is the server's own preference") {
		t.Errorf("notes %q", report.Notes)
	}

	// Asking for another key first proves nothing about the scheme.
	server = modernServer()
	server.alter = func(r *helloReply) {
		if len(r.offer.schemes) < len(tlsreport.SignatureSchemeIDs()) {
			r.retry = true
		}
	}
	if report := server.scan(t); len(report.SignatureSchemes.TLS13) != 0 {
		t.Errorf("schemes %q", schemeNames(report.SignatureSchemes.TLS13))
	}
}

// TestConnectionsFailing: what is said when connections cannot be made, from
// the start or for one moment.
func TestConnectionsFailing(t *testing.T) {
	t.Parallel()
	const failed = "connection failed during scan (results may be incomplete): no route"
	noRoute := &net.OpError{Op: "dial", Err: errors.New("no route")}

	// Failures among the TLS 1.3 group offers. A connection that can be made after a
	// wait leaves nothing to report. After three failures the scan stops, and no more
	// connections are tried.
	server := modernServer()
	whole := groupNames(server.scan(t).KeyExchange.TLS13Groups)
	for _, failures := range []int{1, 2, 1000} {
		var after atomic.Int64
		server.alter = func(r *helloReply) {
			if len(r.offer.shares) == 0 && len(r.offer.groups) > 5 { // a group offer
				after.Add(1)
			}
		}
		failed := 0
		server.change = func(s *Scanner) {
			address := s.Address
			s.Dial = func() (net.Conn, error) {
				if after.Load() > 0 && failed < failures {
					failed++
					return nil, noRoute
				}
				return net.Dial("tcp", address)
			}
		}
		report := server.scan(t)
		if stops := failures == 1000; !stops {
			if hasProblem(report, "no route") || slices.Contains(report.Incomplete, coverage.ConnectionFailed) || slices.Contains(report.Incomplete, coverage.NoAnswer) || !slices.Equal(groupNames(report.KeyExchange.TLS13Groups), whole) {
				t.Errorf("%d failures: problems %q, incomplete %v, groups %q", failures, report.Problems, report.Incomplete, groupNames(report.KeyExchange.TLS13Groups))
			}
		} else if failed != 1+len(redialWaits) || !strings.Contains(strings.Join(report.Problems, "\n"), "SCAN STOPPED EARLY") || !slices.Contains(report.Incomplete, coverage.Blocked) {
			t.Errorf("stopped after %d failures: problems %q, incomplete %v", failed, report.Problems, report.Incomplete)
		}
	}

	// None at all.
	s := &Scanner{Host: "127.0.0.1", Timeout: time.Second, Dial: func() (net.Conn, error) { return nil, noRoute }}
	if report := s.Scan(); !hasProblem(report, "no route") || !slices.Contains(report.Incomplete, coverage.ConnectionFailed) || report.AnsweredWithAlert {
		t.Errorf("problems %q, incomplete %v", report.Problems, report.Incomplete)
	}

	// The connection opens, but the offer cannot be sent.
	for name, c := range map[string]struct {
		err     error
		refused bool
	}{"network": {noRoute, false}, "no such version": {errors.New("not in DTLS"), true}} {
		conn := &unwritable{err: c.err}
		s := &Scanner{Timeout: time.Second, Dial: func() (net.Conn, error) { return conn, nil }}
		_, err := s.probeOnce(s.tls13Options())
		if errors.Is(err, errRefused) != c.refused || inconclusive(err) == c.refused || (len(s.problems) == 0) != c.refused || (len(s.incomplete) == 0) != c.refused || !conn.closed {
			t.Errorf("%s: %v, problems %q, incomplete %v, closed %v", name, err, s.problems, s.incomplete, conn.closed)
		}
	}
	if s.addProblem(failed); s.problems[len(s.problems)-1] != failed {
		t.Error("another problem was not added")
	}
}

// unwritable is a connection on which nothing can be sent.
type unwritable struct {
	net.Conn // left empty: only the methods below are used
	err      error
	closed   bool
}

func (u *unwritable) Write([]byte) (int, error)   { return 0, u.err }
func (u *unwritable) SetDeadline(time.Time) error { return nil }
func (u *unwritable) Close() error                { u.closed = true; return nil }

// TestOverDatagrams: over UDP (DTLS) the likeliest version goes first, a quiet
// offer is made twice and then one that was answered before (has the server gone, or
// is this how it refuses?), the pre-shared key suites are offered, and nothing is
// done that needs TCP.
func TestOverDatagrams(t *testing.T) {
	t.Parallel()
	versions := []uint16{}
	psk := false
	lock := make(chan struct{}, 1)
	server := oldServer(t)
	server.versions = []uint16{tlsreport.VersionTLS12, tlsreport.VersionTLS13}
	server.suites13, server.groups = []uint16{0x1301}, []uint16{tlsreport.GroupX25519}
	server.schemes = append(server.schemes, 0x0403)
	server.quiet = func(o *clientOffer) bool {
		lock <- struct{}{}
		defer func() { <-lock }()
		versions = append(versions, o.version)
		psk = psk || slices.Contains(o.suites, tlsreport.PSKCipherSuites[0].ID)
		return server.answer(o) == nil
	}
	server.change = func(s *Scanner) {
		address := s.Address
		s.Datagram, s.Timeout = true, 100*time.Millisecond
		s.Dial = func() (net.Conn, error) { return net.Dial("tcp", address) }
	}
	report := server.scan(t)
	first := []uint16{tlsreport.VersionTLS12, tlsreport.VersionTLS13, tlsreport.VersionTLS11, tlsreport.VersionTLS11, tlsreport.VersionTLS12,
		tlsreport.VersionTLS10, tlsreport.VersionTLS10, tlsreport.VersionTLS12}
	if len(versions) < len(first) || !slices.Equal(versions[:len(first)], first) {
		t.Errorf("versions offered: %x", versions)
	}
	if !psk {
		t.Error("no pre-shared key suites offered")
	}
	if len(report.Problems) != 0 || len(report.Incomplete) != 0 {
		t.Errorf("problems %q, incomplete %v", report.Problems, report.Incomplete)
	}
	if !hasNote(report, "DTLS 1.3 certificates are encrypted") || len(report.Certificates) != 1 {
		t.Errorf("notes %q, %d certificates", report.Notes, len(report.Certificates))
	}

	// DTLS 1.3 alone leaves no certificate to read.
	server.versions = []uint16{tlsreport.VersionTLS13}
	report = server.scan(t)
	if !slices.Equal(report.Incomplete, []string{coverage.CertificateNotRead}) || len(report.Problems) != 0 {
		t.Errorf("DTLS 1.3 only: problems %q, incomplete %v", report.Problems, report.Incomplete)
	}
	// Without it, nothing is said of it.
	server.versions = []uint16{tlsreport.VersionTLS12}
	report = server.scan(t)
	if len(report.Incomplete) != 0 || hasNote(report, "DTLS 1.3 certificates") {
		t.Errorf("DTLS 1.2 only: notes %q, incomplete %v", report.Notes, report.Incomplete)
	}
	// Over TCP those suites are not offered.
	psk, server.change = false, nil
	server.quiet = func(o *clientOffer) bool {
		lock <- struct{}{}
		defer func() { <-lock }()
		psk = psk || slices.Contains(o.suites, tlsreport.PSKCipherSuites[0].ID)
		return false
	}
	server.scan(t)
	if psk {
		t.Error("pre-shared key suites offered over TCP")
	}
}

// TestSessionFeaturesByServer: each is "no" when the server does not agree to
// it, and left out when it could not be tested.
func TestSessionFeaturesByServer(t *testing.T) {
	t.Parallel()
	server := oldServer(t)
	server.extensions = nil
	features := server.scan(t).SessionFeatures
	for name, got := range map[string]*bool{"master secret": features.ExtendedMasterSecret, "renegotiation": features.SecureRenegotiation,
		"tickets": features.SessionTickets, "encrypt-then-MAC": features.EncryptThenMAC} {
		if got == nil || *got {
			t.Errorf("%s is not a plain no", name)
		}
	}
	if features.OCSPStapling != nil {
		t.Error("stapling reported without an ordinary connection")
	}

	// Encrypt-then-MAC means nothing without a CBC suite. The offer has
	// this version's own suites in it and no others.
	server = oldServer(t)
	server.suites = []uint16{0xC02C, 0x0033}
	offered := [][]uint16{}
	server.alter = func(r *helloReply) {
		if len(r.offer.compression) > 1 {
			offered = append(offered, r.offer.suites)
		}
	}
	server.answerable(tlsreport.VersionTLS12, 0xC02C)
	features = server.scan(t).SessionFeatures
	if features.EncryptThenMAC != nil || features.SessionTickets == nil || features.TestedWith != "TLS 1.2" {
		t.Errorf("no CBC suite: %+v", features)
	}
	if len(offered) != 1 || !slices.Contains(offered[0], 0xC02C) || slices.Contains(offered[0], 0x0033) {
		t.Errorf("suites offered: %x", offered)
	}

	// A refusal of that offer leaves out what only it tells.
	server = oldServer(t)
	server.instead = func(o *clientOffer) []byte {
		if len(o.compression) > 1 {
			return handshakeFailureAlert
		}
		return nil
	}
	features = server.scan(t).SessionFeatures
	if features.Compression != "" || features.SessionTickets != nil || features.ExtendedMasterSecret == nil {
		t.Errorf("refused: %+v", features)
	}
}

// answerable makes the server refuse, for one version, every suite but this.
func (s *scriptedServer) answerable(version, suite uint16) {
	s.instead = func(o *clientOffer) []byte {
		if o.version == version && !slices.Contains(o.suites, suite) {
			return handshakeFailureAlert
		}
		return nil
	}
	previous := s.alter
	s.alter = func(r *helloReply) {
		if r.version == version {
			r.suite = suite
		}
		previous(r)
	}
}

// TestOtherGroupsTried: which refusals of the usual TLS 1.3 offer are worth a
// second offer with the other groups, and which answers to it count.
func TestOtherGroupsTried(t *testing.T) {
	t.Parallel()
	alert := func(number byte) []byte { return record(recordAlert, []byte{2, number}) }
	for name, c := range map[string]struct {
		refusal   []byte
		alter     func(*helloReply)
		tried     bool
		supported bool
	}{
		"handshake failure": {alert(40), nil, true, true},
		"version":           {alert(alertProtocolVersion), nil, false, false},
		"name":              {alert(alertUnrecognizedName), nil, false, false},
		"not TLS":           {record(recordApplicationData, []byte{1}), nil, false, false},
		"older answer":      {alert(40), func(r *helloReply) { r.version, r.retry = tlsreport.VersionTLS12, false }, true, false},
		"group not offered": {alert(40), func(r *helloReply) { r.group = tlsreport.GroupX25519 }, true, false},
	} {
		var others atomic.Bool
		server := modernServer()
		server.groups = []uint16{0x11EC}
		server.alter = c.alter
		server.instead = func(o *clientOffer) []byte {
			if !offers13(o) {
				return handshakeFailureAlert
			}
			if slices.Contains(o.groups, 0x11EC) && len(o.shares) == 0 { // (Go's own client sends a key)
				others.Store(true)
				return nil
			}
			return c.refusal
		}
		report := server.scan(t)
		supported := false
		for _, version := range report.ProtocolVersions {
			supported = supported || version.Supported
		}
		if others.Load() != c.tried || supported != c.supported {
			t.Errorf("%s: other groups tried %v, TLS 1.3 found %v", name, others.Load(), supported)
		}
	}
}

// TestAnswerInSmallPieces: records and messages need not match.
func TestAnswerInSmallPieces(t *testing.T) {
	t.Parallel()
	server := oldServer(t)
	conn, far := net.Pipe()
	defer conn.Close()
	reply := server.answer(&clientOffer{version: tlsreport.VersionTLS12, suites: []uint16{0xC02C}, groups: []uint16{0x0018}, schemes: []uint16{0x0503}})
	flight := reply.bytes()[5:]
	go func() {
		defer far.Close()
		_, _ = far.Write(record(recordChangeCipherSpec, []byte{1})) // skipped
		for at := 0; at < len(flight); at += 3 {
			_, _ = far.Write(record(recordHandshake, flight[at:min(at+3, len(flight))]))
		}
	}()
	got, err := readServerResponse(conn)
	if err != nil || got.Hello.CipherSuite != 0xC02C || len(got.Certificates) != 1 || !slices.Equal(got.ServerKeyExchange, reply.keyExchange) {
		t.Errorf("%+v, %v", got, err)
	}
}

// TestAlertsRead: an alert gives its number, only the first warning about the
// name is passed over, and one cut short is still a refusal.
func TestAlertsRead(t *testing.T) {
	t.Parallel()
	warning := record(recordAlert, []byte{1, alertUnrecognizedName})
	for name, c := range map[string]struct {
		sent []byte
		want byte
	}{
		"fatal":            {record(recordAlert, []byte{2, 70}), 70},
		"another warning":  {record(recordAlert, []byte{1, 0}), 0},
		"fatal about name": {append(record(recordAlert, []byte{2, alertUnrecognizedName}), record(recordAlert, []byte{2, 40})...), alertUnrecognizedName},
		"name, then fatal": {append(slices.Clone(warning), record(recordAlert, []byte{2, 40})...), 40},
		"name twice":       {slices.Concat(warning, warning, record(recordAlert, []byte{2, 40})), alertUnrecognizedName},
		"cut short":        {record(recordAlert, []byte{2}), 0},
	} {
		_, err := answerOf(c.sent...)
		var alert *alertError
		if !errors.As(err, &alert) || alert.description != c.want {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, err := range []error{io.EOF, io.ErrUnexpectedEOF, &net.OpError{Op: "read", Err: errors.New("reset")}} {
		if !HungUp(err) {
			t.Errorf("%v is not hanging up", err)
		}
	}
	if HungUp(errors.New("something else")) || isSilence(&net.OpError{Op: "read", Err: errors.New("reset")}) || isSilence(nil) {
		t.Error("an error was taken for another kind")
	}
}

// TestSlowestTimeout: a timeout already as long as the longest is not made
// longer, so the scan does not probe again.
func TestSlowestTimeout(t *testing.T) {
	t.Parallel()
	calls := 0
	s := &Scanner{Timeout: maxSlowTimeout, Dial: func() (net.Conn, error) { calls++; return nil, errors.New("not reached") }}
	if s.trySlow() || calls != 0 || s.Timeout != maxSlowTimeout {
		t.Errorf("%d calls, timeout %v", calls, s.Timeout)
	}
}

// TestLostOverDatagrams: over UDP, a server that refuses with alerts does not refuse
// in silence, so an offer that gets no answer was probably lost, and is made four times.
// If a version is still unanswered, the report says that it is not known.
func TestLostOverDatagrams(t *testing.T) {
	t.Parallel()
	noCurve := func(o *clientOffer) bool { return offers12(o) && !slices.Contains(o.groups, 0x0018) }
	var lostCurves atomic.Int32
	curveTwice := func(o *clientOffer) bool { return noCurve(o) && lostCurves.Add(1) <= 2 }
	var lost atomic.Int32
	twice := func(o *clientOffer) bool { return offers13(o) && lost.Add(1) <= 2 }
	for _, c := range []struct {
		name   string
		quiet  func(*clientOffer) bool // what is lost
		silent bool                    // this server refuses in silence
		want   string
	}{
		{"part of a list, once", curveTwice, false, ""}, // (an offer is made twice)
		{"the end of a list", noCurve, false, ""},
		{"the end of a list, but silence is a refusal", noCurve, true, ""},
		{"a version", func(o *clientOffer) bool { return o.version == tlsreport.VersionTLS11 }, false, "no answer to the DTLS 1.0 offer"},
		{"the newest version, once", twice, false, ""}, // (an offer is made twice)
		{"the newest version", offers13, false, tlsreport.UnansweredPostQuantum + " (the DTLS 1.3 offer"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			server := oldServer(t)
			server.versions = []uint16{tlsreport.VersionTLS12}
			server.quiet = func(o *clientOffer) bool { return c.quiet(o) || c.silent && server.answer(o) == nil }
			if c.name == "the newest version, once" {
				server.versions = append(server.versions, tlsreport.VersionTLS13)
				server.suites13, server.groups = []uint16{0x1301}, []uint16{tlsreport.GroupX25519}
			}
			server.change = func(s *Scanner) {
				address := s.Address
				s.Datagram, s.Timeout = true, 100*time.Millisecond
				s.Dial = func() (net.Conn, error) { return net.Dial("tcp", address) }
			}
			report := server.scan(t)
			ConvertToDTLS(report)
			if curves := len(report.KeyExchange.LegacyECDHECurves); c.name == "part of a list, once" && curves != 2 {
				t.Errorf("%d curves", curves)
			}
			if c.want == "" {
				if len(report.Problems) != 0 || c.name == "the newest version, once" != (len(report.KeyExchange.TLS13Groups) == 1) {
					t.Errorf("problems %q, groups %v", report.Problems, report.KeyExchange.TLS13Groups)
				}
			} else if !hasProblem(report, c.want) || !slices.Contains(report.Incomplete, coverage.NoAnswer) {
				t.Errorf("problems %q, incomplete %v", report.Problems, report.Incomplete)
			}
		})
	}
}

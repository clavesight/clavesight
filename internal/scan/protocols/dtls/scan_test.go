package dtls

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/coverage"
)

// standIn is a small DTLS 1.2 server for the tests. It has no state: it asks
// every client for a cookie, and answers a ClientHello that holds it and
// offers TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 with a full first flight
// (ServerHello, Certificate cut into two packets, ServerKeyExchange for
// P-256, ServerHelloDone). Anything else gets a handshake_failure alert.
type standIn struct {
	socket      *net.UDPConn
	cert        []byte
	pieces      map[string][]byte // ClientHello pieces gathered, by client
	started     map[string]bool
	psk         bool   // a pre-shared-key server: TLS_PSK_WITH_AES_128_CCM_8, no certificate
	ignoreFirst bool   // ignore every packet of the first client to talk to us (a lost-reply test)
	ignore      string // who that is
	limit       int    // answer only this many ClientHellos, then nothing at all (0: no limit)
	answers     int    // how many have been answered
	refuse      bool   // refuse an offer by saying nothing, not with an alert
	ecdhe       bool   // with psk: TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256 instead, with a P-256 key exchange
}

const cookie = "cookie-123"

func startStandIn(t *testing.T) string { return startServer(t, false) }

// startServer starts the stand-in, either as the certificate server above or
// (psk) as a server that accepts only TLS_PSK_WITH_AES_128_CCM_8 (0xC0A8).
// ignoreFirstClient makes the stand-in servers started next ignore the first
// client that talks to them (set by the one test that needs it).
var ignoreFirstClient bool

// answerLimit and refuseSilently are the limit and refuse of the stand-in servers
// started next.
var (
	answerLimit    int
	refuseSilently bool
)

func startServer(t *testing.T, psk bool) string { return startPSKServer(t, psk, false) }

func startPSKServer(t *testing.T, psk, ecdhe bool) string {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "dtls.test"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	socket, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { socket.Close() })
	server := &standIn{socket: socket, cert: der, pieces: map[string][]byte{}, started: map[string]bool{}, psk: psk, ecdhe: ecdhe, ignoreFirst: ignoreFirstClient,
		limit: answerLimit, refuse: refuseSilently}
	go server.serve()
	return socket.LocalAddr().String()
}

func (s *standIn) serve() {
	buffer := make([]byte, 65535)
	for {
		n, from, err := s.socket.ReadFromUDP(buffer)
		if err != nil {
			return
		}
		packet := buffer[:n]
		if len(packet) < 25 || packet[0] != recordHandshake {
			continue
		}
		// One handshake fragment per record is all our client sends.
		fragment := packet[dtlsRecordHeader:]
		seq := uint16(fragment[4])<<8 | uint16(fragment[5])
		length := int(fragment[1])<<16 | int(fragment[2])<<8 | int(fragment[3])
		offset := int(fragment[6])<<16 | int(fragment[7])<<8 | int(fragment[8])
		data := fragment[dtlsHandshakeHeader:]
		key := from.String()
		if s.ignoreFirst && s.ignore == "" {
			s.ignore = key
		}
		if s.ignoreFirst && s.ignore == key {
			continue
		}
		if offset == 0 {
			s.pieces[key] = nil
		}
		s.pieces[key] = append(s.pieces[key], data...)
		if len(s.pieces[key]) < length {
			continue // the rest is in the next packet
		}
		s.answer(from, seq, s.pieces[key])
	}
}

// answer replies to one whole ClientHello body.
func (s *standIn) answer(to *net.UDPAddr, seq uint16, hello []byte) {
	if s.answers++; s.limit > 0 && s.answers > s.limit {
		return
	}
	sessionEnd := 35 + int(hello[34])
	cookieLength := int(hello[sessionEnd])
	given := string(hello[sessionEnd+1 : sessionEnd+1+cookieLength])
	rest := hello[sessionEnd+1+cookieLength:]
	if given != cookie {
		verify := append([]byte{0xFE, 0xFF, byte(len(cookie))}, cookie...)
		s.send(to, handshakeHelloVerifyRequest, 0, verify, 0, len(verify))
		return
	}
	// Does it offer our suite, and is it asking for DTLS 1.2?
	suites := rest[2 : 2+int(rest[0])<<8+int(rest[1])]
	wanted := byte(0x2B) // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 is 0xC02B
	if s.psk {
		wanted = 0xA8 // TLS_PSK_WITH_AES_128_CCM_8 is 0xC0A8
	}
	if s.ecdhe {
		wanted = 0x37 // TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256 is 0xC037
	}
	offered := false
	for i := 0; i+1 < len(suites); i += 2 {
		if suites[i] == 0xC0 && suites[i+1] == wanted {
			offered = true
		}
	}
	if !offered || hello[0] != 0xFE || hello[1] != 0xFD {
		if s.refuse {
			return
		}
		s.socket.WriteToUDP([]byte{recordAlert, 0xFE, 0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 2, 40}, to)
		return
	}

	random := make([]byte, 32)
	serverHello := append([]byte{0xFE, 0xFD}, random...)
	serverHello = append(serverHello, 0, 0xC0, wanted, 0)
	s.send(to, 2, seq, serverHello, 0, len(serverHello))
	if s.ecdhe {
		// No certificate. The key exchange starts with an identity hint
		// (here "hint"), then a P-256 point, and is not signed.
		point := make([]byte, 65)
		point[0] = 4
		exchange := append([]byte{0, 4, 'h', 'i', 'n', 't', 3, 0, 23, byte(len(point))}, point...)
		s.send(to, 12, seq+1, exchange, 0, len(exchange))
		s.send(to, 14, seq+2, nil, 0, 0)
		return
	}
	if s.psk {
		s.send(to, 14, seq+1, nil, 0, 0) // no certificate, no key exchange: done
		return
	}

	certList := append([]byte{byte(len(s.cert) >> 16), byte(len(s.cert) >> 8), byte(len(s.cert))}, s.cert...)
	certificate := append([]byte{byte(len(certList) >> 16), byte(len(certList) >> 8), byte(len(certList))}, certList...)
	half := len(certificate) / 2
	s.send(to, 11, seq+1, certificate[:half], 0, len(certificate)) // two pieces, the second first
	s.send(to, 11, seq+1, certificate[half:], half, len(certificate))

	point := make([]byte, 65)
	point[0] = 4
	exchange := append([]byte{3, 0, 23, byte(len(point))}, point...) // named curve 23: P-256
	exchange = append(exchange, 0x04, 0x03, 0, 0)                    // ecdsa_secp256r1_sha256, empty signature
	s.send(to, 12, seq+2, exchange, 0, len(exchange))
	s.send(to, 14, seq+3, nil, 0, 0)
}

// send sends piece of a handshake message of the given total length.
func (s *standIn) send(to *net.UDPAddr, kind byte, seq uint16, piece []byte, offset, total int) {
	header := []byte{kind, byte(total >> 16), byte(total >> 8), byte(total), byte(seq >> 8), byte(seq),
		byte(offset >> 16), byte(offset >> 8), byte(offset), byte(len(piece) >> 16), byte(len(piece) >> 8), byte(len(piece))}
	payload := append(header, piece...)
	record := append([]byte{recordHandshake, 0xFE, 0xFD, 0, 0, 0, 0, 0, 0, 0, 1, byte(len(payload) >> 8), byte(len(payload))}, payload...)
	s.socket.WriteToUDP(record, to)
}

func TestScanStandIn(t *testing.T) {
	address := startStandIn(t)
	scanner := &Scanner{Address: address, Host: "127.0.0.1", Timeout: 2 * time.Second}
	report := scanner.Scan()

	// Only DTLS 1.2 is supported; TLS 1.0 has no DTLS version and is gone.
	got := map[string]bool{}
	for _, version := range report.ProtocolVersions {
		got[version.Version] = version.Supported
		if !strings.HasPrefix(version.Version, "DTLS ") {
			t.Errorf("version %q is not renamed", version.Version)
		}
	}
	if len(got) != 3 || !got["DTLS 1.2"] || got["DTLS 1.0"] || got["DTLS 1.3"] {
		t.Errorf("versions: %v", got)
	}
	// The ClientHello went through the cookie exchange, and the answer
	// (cut into packets, the Certificate in two) came back whole.
	if len(report.CipherSuites) != 1 || report.CipherSuites[0].Version != "DTLS 1.2" ||
		len(report.CipherSuites[0].Suites) != 1 || report.CipherSuites[0].Suites[0].ID != "0xC02B" {
		t.Errorf("cipher suites: %+v", report.CipherSuites)
	}
	if len(report.KeyExchange.LegacyECDHECurves) != 1 || !strings.Contains(report.KeyExchange.LegacyECDHECurves[0].Name, "P-256") {
		t.Errorf("curves: %+v", report.KeyExchange.LegacyECDHECurves)
	}
	if len(report.Certificates) != 1 || !strings.Contains(report.Certificates[0].Subject, "dtls.test") {
		t.Errorf("certificates: %+v", report.Certificates)
	}
	if len(report.Problems) != 0 {
		t.Errorf("problems: %v", report.Problems)
	}
}

func TestNothingThere(t *testing.T) {
	// A closed UDP port: nothing answers, so the report says no DTLS here.
	socket, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	address := socket.LocalAddr().String()
	socket.Close()
	report := (&Scanner{Address: address, Host: "127.0.0.1", Timeout: 300 * time.Millisecond}).Scan()
	for _, version := range report.ProtocolVersions {
		if version.Supported {
			t.Errorf("%s supported by nothing", version.Version)
		}
	}
	if len(report.Problems) == 0 || !strings.Contains(strings.Join(report.Problems, " "), "DTLS") {
		t.Errorf("problems: %v", report.Problems)
	}
}

func TestSplitClientHello(t *testing.T) {
	// A small TLS 1.2 ClientHello body: version, random, empty session id,
	// one suite, null compression, no extensions.
	body := append([]byte{3, 3}, make([]byte, 32)...)
	body = append(body, 0, 0, 2, 0xC0, 0x2B, 1, 0)
	before, after, err := splitClientHello(body)
	if err != nil || before[0] != 0xFE || before[1] != 0xFD || len(after) != 6 {
		t.Errorf("TLS 1.2: %v %x %x", err, before[:2], after)
	}
	// TLS 1.0 has no DTLS version.
	body[1] = 1
	if _, _, err := splitClientHello(body); err != errVersionNotDTLS {
		t.Errorf("TLS 1.0: %v", err)
	}
	// TLS 1.3: the version list in the extension changes to DTLS 1.3's.
	body[1] = 3
	extensions := []byte{0, 43, 0, 3, 2, 3, 4} // supported_versions: 1.3
	body = append(body[:len(body):len(body)], append([]byte{0, byte(len(extensions))}, extensions...)...)
	_, after, err = splitClientHello(body)
	if err != nil || after[len(after)-2] != 0xFE || after[len(after)-1] != 0xFC {
		t.Errorf("TLS 1.3: %v %x", err, after)
	}
}

func TestScanPSKServer(t *testing.T) {
	address := startServer(t, true)
	report := (&Scanner{Address: address, Host: "127.0.0.1", Timeout: 2 * time.Second}).Scan()

	if len(report.CipherSuites) != 1 || report.CipherSuites[0].Version != "DTLS 1.2" ||
		len(report.CipherSuites[0].Suites) != 1 || report.CipherSuites[0].Suites[0].ID != "0xC0A8" {
		t.Fatalf("cipher suites: %+v", report.CipherSuites)
	}
	suite := report.CipherSuites[0].Suites[0]
	if suite.KeyExchange != "PSK" || strings.Join(suite.Primitives, " ") != "PSK AES-128 CCM-8" {
		t.Errorf("suite: %+v", suite)
	}
	if len(report.Certificates) != 0 {
		t.Errorf("certificates %v", report.Certificates)
	}
	if !strings.Contains(strings.Join(report.Notes, " "), "no public-key cryptography") {
		t.Errorf("notes: %v", report.Notes)
	}
	if len(report.Problems) != 0 {
		t.Errorf("problems: %v", report.Problems)
	}
}

// A server that says nothing is given up on after the short wait once a
// round trip is known (see udppace), not after the whole timeout.
func TestSilenceIsGivenUpQuickly(t *testing.T) {
	socket, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close() // reads nothing, answers nothing
	udp, err := net.Dial("udp", socket.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()

	var roundTrip atomic.Int64
	roundTrip.Store(int64(time.Millisecond))
	c := newConn(udp, &atomic.Bool{}, &roundTrip)
	c.SetDeadline(time.Now().Add(20 * time.Second))

	// A TLS 1.2 ClientHello record: version, random, no session id, one
	// suite, null compression, no extensions.
	body := append([]byte{3, 3}, make([]byte, 32)...)
	body = append(body, 0, 0, 2, 0xC0, 0x2B, 1, 0)
	handshake := append([]byte{1, 0, byte(len(body) >> 8), byte(len(body))}, body...)
	record := append([]byte{22, 3, 1, byte(len(handshake) >> 8), byte(len(handshake))}, handshake...)
	if _, err := c.Write(record); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	_, err = c.Read(make([]byte, 100))
	taken := time.Since(started)
	if err == nil || taken < time.Second || taken > 3*time.Second {
		t.Errorf("gave up after %v with %v; want an error after about 1.5 seconds", taken, err)
	}
}

// The first answer sets the round trip that later connections use.
func TestRoundTripIsMeasured(t *testing.T) {
	address := startStandIn(t)
	var answered atomic.Bool
	var roundTrip atomic.Int64
	udp, err := net.Dial("udp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	c := newConn(udp, &answered, &roundTrip)
	c.SetDeadline(time.Now().Add(2 * time.Second))
	body := append([]byte{3, 3}, make([]byte, 32)...)
	body = append(body, 0, 0, 2, 0xC0, 0x2B, 1, 0)
	handshake := append([]byte{1, 0, byte(len(body) >> 8), byte(len(body))}, body...)
	record := append([]byte{22, 3, 1, byte(len(handshake) >> 8), byte(len(handshake))}, handshake...)
	if _, err := c.Write(record); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Read(make([]byte, 100)); err != nil {
		t.Fatal(err)
	}
	if got := time.Duration(roundTrip.Load()); got <= 0 || got > time.Second {
		t.Errorf("round trip %v", got)
	}
}

// helloRetryRequest is the body of a DTLS 1.3 HelloRetryRequest that holds the
// given extensions: legacy version, the special random, no session id,
// TLS_AES_128_GCM_SHA256, no compression.
func helloRetryRequest(extensions []byte) []byte {
	body := append([]byte{0xFE, 0xFD}, helloRetryRequestRandom...)
	body = append(body, 0, 0x13, 0x01, 0, byte(len(extensions)>>8), byte(len(extensions)))
	return append(body, extensions...)
}

func TestCookieRequest(t *testing.T) {
	cookieExtension := []byte{0, 44, 0, 5, 0, 3, 'a', 'b', 'c'}
	cookie, found := cookieRequest(helloRetryRequest(cookieExtension))
	if !found || string(cookie) != "abc" {
		t.Errorf("cookie %q found %v", cookie, found)
	}
	// One that also asks for a group is left to the scanner.
	withGroup := append(append([]byte(nil), cookieExtension...), 0, 51, 0, 2, 0, 0x17)
	if _, found := cookieRequest(helloRetryRequest(withGroup)); found {
		t.Error("a request that names a group was taken for a cookie request")
	}
	// A real ServerHello (another random) is not a request.
	hello := helloRetryRequest(cookieExtension)
	hello[5] ^= 1
	if _, found := cookieRequest(hello); found {
		t.Error("a ServerHello was taken for a request")
	}
}

func TestAddExtension(t *testing.T) {
	// suites (one), compression (null), extensions (one, 4 bytes)
	after := []byte{0, 2, 0x13, 0x01, 1, 0, 0, 4, 0, 43, 0, 0}
	got, ok := addExtension(after, []byte{0, 44, 0, 1, 9})
	want := []byte{0, 2, 0x13, 0x01, 1, 0, 0, 9, 0, 43, 0, 0, 0, 44, 0, 1, 9}
	if !ok || string(got) != string(want) {
		t.Errorf("got %v %x, want %x", ok, got, want)
	}
	if _, ok := addExtension(after[:10], []byte{0, 44, 0, 0}); ok {
		t.Error("a damaged ClientHello was extended")
	}
}

// A DTLS 1.3 server that asks for a cookie first: the connection sends the
// ClientHello again with the cookie in an extension, and the scanner gets
// only the real ServerHello.
func TestDTLS13CookieRequest(t *testing.T) {
	socket, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	server := &standIn{socket: socket}
	result := make(chan string, 1)
	go func() {
		buffer := make([]byte, 65535)
		n, from, err := socket.ReadFromUDP(buffer)
		if err != nil || bytes.Contains(buffer[:n], []byte("abc")) {
			result <- "the first ClientHello held a cookie"
			return
		}
		cookie := []byte{0, 44, 0, 5, 0, 3, 'a', 'b', 'c'}
		request := helloRetryRequest(cookie)
		server.send(from, 2, 0, request, 0, len(request))
		n, from, err = socket.ReadFromUDP(buffer)
		if err != nil || !bytes.Contains(buffer[:n], []byte{0, 44, 0, 5, 0, 3, 'a', 'b', 'c'}) {
			result <- "the second ClientHello had no cookie extension"
			return
		}
		hello := append([]byte{0xFE, 0xFD}, make([]byte, 32)...) // a random that is not the retry one
		hello = append(hello, 0, 0x13, 0x01, 0, 0, 0)
		server.send(from, 2, 1, hello, 0, len(hello))
		result <- ""
	}()

	udp, err := net.Dial("udp", socket.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	c := newConn(udp, &atomic.Bool{}, &atomic.Int64{})
	c.SetDeadline(time.Now().Add(3 * time.Second))
	// A TLS 1.3 ClientHello: one suite, and supported_versions with 1.3.
	body := append([]byte{3, 3}, make([]byte, 32)...)
	body = append(body, 0, 0, 2, 0x13, 0x01, 1, 0, 0, 7, 0, 43, 0, 3, 2, 3, 4)
	handshake := append([]byte{1, 0, byte(len(body) >> 8), byte(len(body))}, body...)
	record := append([]byte{22, 3, 1, byte(len(handshake) >> 8), byte(len(handshake))}, handshake...)
	if _, err := c.Write(record); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 200)
	n, err := c.Read(got)
	if err != nil {
		t.Fatal(err)
	}
	if problem := <-result; problem != "" {
		t.Fatal(problem)
	}
	// The record the scanner gets is a ServerHello, not the retry.
	if n < 11 || got[5] != 2 || bytes.Contains(got[:n], helloRetryRequestRandom) {
		t.Errorf("record: %x", got[:n])
	}
}

// The curve of an ECDHE_PSK suite is found (after its identity hint), and
// the server is not taken for one without public-key cryptography.
func TestScanECDHEPSKServer(t *testing.T) {
	address := startPSKServer(t, true, true)
	report := (&Scanner{Address: address, Host: "127.0.0.1", Timeout: 2 * time.Second}).Scan()
	if len(report.CipherSuites) != 1 || len(report.CipherSuites[0].Suites) != 1 || report.CipherSuites[0].Suites[0].ID != "0xC037" {
		t.Fatalf("cipher suites: %+v", report.CipherSuites)
	}
	if curves := report.KeyExchange.LegacyECDHECurves; len(curves) != 1 || !strings.Contains(curves[0].Name, "P-256") {
		t.Errorf("curves: %+v", curves)
	}
	if strings.Contains(strings.Join(report.Notes, " "), "no public-key cryptography") {
		t.Errorf("notes: %v", report.Notes)
	}
}

// A probe nothing answers is made again once, so a lost packet does not end
// a list early: here the first client is ignored completely.
func TestSilenceIsAskedAgain(t *testing.T) {
	ignoreFirstClient = true
	address := startStandIn(t)
	ignoreFirstClient = false
	report := (&Scanner{Address: address, Host: "127.0.0.1", Timeout: 5 * time.Second}).Scan()
	if len(report.CipherSuites) != 1 || len(report.CipherSuites[0].Suites) != 1 {
		t.Errorf("cipher suites: %+v problems: %v", report.CipherSuites, report.Problems)
	}
}

// A server that goes silent partway is not one that refuses everything asked after
// that: the scan stops and says so. One that refuses by silence is scanned in full.
func TestCutOff(t *testing.T) {
	for _, c := range []struct {
		name     string
		limit    int // two ClientHellos make one answered offer: without the cookie, then with it
		silently bool
	}{{"after one answer", 2, false}, {"after two", 4, false}, {"halfway through an offer", 7, false}, {"never, but refuses silently", 0, true}} {
		answerLimit, refuseSilently = c.limit, c.silently
		address := startStandIn(t)
		answerLimit, refuseSilently = 0, false
		t.Run(c.name, func(t *testing.T) {
			t.Parallel() // nearly all of it is waiting
			report := (&Scanner{Address: address, Host: "127.0.0.1", Timeout: 5 * time.Second}).Scan()
			stopped := slices.Contains(report.Incomplete, coverage.Blocked)
			if said := strings.Contains(strings.Join(report.Problems, " "), "SCAN STOPPED EARLY"); stopped != (c.limit > 0) || said != stopped {
				t.Errorf("incomplete %v, problems %v", report.Incomplete, report.Problems)
			}
			if c.limit == 0 && (len(report.CipherSuites) != 1 || len(report.KeyExchange.LegacyECDHECurves) != 1) {
				t.Errorf("suites %+v, curves %+v", report.CipherSuites, report.KeyExchange.LegacyECDHECurves)
			}
		})
	}
}

func TestAnswers(t *testing.T) {
	// A DTLS server answers.
	address := startStandIn(t)
	if !(&Scanner{Address: address, Host: "127.0.0.1", Timeout: 2 * time.Second}).Answers() {
		t.Error("the stand-in server did not count as answering")
	}

	// A UDP port where something listens but never replies.
	silent, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	started := time.Now()
	if (&Scanner{Address: silent.LocalAddr().String(), Host: "127.0.0.1", Timeout: 300 * time.Millisecond}).Answers() {
		t.Error("a silent port counted as answering")
	}
	if taken := time.Since(started); taken > 2*time.Second {
		t.Errorf("a silent port took %v, not about one timeout", taken)
	}
}

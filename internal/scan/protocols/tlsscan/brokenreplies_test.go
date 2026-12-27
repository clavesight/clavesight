package tlsscan

import (
	"bytes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
)

// record writes one TLS record.
func record(kind byte, payload []byte) []byte {
	return append([]byte{kind, 3, 3}, withLength16(payload)...)
}

// handshakeMessage writes one handshake message.
func handshakeMessage(kind byte, body []byte) []byte {
	return append([]byte{kind}, withLength24(body)...)
}

// helloWithShare writes a TLS 1.3 ServerHello.
func helloWithShare(suite, group uint16, share []byte) []byte {
	return handshakeMessage(handshakeServerHello, slices.Concat([]byte{3, 3}, make([]byte, 32), []byte{0}, uint16Bytes(suite), []byte{0},
		withLength16(slices.Concat(extension(43, []byte{3, 4}), extension(51, slices.Concat(uint16Bytes(group), withLength16(share)))))))
}

// encrypter seals records as the server's side of a TLS 1.3 handshake.
type encrypter struct {
	aead     cipher.AEAD
	iv       []byte
	sequence byte
}

// seal makes one record of the plaintext given, which ends with its real type.
func (e *encrypter) seal(plain []byte) []byte {
	nonce := slices.Clone(e.iv)
	nonce[len(nonce)-1] ^= e.sequence
	e.sequence++
	header := []byte{recordApplicationData, 3, 3, 0, 0}
	binary.BigEndian.PutUint16(header[3:], uint16(len(plain)+e.aead.Overhead()))
	return append(header, e.aead.Seal(nil, nonce, plain, header)...)
}

// fetchFrom runs readCertificatesTLS13 against a server that answers the
// ClientHello with first (nil for a proper ServerHello), then whatever then
// sends, and gives how many certificates came back.
func fetchFrom(t *testing.T, first []byte, then func(*encrypter) []byte) (int, error) {
	t.Helper()
	client, server := net.Pipe()
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	go func() {
		defer server.Close()
		header := make([]byte, 5)
		if _, err := io.ReadFull(server, header); err != nil {
			return
		}
		message := make([]byte, binary.BigEndian.Uint16(header[3:]))
		if _, err := io.ReadFull(server, message); err != nil {
			return
		}
		if first != nil {
			_, _ = server.Write(first)
			return
		}
		// The client's X25519 key is the last 32 bytes of its shares.
		pipe, feed := net.Pipe()
		go func() { _, _ = feed.Write(append(header, message...)) }()
		again, _ := readOffer(pipe)
		shares := again.extensions[51]
		peer, err := ecdh.X25519().NewPublicKey(shares[len(shares)-32:])
		if err != nil {
			t.Error(err)
			return
		}
		own, _ := ecdh.X25519().GenerateKey(rand.Reader)
		secret, _ := own.ECDH(peer)
		hello := helloWithShare(suiteAES128GCM, tlsreport.GroupX25519, own.PublicKey().Bytes())
		keys, err := serverHandshakeKeys(suiteAES128GCM, secret, "tls13 ", func(func() hash.Hash) []byte {
			sum := sha256.Sum256(append(message, hello...))
			return sum[:]
		})
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = server.Write(append(record(recordHandshake, hello), then(&encrypter{aead: keys.aead, iv: keys.iv})...))
	}()
	chain, err := readCertificatesTLS13(client, "fetch.test", nil, []uint16{groupX25519MLKEM768, tlsreport.GroupX25519}, []uint16{suiteAES128GCM})
	return len(chain), err
}

// TestCertificateFetchAnswers goes through what a server may send where its
// certificate should be: each is read or refused with its own reason.
func TestCertificateFetchAnswers(t *testing.T) {
	der := issue(t, "fetch.test", newTestKey(t, elliptic.P256()), false, nil, nil).Raw
	list := func(certificate []byte) []byte {
		return handshakeMessage(handshakeCertificate13, append([]byte{0}, withLength24(append(withLength24(certificate), 0, 0))...))
	}
	good := list(der)
	retry := helloWithShare(suiteAES128GCM, tlsreport.GroupX25519, nil)
	copy(retry[6:], helloRetryRequestRandom)
	oldVersion := helloWithShare(suiteAES128GCM, tlsreport.GroupX25519, make([]byte, 32))
	oldVersion[bytes.Index(oldVersion, []byte{0, 43, 0, 2, 3, 4})+5] = 3
	cutShort := helloWithShare(suiteAES128GCM, tlsreport.GroupX25519, make([]byte, 32))
	cutShort[4+2+32+1+3+1]++ // the length of its extensions, now past the end

	for name, test := range map[string]struct {
		first []byte
		then  func(*encrypter) []byte
		want  string // "" for a certificate
	}{
		"alert":               {first: record(recordAlert, []byte{2, 40}), want: "alert: handshake_failure"},
		"alert with no name":  {first: record(recordAlert, []byte{2, 99}), want: "alert: alert 99"},
		"alert cut short":     {first: record(recordAlert, []byte{2}), want: "alert: (unreadable)"},
		"another record":      {first: record(recordApplicationData, oldVersion), want: "not a ServerHello"},
		"another message":     {first: record(recordHandshake, []byte{99, 0, 0, 0}), want: "not a ServerHello"},
		"too short":           {first: record(recordHandshake, []byte{2, 0}), want: "not a ServerHello"},
		"split":               {first: record(recordHandshake, []byte{2, 0, 0, 9, 1}), want: "split across records"},
		"asks to try again":   {first: record(recordHandshake, retry), want: "HelloRetryRequest"},
		"not TLS 1.3":         {first: record(recordHandshake, oldVersion), want: "did not agree to TLS 1.3"},
		"extensions cut":      {first: record(recordHandshake, cutShort), want: "could not read the server's ServerHello"},
		"group not offered":   {first: record(recordHandshake, helloWithShare(suiteAES128GCM, 0x0017, make([]byte, 65))), want: "group 0x0017"},
		"suite not offered":   {first: record(recordHandshake, helloWithShare(0x1399, tlsreport.GroupX25519, bytes.Repeat([]byte{9}, 32))), want: "cipher suite 0x1399"},
		"key of wrong length": {first: record(recordHandshake, helloWithShare(suiteAES128GCM, tlsreport.GroupX25519, make([]byte, 31))), want: "has the wrong length"},
		"hybrid cut short":    {first: record(recordHandshake, helloWithShare(suiteAES128GCM, groupX25519MLKEM768, make([]byte, 31))), want: "wrong length"},

		"certificate": {then: func(e *encrypter) []byte { return e.seal(append(slices.Clone(good), recordHandshake)) }},
		"in pieces, with padding and other records": {then: func(e *encrypter) []byte {
			return slices.Concat(
				record(recordChangeCipherSpec, []byte{1}),
				e.seal(append(handshakeMessage(handshakeEncryptedExtensions, []byte{0, 0}), recordHandshake)),
				e.seal(make([]byte, 5)),                        // nothing but padding
				e.seal([]byte{1, 2, 3, recordApplicationData}), // another kind
				e.seal(append(slices.Clone(good[:50]), recordHandshake, 0, 0, 0)),
				e.seal(append(slices.Clone(good[50:]), recordHandshake)))
		}},
		"encrypted alert":   {then: func(e *encrypter) []byte { return e.seal([]byte{2, 116, recordAlert}) }, want: "alert: certificate_required"},
		"plain alert":       {then: func(*encrypter) []byte { return record(recordAlert, []byte{2, 80}) }, want: "alert: internal_error"},
		"plain handshake":   {then: func(*encrypter) []byte { return record(recordHandshake, good) }, want: "unexpected TLS record type 22"},
		"wrong keys":        {then: func(*encrypter) []byte { return record(recordApplicationData, make([]byte, 40)) }, want: "could not decrypt"},
		"record too long":   {then: func(*encrypter) []byte { return record(recordApplicationData, make([]byte, maxEncryptedRecord+1)) }, want: "longer than TLS allows"},
		"huge message":      {then: func(e *encrypter) []byte { return e.seal([]byte{handshakeCertificate13, 0xFF, 0, 0, recordHandshake}) }, want: "too large to be real"},
		"not a certificate": {then: func(e *encrypter) []byte { return e.seal(append(list([]byte("rubbish")), recordHandshake)) }, want: "could not read a certificate"},
		"list cut short": {then: func(e *encrypter) []byte {
			return e.seal(append(handshakeMessage(handshakeCertificate13, []byte{0, 0, 0, 9, 1}), recordHandshake))
		}, want: "Certificate message"},
		"entry cut short": {then: func(e *encrypter) []byte {
			return e.seal(append(handshakeMessage(handshakeCertificate13, []byte{0, 0, 0, 3, 0, 0, 9}), recordHandshake))
		}, want: "Certificate message"},
		"never comes at all": {then: func(e *encrypter) []byte { return nil }, want: "EOF"},
	} {
		count, err := fetchFrom(t, test.first, test.then)
		switch {
		case test.want == "" && (err != nil || count != 1):
			t.Errorf("%s: %d certificates, %v", name, count, err)
		case test.want != "" && (err == nil || !strings.Contains(err.Error(), test.want)):
			t.Errorf("%s: error %v, want %q", name, err, test.want)
		}
	}
}

// TestWhyNoHandshake checks the reason given, from what was seen.
func TestWhyNoHandshake(t *testing.T) {
	// A way to connect of its own is never asked for a web page.
	dial := func() (net.Conn, error) { return nil, errors.New("not called") }
	for name, test := range map[string]struct {
		scanner Scanner
		want    string
	}{
		"UDP":              {Scanner{Datagram: true, sawSilence: true}, "did not accept any DTLS handshake"},
		"needs a name":     {Scanner{unrecognizedName: true, plainText: true}, "--sni NAME"},
		"text":             {Scanner{plainText: true, plainStart: []byte("220 mail")}, `answered with text, not TLS ("220 mail")`},
		"silent":           {Scanner{Dial: dial, sawSilence: true}, "did not answer in time"},
		"hung up":          {Scanner{Dial: dial, sawHangUp: true}, "It hung up without saying why"},
		"hung up or spoke": {Scanner{Dial: dial, sawHangUp: true, sawAlert: true}, "any TLS handshake. If it is"},
	} {
		if got := test.scanner.noHandshakeProblem(); !strings.Contains(got, test.want) {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// TestSpeaksPlainHTTP asks made-up web servers for a page.
func TestSpeaksPlainHTTP(t *testing.T) {
	for name, test := range map[string]struct {
		host, reply    string
		plain, onlyTLS bool
	}{
		"web server":  {"web.test", "HTTP/1.1 200 OK\r\n\r\nhello", true, false},
		"nginx":       {"web.test", "HTTP/1.1 400 Bad Request\r\n\r\nThe plain HTTP request was sent to HTTPS port", false, true},
		"Apache":      {"::1", "HTTP/1.1 400 Bad Request\r\n\r\nYou're speaking plain HTTP to an SSL-enabled server port.", false, true},
		"mail server": {"web.test", "220 mail ESMTP", false, false},
		"cut short":   {"web.test", "HT", false, false},
	} {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		request := make(chan string, 1)
		go func() {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			buffer := make([]byte, 1024)
			n, _ := conn.Read(buffer)
			request <- string(buffer[:n])
			_, _ = conn.Write([]byte(test.reply))
		}()
		s := &Scanner{Address: listener.Addr().String(), Host: test.host, Timeout: 2 * time.Second}
		if plain, onlyTLS := s.speaksPlainHTTP(); plain != test.plain || onlyTLS != test.onlyTLS {
			t.Errorf("%s: %v, %v", name, plain, onlyTLS)
		}
		want := "Host: " + test.host + "\r\n"
		if test.host == "::1" {
			want = "Host: [::1]\r\n"
		}
		if got := <-request; !strings.Contains(got, want) {
			t.Errorf("%s: asked %q", name, got)
		}
		listener.Close()
	}
	// A service that starts in plain text is not asked.
	refuse := func() (net.Conn, error) { t.Error("asked"); return nil, errors.New("asked") }
	if plain, onlyTLS := (&Scanner{Dial: refuse}).speaksPlainHTTP(); plain || onlyTLS {
		t.Error("answered for a service with its own way to connect")
	}
}

// answerOf reads a server's bytes, followed by the end of the connection.
func answerOf(sent ...byte) (*serverResponse, error) {
	client, server := net.Pipe()
	defer client.Close()
	go func() { _, _ = server.Write(sent); server.Close() }()
	_ = client.SetDeadline(time.Now().Add(2 * time.Second))
	return readServerResponse(client)
}

// TestBrokenAnswers: what a server sends instead of a ServerHello is a
// refusal, not TLS at all, or an error, and which matters to the scan.
func TestBrokenAnswers(t *testing.T) {
	hello := record(recordHandshake, helloWithShare(suiteAES128GCM, tlsreport.GroupX25519, make([]byte, 32)))
	if answer, err := answerOf(hello...); err != nil || answer.Hello == nil || answer.Hello.KeyShareGroup != tlsreport.GroupX25519 {
		t.Fatalf("a good answer: %+v, %v", answer, err)
	}
	for name, test := range map[string]struct {
		sent            []byte
		refused, notTLS bool
	}{
		"fatal alert":           {record(recordAlert, []byte{2, 40}), true, false},
		"hung up at once":       {nil, true, false},
		"warning, then nothing": {record(recordAlert, []byte{1, alertUnrecognizedName}), true, false},
		"text":                  {[]byte("220 mail.example ESMTP\r\n"), false, true},
		"record type 19":        {record(19, []byte{0}), false, true},
		"record type 25":        {record(25, []byte{0}), false, true},
		"version 2.x":           {[]byte{22, 2, 0, 0, 1, 0}, false, true},
		"record too long":       {[]byte{22, 3, 3, 0xFF, 0xFF, 0}, false, true},
	} {
		_, err := answerOf(test.sent...)
		if err == nil || errors.Is(err, errRefused) != test.refused || errors.Is(err, errNotTLS) != test.notTLS {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A warning that the name is not known does not end the handshake.
	if answer, err := answerOf(append(record(recordAlert, []byte{1, alertUnrecognizedName}), hello...)...); err != nil || answer.Hello == nil {
		t.Errorf("a warning, then an answer: %v", err)
	}
}

// TestServerNameSent: the host's name is sent unless another was given, but
// never an address.
func TestServerNameSent(t *testing.T) {
	for _, test := range []struct{ host, given, want string }{
		{"web.test", "", "web.test"}, {"web.test", "other.test", "other.test"}, {"127.0.0.1", "", ""}, {"::1", "", ""}, {"127.0.0.1", "web.test", "web.test"},
	} {
		s := &Scanner{Address: "unused", Host: test.host, ServerName: test.given, Datagram: true,
			Dial: func() (net.Conn, error) { return nil, errors.New("no network") }}
		s.Scan()
		if s.ServerName != test.want || s.Timeout != 5*time.Second {
			t.Errorf("%+v: sent %q, timeout %v", test, s.ServerName, s.Timeout)
		}
	}
}

// TestOtherErrorsNotTriedAgain: only a server that says it is busy is asked
// again (TestConnectRetriesWhenBusy).
func TestOtherErrorsNotTriedAgain(t *testing.T) {
	calls := 0
	s := &Scanner{Timeout: time.Second, Dial: func() (net.Conn, error) { calls++; a, b := net.Pipe(); b.Close(); return a, nil },
		Prepare: func(net.Conn) (net.Conn, error) { return nil, errors.New("something else") }}
	if _, err := s.connect(); err == nil || calls != 1 {
		t.Errorf("another error: %d tries, %v", calls, err)
	}
}

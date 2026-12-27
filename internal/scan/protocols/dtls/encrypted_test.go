package dtls

import (
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// session is a real one: the ClientHello that the TLS scanner wrote, the server's packets, and
// the secret that the key exchange gave. The first packet asks for a cookie.
type session struct {
	hello   []byte
	packets [][]byte
	suite   uint16
	secret  []byte
}

// readSession reads one from testdata. They are of throwaway servers: OpenSSL 4.1.1 with
// ChaCha20, whose certificate comes in pieces, and wolfSSL 5.9.6 with AES (2026-12-26).
func readSession(t testing.TB, name string) session {
	t.Helper()
	data, err := os.ReadFile("testdata/dtls13-" + name + ".txt")
	if err != nil {
		t.Fatal(err)
	}
	s := session{}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		words := strings.Fields(line)
		value, err := hex.DecodeString(words[len(words)-1])
		if err != nil {
			t.Fatal(err)
		}
		switch words[0] {
		case "hello":
			s.hello = value
		case "packet":
			s.packets = append(s.packets, value)
		case "secret":
			suite, _ := strconv.Atoi(words[1])
			s.suite, s.secret = uint16(suite), value
		}
	}
	return s
}

// certificateFrom plays a session: the server answers the second ClientHello with these
// packets. It gives the common name in the certificate that comes out.
func certificateFrom(t *testing.T, s session, secret []byte, packets [][]byte) (string, error) {
	t.Helper()
	socket := newFakeSocket(func(number int, _ []byte) [][]byte {
		switch number {
		case 0:
			return s.packets[:1]
		case 1:
			return packets
		}
		return nil
	})
	c := newConn(socket, &atomic.Bool{}, &atomic.Int64{})
	c.SetDeadline(time.Now().Add(300 * time.Millisecond))
	if _, err := c.Write(s.hello); err != nil {
		t.Fatal(err)
	}
	next := func() (kind byte, body []byte, err error) { // the next message
		header := make([]byte, 9)
		if _, err := io.ReadFull(c, header); err != nil {
			return 0, nil, err
		}
		body = make([]byte, binary.BigEndian.Uint32(header[5:])&0xFFFFFF)
		_, err = io.ReadFull(c, body)
		return header[5], body, err
	}
	if kind, _, err := next(); kind != 2 || err != nil {
		t.Fatalf("no ServerHello: %d, %v", kind, err)
	}
	if err := c.Decrypt(s.suite, secret); err != nil {
		return "", err
	}
	for {
		kind, body, err := next()
		if err != nil {
			return "", err
		}
		if kind == 11 { // context(1+0) list(3) certificate(3+n)
			certificate, err := x509.ParseCertificate(body[7 : 7+int(binary.BigEndian.Uint32(body[3:])&0xFFFFFF)])
			if err != nil {
				return "", err
			}
			return certificate.Subject.CommonName, nil
		}
	}
}

// The certificate comes out of real sessions, however the network treats the packets.
func TestEncryptedCertificate(t *testing.T) {
	for name, want := range map[string]string{"openssl-chacha20": "rsa.test", "wolfssl-aes": "www.wolfssl.com"} {
		s := readSession(t, name)
		rest := s.packets[1:]
		backwards := slices.Clone(rest)
		slices.Reverse(backwards)
		damaged := slices.Clone(rest[len(rest)-1])
		damaged[len(damaged)-1] ^= 1
		otherEpoch := slices.Clone(rest[len(rest)-1])
		otherEpoch[0] ^= 1
		for how, packets := range map[string][][]byte{
			"as it came":            rest,
			"backwards":             backwards,
			"everything twice":      slices.Concat(rest, rest),
			"in one packet":         {slices.Concat(rest...)},
			"with a damaged record": slices.Insert(slices.Clone(rest), 1, damaged),
			"with another epoch":    slices.Insert(slices.Clone(rest), 1, otherEpoch),
		} {
			if got, err := certificateFrom(t, s, s.secret, packets); got != want || err != nil {
				t.Errorf("%s, %s: %q, %v", name, how, got, err)
			}
		}
		// Another secret gives other keys. With few records the wait runs out instead.
		wrong := slices.Clone(s.secret)
		wrong[0] ^= 1
		if got, err := certificateFrom(t, s, wrong, slices.Concat(rest, rest, rest, rest)); err == nil || !strings.Contains(err.Error(), "keys do not match") {
			t.Errorf("%s, wrong secret: %q, %v", name, got, err)
		}
		if got, err := certificateFrom(t, s, s.secret, rest[:1]); err == nil {
			t.Errorf("%s, no certificate sent: %q", name, got)
		}
		s.suite = 0x1399
		if _, err := certificateFrom(t, s, s.secret, rest); err == nil {
			t.Errorf("%s: a cipher suite that nobody knows", name)
		}
	}
}

// Records whose header is cut short, or claims what is not there, are passed over.
func TestDamagedEncryptedHeaders(t *testing.T) {
	for name, packet := range map[string][]byte{
		"only a first byte":    {0x2e},
		"no room for a length": {0x2e, 0, 0, 0},
		"longer than it is":    append([]byte{0x2e, 0, 0, 0xFF, 0xFF}, make([]byte, 40)...),
		"too short to decrypt": append([]byte{0x2e, 0, 0, 0, 15}, make([]byte, 15)...),
		"with a connection ID": append([]byte{0x3e, 0, 0, 0, 40}, make([]byte, 40)...),
	} {
		c := newConn(discardConn{}, &atomic.Bool{}, &atomic.Int64{})
		if err := c.handlePacket(packet); err != nil || len(c.encrypted.waiting) != 0 {
			t.Errorf("%s: %v, %d kept", name, err, len(c.encrypted.waiting))
		}
	}
	// Without a length, the record is the rest of the packet. Only so many are kept.
	c := newConn(discardConn{}, &atomic.Bool{}, &atomic.Int64{})
	for range maxWaiting + 5 {
		c.handlePacket(append([]byte{0x22, 0}, make([]byte, 20)...))
	}
	if len(c.encrypted.waiting) != maxWaiting || len(c.encrypted.waiting[0]) != 22 {
		t.Errorf("%d kept", len(c.encrypted.waiting))
	}
}

// The numbers of records, from their last bits.
func TestFullNumber(t *testing.T) {
	for _, test := range []struct {
		low      uint64
		bits     int
		expected uint64
		want     uint64
	}{
		{0, 8, 0, 0}, {5, 8, 0, 5}, {255, 8, 0, 255}, {0, 8, 256, 256}, {255, 8, 256, 255},
		{2, 8, 255, 258}, {250, 8, 0x1203, 0x11FA}, {3, 16, 0xFFFF, 0x10003}, {0xFFFF, 16, 0x10000, 0xFFFF},
	} {
		if got := fullNumber(test.low, test.bits, test.expected); got != test.want {
			t.Errorf("%+v: %d", test, got)
		}
	}
}

// FuzzEncrypted feeds the reading of encrypted records with what a server may send, before
// and after the keys are known.
func FuzzEncrypted(f *testing.F) {
	s := readSession(f, "openssl-chacha20")
	for _, packet := range s.packets {
		f.Add(packet)
	}
	f.Fuzz(func(t *testing.T, packet []byte) {
		c := newConn(discardConn{}, &atomic.Bool{}, &atomic.Int64{})
		c.handlePacket(packet)
		if err := c.Decrypt(s.suite, s.secret); err == nil {
			c.handlePacket(packet)
		}
	})
}

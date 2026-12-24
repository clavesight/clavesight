package dtls

// Fuzz tests: they feed the code that reads a DTLS server's packets with
// random changes of realistic packets, to find input that makes it crash
// (a "panic"), hang or use too much memory. A server can send anything at
// all, so this code must cope with any bytes.
//
// "go test" runs each fuzz test only on its starting packets (and on any
// input saved in testdata/fuzz after an earlier find). To search for new
// problems, run one test at a time, for example:
//
//	go test ./internal/scan/protocols/dtls -run '^$' -fuzz '^FuzzServerPackets$' -fuzztime 5m

import (
	"net"
	"sync/atomic"
	"testing"
)

// FuzzServerPackets checks the putting together of the server's handshake
// messages from DTLS records, and their turning into TLS records for the
// TLS scanner. The fuzzed bytes arrive twice, as a server that resends would
// send them.
func FuzzServerPackets(f *testing.F) {
	// A whole ServerHello in one fragment.
	hello := append([]byte{0xFE, 0xFD}, make([]byte, 32)...)
	hello = append(hello, 0, 0xC0, 0x2B, 0)
	f.Add(handshakeRecord(2, 0, hello, 0, len(hello)))
	// A certificate message cut into two fragments, the second first, after
	// the ServerHello.
	certificate := make([]byte, 40)
	packet := handshakeRecord(2, 0, hello, 0, len(hello))
	packet = append(packet, handshakeRecord(11, 1, certificate[20:], 20, len(certificate))...)
	packet = append(packet, handshakeRecord(11, 1, certificate[:20], 0, len(certificate))...)
	f.Add(packet)
	// A DTLS 1.2 cookie request, and a DTLS 1.3 one.
	verify := append([]byte{0xFE, 0xFF, byte(len(cookie))}, cookie...)
	f.Add(handshakeRecord(handshakeHelloVerifyRequest, 0, verify, 0, len(verify)))
	retry := helloRetryRequest([]byte{0, 44, 0, 5, 0, 3, 'a', 'b', 'c'})
	f.Add(handshakeRecord(2, 0, retry, 0, len(retry)))
	// An alert.
	f.Add([]byte{recordAlert, 0xFE, 0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 2, 40})

	f.Fuzz(func(t *testing.T, packet []byte) {
		c := newConn(discardConn{}, &atomic.Bool{}, &atomic.Int64{})
		if _, err := c.Write(tlsClientHello()); err != nil {
			t.Fatal("our own ClientHello was refused:", err)
		}
		c.handlePacket(packet)
		c.handlePacket(packet)
	})
}

// FuzzSplitClientHello checks the turning of a TLS ClientHello into a DTLS
// one. The ClientHello is our own, so this is a check of the code rather
// than a defence; it is cheap to have.
func FuzzSplitClientHello(f *testing.F) {
	f.Add(tlsClientHello()[9:])
	f.Fuzz(func(t *testing.T, body []byte) {
		splitClientHello(body)
	})
}

// handshakeRecord makes one unencrypted DTLS 1.2 record holding a piece of
// a handshake message (as standIn.send does).
func handshakeRecord(kind byte, seq uint16, piece []byte, offset, total int) []byte {
	header := []byte{kind, byte(total >> 16), byte(total >> 8), byte(total), byte(seq >> 8), byte(seq),
		byte(offset >> 16), byte(offset >> 8), byte(offset), byte(len(piece) >> 16), byte(len(piece) >> 8), byte(len(piece))}
	payload := append(header, piece...)
	return append([]byte{recordHandshake, 0xFE, 0xFD, 0, 0, 0, 0, 0, 0, 0, 1, byte(len(payload) >> 8), byte(len(payload))}, payload...)
}

// tlsClientHello is a small TLS 1.2 ClientHello record, as the TLS scanner
// hands to conn.Write: version, random, empty session id, one suite, null
// compression, no extensions.
func tlsClientHello() []byte {
	body := append([]byte{3, 3}, make([]byte, 32)...)
	body = append(body, 0, 0, 2, 0xC0, 0x2B, 1, 0, 0, 0)
	message := append([]byte{handshakeClientHello, 0, byte(len(body) >> 8), byte(len(body))}, body...)
	return append([]byte{recordHandshake, 3, 1, byte(len(message) >> 8), byte(len(message))}, message...)
}

// discardConn stands for the UDP socket: what is sent is thrown away.
type discardConn struct {
	net.Conn // left empty: only Write is used
}

func (discardConn) Write(data []byte) (int, error) { return len(data), nil }

// A server that sends many tiny pieces, each of a different message claiming
// to be long, does not make us set aside room for all those messages.
func TestManyLongMessagesAreNotGathered(t *testing.T) {
	var payload []byte
	for seq := range 1000 {
		// A Certificate message claiming 1 MiB; this piece holds none of it.
		payload = append(payload, 11, 0x10, 0, 0, byte(seq>>8), byte(seq), 0, 0, 0, 0, 0, 0)
	}
	packet := append([]byte{recordHandshake, 0xFE, 0xFD, 0, 0, 0, 0, 0, 0, 0, 1, byte(len(payload) >> 8), byte(len(payload))}, payload...)
	c := newConn(discardConn{}, &atomic.Bool{}, &atomic.Int64{})
	if _, err := c.Write(tlsClientHello()); err != nil {
		t.Fatal(err)
	}
	c.handlePacket(packet)
	if c.gathering() > maxGathering {
		t.Errorf("%d messages, %d bytes set aside; the limit is %d", len(c.pieces), c.gathering(), maxGathering)
	}
}

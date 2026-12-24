package dtls

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// fakeSocket stands for the UDP socket, with the server's side written in the
// test: answer is given each packet sent and its number (from 0), and returns
// the packets to send back. Under synctest the clock is a pretend one, so
// exact times can be checked and nothing really waits.
type fakeSocket struct {
	net.Conn // left empty: only the methods below are used

	answer func(number int, packet []byte) [][]byte
	delay  time.Duration // how long each answer takes

	started  time.Time
	sent     [][]byte
	sentAt   []time.Duration
	waiting  chan []byte
	deadline time.Time
	broken   error // returned by Write
}

func newFakeSocket(answer func(number int, packet []byte) [][]byte) *fakeSocket {
	return &fakeSocket{answer: answer, started: time.Now(), waiting: make(chan []byte, 100)}
}

func (f *fakeSocket) Write(packet []byte) (int, error) {
	if f.broken != nil {
		return 0, f.broken
	}
	number := len(f.sent)
	f.sent = append(f.sent, bytes.Clone(packet))
	f.sentAt = append(f.sentAt, time.Since(f.started))
	if f.answer != nil {
		replies := f.answer(number, packet)
		time.AfterFunc(f.delay, func() {
			for _, reply := range replies {
				f.waiting <- reply
			}
		})
	}
	return len(packet), nil
}

func (f *fakeSocket) Read(into []byte) (int, error) {
	select {
	case packet := <-f.waiting:
		return copy(into, packet), nil
	case <-time.After(time.Until(f.deadline)):
		return 0, os.ErrDeadlineExceeded
	}
}

func (f *fakeSocket) SetDeadline(t time.Time) error     { f.deadline = t; return nil }
func (f *fakeSocket) SetReadDeadline(t time.Time) error { f.deadline = t; return nil }

// hello13 is a TLS 1.3 ClientHello record: one suite and the version list.
func hello13() []byte {
	body := append([]byte{3, 3}, make([]byte, 32)...)
	body = append(body, 0, 0, 2, 0x13, 0x01, 1, 0, 0, 7, 0, 43, 0, 3, 2, 3, 4)
	return clientHelloRecord(body)
}

// clientHelloRecord wraps a ClientHello body as one TLS record.
func clientHelloRecord(body []byte) []byte {
	message := append([]byte{handshakeClientHello, 0, byte(len(body) >> 8), byte(len(body))}, body...)
	return append([]byte{recordHandshake, 3, 1, byte(len(message) >> 8), byte(len(message))}, message...)
}

// serverHello is a small ServerHello body.
func serverHello() []byte {
	return append(append([]byte{0xFE, 0xFD}, make([]byte, 32)...), 0, 0xC0, 0x2B, 0, 0, 0)
}

// whole is a record holding one whole handshake message.
func whole(kind byte, seq uint16, body []byte) []byte {
	return handshakeRecord(kind, seq, body, 0, len(body))
}

// verifyRequest is a DTLS 1.2 request for a cookie.
func verifyRequest(cookie string) []byte {
	return whole(handshakeHelloVerifyRequest, 0, append([]byte{0xFE, 0xFF, byte(len(cookie))}, cookie...))
}

// ask sends a ClientHello over the socket with a deadline and reads once.
// roundTrip is what earlier connections measured (0: nothing yet).
func ask(t *testing.T, socket *fakeSocket, record []byte, deadline, roundTrip time.Duration) (c *conn, got []byte, err error) {
	t.Helper()
	var known atomic.Int64
	known.Store(int64(roundTrip))
	c = newConn(socket, &atomic.Bool{}, &known)
	c.SetDeadline(time.Now().Add(deadline))
	if _, err := c.Write(record); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 5000)
	n, err := c.Read(buffer)
	return c, buffer[:n], err
}

// sentTimes checks when each packet was sent.
func sentTimes(t *testing.T, socket *fakeSocket, want ...time.Duration) {
	t.Helper()
	if !slices.Equal(socket.sentAt, want) {
		t.Errorf("sent at %v, want %v", socket.sentAt, want)
	}
}

// numbers reads a sent packet's record number and message number.
func numbers(packet []byte) (record uint64, message uint16) {
	return binary.BigEndian.Uint64(packet[3:11]), binary.BigEndian.Uint16(packet[dtlsRecordHeader+4:])
}

const ms = time.Millisecond

// TestSilentServer: the ClientHello is sent three times, and given up on a
// little later: sooner when the server is known to be near.
func TestSilentServer(t *testing.T) {
	for _, c := range []struct {
		name                string
		deadline, roundTrip time.Duration
		sent                []time.Duration
		taken               time.Duration
	}{
		{"distance not known", 20 * time.Second, 0, []time.Duration{0, 1000 * ms, 2000 * ms}, 3000 * ms},
		{"near", 20 * time.Second, ms, []time.Duration{0, 500 * ms, 1000 * ms}, 1500 * ms},
		{"far", 20 * time.Second, 200 * ms, []time.Duration{0, 800 * ms, 1600 * ms}, 2400 * ms},
		{"short of time", 1200 * ms, 0, []time.Duration{0, 1000 * ms}, 1200 * ms},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				socket := newFakeSocket(nil)
				_, _, err := ask(t, socket, tlsClientHello(), c.deadline, c.roundTrip)
				if taken := time.Since(socket.started); !errors.Is(err, os.ErrDeadlineExceeded) || taken != c.taken {
					t.Errorf("%v after %v, want %v", err, taken, c.taken)
				}
				sentTimes(t, socket, c.sent...)
				for i, packet := range socket.sent {
					if record, message := numbers(packet); record != uint64(i) || message != 0 {
						t.Errorf("packet %d: record %d, message %d", i, record, message)
					}
				}
			})
		})
	}
}

// TestReadDeadline: the deadline for reading alone is kept to as well.
func TestReadDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		socket := newFakeSocket(nil)
		c := newConn(socket, &atomic.Bool{}, &atomic.Int64{})
		c.SetReadDeadline(time.Now().Add(300 * ms))
		if _, err := c.Write(tlsClientHello()); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Read(make([]byte, 10)); !errors.Is(err, os.ErrDeadlineExceeded) || time.Since(socket.started) != 300*ms {
			t.Errorf("%v after %v", err, time.Since(socket.started))
		}
	})
}

// TestHalfAnAnswer: once something has come back nothing is sent again, and
// the rest is waited for until the deadline, however quiet it is.
func TestHalfAnAnswer(t *testing.T) {
	hello := serverHello()
	synctest.Test(t, func(t *testing.T) {
		socket := newFakeSocket(func(int, []byte) [][]byte { return [][]byte{handshakeRecord(2, 0, hello[:20], 0, len(hello))} })
		_, _, err := ask(t, socket, tlsClientHello(), 8*time.Second, ms)
		if taken := time.Since(socket.started); !errors.Is(err, os.ErrDeadlineExceeded) || taken != 8*time.Second {
			t.Errorf("%v after %v", err, taken)
		}
		sentTimes(t, socket, 0)
	})
	synctest.Test(t, func(t *testing.T) {
		socket := newFakeSocket(func(int, []byte) [][]byte { return [][]byte{handshakeRecord(2, 0, hello[:20], 0, len(hello))} })
		time.AfterFunc(5*time.Second, func() { socket.waiting <- handshakeRecord(2, 0, hello[20:], 20, len(hello)) })
		_, got, err := ask(t, socket, tlsClientHello(), 8*time.Second, ms)
		if taken := time.Since(socket.started); err != nil || taken != 5*time.Second || len(got) != 9+len(hello) {
			t.Errorf("%x, %v after %v", got, err, taken)
		}
	})
}

// TestAlertIsAnAnswer: a refusal is passed on at once, as a TLS alert.
func TestAlertIsAnAnswer(t *testing.T) {
	alert := []byte{recordAlert, 0xFE, 0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 2, 40}
	short := []byte{recordAlert, 0xFE, 0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2}
	synctest.Test(t, func(t *testing.T) {
		socket := newFakeSocket(func(int, []byte) [][]byte { return [][]byte{append(slices.Clone(short), alert...)} })
		c, got, err := ask(t, socket, tlsClientHello(), 8*time.Second, ms)
		if err != nil || !bytes.Equal(got, []byte{recordAlert, 3, 3, 0, 2, 2, 40}) || !c.got || !c.answered.Load() {
			t.Errorf("%x, %v", got, err)
		}
	})
}

// TestCookieExchange: a DTLS 1.2 server's cookie goes back in a ClientHello
// that is otherwise the same, with the next number, and is asked for again if
// lost. Repeats of the request, and damaged ones, change nothing.
func TestCookieExchange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		damaged := verifyRequest("abcd")
		damaged[len(damaged)-5]++ // the cookie's length: one more than there is
		socket := newFakeSocket(func(number int, _ []byte) [][]byte {
			switch number {
			case 1: // the first ClientHello was lost, the second gets an answer
				return [][]byte{damaged, whole(handshakeHelloVerifyRequest, 0, []byte{0xFE, 0xFF}), verifyRequest("abcd"), verifyRequest("other")}
			case 4: // the third with the cookie
				return [][]byte{whole(2, 1, serverHello())}
			}
			return nil
		})
		socket.delay = 10 * ms
		_, got, err := ask(t, socket, tlsClientHello(), 20*time.Second, ms)
		if err != nil || len(got) != 9+len(serverHello()) {
			t.Fatalf("%x, %v", got, err)
		}
		// The new ClientHello has its own two resends.
		sentTimes(t, socket, 0, 500*ms, 510*ms, 1010*ms, 1510*ms)
		for i, packet := range socket.sent {
			record, message := numbers(packet)
			if want := uint16(min(i/2, 1)); record != uint64(i) || message != want {
				t.Errorf("packet %d: record %d, message %d, want message %d", i, record, message, want)
			}
			const start = dtlsRecordHeader + dtlsHandshakeHeader
			body := packet[start:]
			if i >= 2 {
				if !bytes.Equal(body[35:40], []byte("\x04abcd")) {
					t.Errorf("packet %d: cookie %x", i, body[35:40])
				}
				body = slices.Concat(body[:35], []byte{0}, body[40:])
			}
			if !bytes.Equal(body, socket.sent[0][start:]) {
				t.Errorf("packet %d differs beyond the cookie", i)
			}
		}
	})
}

// TestSilenceAfterACookie is most likely a refusal, so it is given up on after
// the usual wait and not the whole timeout.
func TestSilenceAfterACookie(t *testing.T) {
	retry := whole(2, 0, helloRetryRequest([]byte{0, 44, 0, 5, 0, 3, 'a', 'b', 'c'}))
	for name, c := range map[string]struct{ record, request []byte }{
		"DTLS 1.2": {tlsClientHello(), verifyRequest("abcd")}, "DTLS 1.3": {hello13(), retry},
	} {
		synctest.Test(t, func(t *testing.T) {
			socket := newFakeSocket(func(number int, _ []byte) [][]byte {
				if number < 2 {
					return [][]byte{c.request} // the second time, a repeat
				}
				return nil
			})
			socket.delay = 100 * ms
			_, _, err := ask(t, socket, c.record, 20*time.Second, ms)
			if taken := time.Since(socket.started); !errors.Is(err, os.ErrDeadlineExceeded) || taken > 2200*ms {
				t.Errorf("%s: %v after %v", name, err, taken)
			}
			if len(socket.sent) != 4 {
				t.Errorf("%s: %d packets sent, want one and then three", name, len(socket.sent))
			}
		})
	}
}

// TestRepeatedRetryRequest: a slow DTLS 1.3 server answers the ClientHello and
// its resend, asking for the same cookie twice. The second request must not be
// taken for its answer.
func TestRepeatedRetryRequest(t *testing.T) {
	cookie := []byte{0, 44, 0, 5, 0, 3, 'a', 'b', 'c'}
	synctest.Test(t, func(t *testing.T) {
		socket := newFakeSocket(func(number int, packet []byte) [][]byte {
			if bytes.Contains(packet, cookie) {
				return [][]byte{whole(2, 1, serverHello())}
			}
			return [][]byte{whole(2, 0, helloRetryRequest(cookie))}
		})
		socket.delay = 700 * ms // longer than the first wait
		_, got, err := ask(t, socket, hello13(), 20*time.Second, ms)
		if err != nil || bytes.Contains(got, helloRetryRequestRandom) || len(got) != 9+len(serverHello()) {
			t.Errorf("%x, %v", got, err)
		}
		if _, message := numbers(socket.sent[2]); message != 1 {
			t.Errorf("the second ClientHello has number %d", message)
		}
	})
}

// TestEchoIsNoAnswer: our own ClientHello coming back is not a DTLS server.
func TestEchoIsNoAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		socket := newFakeSocket(func(_ int, packet []byte) [][]byte { return [][]byte{packet} })
		c, _, err := ask(t, socket, tlsClientHello(), 20*time.Second, ms)
		if err == nil || c.answered.Load() || time.Since(socket.started) != 1500*ms {
			t.Errorf("%v after %v, answered %v", err, time.Since(socket.started), c.answered.Load())
		}
	})
}

// TestLongHelloInPieces: a ClientHello too long for one packet is sent in
// several, which put together make the whole.
func TestLongHelloInPieces(t *testing.T) {
	for _, size := range []int{fragmentSize - 1, fragmentSize, fragmentSize + 1, 2*fragmentSize + 500} {
		// version, random, session id, suites, no compression, no extensions.
		suites := (size - 42) / 2 * 2
		body := append([]byte{3, 3}, make([]byte, 32)...)
		body = append(body, 0, byte(suites>>8), byte(suites))
		for i := range suites {
			body = append(body, byte(i%251))
		}
		body = append(body, 1, 0, 0, 0)
		socket := newFakeSocket(nil)
		c := newConn(socket, &atomic.Bool{}, &atomic.Int64{})
		if _, err := c.Write(clientHelloRecord(body)); err != nil {
			t.Fatal(err)
		}
		total := len(body) + 1 // and the empty cookie
		joined := []byte{}
		for i, packet := range socket.sent {
			fragment := packet[dtlsRecordHeader:]
			offset := int(fragment[6])<<16 | int(fragment[7])<<8 | int(fragment[8])
			length := int(fragment[1])<<16 | int(fragment[2])<<8 | int(fragment[3])
			if record, _ := numbers(packet); record != uint64(i) || offset != len(joined) || length != total {
				t.Errorf("%d bytes, packet %d: record %d, offset %d, length %d", total, i, record, offset, length)
			}
			joined = append(joined, fragment[dtlsHandshakeHeader:]...)
		}
		if want := (total + fragmentSize - 1) / fragmentSize; len(socket.sent) != want {
			t.Errorf("%d bytes in %d packets, want %d", total, len(socket.sent), want)
		}
		if len(joined) != total || !bytes.Equal(joined[36:], body[35:]) {
			t.Errorf("%d bytes put together make %d", total, len(joined))
		}
	}
}

// TestSocketBreaks: an error in sending is passed on, first or later.
func TestSocketBreaks(t *testing.T) {
	broken := errors.New("network is down")
	socket := newFakeSocket(nil)
	socket.broken = broken
	c := newConn(socket, &atomic.Bool{}, &atomic.Int64{})
	if _, err := c.Write(tlsClientHello()); err != broken {
		t.Errorf("first: %v", err)
	}
	synctest.Test(t, func(t *testing.T) {
		var socket *fakeSocket
		socket = newFakeSocket(func(int, []byte) [][]byte { socket.broken = broken; return nil }) // the resend fails
		if _, _, err := ask(t, socket, tlsClientHello(), 5*time.Second, ms); err != broken {
			t.Errorf("later: %v", err)
		}
	})
}

// TestCookieRequestsRead: which HelloRetryRequests ask for a cookie alone, and
// that a damaged one never does.
func TestCookieRequestsRead(t *testing.T) {
	good := []byte{0, 44, 0, 5, 0, 3, 'a', 'b', 'c'}
	version := []byte{0, 43, 0, 2, 0xFE, 0xFC}
	for name, c := range map[string]struct {
		body []byte
		want string
	}{
		"alone":                 {helloRetryRequest(good), "abc"},
		"after the version":     {helloRetryRequest(slices.Concat(version, good)), "abc"},
		"no cookie":             {helloRetryRequest(version), ""},
		"cookie's length wrong": {helloRetryRequest([]byte{0, 44, 0, 5, 0, 2, 'a', 'b', 'c'}), ""},
		"cookie without length": {helloRetryRequest([]byte{0, 44, 0, 1, 0}), ""},
		"extension too long":    {helloRetryRequest([]byte{0, 44, 0, 9, 0, 3, 'a', 'b', 'c'}), ""},
		"broken after it":       {helloRetryRequest(slices.Concat(good, []byte{0, 9, 0, 9, 0})), ""},
		"trailing bytes":        {append(helloRetryRequest(good), 0), ""},
		"not a retry request":   {serverHello(), ""},
	} {
		got, found := cookieRequest(c.body)
		if string(got) != c.want || found != (c.want != "") {
			t.Errorf("%s: %q, %v", name, got, found)
		}
	}
	body := helloRetryRequest(good)
	for length := range body {
		if _, found := cookieRequest(body[:length]); found {
			t.Errorf("found in the first %d bytes of %d", length, len(body))
		}
	}
	after := []byte{0, 2, 0x13, 1, 1, 0, 0, 0}
	for length := range after {
		if _, ok := addExtension(after[:length], good); ok {
			t.Errorf("added to the first %d bytes of %d", length, len(after))
		}
	}
}

// TestContradictingPieces: once a message has begun, pieces that say it is of
// another kind or length are passed over, even ones that would fit in it.
func TestContradictingPieces(t *testing.T) {
	hello := serverHello()
	total := len(hello)
	wrong := bytes.Repeat([]byte{0xEE}, total)
	for name, packet := range map[string][]byte{
		"kind": handshakeRecord(11, 0, wrong[10:], 10, total), "length": handshakeRecord(2, 0, wrong[10:], 10, total+1),
	} {
		c := newConn(discardConn{}, &atomic.Bool{}, &atomic.Int64{})
		c.handlePacket(handshakeRecord(2, 0, hello[:10], 0, total))
		c.handlePacket(packet)
		if len(c.ready) != 0 {
			t.Errorf("%s: complete too soon", name)
		}
		c.handlePacket(handshakeRecord(2, 0, hello[10:], 10, total))
		if len(c.ready) != 9+total || bytes.Contains(c.ready, []byte{0xEE}) {
			t.Errorf("%s: %x", name, c.ready)
		}
	}

	// A message claiming to be longer than any real one is not begun.
	c := newConn(discardConn{}, &atomic.Bool{}, &atomic.Int64{})
	c.handlePacket(handshakeRecord(2, 0, hello[:10], 0, maxMessage+1))
	if len(c.pieces) != 0 {
		t.Error("room was set aside for a message over the limit")
	}
	c.handlePacket(handshakeRecord(2, 0, hello[:10], 0, maxMessage))
	if len(c.pieces) != 1 {
		t.Error("a message at the limit was not begun")
	}
}

// TestMessagesInOrder: those before the ServerHello is whole wait for it, and
// each is given once.
func TestMessagesInOrder(t *testing.T) {
	c := newConn(discardConn{}, &atomic.Bool{}, &atomic.Int64{})
	kinds := func() string {
		result := []byte{}
		for rest := c.ready; len(rest) > 5; rest = rest[5+int(rest[3])<<8+int(rest[4]):] {
			result = append(result, 'a'+rest[5])
		}
		return string(result)
	}
	for _, step := range []struct {
		packet []byte
		want   string
	}{
		{whole(14, 7, nil), ""}, {whole(12, 6, []byte{1, 2}), ""}, {whole(2, 4, serverHello()), "c"},
		{whole(11, 5, []byte{0, 0, 0}), "clmo"}, {whole(11, 5, []byte{0, 0, 0}), "clmo"},
	} {
		if err := c.handlePacket(step.packet); err != nil {
			t.Fatal(err)
		}
		if got := kinds(); got != step.want {
			t.Errorf("given %q, want %q", got, step.want)
		}
	}
}

// TestRefusingServerIsNamed: a server that refuses every offer is told from an
// empty port, and an echo from both.
func TestRefusingServerIsNamed(t *testing.T) {
	alert := []byte{recordAlert, 0xFE, 0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 2, 40}
	const accepted = "it accepted none of the offered versions"
	for name, echo := range map[string]bool{"refuses": false, "echo": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			socket, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer socket.Close()
			go func() {
				buffer := make([]byte, 65535)
				for {
					n, from, err := socket.ReadFromUDP(buffer)
					if err != nil {
						return
					}
					if echo {
						socket.WriteToUDP(buffer[:n], from)
					} else {
						socket.WriteToUDP(alert, from)
					}
				}
			}()
			s := &Scanner{Address: socket.LocalAddr().String(), Host: "127.0.0.1", Timeout: 200 * ms}
			if got := s.Answers(); got == echo {
				t.Errorf("answers: %v", got)
			}
			if said := strings.Contains(strings.Join(s.Scan().Problems, "\n"), accepted); said == echo {
				t.Errorf("said to have answered: %v", said)
			}
		})
	}
	// A server that accepts something is not said to have refused.
	report := (&Scanner{Address: startStandIn(t), Host: "127.0.0.1", Timeout: time.Second}).Scan()
	if strings.Contains(strings.Join(report.Problems, "\n"), accepted) {
		t.Errorf("problems %q", report.Problems)
	}
}

// TestDefaultsAndName: with no timeout given a scan still waits for its
// answers, and the name sent is the host's, or the one asked for, and never an
// address.
func TestDefaultsAndName(t *testing.T) {
	for _, c := range []struct{ host, serverName, want string }{
		{"vpn.example.test", "", "vpn.example.test"}, {"vpn.example.test", "other.test", "other.test"},
		{"127.0.0.1", "", ""}, {"127.0.0.1", "other.test", "other.test"},
	} {
		socket, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer socket.Close()
		heard := make(chan []byte, 1)
		go func() {
			buffer := make([]byte, 65535)
			n, from, err := socket.ReadFromUDP(buffer)
			if err != nil {
				return
			}
			heard <- bytes.Clone(buffer[:n])
			socket.WriteToUDP([]byte{recordAlert, 0xFE, 0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 2, 40}, from)
		}()
		s := &Scanner{Address: socket.LocalAddr().String(), Host: c.host, ServerName: c.serverName}
		if !s.Answers() || s.Timeout != 5*time.Second {
			t.Errorf("%+v: no answer, or timeout %v", c, s.Timeout)
		}
		hello := <-heard
		for _, name := range []string{"vpn.example.test", "other.test", "127.0.0.1"} {
			if sent := bytes.Contains(hello, []byte(name)); sent != (name == c.want) {
				t.Errorf("host %q, name %q: %q sent: %v", c.host, c.serverName, name, sent)
			}
		}
	}
	s := &Scanner{Address: startStandIn(t), Host: "127.0.0.1"}
	if report := s.Scan(); s.Timeout != 5*time.Second || !anySupported(report) {
		t.Errorf("timeout %v, problems %q", s.Timeout, report.Problems)
	}
}

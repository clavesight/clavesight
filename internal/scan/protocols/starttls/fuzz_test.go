package starttls

// Fuzz tests: they feed the plain-text (and binary) start of each STARTTLS
// protocol with random changes of real conversations, to find input that
// makes the code crash (a "panic"), hang or use too much memory. When
// scanning, the server can send anything at all; in listening mode, the
// client can.
//
// "go test" runs each fuzz test only on its starting conversations (and on
// any input saved in testdata/fuzz after an earlier find). To search for new
// problems, run one test at a time, for example:
//
//	go test ./protocols/starttls -run '^$' -fuzz '^FuzzNegotiate$' -fuzztime 5m

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"net"
	"testing"
	"time"
)

// FuzzNegotiate checks the scanner's side: Negotiate reading a server's
// answers. The first number picks the protocol from Protocols.
func FuzzNegotiate(f *testing.F) {
	for number, protocol := range Protocols() {
		if protocol.CanAccept() {
			serverSent, _ := captureConversation(f, protocol.Name)
			f.Add(uint8(number), serverSent)
		}
	}
	// The protocols listening mode does not play.
	f.Add(protocolNumber(NNTP), []byte("200 news.test ready\r\n382 go ahead\r\n"))
	f.Add(protocolNumber(Sieve), []byte("\"IMPLEMENTATION\" \"test\"\r\n\"STARTTLS\"\r\nOK\r\nOK \"go\"\r\n"))
	f.Add(protocolNumber(IRC), []byte(":irc.test NOTICE * :hello\r\nPING :1\r\n:irc.test 670 * :go\r\n"))
	f.Add(protocolNumber(LMTP), []byte("220 lmtp.test\r\n250-lmtp.test\r\n250 STARTTLS\r\n220 go\r\n"))
	f.Add(protocolNumber(XMPPServer), []byte("<?xml version='1.0'?><stream:stream from='chat.test' xmlns:stream='http://etherx.jabber.org/streams'>"+
		"<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/></stream:features><proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>"))

	f.Fuzz(func(t *testing.T, number uint8, serverSent []byte) {
		protocol := Protocols()[int(number)%len(protocols)].Name
		Negotiate(&replayConn{reply: bytes.NewReader(serverSent)}, protocol, "chat.test")
	})
}

// FuzzAccept checks listening mode's side: Accept reading a client's
// messages. The first number picks the protocol from Protocols (those
// listening mode cannot play are refused straight away).
func FuzzAccept(f *testing.F) {
	for number, protocol := range Protocols() {
		if protocol.CanAccept() {
			_, clientSent := captureConversation(f, protocol.Name)
			f.Add(uint8(number), clientSent)
		}
	}
	f.Fuzz(func(t *testing.T, number uint8, clientSent []byte) {
		protocol := Protocols()[int(number)%len(protocols)].Name
		conn := &replayConn{reply: bytes.NewReader(clientSent)}
		accepted, err := Accept(conn, bufio.NewReader(conn), protocol)
		if err == nil {
			// For SQL Server, reading goes on through the TDS wrapping.
			accepted.Reader.Read(make([]byte, 100))
		}
	})
}

// protocolNumber is the number of a protocol in Protocols.
func protocolNumber(protocol string) uint8 {
	for number, known := range Protocols() {
		if known.Name == protocol {
			return uint8(number)
		}
	}
	panic("unknown protocol " + protocol)
}

// captureConversation runs our own client side (Negotiate, then the start
// of a TLS handshake) against our own server side (Accept), and returns
// the bytes each sent. They make realistic starting points for the fuzz
// tests.
func captureConversation(f *testing.F, protocol string) (serverSent, clientSent []byte) {
	f.Helper()
	clientSide, serverSide := loopbackPair(f)
	clientCopy := &recordingConn{Conn: clientSide}
	serverCopy := &recordingConn{Conn: serverSide}
	done := make(chan bool)
	go func() {
		defer close(done)
		if ready, err := Negotiate(clientCopy, protocol, "chat.test"); err == nil {
			// One write: the ClientHello. The server side then hangs up.
			tls.Client(ready, &tls.Config{InsecureSkipVerify: true}).Handshake()
		}
	}()
	accepted, err := Accept(serverCopy, bufio.NewReader(serverCopy), protocol)
	if err != nil {
		f.Fatalf("%s: %v", protocol, err)
	}
	accepted.Reader.Read(make([]byte, 5)) // the ClientHello has been sent
	serverSide.Close()
	<-done
	return serverCopy.copy(), clientCopy.copy()
}

// recordingConn keeps a copy of everything written to the connection.
type recordingConn struct {
	net.Conn
	written bytes.Buffer
}

func (c *recordingConn) Write(data []byte) (int, error) {
	c.written.Write(data)
	return c.Conn.Write(data)
}

func (c *recordingConn) copy() []byte { return bytes.Clone(c.written.Bytes()) }

// replayConn is a connection whose other end sends the given bytes and then
// hangs up. What is written to it is thrown away.
type replayConn struct {
	net.Conn // left empty: only the methods below are used
	reply    *bytes.Reader
}

func (c *replayConn) Read(into []byte) (int, error)  { return c.reply.Read(into) }
func (c *replayConn) Write(data []byte) (int, error) { return len(data), nil }
func (c *replayConn) Close() error                   { return nil }
func (c *replayConn) SetDeadline(time.Time) error    { return nil }
func (c *replayConn) SetReadDeadline(time.Time) error {
	return nil
}
func (c *replayConn) SetWriteDeadline(time.Time) error { return nil }

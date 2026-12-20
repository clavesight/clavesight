package tlsscan

// Fuzz tests: they feed the code that reads a server's or a client's TLS
// messages with random changes of real messages, to find input that makes it
// crash (a "panic"), hang or use too much memory. A TLS server or client can
// send anything at all, so this code must cope with any bytes.
//
// "go test" runs each fuzz test only on its starting messages (and on any
// input saved in testdata/fuzz after an earlier find), which takes
// milliseconds. To search for new problems, run one test at a time, for
// example:
//
//	go test ./protocols/tlsscan -run '^$' -fuzz '^FuzzServerReply$' -fuzztime 5m

import (
	"bytes"
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
)

// FuzzServerReply checks the reading of a server's reply to our ClientHello:
// the records, the handshake messages in them, the key exchange and the
// certificates, the way a scan reads them.
func FuzzServerReply(f *testing.F) {
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		server, _ := captureHandshake(f, version)
		f.Add(server)
	}
	// A reply cut short, and an alert.
	f.Add([]byte{22, 3, 3, 0, 4, 2, 0, 0, 0})
	f.Add([]byte{21, 3, 3, 0, 2, 2, 40})

	f.Fuzz(func(t *testing.T, reply []byte) {
		// TLS 1.2 and older: everything we use is unencrypted. As in
		// probe, a reply without a ServerHello counts as a refusal.
		response, err := readServerResponse(&replayConn{reply: bytes.NewReader(reply)})
		if err == nil && response.Hello != nil {
			if suite, known := tlsreport.FindLegacyCipherSuite(response.Hello.CipherSuite); known {
				parseServerKeyExchange(response.ServerKeyExchange, suite.KeyExchange, response.Hello.Version)
			}
			// Each kind of key exchange, whatever suite the server named.
			for _, keyExchange := range []string{"ECDHE", "DHE", "DHE_EXPORT", "ECDHE_PSK", "DHE_PSK", "RSA"} {
				parseServerKeyExchange(response.ServerKeyExchange, keyExchange, tlsreport.VersionTLS12)
			}
			certificateCurve(response.Certificates)
			leafKeyCurve(response.Certificates)
			newCertificateCollection().addRaw(response.Certificates, "fuzz")
		}

		// TLS 1.3: only the ServerHello is unencrypted. The certificate
		// message is decrypted first, so here it is read directly.
		conn := &replayConn{reply: bytes.NewReader(reply)}
		if recordType, payload, err := readRecord(conn); err == nil {
			alertText(payload)
			if recordType == recordHandshake && len(payload) >= 4 {
				parseServerHelloShare(payload[4:])
				parseCertificates13(payload[4:])
			}
		}
	})
}

// FuzzClientHello checks listening mode's reading of a client's ClientHello.
func FuzzClientHello(f *testing.F) {
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		_, client := captureHandshake(f, version)
		f.Add(client)
	}
	f.Fuzz(func(t *testing.T, hello []byte) {
		ScanClient(bytes.NewReader(hello), &bytes.Buffer{})
	})
}

// captureHandshake runs a real TLS handshake between Go's own TLS client and
// server, limited to the given version, and returns the bytes each side
// sent. They make realistic starting points for the fuzz tests.
func captureHandshake(f *testing.F, version uint16) (serverSent, clientSent []byte) {
	f.Helper()
	serverSide, clientSide := net.Pipe()
	defer serverSide.Close()
	defer clientSide.Close()
	deadline := time.Now().Add(10 * time.Second)
	serverSide.SetDeadline(deadline)
	clientSide.SetDeadline(deadline)

	serverCopy := &recordingConn{Conn: serverSide}
	clientCopy := &recordingConn{Conn: clientSide}
	config := testServerConfig(f)
	config.MaxVersion = version
	server := tls.Server(serverCopy, config)
	client := tls.Client(clientCopy, &tls.Config{InsecureSkipVerify: true, MaxVersion: version})

	done := make(chan error, 1)
	go func() { done <- server.Handshake() }()
	if err := client.Handshake(); err != nil {
		f.Fatal("client:", err)
	}
	if err := <-done; err != nil {
		f.Fatal("server:", err)
	}
	return serverCopy.written.Bytes(), clientCopy.written.Bytes()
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

// replayConn is a connection whose other end sends the given bytes and then
// hangs up. What is written to it is thrown away.
//
// It has every method of net.Conn itself, rather than embedding an empty one:
// a method the scanner starts to use would otherwise crash the fuzz test at
// once, and it would stop fuzzing (as it did when readRecord began to set a
// read deadline).
type replayConn struct {
	reply *bytes.Reader
}

var _ net.Conn = (*replayConn)(nil)

func (c *replayConn) Read(into []byte) (int, error)    { return c.reply.Read(into) }
func (c *replayConn) Write(data []byte) (int, error)   { return len(data), nil }
func (c *replayConn) Close() error                     { return nil }
func (c *replayConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *replayConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *replayConn) SetDeadline(time.Time) error      { return nil }
func (c *replayConn) SetReadDeadline(time.Time) error  { return nil }
func (c *replayConn) SetWriteDeadline(time.Time) error { return nil }

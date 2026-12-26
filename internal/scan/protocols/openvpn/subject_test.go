package openvpn

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/scan/protocol"
	"github.com/clavesight/clavesight/internal/util/connect/connecttest"
)

// answer plays an OpenVPN server on one connection, up to the end of its TLS
// handshake. protect is how it protects its packets, as the client sees it.
func answer(conn net.Conn, stream bool, protect *Protection, config *tls.Config) {
	defer conn.Close()
	if protect != nil { // the same keys the other way round
		own := *protect
		own.send, own.receive, own.sendC, own.receiveC = protect.receive, protect.send, protect.receiveC, protect.sendC
		protect = &own
	}
	server := &Conn{Conn: conn, stream: stream, protect: protect, unacked: map[uint32]packet{}, early: map[uint32][]byte{},
		session: [8]byte{9}, deadline: time.Now().Add(5 * time.Second)}
	_ = conn.SetDeadline(server.deadline)
	reset, err := server.receive()
	if err != nil || reset.opcode != opHardResetClient {
		return
	}
	server.remote, server.received, server.nextID = reset.session, []uint32{reset.id}, reset.id+1
	if server.sendReliably(opHardResetServer, nil) == nil {
		_ = tls.Server(server, config).Handshake()
	}
}

// oneClient is a UDP server's side of its conversation with one client.
type oneClient struct {
	*net.UDPConn
	client   *net.UDPAddr
	packets  chan []byte
	deadline time.Time
}

func (c *oneClient) Read(into []byte) (int, error) {
	select {
	case data := <-c.packets:
		return copy(into, data), nil
	case <-time.After(time.Until(c.deadline)):
		return 0, os.ErrDeadlineExceeded
	}
}
func (c *oneClient) Write(data []byte) (int, error)    { return c.WriteToUDP(data, c.client) }
func (c *oneClient) SetDeadline(t time.Time) error     { c.deadline = t; return nil }
func (c *oneClient) SetReadDeadline(t time.Time) error { return c.SetDeadline(t) }
func (c *oneClient) Close() error                      { return nil } // the socket is everyone's

// startServer starts a made-up OpenVPN server and gives its address.
func startServer(t *testing.T, network string, protect *Protection) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	config := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}}

	if network == "tcp" {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { listener.Close() })
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				go answer(conn, true, protect, config)
			}
		}()
		return listener.Addr().String()
	}
	socket, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { socket.Close() })
	go func() {
		clients := map[string]*oneClient{}
		for {
			data := make([]byte, 4096)
			n, from, err := socket.ReadFromUDP(data)
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil {
				continue // Windows: an earlier client has gone
			}
			client := clients[from.String()]
			if client == nil {
				client = &oneClient{UDPConn: socket, client: from, packets: make(chan []byte, 100)}
				clients[from.String()] = client
				go answer(client, false, protect, config)
			}
			select {
			case client.packets <- data[:n]:
			default: // lost, as UDP packets can be
			}
		}
	}()
	return socket.LocalAddr().String()
}

// The TLS scan tells a server that has gone silent from one that refuses, so an
// opening packet nobody answers has to be recognisable as a timeout.
func TestSilenceIsATimeout(t *testing.T) {
	silent, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	conn, err := net.Dial("udp", silent.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, err = Connect(conn, false, 50*time.Millisecond, nil)
	var timeout net.Error
	if !errors.Is(err, ErrNoReply) || !errors.As(err, &timeout) || !timeout.Timeout() {
		t.Errorf("%v", err)
	}
}

// TestServerFound: over UDP or TCP, and however the server uses its key, the
// scan finds out how and then gives an ordinary TLS report.
func TestServerFound(t *testing.T) {
	key := &Key{}
	for i := range key.shared {
		key.shared[i] = byte(i) // so its four parts differ
	}
	ways := Protections(key)
	for _, c := range []struct {
		name, network string
		protect       *Protection
		key           any
		chosen        bool
		service       string
	}{
		{"UDP, no key", "udp", nil, nil, false, "OpenVPN over UDP (TLS control channel)"},
		{"TCP, no key", "tcp", nil, nil, true, "OpenVPN over TCP (TLS control channel)"},
		{"tls-crypt", "tcp", &ways[0], key, true, "OpenVPN over TCP with tls-crypt (TLS control channel)"},
		{"tls-auth, usual direction", "tcp", &ways[2], key, true, "OpenVPN over TCP with tls-auth SHA256 (TLS control channel)"},
		{"tls-auth, other direction", "tcp", &ways[9], key, true, "OpenVPN over TCP with tls-auth SHA512 (TLS control channel)"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			report := &netreport.Server{}
			_, err := Carrier{}.Scan(report, protocol.Target{Address: startServer(t, c.network, c.protect), Host: "127.0.0.1", Timeout: time.Second, Key: c.key, Chosen: c.chosen})
			if err != nil {
				t.Fatal(err)
			}
			detection := "OpenVPN answered (tried because of the port number)"
			if c.chosen {
				detection = "OpenVPN answered"
			}
			if report.Service != c.service || report.ProtocolDetection != detection || report.Protocol != netreport.ProtocolTLS || report.Target.Transport != c.network {
				t.Errorf("service %q, detection %q, protocol %q, transport %q", report.Service, report.ProtocolDetection, report.Protocol, report.Target.Transport)
			}
			if report.TLS == nil || len(report.TLS.Certificates) != 1 {
				t.Errorf("TLS report %+v", report.TLS)
			}
		})
	}
}

// TestNoServerFound: the reason has what each way of connecting said, once,
// and whether a key was tried. Every connection is closed.
func TestNoServerFound(t *testing.T) {
	for _, c := range []struct {
		key         any
		connections int
		want        string
	}{
		{nil, 2, "no OpenVPN server at made.up:1194; over udp: "},
		{&Key{}, 20, "no OpenVPN server at made.up:1194 answered with this key, tried as tls-crypt and tls-auth; over udp: "},
	} {
		server := &connecttest.Server{Says: []string{""}}
		report := &netreport.Server{}
		_, err := Carrier{}.Scan(report, protocol.Target{Address: "made.up:1194", Via: server, Timeout: time.Second, Key: c.key})
		if err == nil || !strings.HasPrefix(err.Error(), c.want) || strings.Count(err.Error(), "; over ") != 2 || !strings.Contains(err.Error(), "; over tcp: ") {
			t.Errorf("%v, want %q", err, c.want)
		}
		if report.TLS != nil || report.Service != "" {
			t.Errorf("reported all the same: %+v", report)
		}
		if len(server.Conns) != c.connections {
			t.Errorf("%d connections, want %d", len(server.Conns), c.connections)
		}
		for i, conn := range server.Conns {
			if !conn.Closed {
				t.Errorf("connection %d left open", i)
			}
		}
	}
	_, err := Carrier{}.Scan(&netreport.Server{}, protocol.Target{Via: &connecttest.Server{}})
	if err == nil || strings.Count(err.Error(), connecttest.ErrDial.Error()) != 2 {
		t.Errorf("cannot connect: %v", err)
	}
}

// overTCP is a packet as sent over TCP.
func overTCP(p packet) string {
	data := p.bytes()
	return string([]byte{byte(len(data) >> 8), byte(len(data))}) + string(data)
}

// TestConnectOverTCP: anything before the server's reset is passed over, and
// the connection then carries on from the reset's number.
func TestConnectOverTCP(t *testing.T) {
	reset := packet{opcode: opHardResetServer, session: [8]byte{7}, acks: []uint32{0}, remote: [8]byte{1}, id: 5}
	says := overTCP(packet{opcode: opAck, session: [8]byte{6}}) + overTCP(reset) +
		overTCP(packet{opcode: opControl, session: [8]byte{7}, id: 6, payload: []byte("TLS")})
	open := func(server *connecttest.Server, protect *Protection) (*Conn, error) {
		conn, _ := server.Dial("tcp", "", 0)
		return Connect(conn, true, time.Second, protect)
	}
	conn, err := open(&connecttest.Server{Says: []string{says}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if conn.remote != reset.session || conn.nextID != 6 || len(conn.unacked) != 0 || !reflect.DeepEqual(conn.received, []uint32{5}) || conn.session == [8]byte{} {
		t.Errorf("%+v", conn)
	}
	buffer := make([]byte, 10)
	if n, err := conn.Read(buffer); err != nil || string(buffer[:n]) != "TLS" {
		t.Errorf("read %q, %v", buffer[:n], err)
	}
	for length := range len(says) - len("??TLS") - 13 - 1 { // less the packet after the reset
		if _, err := open(&connecttest.Server{Says: []string{says[:length]}}, nil); !errors.Is(err, ErrNoReply) || !strings.Contains(err.Error(), "EOF") {
			t.Fatalf("after %d bytes: %v", length, err)
		}
	}
	if _, err := open(&connecttest.Server{Says: []string{says}, Writes: -1}, nil); !errors.Is(err, connecttest.ErrWrite) {
		t.Errorf("cannot send: %v", err)
	}

	// Each connection numbers its protected packets from 1, and leaves the
	// caller's own copy alone.
	protect := Protections(&Key{})[0]
	protect.replayID = 41
	for range 2 {
		server := &connecttest.Server{Says: []string{says}}
		if _, err := open(server, &protect); err == nil {
			t.Error("a server without the key was accepted")
		}
		if sent := server.Conns[0].Sent.Bytes(); sent[2+headerSize+3] != 1 {
			t.Errorf("number % x", sent[2+headerSize:][:4])
		}
	}
	if protect.replayID != 41 {
		t.Errorf("the caller's count is %d", protect.replayID)
	}
}

// TestCannotSend: a write that fails part-way says how much was sent, and a
// packet that cannot be acknowledged ends the reading.
func TestCannotSend(t *testing.T) {
	raw, _ := (&connecttest.Server{Says: []string{overTCP(packet{opcode: opControl, session: [8]byte{7}, id: 1, payload: []byte("x")})}, Writes: 1}).Dial("tcp", "", 0)
	conn := &Conn{Conn: raw, stream: true, remote: [8]byte{7}, nextID: 1, unacked: map[uint32]packet{}, early: map[uint32][]byte{}}
	if n, err := conn.Write(make([]byte, 2*maxPayload)); n != maxPayload || !errors.Is(err, connecttest.ErrWrite) {
		t.Errorf("wrote %d, %v", n, err)
	}
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, connecttest.ErrWrite) {
		t.Errorf("read: %v", err)
	}
}

// TestTooFarAhead: a packet far ahead of the next is neither kept nor
// acknowledged, so an honest server sends it again.
func TestTooFarAhead(t *testing.T) {
	c, send, server := udpPair(t)
	control := func(id uint32) packet {
		return packet{opcode: opControl, session: c.remote, id: id, payload: []byte("x")}
	}
	send(control(1 + maxEarly))
	send(control(maxEarly)) // the last that is kept
	send(control(1))
	if _, err := c.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	if len(c.early) != 1 || c.early[maxEarly] == nil {
		t.Errorf("kept %v", c.early)
	}
	for _, want := range []uint32{maxEarly, 1} {
		buffer := make([]byte, 100)
		_ = server.SetReadDeadline(time.Now().Add(time.Second))
		n, err := server.Read(buffer)
		if err != nil {
			t.Fatal(err)
		}
		if p, err := parse(buffer[:n]); err != nil || len(p.acks) != 1 || p.acks[0] != want {
			t.Errorf("acknowledged %+v, want %d", p, want)
		}
	}
}

// TestKeyFileMissing: the reason is that there is no file.
func TestKeyFileMissing(t *testing.T) {
	if _, err := LoadKey(t.TempDir() + "/none"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("%v", err)
	}
}

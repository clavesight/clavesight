package openvpn

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"
)

// standIn is the server's side of a UDP socket for one client. It loses
// the first packet it receives, to exercise resending.
type standIn struct {
	*net.UDPConn
	client *net.UDPAddr
	lost   bool
}

func (s *standIn) Read(b []byte) (int, error) {
	for {
		n, from, err := s.ReadFromUDP(b)
		if err != nil || s.lost {
			s.client = from
			return n, err
		}
		s.lost = true
	}
}

func (s *standIn) Write(b []byte) (int, error) { return s.WriteToUDP(b, s.client) }

func TestTLSThroughOpenVPN(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "vpn.test"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	listener, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	listener.SetDeadline(time.Now().Add(10 * time.Second))
	done := make(chan error, 1)
	go func() {
		server := &Conn{Conn: &standIn{UDPConn: listener}, unacked: map[uint32]packet{}, early: map[uint32][]byte{},
			session: [8]byte{9}, deadline: time.Now().Add(10 * time.Second)}
		reset, err := server.receive()
		if err != nil {
			done <- err
			return
		}
		server.remote, server.received, server.nextID = reset.session, []uint32{reset.id}, reset.id+1
		if err := server.sendReliably(opHardResetServer, nil); err != nil {
			done <- err
			return
		}
		done <- tls.Server(server, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}).Handshake()
	}()

	raw, err := net.Dial("udp", listener.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	conn, err := Connect(raw, false, 10*time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	client := tls.Client(conn, &tls.Config{InsecureSkipVerify: true})
	if err := client.Handshake(); err != nil {
		t.Fatal(err)
	}
	if got := client.ConnectionState().PeerCertificates[0].Subject.CommonName; got != "vpn.test" {
		t.Errorf("certificate %q", got)
	}
}

// TestRefusedOfferIsGivenUpQuickly: a server on the same machine that
// answers the opening packet and then says nothing, as OpenVPN does to a
// ClientHello it refuses, must be given up on after about a second and a
// half, not three.
func TestRefusedOfferIsGivenUpQuickly(t *testing.T) {
	listener, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	listener.SetDeadline(time.Now().Add(10 * time.Second))
	go func() {
		server := &Conn{Conn: &standIn{UDPConn: listener, lost: true}, unacked: map[uint32]packet{}, early: map[uint32][]byte{},
			session: [8]byte{9}, deadline: time.Now().Add(10 * time.Second)}
		reset, err := server.receive()
		if err != nil {
			return
		}
		server.remote, server.received, server.nextID = reset.session, []uint32{reset.id}, reset.id+1
		server.sendReliably(opHardResetServer, nil)
		for { // read and ignore everything else
			if _, err := server.receive(); err != nil {
				return
			}
		}
	}()

	raw, err := net.Dial("udp", listener.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	conn, err := Connect(raw, false, 10*time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	conn.Write([]byte("a ClientHello the server refuses"))
	start := time.Now()
	if _, err := conn.Read(make([]byte, 10)); err == nil {
		t.Fatal("read succeeded from a silent server")
	}
	if took := time.Since(start); took < 1400*time.Millisecond || took > 2300*time.Millisecond {
		t.Errorf("gave up after %v, want about a second and a half", took)
	}
}

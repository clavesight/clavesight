package listener

// These tests run the listener on a local port and connect real clients to
// it, one after another: Go's TLS client, Go's SSH client, an SSH client
// that waits for the server to speak first, and a client speaking neither
// protocol.

import (
	"bufio"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/clavesight/clavesight/internal/data/report/ikereport"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/judge"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/scan/protocols/starttls"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// kexInitPacket builds a minimal unencrypted SSH packet holding a KEXINIT
// with one key exchange method and one host key algorithm.
func kexInitPacket(kex, hostKey string) []byte {
	payload := []byte{20}                          // KEXINIT
	payload = append(payload, make([]byte, 16)...) // random cookie
	lists := []string{kex, hostKey, "aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""}
	for _, list := range lists {
		payload = binary.BigEndian.AppendUint32(payload, uint32(len(list)))
		payload = append(payload, list...)
	}
	payload = append(payload, 0, 0, 0, 0, 0) // first_kex_packet_follows, reserved

	padding := 8 - (len(payload)+5)%8
	if padding < 4 {
		padding += 8
	}
	packet := binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)+padding))
	packet = append(packet, byte(padding))
	packet = append(packet, payload...)
	return append(packet, make([]byte, padding)...)
}

func TestServeDetectsEachClient(t *testing.T) {
	detectionWait = 200 * time.Millisecond

	socket, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	address := socket.Addr().String()

	// The clients connect one at a time, each after the last has finished.
	go func() {
		// 1. A TLS client.
		if conn, err := net.Dial("tcp", address); err == nil {
			_ = tls.Client(conn, &tls.Config{ServerName: "listener.test"}).Handshake()
			conn.Close()
		}

		// 2. An SSH client that sends its banner straight away.
		if conn, err := net.Dial("tcp", address); err == nil {
			config := &ssh.ClientConfig{User: "test", HostKeyCallback: ssh.InsecureIgnoreHostKey()}
			_, _, _, _ = ssh.NewClientConn(conn, address, config)
			conn.Close()
		}

		// 3. An SSH client that waits for the server's banner first.
		if conn, err := net.Dial("tcp", address); err == nil {
			_, _ = bufio.NewReader(conn).ReadString('\n')
			_, _ = conn.Write([]byte("SSH-2.0-PatientClient\r\n"))
			_, _ = conn.Write(kexInitPacket("mlkem768x25519-sha256", "ssh-ed25519"))
			_, _ = conn.Read(make([]byte, 1)) // wait for the hang-up
			conn.Close()
		}

		// 4. A client speaking plain HTTP.
		if conn, err := net.Dial("tcp", address); err == nil {
			_, _ = conn.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
			_, _ = conn.Read(make([]byte, 1))
			conn.Close()
		}
	}()

	reports := []*netreport.Client{}
	err = Serve(socket, Options{Count: 4, Timeout: 5 * time.Second}, func(report *netreport.Client) error {
		judge.Client(policy.Default(list.All()), report) // as "clavesight listen" does
		reports = append(reports, report)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(reports) != 4 {
		t.Fatalf("got %d reports, want 4", len(reports))
	}

	// 1. TLS, classified by the policy.
	r := reports[0]
	if r.Mode != "client" || r.Protocol != ProtocolTLS || r.TLS == nil || r.SSH != nil {
		t.Fatalf("client 1: %+v", r)
	}
	if r.TLS.ServerNameRequested != "listener.test" || len(r.TLS.Problems) != 0 {
		t.Errorf("client 1: server name %q, problems %v", r.TLS.ServerNameRequested, r.TLS.Problems)
	}
	if len(r.TLS.Groups) == 0 || r.Verdicts.Of("tls").Of(tlsreport.PartGroup, r.TLS.Groups[0].Name).Classification == "" {
		t.Errorf("client 1: groups not classified: %+v", r.TLS.Groups)
	}
	if r.Client.IPAddress != "127.0.0.1" || r.Verdicts.Policy == nil {
		t.Errorf("client 1: client %+v, policy %+v", r.Client, r.Verdicts.Policy)
	}

	// 2. SSH, detected from the banner.
	r = reports[1]
	if r.Protocol != subject.ProtocolSSH || r.SSH == nil || !strings.Contains(r.ProtocolDetection, "banner") {
		t.Fatalf("client 2: %+v", r)
	}
	if !strings.HasPrefix(r.SSH.ClientBanner, "SSH-2.0-Go") || len(r.SSH.KeyExchange) == 0 || r.Verdicts.Of("ssh").Of(sshreport.PartKeyExchange, r.SSH.KeyExchange[0].Name).Classification == "" {
		t.Errorf("client 2: %+v", r.SSH)
	}

	// 3. SSH, detected because the client waited.
	r = reports[2]
	if r.Protocol != subject.ProtocolSSH || r.SSH == nil || !strings.Contains(r.ProtocolDetection, "sent nothing") {
		t.Fatalf("client 3: %+v", r)
	}
	if r.SSH.ClientBanner != "SSH-2.0-PatientClient" || r.Introduced != r.SSH.ClientBanner || len(r.SSH.KeyExchange) != 1 || r.SSH.KeyExchange[0].Name != "mlkem768x25519-sha256" {
		t.Errorf("client 3: %+v", r.SSH)
	}

	// 4. Neither: no protocol report, and a problem saying why.
	r = reports[3]
	if r.TLS != nil || r.SSH != nil || len(r.Problems) != 1 || !strings.Contains(r.Problems[0], "does not recognise") {
		t.Errorf("client 4: %+v", r)
	}
}

func TestServeRejectsOtherProtocols(t *testing.T) {
	socket, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	err = Serve(socket, Options{Protocol: "gopher"}, func(*netreport.Client) error { return nil })
	if err == nil || !strings.Contains(err.Error(), "does not support the protocol") {
		t.Errorf("err = %v", err)
	}
}

// TestServeSTARTTLSClients connects clavesight's own STARTTLS client code
// (starttls.Negotiate, tested against real servers) for each protocol, and
// checks that the listener plays the server and reads the ClientHello.
// Protocols whose clients speak first are detected automatically; the
// others are given with Protocol, as --protocol would.
func TestServeSTARTTLSClients(t *testing.T) {
	detectionWait = 200 * time.Millisecond
	detectedFromBytes := map[string]bool{
		starttls.LDAP: true, starttls.RDP: true, starttls.Postgres: true, starttls.MSSQL: true, starttls.XMPP: true,
	}

	for _, p := range starttls.Protocols() {
		if !p.CanAccept() {
			continue // scanning only
		}
		protocol := p.Name
		socket, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		address := socket.Addr().String()
		go func() {
			conn, err := net.Dial("tcp", address)
			if err != nil {
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			if ready, err := starttls.Negotiate(conn, protocol, "chat.test"); err == nil {
				_ = tls.Client(ready, &tls.Config{InsecureSkipVerify: true}).Handshake()
			}
		}()

		options := Options{Count: 1, Timeout: 5 * time.Second}
		if !detectedFromBytes[protocol] {
			options.Protocol = protocol
		}
		var report *netreport.Client
		err = Serve(socket, options, func(r *netreport.Client) error { report = r; return nil })
		socket.Close()
		if err != nil {
			t.Fatalf("%s: %v", protocol, err)
		}

		if report.Protocol != ProtocolTLS || report.StartTLS != protocol || report.TLS == nil {
			t.Errorf("%s: protocol %q, starttls %q, problems %v, transcript %v", protocol, report.Protocol, report.StartTLS, report.Problems, report.StartTLSTranscript)
			continue
		}
		if len(report.TLS.Problems) != 0 || len(report.TLS.Groups) == 0 {
			t.Errorf("%s: TLS problems %v, groups %v", protocol, report.TLS.Problems, report.TLS.Groups)
		}
		if detectedFromBytes[protocol] && !strings.Contains(report.ProtocolDetection, "detected from") {
			t.Errorf("%s: detection %q", protocol, report.ProtocolDetection)
		}
		if len(report.StartTLSTranscript) < 2 {
			t.Errorf("%s: transcript %v", protocol, report.StartTLSTranscript)
		}
		// XMPP: the domain the client asked for is in the transcript.
		if protocol == starttls.XMPP && !strings.Contains(strings.Join(report.StartTLSTranscript, " "), "chat.test") {
			t.Errorf("XMPP transcript lacks the domain: %v", report.StartTLSTranscript)
		}
	}
}

// TestSilentClientOnMailPort checks that a silent client is taken to be an
// SMTP client when listening on port 25 (the port table), and an SSH
// client elsewhere.
func TestSilentClientOnMailPort(t *testing.T) {
	detectionWait = 100 * time.Millisecond
	for port, want := range map[string]string{"25": starttls.SMTP, "143": starttls.IMAP, "2222": subject.ProtocolSSH} {
		socket, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		clientSide, err := net.Dial("tcp", socket.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		serverSide, err := socket.Accept()
		if err != nil {
			t.Fatal(err)
		}
		protocol, how, err := detectProtocol(serverSide, bufio.NewReader(serverSide), ProtocolAuto, port)
		if err != nil || protocol != want {
			t.Errorf("port %s: got %q (%s), %v; want %q", port, protocol, how, err, want)
		}
		clientSide.Close()
		serverSide.Close()
		socket.Close()
	}
}

// ikeRequest builds a small IKEv2 IKE_SA_INIT request by hand: one
// proposal (AES-GCM-16 with a 256-bit key, HMAC-SHA2-256, Curve25519)
// and a 32-byte Curve25519 key.
func ikeRequest(spi byte) []byte {
	transform := func(more, transformType byte, id uint16, attributes []byte) []byte {
		t := []byte{more, 0, 0, byte(8 + len(attributes)), transformType, 0, byte(id >> 8), byte(id)}
		return append(t, attributes...)
	}
	transforms := transform(3, 1, 20, []byte{0x80, 14, 0x01, 0x00}) // key length 256
	transforms = append(transforms, transform(3, 2, 5, nil)...)
	transforms = append(transforms, transform(0, 4, 31, nil)...)
	proposal := append([]byte{0, 0, 0, byte(8 + len(transforms)), 1, 1, 0, 3}, transforms...)

	sa := append([]byte{34, 0, 0, byte(4 + len(proposal))}, proposal...) // next payload: KE
	ke := append([]byte{0, 0, 0, 40, 0, 31, 0, 0}, make([]byte, 32)...)  // no next payload
	body := append(sa, ke...)

	header := []byte{spi, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0, 0, 0, 0, 0, 33, 0x20, 34, 0x08, 0, 0, 0, 0}
	header = binary.BigEndian.AppendUint32(header, uint32(28+len(body)))
	return append(header, body...)
}

func TestServeIKE(t *testing.T) {
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()

	client, err := net.Dial("udp", socket.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))

	replies := make(chan int, 3)
	go func() {
		buffer := make([]byte, 1500)
		// First client, sent twice (as after a lost reply), then a
		// second client. All three get an answer; two are reported.
		for _, request := range [][]byte{ikeRequest(1), ikeRequest(1), ikeRequest(9)} {
			client.Write(request)
			n, err := client.Read(buffer)
			if err != nil {
				return
			}
			replies <- n
		}
	}()

	reports := []*netreport.Client{}
	err = ServeUDP(socket, Options{Protocol: subject.ProtocolIKE, Count: 2}, func(r *netreport.Client) error {
		judge.Client(policy.Default(list.All()), r)
		reports = append(reports, r)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(reports) != 2 {
		t.Fatalf("got %d reports, want 2", len(reports))
	}
	for i := 0; i < 3; i++ {
		select {
		case n := <-replies:
			if n != 36 { // header and one NO_PROPOSAL_CHOSEN notify
				t.Errorf("reply %d is %d bytes", i+1, n)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("reply %d did not arrive", i+1)
		}
	}

	r := reports[0]
	if r.Protocol != subject.ProtocolIKE || r.IKE == nil || r.Client.IPAddress != "127.0.0.1" {
		t.Fatalf("report: %+v", r)
	}
	if len(r.IKE.Problems) != 0 || len(r.IKE.Proposals) != 1 {
		t.Fatalf("IKE report: %+v", r.IKE)
	}
	encryption := r.IKE.Proposals[0].Encryption
	if len(encryption) != 1 || encryption[0].Name != "AES-GCM-16 (256-bit key)" || r.Verdicts.Of("ike").Of(ikereport.PartProposalEncryption,
		ikereport.ProposalItem(r.IKE.Proposals[0].Number, encryption[0].Name)).Classification == "" {
		t.Errorf("encryption: %+v", encryption)
	}
	if r.IKE.KeyExchangeSent == nil || r.IKE.KeyExchangeSent.Name != "Curve25519" {
		t.Errorf("key sent: %+v", r.IKE.KeyExchangeSent)
	}
}

func TestUsesUDP(t *testing.T) {
	tests := []struct {
		protocol, port string
		want           bool
	}{
		{subject.ProtocolIKE, "20500", true},
		{ProtocolAuto, "500", true},
		{ProtocolAuto, "4500", true},
		{ProtocolAuto, "443", false},
		{ProtocolTLS, "500", false},
	}
	for _, test := range tests {
		if got := UsesUDP(test.protocol, test.port); got != test.want {
			t.Errorf("UsesUDP(%q, %q) = %v", test.protocol, test.port, got)
		}
	}
}

// failingListener's first Accept fails with an ordinary error (such as "too
// many open files"); the second says the listener is closed.
type failingListener struct{ calls int }

func (l *failingListener) Accept() (net.Conn, error) {
	l.calls++
	if l.calls == 1 {
		return nil, errors.New("too many open files")
	}
	return nil, net.ErrClosed
}
func (l *failingListener) Close() error   { return nil }
func (l *failingListener) Addr() net.Addr { return &net.TCPAddr{Port: 1} }

// A passing Accept error does not end listening mode; a closed listener does.
func TestServeCarriesOnAfterAcceptError(t *testing.T) {
	old := acceptRetryWait
	acceptRetryWait = time.Millisecond
	defer func() { acceptRetryWait = old }()
	l := &failingListener{}
	err := Serve(l, Options{Count: 0}, func(*netreport.Client) error { return nil })
	if !errors.Is(err, net.ErrClosed) || l.calls != 2 {
		t.Errorf("error %v after %d calls", err, l.calls)
	}
}

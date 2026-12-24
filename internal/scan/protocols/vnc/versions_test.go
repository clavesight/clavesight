package vnc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/coverage"
	"github.com/clavesight/clavesight/internal/data/report/vncreport"
)

// serve runs one conversation on each connection made to a new local port,
// and counts the connections.
func serve(t *testing.T, talk func(number int32, conn net.Conn)) (string, *atomic.Int32) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	count := new(atomic.Int32)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			number := count.Add(1)
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				talk(number, conn)
			}()
		}
	}()
	return listener.Addr().String(), count
}

func scan(address, host string) (*Scanner, func() (types []string, problems string)) {
	s := &Scanner{Address: address, Host: host, Timeout: time.Second}
	return s, func() ([]string, string) {
		report, _ := s.Scan()
		names := []string{}
		for _, entry := range report.SecurityTypes {
			names = append(names, entry.Name)
		}
		return names, strings.Join(report.Problems, "\n")
	}
}

// TestOldVersions: the answer names a version the server has, and version
// 3.3 (as anything below 3.7 is treated) sends one number, not a list.
func TestOldVersions(t *testing.T) {
	for _, test := range []struct {
		greeting, answer, version string
		sends                     []byte
		types                     []string
		problem                   string
	}{
		{"RFB 003.003\n", "RFB 003.003\n", "3.3", []byte{0, 0, 0, 2}, []string{"VNC password"}, ""},
		{"RFB 003.005\n", "RFB 003.003\n", "3.5", []byte{0, 0, 0, 1}, []string{"None"}, ""},
		{"RFB 003.003\n", "RFB 003.003\n", "3.3", []byte("\x00\x00\x00\x00\x00\x00\x00\x07too bad"), nil, "refused the connection: too bad"},
		{"RFB 003.003\n", "RFB 003.003\n", "3.3", []byte{0, 0}, nil, "EOF"},
		{"RFB 003.007\n", "RFB 003.007\n", "3.7", []byte{1, 2}, []string{"VNC password"}, ""},
		{"RFB 003.889\n", "RFB 003.008\n", "3.889", []byte{1, 2}, []string{"VNC password"}, ""}, // Apple
		{"RFB 004.001\n", "RFB 003.008\n", "4.1", []byte{1, 2}, []string{"VNC password"}, ""},   // RealVNC
		{"RFB 005.007\n", "RFB 003.008\n", "5.7", []byte{1, 2}, []string{"VNC password"}, ""},
		{"RFB 003.008\n", "RFB 003.008\n", "3.8", []byte{0}, nil, "no reason given"},
		{"RFB 003.008\n", "RFB 003.008\n", "3.8", []byte{0, 0, 0, 0, 9, 'x'}, nil, "no reason given"},
		{"HTTP/1.1 400", "", "", nil, nil, "not from a VNC server"},
	} {
		answered := make(chan string, 1)
		address, _ := serve(t, func(_ int32, conn net.Conn) {
			io.WriteString(conn, test.greeting)
			answer := make([]byte, 12)
			n, _ := io.ReadFull(conn, answer)
			answered <- string(answer[:n])
			conn.Write(test.sends)
		})
		report, throughTLS := (&Scanner{Address: address, Timeout: time.Second}).Scan()
		if got := <-answered; got != test.answer {
			t.Errorf("%q: answered %q", test.greeting, got)
		}
		names := []string{}
		for _, entry := range report.SecurityTypes {
			names = append(names, entry.Name)
		}
		if report.ProtocolVersion != test.version || !slices.Equal(names, test.types) || report.Offered != strings.Join(test.types, ", ") {
			t.Errorf("%q: version %q, types %q, offered %q", test.greeting, report.ProtocolVersion, names, report.Offered)
		}
		problems := strings.Join(report.Problems, "\n")
		if (problems == "") != (test.problem == "") || !strings.Contains(problems, test.problem) {
			t.Errorf("%q: problems %q, want %q", test.greeting, problems, test.problem)
		}
		if slices.Contains(report.Incomplete, coverage.NotTested) != (test.problem != "") {
			t.Errorf("%q: incomplete %v", test.greeting, report.Incomplete)
		}
		if throughTLS != nil || len(report.Notes) != 0 {
			t.Errorf("%q: TLS reported", test.greeting)
		}
	}
}

// veNCrypt plays a server with VeNCrypt up to its list of subtypes.
func veNCrypt(conn net.Conn, subtypes ...uint32) {
	io.WriteString(conn, "RFB 003.008\n")
	readBytes(conn, 12)
	conn.Write([]byte{2, 19, 2})
	readBytes(conn, 1)
	sendSubtypes(conn, subtypes...)
}

// sendSubtypes is VeNCrypt's own exchange, once the type is chosen.
func sendSubtypes(conn net.Conn, subtypes ...uint32) {
	conn.Write([]byte{0, 2})
	readBytes(conn, 2)
	list := []byte{0, byte(len(subtypes))}
	for _, subtype := range subtypes {
		list = binary.BigEndian.AppendUint32(list, subtype)
	}
	conn.Write(list)
}

// TestTLSInsideVeNCrypt: one connection is enough for the list and the
// handshake, which gives the certificate and the group; the certificate is
// checked against the host name, and the server is asked for that name.
func TestTLSInsideVeNCrypt(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "vnc.test"}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ host, serverName, asked string }{
		{"vnc.test", "", "vnc.test"}, {"vnc.test", "other.test", "other.test"}, {"192.0.2.1", "", ""}, {"fe80::1%eth0", "", ""},
	} {
		asked, chosen := make(chan string, 1), make(chan uint32, 1)
		config := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
		config.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			asked <- hello.ServerName
			return nil, nil
		}
		address, count := serve(t, func(_ int32, conn net.Conn) {
			veNCrypt(conn, 258, 261, 30) // TLSVnc, X509Vnc and Apple's type
			subtype, _ := readUint32(conn)
			chosen <- subtype
			conn.Write([]byte{1})
			_ = tls.Server(conn, config).Handshake()
		})
		report, throughTLS := (&Scanner{Address: address, Host: test.host, ServerName: test.serverName, Timeout: time.Second}).Scan()
		if throughTLS == nil {
			t.Fatalf("%s: no TLS result: %q", test.host, report.Problems)
		}
		if got := <-asked; got != test.asked || <-chosen != 261 {
			t.Errorf("%s: asked for name %q, want %q", test.host, got, test.asked)
		}
		if len(throughTLS.Certificates) != 1 || len(throughTLS.KeyExchange.TLS13Groups) != 1 || len(report.Notes) != 1 {
			t.Errorf("%s: %+v, notes %q", test.host, throughTLS, report.Notes)
		}
		// The type found only inside VeNCrypt is asked about too: one
		// more connection, which this server treats like the first.
		if got := count.Load(); got != 2 {
			t.Errorf("%s: %d connections", test.host, got)
		}
	}
}

// TestVeNCryptGoingWrong: what was read before the failure is kept, and the
// reason is given.
func TestVeNCryptGoingWrong(t *testing.T) {
	for _, test := range []struct {
		name    string
		talk    func(net.Conn)
		types   []string
		problem string
	}{
		{"another version of VeNCrypt", func(conn net.Conn) {
			io.WriteString(conn, "RFB 003.008\n")
			readBytes(conn, 12)
			conn.Write([]byte{2, 19, 2})
			readBytes(conn, 1)
			conn.Write([]byte{0, 1})
			readBytes(conn, 2)
			conn.Write([]byte{1})
		}, []string{"VNC password"}, "does not speak VeNCrypt 0.2"},
		{"list cut short", func(conn net.Conn) {
			io.WriteString(conn, "RFB 003.008\n")
			readBytes(conn, 12)
			conn.Write([]byte{2, 19, 2})
			readBytes(conn, 1)
			conn.Write([]byte{0, 2})
			readBytes(conn, 2)
			conn.Write([]byte{0, 2, 0, 0, 1, 2, 0})
		}, []string{"VNC password"}, vncreport.SubtypesProblem},
		{"subtype refused", func(conn net.Conn) {
			veNCrypt(conn, 260)
			readBytes(conn, 4)
			conn.Write([]byte{0})
		}, []string{"VeNCrypt X509None", "VNC password"}, "the server refused the subtype"},
	} {
		address, _ := serve(t, func(_ int32, conn net.Conn) { test.talk(conn) })
		_, run := scan(address, "vnc.test")
		types, problems := run()
		if !slices.Equal(types, test.types) || !strings.Contains(problems, test.problem) {
			t.Errorf("%s: types %q, problems %q", test.name, types, problems)
		}
	}
}

// TestKeyNoLongerOffered: the second connection may be told something else.
func TestKeyNoLongerOffered(t *testing.T) {
	address, _ := serve(t, func(number int32, conn net.Conn) {
		io.WriteString(conn, "RFB 003.008\n")
		readBytes(conn, 12)
		if number == 1 {
			conn.Write([]byte{1, 30})
		} else {
			conn.Write([]byte{1, 2})
		}
	})
	report, _ := (&Scanner{Address: address, Timeout: time.Second}).Scan()
	if len(report.Problems) != 1 || !strings.Contains(report.Problems[0], "no longer offered") {
		t.Errorf("problems %q", report.Problems)
	}
	if len(report.SecurityTypes) != 1 || report.SecurityTypes[0].KeyBits != 0 {
		t.Errorf("types %+v", report.SecurityTypes)
	}
}

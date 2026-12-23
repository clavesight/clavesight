package tlsscan

import (
	"crypto/tls"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// alteredServer is a TLS server whose connections are changed by "alter".
func alteredServer(t *testing.T, config *tls.Config, alter func(net.Conn) net.Conn) string {
	t.Helper()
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
			go func() {
				defer conn.Close()
				if config == nil {
					alter(conn)
					return
				}
				_ = tls.Server(alter(conn), config).Handshake()
			}()
		}
	}()
	return listener.Addr().String()
}

// resetsForAlert resets the connection where the server sends an alert, as
// Windows does (seen on Windows 10 and Windows Server 2022 and 2028).
type resetsForAlert struct{ net.Conn }

func (c resetsForAlert) Write(b []byte) (int, error) {
	if len(b) > 0 && b[0] == recordAlert {
		_ = c.Conn.(*net.TCPConn).SetLinger(0)
		c.Conn.Close()
		return 0, io.ErrClosedPipe
	}
	return c.Conn.Write(b)
}

// A server that accepts only post-quantum key exchange, and hangs up on every
// other offer without a word, is still seen to have TLS 1.3 and ML-KEM.
func TestPostQuantumOnlyServerThatHangsUp(t *testing.T) {
	config := testServerConfig(t)
	config.MinVersion, config.CurvePreferences = tls.VersionTLS13, []tls.CurveID{tls.X25519MLKEM768}
	address := alteredServer(t, config, func(conn net.Conn) net.Conn { return resetsForAlert{conn} })
	report := (&Scanner{Address: address, Host: "127.0.0.1", Timeout: 2 * time.Second}).Scan()
	checkNames(t, "groups", groupNames(report.KeyExchange.TLS13Groups), []string{"X25519MLKEM768"}, []string{"x25519"})
	if len(report.SignatureSchemes.TLS13) == 0 || len(report.Problems) != 0 {
		t.Errorf("signature schemes %v, problems %q", report.SignatureSchemes.TLS13, report.Problems)
	}
}

// nameWarning is the alert of a server that does not know the name asked for,
// but goes on (its level is 1, a warning, not 2).
var nameWarning = []byte{recordAlert, 3, 3, 0, 2, alertLevelWarning, alertUnrecognizedName}

// A warning about the server's name does not end the handshake.
func TestNameWarningIsNotARefusal(t *testing.T) {
	config := testServerConfig(t)
	config.MaxVersion = tls.VersionTLS12
	address := alteredServer(t, config, func(conn net.Conn) net.Conn {
		_, _ = conn.Write(nameWarning)
		return conn
	})
	report := (&Scanner{Address: address, Host: "localhost", Timeout: 2 * time.Second}).Scan()
	if len(report.CipherSuites) == 0 || len(report.KeyExchange.LegacyECDHECurves) == 0 {
		t.Errorf("the server was taken to refuse: %q", report.Problems)
	}
}

// If the server says nothing more, the warning was its answer. A second one
// is, too: a server cannot keep the scan reading with them.
func TestNameWarningAndNothingElse(t *testing.T) {
	for name, times := range map[string]int{"hangs up": 1, "repeats it": 2} {
		address := alteredServer(t, nil, func(conn net.Conn) net.Conn {
			_, _ = io.ReadAtLeast(conn, make([]byte, 4096), 5)
			_, _ = conn.Write([]byte(strings.Repeat(string(nameWarning), times)))
			return conn
		})
		if problems := scanProblems(address); !strings.Contains(problems, "--sni") {
			t.Errorf("%s: %s", name, problems)
		}
	}
}

package scanner

import (
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// countingMySQL starts a server that greets as MariaDB and counts the
// connections made to it.
func countingMySQL(t *testing.T) (address string, connections *atomic.Int32) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	connections = new(atomic.Int32)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			connections.Add(1)
			_, _ = conn.Write([]byte(mariaDBGreeting))
			conn.Close()
		}
	}()
	return listener.Addr().String(), connections
}

// A server that greets as MySQL is connected to once and left alone, on
// whatever port and with whatever protocol was chosen.
func TestStopAtMySQL(t *testing.T) {
	for _, protocol := range []string{ProtocolAuto, ProtocolTLS, "smtp"} {
		address, connections := countingMySQL(t)
		host, port, _ := net.SplitHostPort(address)
		_, err := Scan(Options{Host: host, Port: port, Protocol: protocol, Timeout: 2 * time.Second,
			StopAtMySQL: true, RedirectCheck: RedirectOff, QUICCheck: QUICCheckOff})
		if !errors.Is(err, ErrMySQLLeftAlone) {
			t.Errorf("protocol %q: error %v, want ErrMySQLLeftAlone", protocol, err)
		}
		if got := connections.Load(); got != 1 {
			t.Errorf("protocol %q: %d connections, want 1", protocol, got)
		}
	}
}

// Without the option the scan goes on as before, and a TLS server, which
// says nothing first, is scanned with it.
func TestStopAtMySQLLeavesOthersAlone(t *testing.T) {
	t.Parallel()
	address, _ := countingMySQL(t)
	host, port, _ := net.SplitHostPort(address)
	_, err := Scan(Options{Host: host, Port: port, Protocol: ProtocolAuto, Timeout: 2 * time.Second,
		RedirectCheck: RedirectOff, QUICCheck: QUICCheckOff})
	if errors.Is(err, ErrMySQLLeftAlone) {
		t.Error("the scan stopped without the option")
	}

	// A server that says nothing: stopAtMySQL gives nil after its wait.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := stopAtMySQL(nil, listener.Addr().String(), time.Second); err != nil {
		t.Errorf("a silent server: %v", err)
	}
	// And one with nothing listening is left for the scan to report.
	if err := stopAtMySQL(nil, "127.0.0.1:1", time.Second); err != nil {
		t.Errorf("a closed port: %v", err)
	}
}

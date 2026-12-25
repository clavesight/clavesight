package tlsscan

import (
	"crypto/tls"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// startSlowServer starts a server that waits "delay" after a client connects
// before it does anything, on its first "slowFirst" connections (a lookup
// that is slow once and then cached does this). If config is nil it never
// answers; if plain is not empty it sends that text (a greeting) and keeps
// the connection open. The number of connections is counted.
func startSlowServer(t *testing.T, config *tls.Config, plain string, delay time.Duration, slowFirst int32) (string, *atomic.Int32) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	connections := new(atomic.Int32)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			number := connections.Add(1)
			go func() {
				defer conn.Close()
				if number <= slowFirst {
					time.Sleep(delay)
				}
				switch {
				case config != nil:
					_ = tls.Server(conn, config).Handshake()
				case plain != "":
					_, _ = conn.Write([]byte(plain))
					time.Sleep(2 * time.Second)
				default:
					time.Sleep(2 * time.Second) // never answers
				}
			}()
		}
	}()
	return listener.Addr().String(), connections
}

// A TLS server that takes longer to answer than the timeout is scanned once
// the scan has waited for it, and the report says so.
func TestScanSlowServer(t *testing.T) {
	address, _ := startSlowServer(t, testServerConfig(t), "", 500*time.Millisecond, 5)
	report := (&Scanner{Address: address, Host: "localhost", Timeout: 200 * time.Millisecond}).Scan()
	if len(report.KeyExchange.TLS13Groups) == 0 {
		t.Fatalf("slow server not scanned: problems %v", report.Problems)
	}
	if !strings.Contains(strings.Join(report.Notes, "\n"), "slow to answer") {
		t.Errorf("notes %v, want one about the slow answer", report.Notes)
	}
}

// A server that never answers costs a few connections and one long wait, and
// the report suggests a longer timeout.
func TestScanSilentServer(t *testing.T) {
	address, connections := startSlowServer(t, nil, "", 0, 0)
	started := time.Now()
	report := (&Scanner{Address: address, Host: "localhost", Timeout: 200 * time.Millisecond}).Scan()
	if got := connections.Load(); got > 13 {
		t.Errorf("%d connections", got)
	}
	// The long wait is 1.2 seconds, and is made once, not for every way of asking.
	if time.Since(started) > 5*time.Second {
		t.Errorf("took %v", time.Since(started))
	}
	if !strings.Contains(strings.Join(report.Problems, "\n"), "--timeout") {
		t.Errorf("problems %v, want a suggestion of --timeout", report.Problems)
	}
}

// A server that greets in plain text after a delay is not slow TLS: the scan
// stops trying, leaving the caller to look at the greeting.
func TestScanLateGreetingIsNotSlowTLS(t *testing.T) {
	address, connections := startSlowServer(t, nil, "220 mail.example.com ESMTP\r\n", 600*time.Millisecond, 1000)
	s := &Scanner{Address: address, Host: "localhost", Timeout: 200 * time.Millisecond}
	report := s.Scan()
	if !s.plainText {
		t.Errorf("plain text not noticed: problems %v", report.Problems)
	}
	// Four version probes, one slow probe, and the step that tells the user.
	if got := connections.Load(); got > 7 {
		t.Errorf("%d connections", got)
	}
}

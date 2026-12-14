package scanner

import (
	"net"
	"strings"
	"testing"
	"time"
)

// startUDP starts a UDP stand-in on a free local port. If dtls is set, it
// answers every DTLS handshake record (first byte 22) with a fatal
// handshake_failure alert, the way a DTLS server refuses an offer. It
// ignores everything else, QUIC included.
func startUDP(t *testing.T, dtls bool) string {
	t.Helper()
	socket, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { socket.Close() })
	go func() {
		packet := make([]byte, 65535)
		for {
			n, from, err := socket.ReadFromUDP(packet)
			if err != nil {
				return
			}
			if dtls && n > 0 && packet[0] == 22 {
				// Alert record, DTLS 1.2, epoch 0, sequence 0, length 2:
				// fatal (2), handshake_failure (40).
				alert := []byte{21, 0xFE, 0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 2, 40}
				_, _ = socket.WriteToUDP(alert, from)
			}
		}
	}()
	_, port, _ := net.SplitHostPort(socket.LocalAddr().String())
	return port
}

func TestQUICFallsBackToDTLS(t *testing.T) {
	port := startUDP(t, true)
	report, err := Scan(Options{Host: "127.0.0.1", Port: port, Protocol: ProtocolQUIC, Timeout: 300 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if report.Protocol != ProtocolDTLS {
		t.Fatalf("protocol = %q, want dtls", report.Protocol)
	}
	if !strings.Contains(report.ProtocolDetection, "no QUIC answer, but a DTLS server answered") {
		t.Errorf("detection = %q", report.ProtocolDetection)
	}
	if !strings.HasPrefix(report.Service, "DTLS") {
		t.Errorf("service = %q", report.Service)
	}
}

func TestQUICSilentTriesDTLS(t *testing.T) {
	port := startUDP(t, false)
	report, err := Scan(Options{Host: "127.0.0.1", Port: port, Protocol: ProtocolQUIC, Timeout: 300 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if report.Protocol != ProtocolQUIC {
		t.Fatalf("protocol = %q, want quic", report.Protocol)
	}
	problems := strings.Join(report.TLS.Problems, " ")
	if !strings.Contains(problems, "no QUIC answer") || !strings.Contains(problems, "no DTLS answer either") {
		t.Errorf("problems: %v", report.TLS.Problems)
	}
}

func TestAdvertisedQUICDoesNotTryDTLS(t *testing.T) {
	port := startUDP(t, true)
	report, err := Scan(Options{Host: "127.0.0.1", Port: port, Protocol: ProtocolQUIC, Timeout: 300 * time.Millisecond, advertisedQUIC: true})
	if err != nil {
		t.Fatal(err)
	}
	if report.Protocol != ProtocolQUIC || strings.Contains(strings.Join(report.TLS.Problems, " "), "DTLS") {
		t.Errorf("protocol %q, problems %v", report.Protocol, report.TLS.Problems)
	}
}

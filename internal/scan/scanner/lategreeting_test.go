package scanner

import (
	"net"
	"strings"
	"testing"
	"time"
)

// A mail server that greets only after a long time is first taken for a TLS
// server (silent at first), then found out and scanned as SMTP.
func TestScanLateGreeting(t *testing.T) {
	t.Parallel()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				time.Sleep(700 * time.Millisecond)
				_, _ = conn.Write([]byte("220 mail.example.com ESMTP test\r\n"))
				time.Sleep(500 * time.Millisecond)
			}()
		}
	}()
	host, port, _ := net.SplitHostPort(listener.Addr().String())
	report, err := Scan(Options{Host: host, Port: port, Protocol: ProtocolAuto, Timeout: 200 * time.Millisecond,
		RedirectCheck: RedirectOff, QUICCheck: QUICCheckOff})
	if err != nil {
		t.Fatal(err)
	}
	if report.StartTLS != "smtp" || !strings.Contains(report.ProtocolDetection, "came") {
		t.Errorf("start TLS %q, detection %q", report.StartTLS, report.ProtocolDetection)
	}
}

// A plain HTTP port is silent until it is asked something. It is not waited
// on for a greeting, which would add the whole wait to every such port.
func TestScanPlainHTTPIsNotWaitedOn(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				buffer := make([]byte, 1024)
				_, _ = conn.Read(buffer)
				_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"))
			}()
		}
	}()
	host, port, _ := net.SplitHostPort(listener.Addr().String())
	started := time.Now()
	_, _ = Scan(Options{Host: host, Port: port, Protocol: ProtocolAuto, Timeout: 200 * time.Millisecond,
		RedirectCheck: RedirectOff, QUICCheck: QUICCheckOff})
	if took := time.Since(started); took > 10*time.Second {
		t.Errorf("took %v: the server was waited on for a greeting", took)
	}
}

// A server that answers a TLS hello with an alert speaks TLS, and is not
// waited on for a greeting.
func TestScanRefusingTLSServerIsNotWaitedOn(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				buffer := make([]byte, 2048)
				if n, _ := conn.Read(buffer); n > 0 && buffer[0] == 0x16 {
					_, _ = conn.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 112}) // unrecognized name
				}
			}()
		}
	}()
	host, port, _ := net.SplitHostPort(listener.Addr().String())
	started := time.Now()
	_, _ = Scan(Options{Host: host, Port: port, Protocol: ProtocolAuto, Timeout: 200 * time.Millisecond,
		RedirectCheck: RedirectOff, QUICCheck: QUICCheckOff})
	if took := time.Since(started); took > 10*time.Second {
		t.Errorf("took %v: a TLS server was waited on for a greeting", took)
	}
}

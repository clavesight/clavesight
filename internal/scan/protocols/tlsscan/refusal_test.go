package tlsscan

import (
	"net"
	"strings"
	"testing"
	"time"
)

// startRefusingServer answers every TLS hello with an alert of the given
// kind, and anything else (a plain web request) with "reply".
func startRefusingServer(t *testing.T, alert byte, reply string) string {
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
				buffer := make([]byte, 2048)
				n, _ := conn.Read(buffer)
				if n > 0 && buffer[0] == 0x16 { // a TLS hello
					_, _ = conn.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, alert})
					return
				}
				_, _ = conn.Write([]byte(reply))
			}()
		}
	}()
	return listener.Addr().String()
}

const nginxReply = "HTTP/1.1 400 Bad Request\r\nContent-Type: text/html\r\n\r\n<html><title>400 The plain HTTP request was sent to HTTPS port</title></html>"

func scanProblems(address string) string {
	report := (&Scanner{Address: address, Host: "127.0.0.1", Timeout: time.Second}).Scan()
	return strings.Join(report.Problems, "\n")
}

// A server that refuses every handshake because it wants a server name says
// so, and is not called a plain HTTP port although its web server answers
// plain requests with an error.
func TestScanServerNeedingAName(t *testing.T) {
	problems := scanProblems(startRefusingServer(t, alertUnrecognizedName, nginxReply))
	if !strings.Contains(problems, "--sni") || strings.Contains(problems, "plain HTTP, without encryption") {
		t.Errorf("problems: %s", problems)
	}
}

// A web server that says the port is for HTTPS is not plain HTTP either, even
// when its alert does not say why it refused.
func TestScanHTTPSOnlyPortRefusing(t *testing.T) {
	problems := scanProblems(startRefusingServer(t, 40, nginxReply))
	if !strings.Contains(problems, "port is for HTTPS") || strings.Contains(problems, "plain HTTP, without encryption") {
		t.Errorf("problems: %s", problems)
	}
}

// A port that really speaks plain HTTP is still said to.
func TestScanPlainHTTPPortStillNamed(t *testing.T) {
	problems := scanProblems(startRefusingServer(t, 40, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
	if !strings.Contains(problems, "plain HTTP, without encryption") {
		t.Errorf("problems: %s", problems)
	}
}

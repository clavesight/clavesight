package main

// A real scan of a stand-in VNC server that has TLS inside. Its report has two
// parts, VNC's and TLS's, and only the VNC one is what the scan was asked for:
// the TLS part must be judged as well.

import (
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
)

// startVNCWithTLS starts a VNC server that offers VeNCrypt with a certificate
// only, and gives its port.
func startVNCWithTLS(t *testing.T) string {
	t.Helper()
	web := httptest.NewTLSServer(nil) // for its certificate only
	config := &tls.Config{Certificates: web.TLS.Certificates}
	web.Close()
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
				// Each step sends, then waits for an answer of some bytes.
				const veNCrypt, x509Vnc = 19, 261
				for _, step := range []struct {
					send   []byte
					answer int
				}{
					{[]byte("RFB 003.008\n"), 12},
					{[]byte{1, veNCrypt}, 1},
					{[]byte{0, 2}, 2}, // VeNCrypt 0.2
					{binary.BigEndian.AppendUint32([]byte{0, 1}, x509Vnc), 4},
				} {
					conn.Write(step.send)
					if _, err := io.ReadFull(conn, make([]byte, step.answer)); err != nil {
						return
					}
				}
				conn.Write([]byte{1}) // accepted: TLS starts
				_ = tls.Server(conn, config).Handshake()
			}()
		}
	}()
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return port
}

func TestTLSInsideVNCIsJudged(t *testing.T) {
	t.Chdir(t.TempDir())
	port := startVNCWithTLS(t)
	o := runAll(t, "127.0.0.1", port, "--protocol", "vnc", "--full", "--no-save")
	wantAll(t, "the report", o.out, "PQ with fallback (X25519MLKEM768; also accepts classical key exchange)",
		"* TLS 1.3 key exchange group: X25519MLKEM768 (compliant)", "* Certificate key: RSA 2048 bits",
		"see the TLS sections below")
	o = runAll(t, "127.0.0.1", port, "--protocol", "vnc", "--format", "json", "--no-save")
	var record struct {
		Judged struct {
			Verdicts map[string]json.RawMessage `json:"verdicts"`
		} `json:"judged"`
	}
	if err := json.Unmarshal([]byte(o.out), &record); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(record.Judged.Verdicts["tls"]), "X25519MLKEM768") {
		t.Errorf("no verdicts on the TLS inside: %.1500s", o.out[max(0, len(o.out)-1500):])
	}
}

package vnc

import (
	"encoding/binary"
	"io"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/vncreport"
)

// startServer starts a stand-in VNC server offering the given security
// types. It speaks only as far as the scanner needs.
func startServer(t *testing.T, types []byte) string {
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
				io.WriteString(conn, "RFB 003.008\n")
				if _, err := readBytes(conn, 12); err != nil {
					return
				}
				if len(types) == 0 {
					reason := "Too many security failures"
					conn.Write(binary.BigEndian.AppendUint32([]byte{0}, uint32(len(reason))))
					io.WriteString(conn, reason)
					return
				}
				conn.Write(append([]byte{byte(len(types))}, types...))
				chosen, err := readBytes(conn, 1)
				if err != nil {
					return
				}
				switch chosen[0] {
				case vncreport.TypeVeNCrypt:
					conn.Write([]byte{0, 2})
					readBytes(conn, 2)
					// accepted; TLSVnc, X509Vnc and VNC password again
					conn.Write([]byte{0, 3, 0, 0, 1, 2, 0, 0, 1, 5, 0, 0, 0, 2})
					readBytes(conn, 4)
					conn.Write([]byte{0}) // refuse the subtype
				case vncreport.TypeRSAAES:
					conn.Write(binary.BigEndian.AppendUint32(nil, 2048))
				case vncreport.TypeApple:
					conn.Write([]byte{0, 2, 0, 128})
				}
				io.Copy(io.Discard, conn)
			}()
		}
	}()
	return listener.Addr().String()
}

func TestScanListsTypes(t *testing.T) {
	scanner := &Scanner{Address: startServer(t, []byte{2, 5, 19, 30}), Timeout: time.Second}
	report, throughTLS := scanner.Scan()

	want := []struct {
		name string
		bits int
	}{{"VeNCrypt TLSVnc", 0}, {"VeNCrypt X509Vnc", 0}, {"VNC password", 0}, {"RSA-AES", 2048}, {"Apple Diffie-Hellman", 1024}}
	// The stand-in does not carry on into TLS, so the handshake fails.
	if throughTLS != nil || len(report.Problems) != 1 {
		t.Errorf("problems = %v", report.Problems)
	}
	report.Problems = nil
	if len(report.SecurityTypes) != len(want) || len(report.Problems) != 0 {
		t.Fatalf("types %+v, problems %v", report.SecurityTypes, report.Problems)
	}
	for i, w := range want {
		if got := report.SecurityTypes[i]; got.Name != w.name || int(got.KeyBits) != w.bits {
			t.Errorf("type %d = %+v, want %+v", i, got, w)
		}
	}
	// The scanner gives the size of a key or group as a building block too,
	// so that a policy can judge it.
	if got := report.SecurityTypes[3].Primitives; !slices.Contains(got, "RSA-2048") {
		t.Errorf("RSA-AES primitives = %v", got)
	}
	if got := report.SecurityTypes[4].Primitives; !slices.Contains(got, "FFDH-1024") {
		t.Errorf("Apple Diffie-Hellman primitives = %v", got)
	}
}

func TestScanRefused(t *testing.T) {
	report, _ := (&Scanner{Address: startServer(t, nil), Timeout: time.Second}).Scan()
	if len(report.Problems) != 1 || len(report.SecurityTypes) != 0 {
		t.Errorf("report = %+v", report)
	}
}

// TestScanAsksForTheKeyOnce: the RSA-AES types share one key. If the server
// does not send it, the scan does not ask again for each type, as servers
// block an address that keeps connecting.
func TestScanAsksForTheKeyOnce(t *testing.T) {
	report, _ := (&Scanner{Address: startServer(t, []byte{6, 129, 130}), Timeout: 200 * time.Millisecond}).Scan()
	if len(report.Problems) != 1 || len(report.SecurityTypes) != 3 {
		t.Errorf("problems %q, types %+v", report.Problems, report.SecurityTypes)
	}
}

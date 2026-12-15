package pptpscan

// These tests use a stand-in PPTP server that reads our start request and
// answers as a real server would (RFC 2637).

import (
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// startReplyMessage builds a Start-Control-Connection-Reply.
func startReplyMessage(resultCode byte, hostName, vendor string) []byte {
	message := make([]byte, messageLength)
	writeHeader(message, messageLength, startReply)
	binary.BigEndian.PutUint16(message[12:], protocolVersion1)
	message[14] = resultCode
	binary.BigEndian.PutUint16(message[26:], 1) // firmware revision
	copy(message[28:92], hostName)
	copy(message[92:156], vendor)
	return message
}

// startServer starts a stand-in server that reads a start request, sends
// the reply (if any), then reads what follows. Everything it receives is
// reported on the channel.
func startServer(t *testing.T, reply []byte) (string, chan []byte) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	received := make(chan []byte, 2)

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		request := make([]byte, messageLength)
		if _, err := io.ReadFull(conn, request); err != nil {
			return
		}
		received <- request
		if reply == nil {
			return
		}
		_, _ = conn.Write(reply)
		stop := make([]byte, stopLength)
		if _, err := io.ReadFull(conn, stop); err == nil {
			received <- stop
		}
	}()
	return listener.Addr().String(), received
}

func TestPPTPServerDetected(t *testing.T) {
	address, received := startServer(t, startReplyMessage(1, "vpn.test", "Linux"))
	report := (&Scanner{Address: address, Timeout: 2 * time.Second}).Scan()

	if !report.ServerDetected {
		t.Fatalf("server not detected: %v", report.Problems)
	}
	if report.ServerReply != "accepted the control connection" {
		t.Errorf("reply = %q", report.ServerReply)
	}
	if report.HostName != "vpn.test" || report.Vendor != "Linux" || report.ProtocolVersion != "1.0" || report.FirmwareRevision != "1" {
		t.Errorf("server details = %q / %q / %q / %q", report.HostName, report.Vendor, report.ProtocolVersion, report.FirmwareRevision)
	}
	if len(report.Primitives) != 1 || report.Primitives[0] != "PPTP" {
		t.Errorf("primitives = %v", report.Primitives)
	}
	if !strings.Contains(report.Security, "RC4") {
		t.Errorf("security = %q", report.Security)
	}

	// The server should have got a well-formed start request, then a stop.
	request := <-received
	if binary.BigEndian.Uint16(request[0:]) != messageLength || binary.BigEndian.Uint32(request[4:]) != magicCookie ||
		binary.BigEndian.Uint16(request[8:]) != startRequest || binary.BigEndian.Uint16(request[12:]) != protocolVersion1 {
		t.Errorf("bad start request: % x", request[:16])
	}
	stop := <-received
	if binary.BigEndian.Uint16(stop[8:]) != stopRequest {
		t.Errorf("expected a stop request, got % x", stop)
	}
}

func TestPPTPRefusalStillCounts(t *testing.T) {
	address, _ := startServer(t, startReplyMessage(4, "", ""))
	report := (&Scanner{Address: address, Timeout: 2 * time.Second}).Scan()
	if !report.ServerDetected {
		t.Fatalf("a refusing PPTP server should still be detected: %v", report.Problems)
	}
	if report.ServerReply != "refused the control connection (not authorised)" {
		t.Errorf("reply = %q", report.ServerReply)
	}
	if report.HostName != "" || report.Vendor != "" {
		t.Errorf("empty fields should stay empty, got %q / %q", report.HostName, report.Vendor)
	}
}

func TestNotAPPTPServer(t *testing.T) {
	tests := []struct {
		name  string
		reply []byte
	}{
		{"wrong magic cookie", make([]byte, messageLength)},
		{"closes the connection", nil},
	}
	for _, test := range tests {
		address, _ := startServer(t, test.reply)
		report := (&Scanner{Address: address, Timeout: 2 * time.Second}).Scan()
		if report.ServerDetected {
			t.Errorf("%s: detected as PPTP", test.name)
		}
		if len(report.Primitives) != 0 || report.Security != "" {
			t.Errorf("%s: primitives %v / security %q should be empty", test.name, report.Primitives, report.Security)
		}
		if len(report.Problems) != 1 || !strings.Contains(report.Problems[0], "did not answer like a PPTP server") {
			t.Errorf("%s: problems = %v", test.name, report.Problems)
		}
	}
}

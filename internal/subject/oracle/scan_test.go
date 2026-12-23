package oracle

// These tests use a stand-in listener that reads our CONNECT packet and
// answers with replies copied from (or modelled on) a real Oracle listener.

import (
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// realRefuse is the exact answer Oracle AI Database 26ai Free's listener
// gave to our probe: a REFUSE packet with error 12514 (unknown service).
const realRefuse = "\x00_\x00\x00\x04\x00\x00\x00\"\x00\x00S(DESCRIPTION=(TMP=)(VSNNUM=0)(ERR=12514)(ERROR_STACK=(ERROR=(CODE=12514)(EMFI=4))))"

// refusePacket builds a REFUSE packet carrying the given text.
func refusePacket(text string) string {
	body := make([]byte, 4)
	body[0] = 0x22 // user reason
	binary.BigEndian.PutUint16(body[2:], uint16(len(text)))
	body = append(body, text...)
	header := make([]byte, 8)
	binary.BigEndian.PutUint16(header, uint16(8+len(body)))
	header[4] = packetRefuse
	return string(header) + string(body)
}

// resendPacket is a RESEND packet: the listener asking for the CONNECT
// again.
const resendPacket = "\x00\x08\x00\x00\x0b\x00\x00\x00"

// startListener starts a stand-in server. For each CONNECT packet it
// receives it sends the next of the replies; with no replies left it
// closes the connection. It reports each CONNECT it got on the channel.
func startListener(t *testing.T, replies ...string) (string, chan []byte) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	received := make(chan []byte, 10)

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		for _, reply := range replies {
			header := make([]byte, 8)
			if _, err := io.ReadFull(conn, header); err != nil {
				return
			}
			packet := make([]byte, binary.BigEndian.Uint16(header))
			copy(packet, header)
			if _, err := io.ReadFull(conn, packet[8:]); err != nil {
				return
			}
			received <- packet
			_, _ = conn.Write([]byte(reply))
		}
	}()
	return listener.Addr().String(), received
}

func TestRealListenerRefusal(t *testing.T) {
	address, received := startListener(t, realRefuse)
	report := (&Scanner{Address: address, Timeout: 2 * time.Second}).Scan()

	if !report.ListenerDetected {
		t.Fatalf("listener not detected: %v", report.Problems)
	}
	if report.ListenerReply != "refused the connection (error 12514: unknown service), as expected" {
		t.Errorf("reply = %q", report.ListenerReply)
	}
	if report.ListenerVersion != "" {
		t.Errorf("version = %q, want none (the listener sent VSNNUM=0)", report.ListenerVersion)
	}
	if len(report.Primitives) != 1 || report.Primitives[0] != "Oracle-NNE" {
		t.Errorf("primitives = %v", report.Primitives)
	}
	if !strings.Contains(report.Encryption, "Native Network Encryption") {
		t.Errorf("encryption = %q", report.Encryption)
	}
	if len(report.Problems) != 0 {
		t.Errorf("unexpected problems: %v", report.Problems)
	}

	// The listener should have got a well-formed CONNECT for our service.
	packet := <-received
	if packet[4] != packetConnect {
		t.Errorf("packet type = %d, want CONNECT", packet[4])
	}
	dataLength := int(binary.BigEndian.Uint16(packet[24:]))
	dataOffset := int(binary.BigEndian.Uint16(packet[26:]))
	if dataOffset+dataLength != len(packet) {
		t.Errorf("connect string at %d, length %d, but packet is %d bytes", dataOffset, dataLength, len(packet))
	}
	if !strings.Contains(string(packet[dataOffset:]), "(SERVICE_NAME="+probeService+")") {
		t.Errorf("connect string = %q", packet[dataOffset:])
	}
}

func TestResendThenRefusalWithVersion(t *testing.T) {
	refuse := refusePacket("(DESCRIPTION=(TMP=)(VSNNUM=186646784)(ERR=12505))")
	address, received := startListener(t, resendPacket, refuse)
	report := (&Scanner{Address: address, Timeout: 2 * time.Second}).Scan()

	if !report.ListenerDetected {
		t.Fatalf("listener not detected: %v", report.Problems)
	}
	if len(received) != 2 {
		t.Errorf("listener got %d CONNECT packets, want 2 (one resent)", len(received))
	}
	if report.ListenerVersion != "11.2.0.1.0" {
		t.Errorf("version = %q, want 11.2.0.1.0", report.ListenerVersion)
	}
	if report.ListenerReply != "refused the connection (error 12505: unknown SID)" {
		t.Errorf("reply = %q", report.ListenerReply)
	}
}

func TestNotAnOracleListener(t *testing.T) {
	tests := []struct {
		name    string
		replies []string
	}{
		{"web server", []string{"HTTP/1.1 400 Bad Request\r\n\r\n"}},
		{"closes the connection", nil},
	}
	for _, test := range tests {
		address, _ := startListener(t, test.replies...)
		report := (&Scanner{Address: address, Timeout: 2 * time.Second}).Scan()
		if report.ListenerDetected {
			t.Errorf("%s: detected as an Oracle listener", test.name)
		}
		if len(report.Primitives) != 0 || report.Encryption != "" {
			t.Errorf("%s: primitives %v / encryption %q should be empty", test.name, report.Primitives, report.Encryption)
		}
		if len(report.Problems) != 1 || !strings.Contains(report.Problems[0], "did not answer like an Oracle listener") {
			t.Errorf("%s: problems = %v", test.name, report.Problems)
		}
	}
}

func TestVersionFromVSNNUM(t *testing.T) {
	tests := map[string]string{
		"186646784": "11.2.0.1.0", // 0x0B200100
		"318767104": "19.0.0.0.0", // 0x13000000
		"318963712": "19.3.0.0.0", // 0x13030000: 18c changed the layout
		"301994001": "18.0.1.1.1", // 0x12001011
		"0":         "",
		"":          "",
		"abc":       "",
	}
	for vsnnum, want := range tests {
		if got := versionFromVSNNUM(vsnnum); got != want {
			t.Errorf("versionFromVSNNUM(%q) = %q, want %q", vsnnum, got, want)
		}
	}
}

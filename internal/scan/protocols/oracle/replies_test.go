package oracle

import (
	"bytes"
	"encoding/hex"
	"slices"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/coverage"
)

// TestConnectAsSentToRealListeners pins the fixed fields of the CONNECT
// packet, which real listeners (26ai Free among them) have answered.
func TestConnectAsSentToRealListeners(t *testing.T) {
	packet := buildConnect("x")
	want := "013a012c000008007fff7f0800000001" // up to the length of the connect string
	if got := hex.EncodeToString(packet[8:24]); got != want {
		t.Errorf("fields %s, want %s", got, want)
	}
	if !bytes.Equal(packet[32:34], []byte{0x41, 0x41}) || !bytes.Equal(packet[34:58], make([]byte, 24)) {
		t.Errorf("flags and tracing fields % x", packet[28:58])
	}
}

// TestEveryKindOfReply: each answer in words.
func TestEveryKindOfReply(t *testing.T) {
	for _, test := range []struct {
		kind       byte
		text, want string
	}{
		{packetRefuse, "", "refused the connection"},
		{packetRefuse, "(ERR=1189)", "refused the connection (error 1189: remote command not allowed)"},
		{packetRefuse, "(ERR=12528)", "refused the connection (error 12528)"},
		{packetRefuse, "(ERR=12528", "refused the connection (error 12528)"},
		{packetAccept, "", "accepted the connection (unexpected: a service with the probe's made-up name exists)"},
		{packetRedirect, "", "redirected the connection to another address"},
		{99, "", "answered with TNS packet type 99"},
	} {
		if got := describeReply(&tnsReply{packetType: test.kind, text: test.text}); got != test.want {
			t.Errorf("type %d %q: %q, want %q", test.kind, test.text, got, test.want)
		}
	}
}

// TestPacketsThatAreNotReplies: a length too small for the header, or a type
// no listener answers with, is not Oracle Net; nor is a listener that only
// ever asks for the request again.
func TestPacketsThatAreNotReplies(t *testing.T) {
	for name, replies := range map[string][]string{
		"too short":     {"\x00\x07\x00\x00\x04\x00\x00\x00"},
		"unknown type":  {"\x00\x08\x00\x00\x06\x00\x00\x00"},
		"cut short":     {"\x00\x20\x00\x00\x04\x00\x00\x00abc"},
		"always resend": {resendPacket, resendPacket, resendPacket, resendPacket},
	} {
		address, _ := startListener(t, replies...)
		report := (&Scanner{Address: address, Timeout: time.Second}).Scan()
		if report.ListenerDetected || len(report.Problems) != 1 || !slices.Equal(report.Incomplete, []string{coverage.NoAnswer}) {
			t.Errorf("%s: %+v", name, report)
		}
	}
}

package pptp

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// TestBytesAsPublished has the messages written out from RFC 2637. The
// stand-in server is made with this package's own numbers, so a wrong one
// would be wrong on both sides.
func TestBytesAsPublished(t *testing.T) {
	// Length 156, control message, magic cookie, start request, reserved;
	// version 1.0, reserved, framing 3, bearer 3, no channels, revision 0.
	start, _ := hex.DecodeString("009c00011a2b3c4d00010000" + "0100000000000003000000030000" + "0000")
	if got := buildStartRequest(); len(got) != 156 || !bytes.Equal(got[:28], start) {
		t.Errorf("the start request is % x", got)
	}
	// Length 16, control message, magic cookie, stop request; reason 1.
	stop, _ := hex.DecodeString("001000011a2b3c4d00030000" + "01000000")
	if got := buildStopRequest(); !bytes.Equal(got, stop) {
		t.Errorf("the stop request is % x", got)
	}

	// A start reply: control message type 2, result 1, no error.
	reply := make([]byte, 156)
	header, _ := hex.DecodeString("009c00011a2b3c4d00020000" + "0100" + "0100" + "00000001000000010001" + "0a28")
	copy(reply, header)
	copy(reply[28:], "gateway")
	copy(reply[92:], "Vendor")
	got, err := parseStartReply(reply)
	if err != nil || got.version != 0x0100 || got.resultCode != 1 || got.firmware != 0x0a28 || got.hostName != "gateway" || got.vendor != "Vendor" {
		t.Errorf("the reply: %+v, error %v", got, err)
	}
	reply[9] = 1 // a start request is no reply
	if _, err := parseStartReply(reply); err == nil {
		t.Error("a start request was taken for a reply")
	}
}

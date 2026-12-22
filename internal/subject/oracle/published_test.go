package oracle

import (
	"slices"
	"testing"
)

// TestPacketTypes has the TNS packet types as Oracle Net uses them. The
// refusal of a real listener is tested in scan_test.go.
func TestPacketTypes(t *testing.T) {
	if got := buildConnect("x")[4]; got != 1 {
		t.Errorf("CONNECT is sent as type %d, want 1", got)
	}
	replies := []byte{2, 4, 5, 11} // ACCEPT, REFUSE, REDIRECT and RESEND
	for kind := range byte(20) {
		if got := knownReplyType(kind); got != slices.Contains(replies, kind) {
			t.Errorf("type %d as an answer: %v", kind, got)
		}
	}
}

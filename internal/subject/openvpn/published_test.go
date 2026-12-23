package openvpn

import "testing"

// TestOpcodes has the first byte of each packet as OpenVPN's own code
// (ssl_pkt.h) makes it: the opcode in the top five bits, then key 0. The
// stand-in server uses this package's code, so it cannot tell a wrong one.
func TestOpcodes(t *testing.T) {
	for opcode, want := range map[byte]byte{
		opHardResetClient: 0x38, // P_CONTROL_HARD_RESET_CLIENT_V2, 7
		opHardResetServer: 0x40, // P_CONTROL_HARD_RESET_SERVER_V2, 8
		opControl:         0x20, // P_CONTROL_V1, 4
		opAck:             0x28, // P_ACK_V1, 5
	} {
		if got := (packet{opcode: opcode}).bytes()[0]; got != want {
			t.Errorf("opcode %d is sent as %#x, want %#x", opcode, got, want)
		}
	}
}

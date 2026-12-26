package openvpn

import (
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// TestPacketsThereAndBack: every kind of packet reads back as it was written,
// and one that ends early anywhere in its header is an error.
func TestPacketsThereAndBack(t *testing.T) {
	for name, p := range map[string]packet{
		"control":                  {opcode: opControl, session: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}, id: 7, payload: []byte("TLS")},
		"control, acknowledging 2": {opcode: opControl, session: [8]byte{1}, acks: []uint32{5, 6}, remote: [8]byte{9, 8, 7}, id: 0x01020304, payload: []byte("x")},
		"acknowledgement":          {opcode: opAck, session: [8]byte{1}, acks: []uint32{5}, remote: [8]byte{9}},
	} {
		data := p.bytes()
		if got, err := parse(data); err != nil || !reflect.DeepEqual(got, p) {
			t.Errorf("%s: got %+v, %v", name, got, err)
		}
		for length := range len(data) - len(p.payload) {
			if _, err := parse(data[:length]); err == nil {
				t.Errorf("%s: %d bytes read without an error", name, length)
			}
		}
	}
}

// udpPair gives a control channel over UDP already open, and the socket and
// address to answer it from.
func udpPair(t *testing.T) (*Conn, func(packet), *net.UDPConn) {
	t.Helper()
	server, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	client, err := net.DialUDP("udp", nil, server.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close(); server.Close() })
	c := &Conn{Conn: client, session: [8]byte{1}, remote: [8]byte{2}, nextID: 1, unacked: map[uint32]packet{}, early: map[uint32][]byte{},
		deadline: time.Now().Add(3 * time.Second)}
	send := func(p packet) {
		if _, err := server.WriteToUDP(p.bytes(), client.LocalAddr().(*net.UDPAddr)); err != nil {
			t.Error(err)
		}
	}
	return c, send, server
}

// TestReadPutsPacketsInOrder: late, repeated and foreign packets, and ones that
// make no sense, do not disturb what the TLS side reads.
func TestReadPutsPacketsInOrder(t *testing.T) {
	c, send, server := udpPair(t)
	c.unacked[0] = packet{opcode: opControl}
	control := func(id uint32, text string) packet {
		return packet{opcode: opControl, session: c.remote, id: id, payload: []byte(text)}
	}
	if _, err := server.WriteToUDP([]byte("??"), c.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}
	send(control(3, "three")) // too soon
	stranger := control(1, "stranger")
	stranger.session = [8]byte{3}
	send(stranger)
	send(packet{opcode: opAck, session: c.remote, acks: []uint32{0}, remote: c.session})
	send(control(1, "one,"))
	send(control(1, "ONE,")) // again
	send(control(2, "two,"))

	text := ""
	for len(text) < len("one,two,three") {
		buffer := make([]byte, 100)
		n, err := c.Read(buffer)
		if err != nil {
			t.Fatalf("after %q: %v", text, err)
		}
		text += string(buffer[:n])
	}
	if text != "one,two,three" {
		t.Errorf("read %q", text)
	}
	if len(c.unacked) != 0 || len(c.early) != 0 || c.nextID != 4 || !c.answered {
		t.Errorf("left over: %v, %v; next %d; answered %v", c.unacked, c.early, c.nextID, c.answered)
	}

	// Each packet of the server's was acknowledged, by its number.
	want := []uint32{3, 1, 1, 2}
	for _, id := range want {
		buffer := make([]byte, 100)
		_ = server.SetReadDeadline(time.Now().Add(time.Second))
		n, err := server.Read(buffer)
		if err != nil {
			t.Fatal(err)
		}
		if p, err := parse(buffer[:n]); err != nil || p.opcode != opAck || len(p.acks) != 1 || p.acks[0] != id || p.remote != c.remote {
			t.Errorf("acknowledgement %+v, %v, want of %d", p, err, id)
		}
	}
}

// TestOnlyLastAcksKept: a packet may carry a few acknowledgements at most.
func TestOnlyLastAcksKept(t *testing.T) {
	c, send, _ := udpPair(t)
	for id := uint32(1); id <= 6; id++ {
		send(packet{opcode: opControl, session: c.remote, id: id, payload: []byte("x")})
		if _, err := c.Read(make([]byte, 1)); err != nil {
			t.Fatal(err)
		}
	}
	if !reflect.DeepEqual(c.received, []uint32{3, 4, 5, 6}) {
		t.Errorf("acknowledging %v", c.received)
	}
}

// TestDeadlineKept: the reader's own deadline ends the wait, though shorter
// ones are used to send again.
func TestDeadlineKept(t *testing.T) {
	c, _, _ := udpPair(t)
	for name, set := range map[string]func(time.Time) error{"SetDeadline": c.SetDeadline, "SetReadDeadline": c.SetReadDeadline} {
		started := time.Now()
		if err := set(started.Add(50 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Read(make([]byte, 1)); err == nil || time.Since(started) > time.Second || time.Since(started) < 40*time.Millisecond {
			t.Errorf("%s: %v after %v", name, err, time.Since(started))
		}
	}
}

// TestKeyFilesThatCannotBeUsed gives each its own reason.
func TestKeyFilesThatCannotBeUsed(t *testing.T) {
	const begin, end = "-----BEGIN OpenVPN Static key V1-----\n", "\n-----END OpenVPN Static key V1-----\n"
	whole := hex.EncodeToString(make([]byte, 256))
	path := filepath.Join(t.TempDir(), "ta.key")
	for name, test := range map[string]struct{ text, want string }{
		"good":                  {begin + whole + end, ""},
		"no end":                {begin + whole, "not an OpenVPN key file"},
		"no beginning":          {whole + end, "not an OpenVPN key file"},
		"tls-crypt-v2, cut off": {"-----BEGIN OpenVPN tls-crypt-v2 client key-----", "not an OpenVPN key file"},
		"too short":             {begin + whole[2:] + end, "damaged"},
		"not hex":               {begin + "zz" + whole[2:] + end, "damaged"},
	} {
		if err := os.WriteFile(path, []byte(test.text), 0o600); err != nil {
			t.Fatal(err)
		}
		key, err := LoadKey(path)
		if test.want == "" && (err != nil || key == nil) || test.want != "" && (err == nil || !strings.Contains(err.Error(), test.want)) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestProtectedPacketCutShort: a packet too short to hold what the key adds is
// turned away, and every packet sent has a new number.
func TestProtectedPacketCutShort(t *testing.T) {
	for _, protection := range Protections(&Key{shared: [sharedSize]byte{1, 2, 3}}) {
		plain := packet{opcode: opControl, payload: []byte("hello")}.bytes()
		// Without a direction, one key serves both ways; otherwise read as
		// the server would.
		protection.receive, protection.receiveC = protection.send, protection.sendC
		first, second := protection.wrap(plain), protection.wrap(plain)
		if string(first) == string(second) {
			t.Errorf("%s: two packets the same", protection.Name)
		}
		if got, err := protection.unwrap(first); err != nil || string(got) != string(plain) {
			t.Errorf("%s: %q, %v", protection.Name, got, err)
		}
		for length := range first {
			if _, err := protection.unwrap(first[:length]); err == nil {
				t.Errorf("%s: %d of %d bytes accepted", protection.Name, length, len(first))
			}
		}
	}
}

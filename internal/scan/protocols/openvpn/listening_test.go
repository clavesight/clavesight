package openvpn

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/scan/protocol"
)

func testKey() *Key {
	var key Key
	for i := range key.shared {
		key.shared[i] = byte(i * 7)
	}
	return &key
}

// The scan's own side of OpenVPN is the client here, with Go's TLS, whose first message has
// an ML-KEM key share and takes two packets.
func TestListeningOverTCP(t *testing.T) {
	key := testKey()
	ways := []*Protection{nil}
	for _, p := range Protections(key)[:7] { // the rest: TestListeningTriesBothDirections
		ways = append(ways, &p)
	}
	// A client with a key of its own (tls-crypt-v2) is read with that key, or its server's.
	own := newClientKey(testServerKey())
	ways = append(ways, &Protections(own)[0], &Protections(testServerKey())[0])
	for i, way := range ways {
		key := key
		if way != nil && way.sealed != nil {
			key = testServerKey()
			if i == len(ways)-2 {
				key = own
			}
		}
		name, says := "none", ""
		if way != nil {
			name, says = way.Name, "; the client uses "+way.Name
		}
		server, client := tcpPair(t)
		_ = server.SetDeadline(time.Now().Add(5 * time.Second))
		refused := make(chan error, 1)
		go func() {
			defer client.Close()
			control, err := Connect(client, true, 5*time.Second, way)
			if err == nil {
				err = tls.Client(control, &tls.Config{InsecureSkipVerify: true}).Handshake()
			}
			refused <- err
		}()
		var report netreport.Client
		listening := Listening{}.WithKey(key)
		listening.ReadClient(&report, bufio.NewReader(server), server)
		if err := <-refused; err == nil || !strings.Contains(err.Error(), "handshake failure") {
			t.Errorf("%s: the client was told %v", name, err)
		}
		server.Close()
		if len(report.Problems) != 0 || report.TLS == nil || len(report.TLS.Problems) != 0 {
			t.Fatalf("%s: %q, %+v", name, report.Problems, report.TLS)
		}
		if report.TLS.Groups[0].Name != "X25519MLKEM768" || report.ProtocolDetection != says {
			t.Errorf("%s: %v, %q", name, report.TLS.Groups[0], report.ProtocolDetection)
		}
	}
}

// A client that uses the key the other way round sends the same reset as one with no
// direction. It cannot read our first answer, and asks again.
func TestListeningTriesBothDirections(t *testing.T) {
	key := testKey()
	for _, way := range Protections(key)[7:] {
		reset := way.wrap(packets()[0])
		_, _, first := Listening{Key: key}.Gather([][]byte{reset})
		_, _, second := Listening{Key: key}.Gather([][]byte{reset, way.wrap(packets()[0])})
		if _, err := way.unwrap(first); err == nil {
			t.Errorf("%s: the first answer is already right", way.Name)
		}
		if _, err := way.unwrap(second); err != nil {
			t.Errorf("%s: the second answer: %v", way.Name, err)
		}
	}
}

// tcpPair gives the two ends of a TCP connection.
func tcpPair(t *testing.T) (server, client net.Conn) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if client, err = net.Dial("tcp", listener.Addr().String()); err != nil {
		t.Fatal(err)
	}
	if server, err = listener.Accept(); err != nil {
		t.Fatal(err)
	}
	return server, client
}

// packets gives what a client sends: its reset, and a ClientHello in pieces.
func packets(pieces ...string) [][]byte {
	session := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	sent := [][]byte{packet{opcode: opHardResetClient, session: session}.bytes()}
	for i, piece := range pieces {
		sent = append(sent, packet{opcode: opControl, session: session, id: uint32(i + 1), payload: []byte(piece)}.bytes())
	}
	return sent
}

func TestGather(t *testing.T) {
	sent := packets("\x16\x03\x01\x00\x06\x01\x00", "\x00\x02ab")
	stranger := packet{opcode: opControl, session: [8]byte{9}, id: 1, payload: []byte("zzz")}.bytes()
	for name, test := range map[string]struct {
		packets [][]byte
		state   protocol.Gathered
		opcode  byte // of the answer; 0: none
		ack     uint32
	}{
		"a reset":                {sent[:1], protocol.GatheredPart, opHardResetServer, 0},
		"the first piece":        {sent[:2], protocol.GatheredPart, opAck, 1},
		"both":                   {sent, protocol.GatheredWhole, opAck, 2},
		"out of order":           {[][]byte{sent[0], sent[2]}, protocol.GatheredPart, opAck, 2},
		"put in order":           {[][]byte{sent[0], sent[2], sent[1]}, protocol.GatheredWhole, opAck, 1},
		"a reset sent again":     {[][]byte{sent[0], sent[1], sent[0]}, protocol.GatheredPart, opHardResetServer, 0},
		"another's packet":       {[][]byte{sent[0], stranger}, protocol.GatheredPart, 0, 0},
		"a few bytes":            {[][]byte{sent[0], {1, 2}}, protocol.GatheredPart, 0, 0},
		"after the end":          {sent[1:2], protocol.GatheredNothing, 0, 0},
		"no packets":             {nil, protocol.GatheredNothing, 0, 0},
		"not TLS":                {packets("hello there"), protocol.GatheredWhole, opAck, 1},
		"something else at all":  {[][]byte{[]byte("\xf0 something else at all")}, protocol.GatheredWhole, 0, 0},
		"very many, none of use": {slices.Repeat(sent[:1], maxPackets), protocol.GatheredWhole, opHardResetServer, 0},
	} {
		_, state, reply := Listening{}.Gather(test.packets)
		if state != test.state || (reply == nil) != (test.opcode == 0) {
			t.Errorf("%s: state %d, answer % x", name, state, reply)
			continue
		}
		if reply == nil {
			continue
		}
		p, err := parse(reply)
		if err != nil || p.opcode != test.opcode || !slices.Equal(p.acks, []uint32{test.ack}) || p.remote != [8]byte{1, 2, 3, 4, 5, 6, 7, 8} {
			t.Errorf("%s: answer %+v, %v", name, p, err)
		}
	}
	message, _, _ := Listening{}.Gather(sent)
	if got := (Listening{}).Conversation(message); got != "\x01\x02\x03\x04\x05\x06\x07\x08" {
		t.Errorf("conversation %q", got)
	}
	if got := (Listening{}).Conversation(message[:5]); got != "" {
		t.Errorf("conversation %q", got)
	}
}

func TestListeningProblems(t *testing.T) {
	protections := Protections(testKey())
	protected := protections[0].wrap(packets()[0])
	other := testKey()
	other.shared[70]++
	other.shared[200]++
	v3 := bytes.Clone(protected)
	v3[0] = opHardResetClientV3 << 3
	for name, test := range map[string]struct {
		key  *Key
		data []byte
		says string
	}{
		"no key given":              {nil, protected, "--openvpn-key FILE"},
		"another key":               {other, protected, "do not match the key"},
		"tls-crypt-v2":              {nil, v3, "tls-crypt-v2"},
		"with a tls-crypt key":      {testKey(), v3, "tls-crypt-v2"},
		"with nothing sealed":       {testServerKey(), v3, "do not match the key"},
		"with another server's key": {&Key{server: make([]byte, serverKeySize)}, Protections(testServerKey())[0].first(), "do not match the key"},
		"with another client's key": {newClientKey(testServerKey()), Protections(testServerKey())[0].first(), "do not match the key"},
		"tls-crypt, a server's key": {testServerKey(), protected, "tls-auth or tls-crypt key"},
		"other data":                {nil, []byte("GET / HTTP/1.1\r\n"), "OpenVPN's opening packet"},
		"a short thing":             {nil, []byte("x"), "OpenVPN's opening packet"},
	} {
		listening := Listening{Key: test.key}
		message, state, reply := listening.Gather([][]byte{test.data})
		var report netreport.Client
		if refusal := listening.ReadDatagram(&report, message); state != protocol.GatheredWhole || reply != nil || refusal != nil {
			t.Errorf("%s: state %d, answers % x, % x", name, state, reply, refusal)
		}
		if report.TLS != nil || len(report.Problems) != 1 || !strings.Contains(report.Problems[0], test.says) {
			t.Errorf("%s: %q", name, report.Problems)
		}
	}
	// A client that stops half way: what came is read, and it is a problem.
	var report netreport.Client
	message, _, _ := Listening{}.Gather(packets("\x16\x03\x01\x00\x06\x01\x00"))
	if reply := (Listening{}).ReadDatagram(&report, message); reply != nil || report.TLS == nil || len(report.TLS.Problems) != 1 {
		t.Errorf("half a hello: % x, %+v", reply, report.TLS)
	}
}

func TestListeningOverTCPProblems(t *testing.T) {
	for name, test := range map[string]struct{ sent, says string }{
		"nothing":       {"", "did not arrive"},
		"cut short":     {"\x00\x0e\x38", "cut short"},
		"too long":      {"\xff\xff", "implausibly long"},
		"not the start": {"\x00\x0e\x20" + strings.Repeat("a", 13), "not the start"},
	} {
		var report netreport.Client
		Listening{}.ReadClient(&report, bufio.NewReader(strings.NewReader(test.sent)), io.Discard)
		if len(report.Problems) != 1 || !strings.Contains(report.Problems[0], test.says) {
			t.Errorf("%s: %q", name, report.Problems)
		}
	}
}

func TestStartedBy(t *testing.T) {
	for first, want := range map[string]bool{"\x00\x0e\x38abcde": true, "\x00\x2a\x38abcde": true, "\x01\x8a\x50abcde": true, "\x00\x50\x50abcde": false, "\x16\x03\x50abcde": false,
		"\x00\x05\x38abcde": false, "\x01\x0e\x38abcde": false, "\x00\x0e\x20abcde": false, "\x00\x0e": false, "": false} {
		if _, got := (Listening{}).StartedBy([]byte(first)); got != want {
			t.Errorf("% x: %v", first, got)
		}
	}
}

func FuzzListening(f *testing.F) {
	for _, way := range append([]*Protection{nil}, &Protections(testKey())[0]) {
		stream := []byte{}
		for _, p := range packets("\x16\x03\x01\x00\x06\x01\x00", "\x00\x02ab") {
			p = way.wrap(p)
			stream = append(append(stream, 0, byte(len(p))), p...)
		}
		f.Add(stream)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, key := range []*Key{nil, testKey()} {
			var report netreport.Client
			Listening{Key: key}.ReadClient(&report, bufio.NewReader(bytes.NewReader(data)), io.Discard)
			if report.TLS == nil && len(report.Problems) == 0 {
				t.Error("neither read nor a problem")
			}
			Listening{Key: key}.ReadDatagram(&report, data)
			Listening{}.Conversation(data)
		}
	})
}

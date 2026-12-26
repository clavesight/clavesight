package openvpn

import (
	"bytes"
	"encoding/binary"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// testServerKey is a server's tls-crypt-v2 key, always the same.
func testServerKey() *Key {
	return &Key{server: bytes.Repeat([]byte{1, 2, 3, 5}, serverKeySize/4)}
}

// newClientKey makes a key for a client of that server.
func newClientKey(server *Key) *Key {
	client := testKey().shared
	client[0], client[70] = 99, 99
	return &Key{shared: client, sealed: seal(server.server, client)}
}

// first is the first packet of a client with this protection.
func (p Protection) first() []byte {
	return p.wrap(packet{opcode: opHardResetClientV3, session: [8]byte{1, 2, 3}}.bytes())
}

func TestSealedKeys(t *testing.T) {
	server := testServerKey()
	client := newClientKey(server)
	if opened, ok := unseal(server.server, client.sealed); !ok || opened != client.shared {
		t.Error("the server cannot open its own client's key")
	}
	for i := range client.sealed {
		changed := bytes.Clone(client.sealed)
		changed[i]++
		if _, ok := unseal(server.server, changed); ok {
			t.Errorf("changed at byte %d, it is accepted", i)
		}
	}
	first := Protections(client)[0].first()
	for length := range first {
		if way, err := server.forServer(first[:length]); err == nil {
			t.Errorf("cut to %d bytes, it is accepted: %s", length, way.Name)
		}
	}
	way, err := server.forServer(first)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := way.unwrap(first)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := parse(plain); err != nil || p.opcode != opHardResetClientV3 || p.session != [8]byte{1, 2, 3} || len(p.payload) != 0 {
		t.Errorf("%+v, %v", p, err)
	}
	// The key goes with the first packet only.
	protect := Protections(client)[0]
	if later := protect.wrap(packet{opcode: opAck}.bytes()); len(later) > 100 {
		t.Errorf("a later packet has %d bytes", len(later))
	}
	if !(Listening{}.opens(first)) {
		t.Error("over TCP the client is not recognised")
	}
}

// opens says whether TCP data with this first packet is recognised.
func (l Listening) opens(first []byte) bool {
	_, yes := l.StartedBy([]byte{byte(len(first) >> 8), byte(len(first)), first[0]})
	return yes
}

func TestCryptV2KeyFiles(t *testing.T) {
	client, server := newClientKey(testServerKey()), testServerKey()
	block := func(kind string, contents []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: contents}))
	}
	whole := append(bytes.Clone(client.shared[:]), client.sealed...)
	path := filepath.Join(t.TempDir(), "v2.key")
	for name, test := range map[string]struct {
		text string
		want *Key
	}{
		"a client's":                 {block(clientKeyType, whole), client},
		"in a client configuration":  {"client\n<tls-crypt-v2>\n" + block(clientKeyType, whole) + "</tls-crypt-v2>\n", client},
		"after a certificate":        {block("CERTIFICATE", []byte("x")) + block(clientKeyType, whole), client},
		"a server's":                 {block(serverKeyType, server.server), server},
		"a client's, cut short":      {block(clientKeyType, whole[:len(whole)-1]), nil},
		"a client's, too long":       {block(clientKeyType, append(bytes.Clone(whole), 0)), nil},
		"a client's, nothing sealed": {block(clientKeyType, whole[:sharedSize]), nil},
		"a server's, cut short":      {block(serverKeyType, server.server[1:]), nil},
	} {
		if err := os.WriteFile(path, []byte(test.text), 0o600); err != nil {
			t.Fatal(err)
		}
		key, err := LoadKey(path)
		if test.want == nil {
			if err == nil || !strings.Contains(err.Error(), "damaged") {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if err != nil || !reflect.DeepEqual(key, test.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func FuzzSealed(f *testing.F) {
	server := testServerKey()
	f.Add(Protections(newClientKey(server))[0].first())
	f.Fuzz(func(t *testing.T, data []byte) {
		Listening{Key: server}.Gather([][]byte{data})
		unseal(server.server, data)
	})
}

func TestWantsKeyAgain(t *testing.T) {
	for payload, want := range map[string]bool{
		"": false, "\x00\x01\x00\x02\x00\x01": true, "\x00\x01\x00\x02\x00\x02": false, "\x00\x01\x00\x02\x00": false,
		"\x00\x07\x00\x01x\x00\x01\x00\x02\x00\x03": true, "\x00\x07\xff\xffx": false, "\x00\x01\x00\x01\x01": false,
	} {
		if wantsKeyAgain([]byte(payload)) != want {
			t.Errorf("% x: not %t", payload, want)
		}
	}
}

// A server that asks for the key again gets it with the next packet, and only then.
func TestKeySentAgain(t *testing.T) {
	for _, asks := range []bool{true, false} {
		here, there := tcpPair(t)
		_ = there.SetDeadline(time.Now().Add(5 * time.Second))
		server := testServerKey()
		sizes := make(chan [2]int, 4) // the opcode and the size of each packet
		go func() {
			defer close(sizes)
			var way Protection
			for number := range 4 {
				var size [2]byte
				if _, err := io.ReadFull(there, size[:]); err != nil {
					return
				}
				data := make([]byte, binary.BigEndian.Uint16(size[:]))
				if _, err := io.ReadFull(there, data); err != nil {
					return
				}
				if number == 0 {
					way, _ = server.forServer(data)
				}
				plain, err := way.unwrap(data)
				if err != nil {
					return
				}
				p, _ := parse(plain)
				sizes <- [2]int{int(p.opcode), len(p.payload)}
				if number == 0 {
					reply := packet{opcode: opHardResetServer, acks: []uint32{p.id}, remote: p.session}
					if asks {
						reply.payload = []byte{0, 1, 0, 2, 0, 1}
					}
					out := way.wrap(reply.bytes())
					_, _ = there.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...))
				}
			}
		}()
		protect := Protections(server)[0]
		control, err := Connect(here, true, 5*time.Second, &protect)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := control.Write(make([]byte, 1700)); n != 1700 || err != nil {
			t.Errorf("wrote %d, %v", n, err)
		}
		here.Close()
		got := [][2]int{}
		for size := range sizes {
			got = append(got, size)
		}
		want := [][2]int{{opHardResetClientV3, 0}, {opControl, 1000}, {opControl, 700}}
		if asks {
			want = [][2]int{{opHardResetClientV3, 0}, {opControlWithKey, 600}, {opControl, 1000}, {opControl, 100}}
		}
		if !slices.Equal(got, want) {
			t.Errorf("asked again %t: %v, want %v", asks, got, want)
		}
	}
}

package openvpn

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ta.key")
	body := strings.Repeat("00112233445566778899aabbccddeeff\n", 16)
	os.WriteFile(path, []byte("# comment\n-----BEGIN OpenVPN Static key V1-----\n"+body+"-----END OpenVPN Static key V1-----\n"), 0o600)
	key, err := LoadKey(path)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(path, []byte("something else"), 0o600)
	if _, err := LoadKey(path); err == nil {
		t.Error("a file without a key was accepted")
	}
	for i := range key.shared {
		key.shared[i] = byte(i) // so the two halves differ
	}

	plain := packet{opcode: opControl, session: [8]byte{1}, id: 3, payload: []byte("hello")}.bytes()
	for _, client := range Protections(key) {
		server := client // the server uses the same keys the other way round
		server.send, server.receive = client.receive, client.send
		server.sendC, server.receiveC = client.receiveC, client.sendC
		wrapped := client.wrap(plain)
		if got, err := server.unwrap(wrapped); err != nil || !bytes.Equal(got, plain) {
			t.Errorf("%s: %x %v", client.Name, got, err)
		}
		wrapped[len(wrapped)-1] ^= 1
		if _, err := server.unwrap(wrapped); err == nil {
			t.Errorf("%s: a changed packet was accepted", client.Name)
		}
	}
}

package tlsscan

import (
	"net"
	"strings"
	"testing"
	"time"
)

// A server that claims a handshake message of nearly 16 MiB is refused as
// soon as the claim is seen, not after waiting for the bytes.
func TestHugeHandshakeMessageIsRefused(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() {
		// One handshake record whose first message says it is 0xFFFFFF long.
		payload := []byte{2, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0}
		record := append([]byte{22, 3, 3, 0, byte(len(payload))}, payload...)
		server.Write(record)
	}()
	client.SetDeadline(time.Now().Add(5 * time.Second))
	_, err := readServerResponse(client)
	if err == nil || !strings.Contains(err.Error(), "too large") {
		t.Errorf("error: %v", err)
	}
}

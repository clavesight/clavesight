package connect

import (
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// countingWay is a Way that counts its calls and then connects directly.
type countingWay struct{ dials, listens int }

func (w *countingWay) Dial(network, address string, timeout time.Duration) (net.Conn, error) {
	w.dials++
	return Direct.Dial(network, address, timeout)
}

func (w *countingWay) ListenPacket() (net.PacketConn, error) {
	w.listens++
	return Direct.ListenPacket()
}

// The helpers use the way they are given, and Direct when given none.
func TestHelpersUseTheWay(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	way := &countingWay{}
	for _, chosen := range []Way{way, nil} {
		conn, err := Dial(chosen, "tcp", listener.Addr().String(), time.Second)
		if err != nil {
			t.Fatalf("Dial: %v", err)
		}
		conn.Close()
		socket, err := ListenPacket(chosen)
		if err != nil {
			t.Fatalf("ListenPacket: %v", err)
		}
		socket.Close()
	}
	if way.dials != 1 || way.listens != 1 {
		t.Errorf("the way was used for %d connections and %d sockets, want 1 and 1", way.dials, way.listens)
	}
}

func TestDialTLS(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	address := server.Listener.Addr().String()

	way := &countingWay{}
	conn, err := DialTLS(way, address, 2*time.Second, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("DialTLS: %v", err)
	}
	defer conn.Close()
	if !conn.ConnectionState().HandshakeComplete {
		t.Error("the handshake was not completed")
	}
	if way.dials != 1 {
		t.Errorf("the way was used for %d connections, want 1", way.dials)
	}
}

// The timeout covers the handshake too: a server that accepts and then says
// nothing does not hold the scan up.
func TestDialTLSTimesOut(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	started := time.Now()
	_, err = DialTLS(nil, listener.Addr().String(), 200*time.Millisecond, &tls.Config{InsecureSkipVerify: true})
	var timeout net.Error
	if !errors.As(err, &timeout) || !timeout.Timeout() {
		t.Errorf("got %v, want a timeout", err)
	}
	if waited := time.Since(started); waited > 2*time.Second {
		t.Errorf("waited %s for a 200ms timeout", waited)
	}
}

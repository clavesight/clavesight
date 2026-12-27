package listener

import (
	"bytes"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/scan/protocol"
	"github.com/clavesight/clavesight/internal/scan/protocols/dtls"
)

// A DTLS scan of the listener is a DTLS client: it asks for one version at a time.
func TestDTLSClient(t *testing.T) {
	socket := udpSocket(t)
	go (&dtls.Scanner{Address: socket.LocalAddr().String(), Host: "127.0.0.1", Timeout: time.Second}).Scan()
	defer time.AfterFunc(20*time.Second, func() { socket.Close() }).Stop() // rather than wait for ever
	versions := map[string]bool{}
	keys := []int{} // sent with each DTLS 1.3 offer
	err := ServeUDP(socket, Options{Protocol: netreport.ProtocolDTLS, Count: 4}, func(r *netreport.Client) error {
		if len(r.TLS.Problems) != 0 || !r.Coverage.Complete || r.Protocol != "dtls" || len(r.TLS.ProtocolVersions) != 1 {
			t.Fatalf("report: %+v", r.TLS)
		}
		versions[r.TLS.ProtocolVersions[0].Version] = true
		if r.TLS.ProtocolVersions[0].Version == "DTLS 1.3" {
			keys = append(keys, len(r.TLS.KeyShares))
		}
		return nil
	})
	if err != nil || !versions["DTLS 1.0"] || !versions["DTLS 1.2"] || !versions["DTLS 1.3"] {
		t.Errorf("%v, %v", versions, err)
	}
	// The usual groups with their keys, then, as that is refused, the others without.
	if !slices.Equal(keys, []int{4, 0}) {
		t.Errorf("keys sent with DTLS 1.3: %v", keys)
	}
}

func udpSocket(t *testing.T) net.PacketConn {
	t.Helper()
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { socket.Close() })
	return socket
}

// halves is a protocol whose messages are "(...)", in as many datagrams as wanted.
type halves struct{ madeUpUDP }

func (halves) Conversation(string []byte) string { return "" }
func (halves) PortReason() string                { return "" }
func (halves) Gather(datagrams [][]byte) ([]byte, protocol.Gathered, []byte) {
	data := bytes.Join(datagrams, nil)
	switch {
	case string(data) == "bye":
		return nil, protocol.GatheredNothing, nil
	case strings.HasSuffix(string(data), ")"):
		return data, protocol.GatheredWhole, nil
	}
	return data, protocol.GatheredPart, []byte("go on")
}
func (halves) ReadDatagram(report *netreport.Client, data []byte) []byte {
	report.Introduced = string(data)
	return nil
}

func TestDatagramsAreGathered(t *testing.T) {
	old := datagrams
	defer func() { datagrams = old }()
	datagrams = []protocol.DatagramListener{halves{}}
	socket := udpSocket(t)
	a, b := udpSocket(t), udpSocket(t)
	for _, sent := range []struct {
		from net.PacketConn
		text string
	}{{a, "bye"}, {a, "(one"}, {b, "(two"}, {a, " more)"}, {b, " more"}} {
		if _, err := sent.from.WriteTo([]byte(sent.text), socket.LocalAddr()); err != nil {
			t.Fatal(err)
		}
	}
	got := []string{}
	err := ServeUDP(socket, Options{Protocol: "tinc", Count: 2, Timeout: 300 * time.Millisecond}, func(r *netreport.Client) error {
		got = append(got, r.Introduced)
		return nil
	})
	// The second never ends: it is reported as it is when the time is up.
	if want := "(one more)|(two more"; err != nil || strings.Join(got, "|") != want {
		t.Errorf("%q, %v", got, err)
	}
	answer := make([]byte, 10)
	_ = a.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, _, err := a.ReadFrom(answer); err != nil || string(answer[:n]) != "go on" {
		t.Errorf("the first part was answered %q, %v", answer[:n], err)
	}
}

// What is kept has limits, however many addresses send and however much.
func TestGatheringHasLimits(t *testing.T) {
	g := gathering{gatherer: halves{}, timeout: time.Minute, held: map[string]*held{}}
	for i := range maxHeld {
		client := &net.UDPAddr{IP: net.IPv4(10, 0, 0, byte(i)), Port: 1}
		g.held[client.String()] = &held{client: client, since: time.Now().Add(time.Duration(i) * time.Second)}
	}
	socket, client := udpSocket(t), udpSocket(t)
	buffer := make([]byte, 65536)
	send := func(size int) []byte {
		t.Helper()
		if _, err := client.WriteTo([]byte(strings.Repeat("x", size)), socket.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		message, _, err := g.next(socket, buffer)
		if err != nil {
			t.Fatal(err)
		}
		return message
	}
	if send(8000) != nil || len(g.held) != maxHeld || g.held["10.0.0.0:1"] != nil {
		t.Errorf("%d held, the oldest: %v", len(g.held), g.held["10.0.0.0:1"])
	}
	for total := 8000; ; total += 8000 {
		if message := send(8000); message != nil {
			if len(message) < maxHeldBytes || len(message) > maxHeldBytes+8000 {
				t.Errorf("given after %d bytes", len(message))
			}
			return
		}
		if total > 2*maxHeldBytes {
			t.Fatal("no limit")
		}
	}
}

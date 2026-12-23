package listener

import (
	"io"
	"log"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// faultyUDP is a protocol whose reader always panics.
type faultyUDP struct{ subject.DatagramListener }

func (faultyUDP) Name() string                        { return "faulty" }
func (faultyUDP) UDPPorts() []string                  { return nil }
func (faultyUDP) PortReason() string                  { return "" }
func (faultyUDP) Conversation([]byte) string          { return "" }
func (faultyUDP) Present(*netreport.Client) bool      { return false } // nothing of its own to judge
func (faultyUDP) Problems(*netreport.Client) []string { return nil }
func (faultyUDP) ReadDatagram(*netreport.Client, []byte) []byte {
	panic("made up")
}

// TestFaultDoesNotStopListening: each client whose reading panics is
// reported as such, and the next one is still read.
func TestFaultDoesNotStopListening(t *testing.T) {
	log.SetOutput(io.Discard) // the trace of the panic made here
	old := subjects
	defer func() { subjects = old; log.SetOutput(os.Stderr) }()
	subjects.Clients = append(slices.Clone(old.Clients), subject.Client(faultyUDP{}))

	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	client, err := net.Dial("udp", socket.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	for range 2 {
		if _, err := client.Write([]byte("hello")); err != nil {
			t.Fatal(err)
		}
	}

	_ = socket.SetDeadline(time.Now().Add(5 * time.Second))
	reports := []*netreport.Client{}
	err = ServeUDP(socket, Options{Protocol: "faulty", Count: 2}, func(r *netreport.Client) error {
		reports = append(reports, r)
		return nil
	})
	if err != nil || len(reports) != 2 || !strings.Contains(strings.Join(reports[1].Problems, " "), "made up") {
		t.Errorf("error %v, reports %d", err, len(reports))
	}
	for _, r := range reports {
		if r.Protocol != "faulty" || r.ProtocolDetection != "chosen by user" || r.Coverage == nil || r.Coverage.Complete {
			t.Errorf("%+v, coverage %+v", r, r.Coverage)
		}
	}
}

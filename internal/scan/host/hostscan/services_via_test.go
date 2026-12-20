package hostscan

import (
	"errors"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// elsewhere is a way to connect that sends every connection to one address,
// whatever was asked for, and counts them: a stand-in for a container's
// network, where the same address is another place.
type elsewhere struct {
	to    string
	dials atomic.Int32
}

func (e *elsewhere) Dial(network, _ string, timeout time.Duration) (net.Conn, error) {
	e.dials.Add(1)
	return net.DialTimeout(network, e.to, timeout)
}

func (e *elsewhere) ListenPacket() (net.PacketConn, error) {
	return nil, errors.New("no UDP in this test")
}

// A service that has a way to connect (one in a container) is scanned only
// by that way. Were any connection made in the ordinary way, the scan would
// reach whatever this machine has at the address the container shows.
func TestProbeServiceConnectsOnlyByItsWay(t *testing.T) {
	// What the container's service is: reached only through the way.
	inside := httptest.NewTLSServer(http.NotFoundHandler())
	defer inside.Close()

	// What this machine has at the address the service shows. It counts the
	// connections it gets, and must get none.
	outside, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer outside.Close()
	var reached atomic.Int32
	go func() {
		for {
			conn, err := outside.Accept()
			if err != nil {
				return
			}
			reached.Add(1)
			conn.Close()
		}
	}()

	way := &elsewhere{to: inside.Listener.Addr().String()}
	service := &subject.ProbeTarget{Via: way, ReportService: hostreport.Service{
		Address: "127.0.0.1", Port: outside.Addr().(*net.TCPAddr).Port,
		Transport: netreport.TransportTCP, Protocol: "tls", Container: "Podman container test",
	}}
	pol := policy.Default(list.All())
	refused := probeService(service, "test-machine", pol)
	probeSites(service, []string{"another.example"}, "test-machine", refused, pol)

	if service.TLS == nil {
		t.Fatalf("the service was not scanned: %s", service.NotChecked)
	}
	if way.dials.Load() == 0 {
		t.Error("the way to connect was not used")
	}
	if got := reached.Load(); got != 0 {
		t.Errorf("%d connections were made in the ordinary way, to %s:%s", got, service.Address, strconv.Itoa(service.Port))
	}
}

func TestNotEntered(t *testing.T) {
	if got := notEntered(&fs.PathError{Op: "open", Path: "/proc/1/ns/net", Err: fs.ErrPermission}); !strings.Contains(got, "as root") {
		t.Errorf("without the right: %q", got)
	}
	if got := notEntered(errors.New("gone")); !strings.Contains(got, "gone") {
		t.Errorf("another failure: %q", got)
	}
}

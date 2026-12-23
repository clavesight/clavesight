package scanner

import (
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
)

// TestNotOpenVPNOnItsPort checks what follows when nothing on OpenVPN's
// port answers as OpenVPN. The test server is on another port, and
// leadsTo connects there when 1194 is asked for.
func TestNotOpenVPNOnItsPort(t *testing.T) {
	t.Parallel()
	options := Options{Host: "127.0.0.1", Port: "1194", Timeout: 500 * time.Millisecond, addresses: []string{"127.0.0.1"}}
	at := func(address string) Options {
		there := options
		there.Via = leadsTo(address)
		return there
	}
	if !guessedByProbePort(options) {
		t.Fatal("port 1194 is not probed")
	}
	first := errors.New("no OpenVPN server")

	// Something else that greets is detected and scanned.
	report := &netreport.Server{}
	address := startListener(t, "SSH-2.0-Test\r\n")
	if err := scanWithoutGuess(report, at(address), first); err != nil {
		t.Fatal(err)
	}
	if report.Protocol != "ssh" || report.SSH == nil || !strings.Contains(report.ProtocolDetection, "openvpn was tried first") {
		t.Errorf("protocol %q, detection %q", report.Protocol, report.ProtocolDetection)
	}

	// A silent server that is not TLS keeps the OpenVPN failure.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address = listener.Addr().String()
	listener.Close()
	err = scanWithoutGuess(&netreport.Server{}, at(address), first)
	if !errors.Is(err, first) || !strings.Contains(err.Error(), "--openvpn-key") {
		t.Errorf("nothing listening: %v", err)
	}
	err = scanWithoutGuess(&netreport.Server{}, at(startListener(t, "")), first)
	if !errors.Is(err, first) || !strings.Contains(err.Error(), "TLS server either") {
		t.Errorf("silent server: %v", err)
	}

	// Asked for by name, or with a key, it is not second-guessed.
	options.Protocol = "openvpn"
	if guessedByProbePort(options) {
		t.Error("--protocol openvpn was treated as a guess")
	}
}

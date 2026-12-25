package scanner

import (
	"crypto/tls"
	"errors"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
)

// testNames are names that only these tests know, and their addresses. The
// test servers listen on 127.0.0.1 only, so nothing answers at ::1 there.
var testNames = map[string][]string{
	"two.clavesight.test":   {"::1", "127.0.0.1"},
	"other.clavesight.test": {"127.0.0.1"},
	"none.clavesight.test":  {},
	"many.clavesight.test":  {"127.0.0.1", "127.0.0.2", "127.0.0.3", "127.0.0.4", "127.0.0.5"},
}

// The names are added once, before any test starts, as tests run side by side.
func init() {
	system := lookUpName
	lookUpName = func(host string) ([]string, error) {
		if addresses, known := testNames[host]; known {
			return addresses, nil
		}
		return system(host)
	}
}

// TestHostAddresses: every address is kept, up to a limit, in the system's
// order.
func TestHostAddresses(t *testing.T) {
	t.Parallel()
	for host, want := range map[string][]string{
		"two.clavesight.test":  {"::1", "127.0.0.1"},
		"many.clavesight.test": {"127.0.0.1", "127.0.0.2", "127.0.0.3", "127.0.0.4"},
		"192.0.2.1":            {"192.0.2.1"},
		"2001:db8::1":          {"2001:db8::1"},
	} {
		if got, err := lookUpHost(host); err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: %v, %v", host, got, err)
		}
	}
	if _, err := lookUpHost("none.clavesight.test"); err == nil || !strings.Contains(err.Error(), "has no addresses") {
		t.Errorf("a name without addresses: %v", err)
	}
	if got := scannedFirst("b", []string{"a", "b", "c"}); !slices.Equal(got, []string{"b", "a", "c"}) {
		t.Errorf("the scanned address first: %v", got)
	}
}

// TestNextAddressTried: a service that is not at the name's first address is
// found at the next, whether its protocol is detected or chosen.
func TestNextAddressTried(t *testing.T) {
	t.Parallel()
	for _, protocol := range []string{ProtocolAuto, ProtocolTLS} {
		port, _ := requestCounter(t)
		report, err := Scan(Options{Host: "two.clavesight.test", Port: port, Protocol: protocol, Timeout: 2 * time.Second, RedirectCheck: RedirectOff})
		if err != nil {
			t.Errorf("%s: %v", protocol, err)
			continue
		}
		if report.Target.IPAddress != "127.0.0.1" || report.Target.Host != "two.clavesight.test" || !acceptedAnyVersion(report.TLS) {
			t.Errorf("%s: target %+v, TLS accepted %v", protocol, report.Target, acceptedAnyVersion(report.TLS))
		}
	}
}

// TestNoAddressAnswers: the error says what happened at each address, and is
// still known as a failure to connect.
func TestNoAddressAnswers(t *testing.T) {
	t.Parallel()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	listener.Close() // nothing listens there now

	_, err = Scan(Options{Host: "two.clavesight.test", Port: port, Timeout: time.Second})
	if !errors.Is(err, errCannotConnect) {
		t.Fatalf("error %v", err)
	}
	for _, address := range []string{"[::1]:" + port, "127.0.0.1:" + port} {
		if !strings.Contains(err.Error(), "cannot connect to "+address) {
			t.Errorf("%q does not name %s", err, address)
		}
	}
}

// TestAddressChosenOnlyWhenNeeded: the connection that picks an address is
// made only for a name with several, and never for a protocol over UDP.
func TestAddressChosenOnlyWhenNeeded(t *testing.T) {
	t.Parallel()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var connections atomic.Int32
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			connections.Add(1)
			conn.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(listener.Addr().String())

	for _, c := range []struct {
		protocol  string
		addresses []string
		want      string
	}{
		{"tls", []string{"127.0.0.1"}, "127.0.0.1"},
		{"quic", []string{"::1", "127.0.0.1"}, "::1"},
		{"dtls", []string{"::1", "127.0.0.1"}, "::1"},
		{"openvpn", []string{"::1", "127.0.0.1"}, "::1"},
		{"ike", []string{"::1", "127.0.0.1"}, "::1"},
	} {
		report := &netreport.Server{Target: netreport.Target{IPAddress: c.addresses[0]}}
		if err := chooseProtocol(report, Options{Protocol: c.protocol, Port: port, Timeout: time.Second, addresses: c.addresses}); err != nil {
			t.Fatal(err)
		}
		if report.Target.IPAddress != c.want {
			t.Errorf("%s: scans %s, want %s", c.protocol, report.Target.IPAddress, c.want)
		}
	}
	if got := connections.Load(); got != 0 {
		t.Errorf("%d connections made to choose an address", got)
	}

	for _, protocol := range []string{"tls", "ssh", "vnc", "smtp"} {
		report := &netreport.Server{Target: netreport.Target{IPAddress: "::1"}}
		if err := chooseProtocol(report, Options{Protocol: protocol, Port: port, Timeout: time.Second, addresses: []string{"::1", "127.0.0.1"}}); err != nil {
			t.Fatal(err)
		}
		if report.Target.IPAddress != "127.0.0.1" {
			t.Errorf("%s: scans %s", protocol, report.Target.IPAddress)
		}
	}
}

// TestRedirectLooksUpItsOwnName: a redirect to another host is scanned at that
// host's address, not at one of the first host's.
func TestRedirectLooksUpItsOwnName(t *testing.T) {
	t.Parallel()
	second, _ := requestCounter(t)
	first := redirectingServer(t, func() string { return "https://other.clavesight.test:" + second + "/" })
	report, err := Scan(Options{Host: "two.clavesight.test", Port: first, Timeout: 2 * time.Second, FollowRedirects: true, RedirectCheck: RedirectOn})
	if err != nil {
		t.Fatal(err)
	}
	if report.HTTPS == nil || report.RedirectScan == nil {
		t.Fatalf("the redirect was not followed: %+v", report.HTTPS)
	}
	if got := report.RedirectScan.Target; got.Host != "other.clavesight.test" || got.IPAddress != "127.0.0.1" {
		t.Errorf("scanned %+v", got)
	}
}

// TestNextAddressTriedOverUDP: over UDP the next address is scanned if the first
// says nothing, and the report says that it was. A refusal is an answer.
func TestNextAddressTriedOverUDP(t *testing.T) {
	t.Parallel()
	const host = "two.clavesight.test" // nothing listens at ::1
	const note = "Nothing answered at ::1, so the server at 127.0.0.1 was scanned: the name leads to both."
	for name, test := range map[string]struct {
		protocol, port string
		accepted       bool
	}{
		"QUIC":           {ProtocolQUIC, startQUICServer(t, []tls.CurveID{tls.X25519}), true},
		"DTLS, refusing": {ProtocolDTLS, startUDP(t, true), false},
		"DTLS, not QUIC": {ProtocolQUIC, startUDP(t, true), false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			report, err := Scan(Options{Host: host, Port: test.port, Protocol: test.protocol, Timeout: 400 * time.Millisecond})
			if err != nil {
				t.Fatal(err)
			}
			if report.Target.IPAddress != "127.0.0.1" || !slices.Contains(report.TLS.Notes, note) || acceptedAnyVersion(report.TLS) != test.accepted {
				t.Errorf("scanned %s, accepted %v, notes %q, problems %q", report.Target.IPAddress, acceptedAnyVersion(report.TLS), report.TLS.Notes, report.TLS.Problems)
			}
		})
	}
	// An address that refuses is the server: the next is left alone.
	t.Run("the first refuses", func(t *testing.T) {
		t.Parallel()
		options := Options{Host: host, Port: startUDP(t, true), Protocol: ProtocolDTLS, Timeout: 300 * time.Millisecond, addresses: []string{"127.0.0.1", "::1"}}
		report, err := Scan(options)
		if err != nil || report.Target.IPAddress != "127.0.0.1" || strings.Contains(strings.Join(report.TLS.Notes, " "), "Nothing answered") {
			t.Errorf("%v, scanned %s, notes %q", err, report.Target.IPAddress, report.TLS.Notes)
		}
	})
}

// TestNoAddressAnswersOverUDP: the report is that of the first address, and names
// the others.
func TestNoAddressAnswersOverUDP(t *testing.T) {
	t.Parallel()
	port := startUDP(t, false) // says nothing
	for _, protocol := range []string{ProtocolDTLS, ProtocolQUIC, "ike"} {
		t.Run(protocol, func(t *testing.T) {
			t.Parallel()
			report, err := Scan(Options{Host: "two.clavesight.test", Port: port, Protocol: protocol, Timeout: 200 * time.Millisecond})
			if err != nil {
				t.Fatal(err)
			}
			problems := []string{}
			if report.TLS != nil {
				problems = report.TLS.Problems
			} else if report.IKE != nil {
				problems = report.IKE.Problems
			}
			said := slices.ContainsFunc(problems, func(p string) bool {
				return strings.HasPrefix(p, "nothing answered at the other addresses") && strings.Contains(p, "(127.0.0.1)")
			})
			if report.Target.IPAddress != "::1" || !said || report.Coverage.Complete {
				t.Errorf("scanned %s, problems %q", report.Target.IPAddress, problems)
			}
		})
	}
	t.Run("openvpn", func(t *testing.T) { // whose silence is an error
		t.Parallel()
		_, err := Scan(Options{Host: "two.clavesight.test", Port: port, Protocol: "openvpn", Timeout: 200 * time.Millisecond})
		if err == nil || !strings.Contains(err.Error(), "[::1]:"+port) || !strings.Contains(err.Error(), "127.0.0.1:"+port) {
			t.Errorf("the error does not name both addresses: %v", err)
		}
	})
}

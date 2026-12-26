package listener

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/coverage"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/scan/protocols/vnc"
)

// TestFirstBytes: what a client is taken for, by how its first message starts.
func TestFirstBytes(t *testing.T) {
	old := detectionWait
	detectionWait = 100 * time.Millisecond
	defer func() { detectionWait = old }()
	postgres := func(length, code uint32) string {
		return string(binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, length), code))
	}
	for _, c := range []struct{ start, protocol, says string }{
		{"\x16\x03\x01", "tls", "a TLS handshake"},
		{"\x80\x2e\x01\x03", "tls", "a TLS handshake"},
		{"\x12\x01\x00", "mssql", "SQL Server"},
		{"\x03\x00\x00", "rdp", "RDP"},
		{"\x30\x1d\x02", "ldap", "LDAP"},
		{"SSH-2.0-x\r\n", "ssh", "SSH"},
		{"<?xml version", "xmpp", "XMPP"},
		{"<stream:stream", "xmpp", "XMPP"},
		{"CAP LS 302\r\n", "irc", "IRC"},
		{"starttls\r\n", "irc", "IRC"},
		{"NICK me\r\n", "irc", "IRC"},
		{postgres(8, 80877103), "postgres", "PostgreSQL"},
		{postgres(8, 80877104), "postgres", "PostgreSQL"},
		{postgres(8, 80877105), "", "it starts 00 00 00 08"},
		{postgres(9, 80877103), "", "it starts 00 00 00 09"},
		{postgres(8, 80877103)[:7], "", "it starts 00 00 00 08"},
		{"GET / HTTP/1.1\r\n", "", "--protocol NAME"},
	} {
		client, server := net.Pipe()
		go func() { _, _ = client.Write([]byte(c.start)) }()
		protocol, how, err := detectProtocol(server, bufio.NewReader(server), ProtocolAuto, "8443")
		if err != nil {
			how += err.Error()
		}
		if protocol != c.protocol || (err != nil) != (c.protocol == "") || !strings.Contains(how, c.says) {
			t.Errorf("%q: %q, %q", c.start, protocol, how)
		}
		client.Close()
		server.Close()
	}

	client, server := net.Pipe()
	client.Close()
	if _, how, err := detectProtocol(server, bufio.NewReader(server), ProtocolAuto, "25"); err == nil || !strings.Contains(how, "closed the connection before") {
		t.Errorf("a client that left: %q, %v", how, err)
	}
}

// TestPortsOfGreetings: a silent client is waiting for a greeting only on the
// ports of protocols whose servers give one.
func TestPortsOfGreetings(t *testing.T) {
	for port, want := range map[string]string{"25": "smtp", "143": "imap", "3306": "mysql", "24": "lmtp", "119": "nntp", "4190": "managesieve", "389": "", "443": "", "8443": "", "x": ""} {
		if got, found := greetsOnPort(port); found != (want != "") || found && got != want {
			t.Errorf("port %s: %q, %v", port, got, found)
		}
	}
	for port, want := range map[string]bool{"5900": true, "5909": true, "5910": false, "8443": false} {
		if got := slices.Contains(vnc.Listening{}.SilentPorts(), port); got != want {
			t.Errorf("a silent client on port %s is VNC: %v", port, got)
		}
	}
	if got := ClientsName("smtp", "25"); got != "smtp" {
		t.Errorf("a TCP protocol's clients are called %q", got)
	}
	if all := AllProtocols(); !slices.Contains(all, "ssh") || !slices.Contains(all, "ike") || !slices.Contains(all, "vnc") || slices.Contains(all, "quic") {
		t.Errorf("protocols %q", all)
	}
}

// scriptedListener gives the results of Accept in turn: a client that sends
// the text, or an error for "". Then it is closed.
type scriptedListener struct {
	failingListener
	clients []string
}

func (l *scriptedListener) Accept() (net.Conn, error) {
	if len(l.clients) == 0 {
		return nil, net.ErrClosed
	}
	text := l.clients[0]
	l.clients = l.clients[1:]
	if text == "" {
		return nil, errors.New("too many open files")
	}
	client, server := net.Pipe()
	go func() { _, _ = client.Write([]byte(text)) }()
	go func() { _, _ = io.Copy(io.Discard, client) }()
	return addressed{server}, nil
}

// addressed is a connection with an address like a real one's.
type addressed struct{ net.Conn }

func (addressed) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 7), Port: 50000}
}

// TestFailuresCounted: failures between clients are not counted as clients,
// nor added up over the days; only an unbroken run of them ends listening.
func TestFailuresCounted(t *testing.T) {
	old := acceptRetryWait
	acceptRetryWait = 0
	defer func() { acceptRetryWait = old }()
	failures := slices.Repeat([]string{""}, maxAcceptFailures)
	odd := "GET / HTTP/1.1\r\n\r\n"

	for _, c := range []struct {
		name    string
		clients []string
		count   int
		reports int
		err     string
	}{
		{"failures, a client, failures, a client", slices.Concat(failures, []string{odd}, failures, []string{odd, odd}), 2, 2, ""},
		{"one failure too many", slices.Concat(failures, []string{"", odd}), 2, 0, "too many open files"},
		{"closed", []string{odd}, 0, 1, net.ErrClosed.Error()},
	} {
		reports := []*netreport.Client{}
		err := Serve(&scriptedListener{clients: c.clients}, Options{Count: c.count}, func(r *netreport.Client) error {
			reports = append(reports, r)
			return nil
		})
		if len(reports) != c.reports || (err == nil) != (c.err == "") || err != nil && !strings.Contains(err.Error(), c.err) {
			t.Errorf("%s: %d reports, error %v", c.name, len(reports), err)
		}
		for _, r := range reports {
			if len(r.Problems) != 1 || r.Client.IPAddress != "192.0.2.7" || r.Client.Port.String() != "50000" {
				t.Errorf("%s: %+v", c.name, r)
			}
			// It was not read in full, and the default timeout was used.
			if r.Coverage == nil || r.Coverage.Complete || !slices.Equal(r.Coverage.Incomplete, []string{coverage.NotReadInFull}) || r.Coverage.Options.TimeoutSeconds != 5 {
				t.Errorf("%s: coverage %+v", c.name, r.Coverage)
			}
		}
	}

	// What the caller does with a report can end it.
	stop := errors.New("disk full")
	if err := Serve(&scriptedListener{clients: []string{odd, odd}}, Options{}, func(*netreport.Client) error { return stop }); err != stop {
		t.Errorf("error %v", err)
	}
}

// TestSTARTTLSClients: one that starts TLS straight away is said to, and one
// that never gets that far has the reason given.
func TestSTARTTLSClients(t *testing.T) {
	for _, c := range []struct{ text, protocol, how, problem string }{
		{"\x16\x03\x01\x00\x01\x00", "ldap", "chosen by user; the client then started TLS straight away", ""},
		{"QUIT\r\n", "smtp", "chosen by user", "without asking for TLS"},
	} {
		var report *netreport.Client
		err := Serve(&scriptedListener{clients: []string{c.text}}, Options{Protocol: c.protocol, Count: 1, Timeout: time.Second}, func(r *netreport.Client) error {
			report = r
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if report.Protocol != ProtocolTLS || report.StartTLS != c.protocol || !strings.HasPrefix(report.ProtocolDetection, c.how) ||
			strings.Contains(report.ProtocolDetection, "straight away") != (c.protocol == "ldap") {
			t.Errorf("%s: %q %q, %q", c.protocol, report.Protocol, report.StartTLS, report.ProtocolDetection)
		}
		if (report.TLS != nil) != (c.problem == "") || !strings.Contains(strings.Join(report.Problems, " "), c.problem) || report.Coverage.Complete {
			t.Errorf("%s: TLS %+v, problems %q", c.protocol, report.TLS, report.Problems)
		}
	}
}

// faultyTCP is a protocol over TCP whose reader always panics.
type faultyTCP struct{ faultyUDP }

func (faultyTCP) Name() string                                           { return "faulty" }
func (faultyTCP) ClientStart() (string, string)                          { return "FAULTY", "found by its start" }
func (faultyTCP) SilentReason() string                                   { return "" }
func (faultyTCP) SilentPorts() []string                                  { return nil }
func (faultyTCP) ReadClient(*netreport.Client, *bufio.Reader, io.Writer) { panic("made up") }

// TestFaultOverTCP: as TestFaultDoesNotStopListening, over TCP.
func TestFaultOverTCP(t *testing.T) {
	log.SetOutput(io.Discard) // the trace of the panic made here
	old := streams
	defer func() { streams = old; log.SetOutput(os.Stderr) }()
	streams = append(slices.Clone(old), faultyTCP{})
	reports := []*netreport.Client{}
	err := Serve(&scriptedListener{clients: []string{"FAULTY 1", "FAULTY 2"}}, Options{Count: 2}, func(r *netreport.Client) error {
		reports = append(reports, r)
		return nil
	})
	if err != nil || len(reports) != 2 {
		t.Fatalf("error %v, %d reports", err, len(reports))
	}
	for _, r := range reports {
		if len(r.Problems) != 1 || !strings.Contains(r.Problems[0], "made up") || r.Coverage == nil || r.Coverage.Complete || r.Client.IPAddress != "192.0.2.7" {
			t.Errorf("%+v, coverage %+v", r, r.Coverage)
		}
	}
}

// TestUDPEnds: a report that cannot be handled, or a closed socket, ends
// listening, and how the protocol was chosen is said.
func TestUDPEnds(t *testing.T) {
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
	stop := errors.New("disk full")
	for protocol, chosen := range map[string]bool{"ike": true, ProtocolAuto: false} {
		if _, err := client.Write(ikeRequest(byte(len(protocol)))); err != nil {
			t.Fatal(err)
		}
		_ = socket.SetDeadline(time.Now().Add(5 * time.Second))
		var report *netreport.Client
		if err := ServeUDP(socket, Options{Protocol: protocol}, func(r *netreport.Client) error { report = r; return stop }); err != stop {
			t.Fatalf("%s: error %v", protocol, err)
		}
		if report.Protocol != "ike" || (report.ProtocolDetection == "chosen by user") != chosen || report.ProtocolDetection == "" {
			t.Errorf("%s: %q, %q", protocol, report.Protocol, report.ProtocolDetection)
		}
	}
	socket.Close()
	if err := ServeUDP(socket, Options{Protocol: "ike"}, nil); !errors.Is(err, net.ErrClosed) {
		t.Errorf("a closed socket: %v", err)
	}
}

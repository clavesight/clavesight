package main

import (
	"crypto/tls"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/results"
	"github.com/clavesight/clavesight/internal/render/output"
	"github.com/clavesight/clavesight/internal/scan/listener"
)

// freeAddress gives a loopback address that nothing listens on.
func freeAddress(t *testing.T) string {
	t.Helper()
	socket, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	return socket.Addr().String()
}

// connectClients makes count TLS clients connect one after another, waiting
// for the listener to open. Their handshakes fail, as the listener only
// reads what they offer.
func connectClients(address string, count int) {
	for connected, tries := 0, 0; connected < count && tries < 500; tries++ {
		conn, err := net.Dial("tcp", address)
		if err != nil {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		_ = tls.Client(conn, &tls.Config{ServerName: "example.com"}).Handshake()
		conn.Close()
		connected++
	}
}

// Listening mode, from the socket to what is printed and saved. Without
// -report, one client gets the summary a scan of one server gets, and each of
// several gets a line; with it, several make one page.
func TestListenCommand(t *testing.T) {
	for _, c := range []struct {
		name       string
		count      int
		format     string
		wantReport bool
		printed    []string
	}{
		{"one client", 1, formatText, false, []string{"127.0.0.1 port", " (TLS client)\n  Harvest now, decrypt later: partly protected (", "\n  Certificates accepted:      ", "\n  Overall:                    ", "Saved to "}},
		{"several clients", 2, formatText, false, []string{" (TLS): harvest now, decrypt later partly protected; post-quantum status ", "Saved to "}},
		{"one page", 2, formatHTML, true, []string{"<!DOCTYPE html>", "127.0.0.1"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			address := freeAddress(t)
			go connectClients(address, c.count)
			options := listener.Options{Protocol: listener.ProtocolAuto, Count: c.count, Timeout: 2 * time.Second}
			dest := destination{path: "clients.jsonl"}
			printed := printedBy(t, func() {
				if err := listen(address, options, c.format, false, c.wantReport, dest, results.Origin{}, ""); err != nil {
					t.Error(err)
				}
			})
			wantAll(t, c.name, printed, c.printed...)
			data, err := os.ReadFile("clients.jsonl")
			if err != nil || strings.Count(string(data), `"record":"client"`) != c.count {
				t.Errorf("saved: %v, %s", err, data)
			}
		})
	}
}

// The heading of a client's summary says it is a client, whatever was read.
func TestAsClient(t *testing.T) {
	for service, want := range map[string]string{
		"TLS":                             "TLS client",
		"SSH":                             "SSH client",
		"TLS (after SMTP STARTTLS)":       "TLS client (after SMTP STARTTLS)",
		"SMTP STARTTLS (TLS not reached)": "SMTP STARTTLS client (TLS not reached)",
		"":                                "client",
	} {
		if got := asClient(output.Brief{Service: service}).Service; got != want {
			t.Errorf("asClient(%q) = %q, want %q", service, got, want)
		}
	}
}

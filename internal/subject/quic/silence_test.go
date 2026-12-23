package quic

import (
	"crypto/tls"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/coverage"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
)

// losesBigOffers passes packets on to a QUIC server and back, except that an
// opening offer sent as two packets, as ML-KEM ones are, is lost. (Go's own
// server cannot play this part: while it holds one offer back it answers no
// others.)
func losesBigOffers(t *testing.T, server string) string {
	t.Helper()
	front, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	back, err := net.Dial("udp", server)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { front.Close(); back.Close() })

	var client atomic.Pointer[net.Addr]
	go func() {
		buffer := make([]byte, 2048)
		for {
			n, err := back.Read(buffer)
			if err != nil {
				return
			}
			_, _ = front.WriteTo(buffer[:n], *client.Load())
		}
	}()
	go func() {
		// The first packet of each connection is held for a moment, to see
		// whether another follows. A connection is known by the identifier
		// its client chose, which each opening packet carries.
		var lock sync.Mutex
		held, passed := map[string]int{}, map[string]bool{}
		for {
			buffer := make([]byte, 2048)
			n, from, err := front.ReadFrom(buffer)
			if err != nil {
				return
			}
			client.Store(&from)
			packet := buffer[:n]
			if n < 6 || packet[0]&0xF0 != 0xC0 || n < 6+int(packet[5]) { // not an opening packet
				_, _ = back.Write(packet)
				continue
			}
			connection := string(packet[6 : 6+int(packet[5])])
			lock.Lock()
			held[connection]++
			first, pass := held[connection] == 1, passed[connection]
			lock.Unlock()
			if pass {
				_, _ = back.Write(packet)
			} else if first {
				time.AfterFunc(20*time.Millisecond, func() {
					lock.Lock()
					defer lock.Unlock()
					if held[connection] == 1 {
						passed[connection] = true
						_, _ = back.Write(packet)
					}
				})
			}
		}
	}()
	return front.LocalAddr().String()
}

// TestSilenceIsNotNo: a server that does not answer the ML-KEM offers is not
// said to lack them: they are named in the problem that makes the readiness
// answer "unknown".
func TestSilenceIsNotNo(t *testing.T) {
	address := losesBigOffers(t, startServer(t, []tls.CurveID{tls.X25519MLKEM768, tls.CurveP384}))
	scanner := &Scanner{Address: address, Host: "127.0.0.1", Timeout: 300 * time.Millisecond}
	report := scanner.Scan()
	// The services are asked for with the smaller offer too.
	if !slices.Equal(scanner.Applications, []string{"h3"}) {
		t.Errorf("services %q", scanner.Applications)
	}
	groups := []string{}
	for _, group := range report.KeyExchange.TLS13Groups {
		groups = append(groups, group.Name)
	}
	if !slices.Equal(groups, []string{"secp384r1 (P-384)"}) || !report.ProtocolVersions[0].Supported {
		t.Errorf("groups %q", groups)
	}
	want := tlsreport.UnansweredPostQuantum + " (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024), so"
	if len(report.Problems) != 1 || !strings.HasPrefix(report.Problems[0], want) || !slices.Equal(report.Incomplete, []string{coverage.NoAnswer}) {
		t.Errorf("problems %q, incomplete %v", report.Problems, report.Incomplete)
	}
	if report.ServerNameSent != "" || len(report.Notes) != 2 || report.SessionFeatures == nil {
		t.Errorf("name %q, notes %q", report.ServerNameSent, report.Notes)
	}
}

// TestRefusal: a server that answers and refuses is there, and may only want
// a name.
func TestRefusal(t *testing.T) {
	refuse := func(config *tls.Config) {
		config.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) { return nil, errors.New("no") }
	}
	for host, advice := range map[string]bool{"127.0.0.1": true, "localhost": false} {
		scanner := &Scanner{Address: startServerWith(t, nil, refuse), Host: host, Timeout: time.Second}
		report := scanner.Scan()
		if len(report.Problems) != 1 || !strings.Contains(report.Problems[0], "the QUIC handshake failed") || strings.Contains(report.Problems[0], "--sni NAME") != advice {
			t.Errorf("%s: problems %q", host, report.Problems)
		}
		if scanner.NoAnswer || !slices.Equal(report.Incomplete, []string{coverage.NoHandshake}) {
			t.Errorf("%s: no answer %v, incomplete %v", host, scanner.NoAnswer, report.Incomplete)
		}
	}
}

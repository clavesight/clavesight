package tlsscan

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
)

// TestPostQuantumOnlyServer: a server that accepts no classical group is
// scanned as fully as any other.
func TestPostQuantumOnlyServer(t *testing.T) {
	for name, group := range map[string]tls.CurveID{
		"X25519MLKEM768":     tls.X25519MLKEM768,
		"SecP256r1MLKEM768":  tls.SecP256r1MLKEM768,
		"SecP384r1MLKEM1024": tls.SecP384r1MLKEM1024,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			port := startTestServer(t, &tls.Config{
				Certificates:     []tls.Certificate{makeCertificate(t, key, "pq.example")},
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{group},
			})
			report := (&Scanner{Address: "127.0.0.1:" + port, Host: "127.0.0.1", Timeout: 2 * time.Second}).Scan()
			checkNames(t, "groups", groupNames(report.KeyExchange.TLS13Groups), []string{name}, []string{"x25519"})
			// These two need a key the server can use, not only its name.
			if len(report.SignatureSchemes.TLS13) == 0 {
				t.Error("no signature schemes found")
			}
			if len(report.CipherSuites) != 1 || len(report.CipherSuites[0].Suites) < 2 {
				t.Errorf("cipher suites: %+v", report.CipherSuites)
			}
			for _, problem := range report.Problems {
				t.Errorf("problem: %s", problem)
			}
		})
	}
}

// Every key must be the size its group needs, or a server refuses it.
func TestPostQuantumKeyShareSizes(t *testing.T) {
	for group, size := range map[uint16]int{0x11EC: 1184 + 32, 0x11EB: 65 + 1184, 0x11ED: 97 + 1568, 0x0201: 1184, 0x0202: 1568} {
		if shares := postQuantumKeyShare(group); len(shares) != 1 || len(shares[0].PublicKey) != size {
			t.Errorf("%s: %d shares", tlsreport.HexID(group), len(shares))
		}
	}
	if len(postQuantumKeyShare(0x0200)) != 0 {
		t.Error("ML-KEM-512 has no key")
	}
}

// TestRefusesGroupsWithoutKeys: Erlang 28.3 accepts post-quantum groups only
// from a client that sends their keys, and refuses oddly otherwise. A server
// that has no such group says so, and is not asked with keys.
func TestRefusesGroupsWithoutKeys(t *testing.T) {
	postQuantum := []uint16{groupX25519MLKEM768, groupSecP256r1MLKEM768}
	for name, c := range map[string]struct {
		groups      []uint16
		alert       byte
		want        []string
		askedByKeys bool
	}{
		"as Erlang 28.3":      {append([]uint16{tlsreport.GroupX25519}, postQuantum...), 47, []string{"x25519", "X25519MLKEM768", "SecP256r1MLKEM768"}, true},
		"nothing classical":   {postQuantum, 47, []string{"X25519MLKEM768", "SecP256r1MLKEM768"}, true},
		"none, and says so":   {[]uint16{tlsreport.GroupX25519}, alertHandshakeFailure, []string{"x25519"}, false},
		"none, other wording": {[]uint16{tlsreport.GroupX25519}, alertInsufficientSecurity, []string{"x25519"}, false},
		"none, an odd reason": {[]uint16{tlsreport.GroupX25519}, 80, []string{"x25519"}, true},
	} {
		t.Run(name, func(t *testing.T) {
			var asked atomic.Bool // whether keys were sent for post-quantum groups
			server := modernServer()
			server.groups = c.groups
			server.instead = func(offer *clientOffer) []byte {
				if slices.Contains(offer.shares, groupSecP256r1MLKEM768) { // other steps send only X25519MLKEM768
					asked.Store(true)
				}
				group, found := server.pick(server.groups, offer.groups)
				if !found || (slices.Contains(postQuantum, group) && !slices.Contains(offer.shares, group)) {
					return record(recordAlert, []byte{2, c.alert})
				}
				return nil
			}
			report := server.scan(t)
			same(t, "groups", groupNames(report.KeyExchange.TLS13Groups), c.want...)
			if asked.Load() != c.askedByKeys {
				t.Errorf("asked with keys: %v", asked.Load())
			}
		})
	}
}

// Over UDP too, a server that refuses with an alert is asked about the other groups. (The
// scanner of protocols/dtls hands over what it reads as TLS, so a TLS server can stand in.)
func TestPostQuantumOnlyServerOverUDP(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	port := startTestServer(t, &tls.Config{
		Certificates:     []tls.Certificate{makeCertificate(t, key, "pq.example")},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	})
	report := (&Scanner{Address: "127.0.0.1:" + port, Host: "127.0.0.1", Timeout: 2 * time.Second, Datagram: true}).Scan()
	checkNames(t, "groups", groupNames(report.KeyExchange.TLS13Groups), []string{"X25519MLKEM768"}, []string{"x25519"})
	if len(report.SignatureSchemes.TLS13) == 0 {
		t.Error("no signature schemes found")
	}

	// Silence says nothing about the reason, so nothing more is sent.
	silent := &Scanner{Address: "127.0.0.1:" + port, Host: "127.0.0.1", Timeout: 2 * time.Second, Datagram: true}
	if answer := silent.tryOtherGroups(&transportError{errGoneSilent}); answer != nil || silent.answered {
		t.Error("a silent server was asked again")
	}
}

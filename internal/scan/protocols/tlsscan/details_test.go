package tlsscan

import (
	"bytes"
	"crypto/elliptic"
	"crypto/tls"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/scan/protocols/starttls"
	"github.com/clavesight/clavesight/internal/util/connect/connecttest"
)

// clientReport reads what a client offers, and gives what it was sent back.
func clientReport(hello []byte) (*tlsreport.ClientReport, []byte) {
	sent := &bytes.Buffer{}
	return ScanClient(bytes.NewReader(hello), sent), sent.Bytes()
}

// TestClientNotUnderstood: what is not a ClientHello is one problem with
// nothing claimed, and one whose extensions are damaged is still refused
// politely, with what came before them.
func TestClientNotUnderstood(t *testing.T) {
	report, sent := clientReport([]byte("GET / HTTP/1.1\r\n\r\n"))
	if len(report.Problems) != 1 || len(report.Notes) != 0 || len(sent) != 0 {
		t.Errorf("HTTP: problems %q, notes %q, sent %x", report.Problems, report.Notes, sent)
	}

	hello := buildClientHello(clientHelloOptions{Version: tlsreport.VersionTLS12, CipherSuites: []uint16{0x002F}, ServerName: "a.test"})
	at := bytes.Index(hello, []byte("a.test")) - 7 // the length of the server name extension
	hello[at] = 0xFF
	report, sent = clientReport(hello)
	if len(report.Problems) != 1 || !strings.Contains(report.Problems[0], "extensions") {
		t.Errorf("damaged extensions: problems %q", report.Problems)
	}
	if len(report.CipherSuites) != 1 || !bytes.Equal(sent, handshakeFailureAlert) {
		t.Errorf("damaged extensions: suites %v, sent %x", report.CipherSuites, sent)
	}
}

// TestClientNotes: what a report says about key shares depends on there being
// some, and an old client's version is described as that version.
func TestClientNotes(t *testing.T) {
	const aboutShares, aboutOrder = "Key shares are", "in the client's order"
	notes := func(r *tlsreport.ClientReport) string { return strings.Join(r.Notes, "\n") }

	report, _ := clientReport(buildClientHello(clientHelloOptions{Version: tlsreport.VersionTLS13, KeyShares: standardKeyShares()}))
	if !strings.Contains(notes(report), aboutShares) || !strings.Contains(notes(report), aboutOrder) {
		t.Errorf("TLS 1.3: %q", report.Notes)
	}
	report, _ = clientReport(buildClientHello(clientHelloOptions{Version: tlsreport.VersionTLS10}))
	if strings.Contains(notes(report), aboutShares) {
		t.Errorf("TLS 1.0: %q", report.Notes)
	}
	version := report.ProtocolVersions[0]
	if version.Version != "TLS 1.0" || !slices.Equal(version.Primitives, tlsreport.VersionPrimitives(tlsreport.VersionTLS10)) {
		t.Errorf("TLS 1.0: %+v", version)
	}
}

// TestSecureRenegotiationEitherWay: a client may say it with a made-up cipher
// suite or with an extension.
func TestSecureRenegotiationEitherWay(t *testing.T) {
	// TLS 1.3 offers have no such extension.
	for name, test := range map[string]struct {
		options clientHelloOptions
		want    bool
	}{
		"neither":   {clientHelloOptions{Version: tlsreport.VersionTLS13}, false},
		"suite":     {clientHelloOptions{Version: tlsreport.VersionTLS13, CipherSuites: []uint16{suiteEmptyRenegotiationInfo}}, true},
		"extension": {clientHelloOptions{Version: tlsreport.VersionTLS12}, true},
	} {
		if report, _ := clientReport(buildClientHello(test.options)); report.SessionFeatures.SecureRenegotiation != test.want {
			t.Errorf("%s: %v", name, report.SessionFeatures.SecureRenegotiation)
		}
	}
}

// TestSignatureSchemeFamilies: the TLS 1.3 scan offers one family at a time, so
// a scheme in the wrong one could be missed.
func TestSignatureSchemeFamilies(t *testing.T) {
	want := map[string]string{
		"rsa_pss_rsae_sha256": "RSA RSA-PSS", "rsa_pkcs1_sha256": "RSA PKCS1-v1.5", "ecdsa_secp256r1_sha256": "ECDSA",
		"ed25519": "Ed25519", "ed448": "Ed448", "mldsa44": "ML-DSA", "mldsa87": "ML-DSA",
	}
	for _, scheme := range tlsreport.SignatureSchemes {
		if family, listed := want[scheme.Name]; listed {
			if got := signatureSchemeFamily(scheme); got != family {
				t.Errorf("%s: %q, want %q", scheme.Name, got, family)
			}
			delete(want, scheme.Name)
		}
	}
	if len(want) > 0 {
		t.Errorf("not in the table: %v", want)
	}
}

// TestSuitesOffered: anonymous suites are never among those chosen by key
// exchange, and pre-shared key suites are only for DTLS.
func TestSuitesOffered(t *testing.T) {
	for _, datagram := range []bool{false, true} {
		scanner := &Scanner{Datagram: datagram}
		for _, id := range scanner.suiteIDsWhere("ECDHE", "DHE") {
			if suite, _ := tlsreport.FindLegacyCipherSuite(id); suite.Authentication == "none" {
				t.Errorf("anonymous suite %s", suite.Name)
			}
		}
		if got := len(scanner.suiteIDsWhere("ECDHE_PSK")) > 0; got != datagram {
			t.Errorf("DTLS %v: pre-shared key suites %v", datagram, got)
		}
	}
}

// TestOfferForUnmakeableGroup: for a server that wants a group we can make no
// key for (ML-KEM-512), the offer names it and sends no key.
func TestOfferForUnmakeableGroup(t *testing.T) {
	options := (&Scanner{otherGroup: 0x0200}).tls13Options()
	if !slices.Equal(options.Groups, []uint16{0x0200}) || len(options.KeyShares) != 0 {
		t.Errorf("groups %#x, %d key shares", options.Groups, len(options.KeyShares))
	}
	options = (&Scanner{}).tls13Options()
	if len(options.Groups) != 4 || len(options.KeyShares) != 4 {
		t.Errorf("usual offer: groups %#x, %d key shares", options.Groups, len(options.KeyShares))
	}
}

// TestUnknownSuiteListing: a TLS 1.3 suite we do not know is left out.
func TestUnknownSuiteListing(t *testing.T) {
	if got := TLS13SuiteListing(0x13F0).Suites; len(got) != 0 {
		t.Errorf("listed: %+v", got)
	}
	if got := TLS13SuiteListing(0x1301).Suites; len(got) != 1 {
		t.Errorf("TLS_AES_128_GCM_SHA256: %+v", got)
	}
}

// TestBusyForGood: a server that is always busy is tried four times, with a
// wait before each new try, and every connection is closed.
func TestBusyForGood(t *testing.T) {
	usual := busyRetryDelays
	t.Cleanup(func() { busyRetryDelays = usual })
	busyRetryDelays = []time.Duration{20 * time.Millisecond, 20 * time.Millisecond, 20 * time.Millisecond}

	for _, test := range []struct {
		err   error
		tries int
		wait  time.Duration
	}{{starttls.ErrServerBusy, 4, 60 * time.Millisecond}, {io.ErrUnexpectedEOF, 1, 0}} {
		server := &connecttest.Server{Says: []string{"", "", "", "", "", ""}}
		scanner := &Scanner{Via: server, Timeout: time.Second, Prepare: func(net.Conn) (net.Conn, error) { return nil, test.err }}
		started := time.Now()
		if _, err := scanner.connect(); err != test.err {
			t.Errorf("%v: got %v", test.err, err)
		}
		if took := time.Since(started); len(server.Conns) != test.tries || took < test.wait {
			t.Errorf("%v: %d tries in %v, want %d in at least %v", test.err, len(server.Conns), took, test.tries, test.wait)
		}
		for i, conn := range server.Conns {
			if !conn.Closed {
				t.Errorf("%v: connection %d left open", test.err, i+1)
			}
		}
	}
}

// TestFeaturesAskedWithCBC: a server agrees to encrypt-then-MAC only for a CBC
// suite, so only those are offered when it is asked.
func TestFeaturesAskedWithCBC(t *testing.T) {
	t.Parallel()
	server := oldServer(t)
	var asked []uint16
	server.alter = func(r *helloReply) {
		if slices.Contains(r.offer.compression, 1) {
			asked = r.offer.suites
		}
	}
	report := server.scan(t)
	slices.Sort(asked)
	if !slices.Equal(asked, []uint16{0x002F, 0x0033}) { // not 0xC02C, which is AES-GCM
		t.Errorf("offered %#x", asked)
	}
	if report.SessionFeatures == nil || report.SessionFeatures.EncryptThenMAC == nil || !*report.SessionFeatures.EncryptThenMAC {
		t.Errorf("features: %+v", report.SessionFeatures)
	}
}

// TestPrimeSizesInOrder: a server may use other DHE primes for other versions;
// they are listed smallest first. The oldest version is scanned first.
func TestPrimeSizesInOrder(t *testing.T) {
	t.Parallel()
	server := oldServer(t)
	server.versions = []uint16{tlsreport.VersionTLS12, tlsreport.VersionTLS11, tlsreport.VersionTLS10}
	server.suites = []uint16{0x0033}
	size := map[uint16]int{tlsreport.VersionTLS10: 384, tlsreport.VersionTLS11: 256, tlsreport.VersionTLS12: 128}
	server.alter = func(r *helloReply) {
		prime := bytes.Repeat([]byte{0xFF}, size[r.version])
		rest := r.keyExchange[2+len(server.prime):] // after the prime: 2, the public value, the signature
		r.keyExchange = append(withLength16(prime), rest...)
	}
	got := []int{}
	for _, group := range server.scan(t).KeyExchange.LegacyDHEGroups {
		got = append(got, group.Bits)
	}
	if !slices.Equal(got, []int{1024, 2048, 3072}) {
		t.Errorf("sizes %v", got)
	}
}

// TestWholeChain: every certificate that can be read is kept, in TLS 1.3 as in
// older versions, and a scan with no problems says so with an empty list.
func TestWholeChain(t *testing.T) {
	t.Parallel()
	key := newTestKey(t, elliptic.P256())
	root := issue(t, "root.test", key, true, nil, nil)
	leafKey := newTestKey(t, elliptic.P256())
	leaf := issue(t, "localhost", leafKey, false, root, key)

	list := []byte{}
	for _, certificate := range [][]byte{leaf.Raw, root.Raw} {
		list = append(append(list, withLength24(certificate)...), 0, 0)
	}
	chain, err := parseCertificates13(append([]byte{0}, withLength24(list)...))
	if err != nil || len(chain) != 2 {
		t.Errorf("TLS 1.3: %d certificates, %v", len(chain), err)
	}

	config := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leaf.Raw, root.Raw}, PrivateKey: leafKey}}}
	report := (&Scanner{Address: startFlakyServer(t, config, 1<<30), Host: "localhost", Timeout: 2 * time.Second}).Scan()
	if len(report.Certificates) != 1 || len(report.Certificates[0].Chain) != 1 {
		t.Errorf("certificates %+v", report.Certificates)
	}
	if report.Problems == nil || len(report.Problems) != 0 {
		t.Errorf("problems %#v, want an empty list", report.Problems)
	}
}

// TestClientListingOnlyTLS12: a client may list its versions and not have TLS
// 1.3 among them. Its signature schemes then have their TLS 1.2 meaning, where
// a curve in the name does not limit the key.
func TestClientListingOnlyTLS12(t *testing.T) {
	hello := buildClientHello(clientHelloOptions{Version: tlsreport.VersionTLS13, SignatureSchemes: []uint16{0x0403}})
	schemes := func(hello []byte) []string {
		report, _ := clientReport(hello)
		return report.SignatureSchemes[0].Primitives
	}
	modern := schemes(hello)
	at := bytes.Index(hello, []byte{0, 43, 0, 3, 2, 3, 4})
	hello[at+6] = 3
	if older := schemes(hello); slices.Equal(modern, older) {
		t.Errorf("the same meaning in TLS 1.2 and 1.3: %q", older)
	}
}

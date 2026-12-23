package tlsscan

import (
	"crypto/tls"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/judge/tlsanswer"
)

// pqOnlyServer accepts only TLS 1.3 with X25519MLKEM768.
func pqOnlyServer() *scriptedServer {
	server := modernServer()
	server.groups = []uint16{groupX25519MLKEM768}
	server.change = func(s *Scanner) { s.Timeout = 300 * time.Millisecond }
	return server
}

func keyExchangeState(report *tlsreport.Report) string {
	return tlsanswer.Summarise(judgement.Trust{}, report).KeyExchange.State
}

// TestPQOnlyNeedsAnAnswerAboutTLS12: a server is "PQ Only" when it refuses
// TLS 1.2. One that says nothing to that offer may accept it all the same (a
// lost packet, a busy moment), so nobody knows.
func TestPQOnlyNeedsAnAnswerAboutTLS12(t *testing.T) {
	t.Parallel()
	if report := pqOnlyServer().scan(t); keyExchangeState(report) != judgement.PQOnly {
		t.Fatalf("a server that refuses TLS 1.2: %q, problems %q", keyExchangeState(report), report.Problems)
	}

	server := pqOnlyServer()
	server.quiet = func(o *clientOffer) bool { return o.version == tlsreport.VersionTLS12 }
	report := server.scan(t)
	if keyExchangeState(report) != judgement.Unknown || !hasProblem(report, tlsreport.UnansweredTLS12) {
		t.Errorf("a server silent about TLS 1.2: %q, problems %q", keyExchangeState(report), report.Problems)
	}
}

// TestVersionAskedAgain: silence about one version is asked about again once
// the server is known to answer.
func TestVersionAskedAgain(t *testing.T) {
	t.Parallel()
	server := oldServer(t)
	server.versions = []uint16{tlsreport.VersionTLS12, tlsreport.VersionTLS13}
	server.suites13, server.groups = []uint16{0x1301}, []uint16{groupX25519MLKEM768}
	server.change = func(s *Scanner) { s.Timeout = 300 * time.Millisecond }
	silences := 0
	server.quiet = func(o *clientOffer) bool {
		// The first offer and the longer wait after it (see trySlow) is TLS
		// 1.3's, so the version itself is met with silence only once.
		if o.version == tlsreport.VersionTLS12 && silences == 0 {
			silences++
			return true
		}
		return false
	}
	report := server.scan(t)
	names, _ := suiteNames(report, "TLS 1.2")
	if len(names) == 0 || hasProblem(report, tlsreport.UnansweredTLS12) {
		t.Errorf("TLS 1.2 suites %q, problems %q", names, report.Problems)
	}
}

// TestCertificateOfMLKEM1024Server: ML-KEM-1024 by itself, as American
// government rules (CNSA 2.0) ask for, is not among the groups Go's client
// offers unless told to.
func TestCertificateOfMLKEM1024Server(t *testing.T) {
	t.Parallel()
	config := testServerConfig(t)
	config.MinVersion = tls.VersionTLS13
	config.CurvePreferences = []tls.CurveID{tls.MLKEM1024}
	address := startFlakyServer(t, config, 1<<30)
	report := (&Scanner{Address: address, Host: "localhost", Timeout: 2 * time.Second}).Scan()
	if len(report.Certificates) != 1 || keyExchangeState(report) != judgement.PQOnly {
		t.Errorf("%d certificates, %q, problems %q", len(report.Certificates), keyExchangeState(report), report.Problems)
	}
}

// TestOwnHandshakeNamesApplication: a server that insists on an application
// protocol name insists on it in Clavesight's own handshake too.
func TestOwnHandshakeNamesApplication(t *testing.T) {
	t.Parallel()
	config := testServerConfig(t)
	config.MinVersion = tls.VersionTLS13
	config.NextProtos = []string{"ntske/1"}
	config.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if !slices.Contains(hello.SupportedProtos, "ntske/1") {
			return nil, errors.New("no application protocol")
		}
		if len(hello.SupportedVersions) > 1 {
			return nil, errors.New("not Go's client")
		}
		return nil, nil
	}
	address := startFlakyServer(t, config, 1<<30)
	report := (&Scanner{Address: address, Host: "localhost", Timeout: 2 * time.Second}).Scan()
	if len(report.Certificates) != 1 {
		t.Errorf("%d certificates, problems %q", len(report.Certificates), report.Problems)
	}
}

// TestUnreadableIssuer: a chain whose second certificate cannot be read still
// has a first one, which is the server's own.
func TestUnreadableIssuer(t *testing.T) {
	t.Parallel()
	server := oldServer(t)
	server.chain = append(server.chain, []byte{0x30, 0x03, 1, 2, 3})
	report := server.scan(t)
	if len(report.Certificates) != 1 || !hasProblem(report, "could not read a certificate") {
		t.Errorf("%d certificates, problems %q", len(report.Certificates), report.Problems)
	}

	// The same in TLS 1.3, where each certificate is followed by extensions.
	entry := func(der []byte) []byte { return append(withLength24(der), 0, 0) }
	message := func(entries ...[]byte) []byte { return append([]byte{0}, withLength24(slices.Concat(entries...))...) }
	chain, err := parseCertificates13(message(entry(server.chain[0]), entry(server.chain[1])))
	if err != nil || len(chain) != 1 {
		t.Errorf("TLS 1.3: %d certificates, %v", len(chain), err)
	}
	for name, body := range map[string][]byte{"none": message(), "first unreadable": message(entry(server.chain[1]))} {
		if chain, err := parseCertificates13(body); err == nil {
			t.Errorf("%s: no error, chain %v", name, chain)
		}
	}
}

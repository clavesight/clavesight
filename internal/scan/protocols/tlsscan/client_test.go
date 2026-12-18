package tlsscan

// These tests check the client side (listening mode): reading a TLS
// client's ClientHello. One uses Go's own TLS client, so the parser is
// tested against a real-world ClientHello; the others use hand-built
// messages to cover unusual cases.

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
)

// findGroup returns the group with the given name, or nil.
func findGroup(groups []tlsreport.GroupReport, name string) *tlsreport.GroupReport {
	for i := range groups {
		if groups[i].Name == name {
			return &groups[i]
		}
	}
	return nil
}

func TestScanClientWithGoClient(t *testing.T) {
	clientSide, serverSide := net.Pipe()
	defer clientSide.Close()
	defer serverSide.Close()
	_ = serverSide.SetDeadline(time.Now().Add(5 * time.Second))

	// Go's TLS client connects, and should be refused with an alert.
	handshakeResult := make(chan error, 1)
	go func() {
		client := tls.Client(clientSide, &tls.Config{ServerName: "client.test", NextProtos: []string{"h2", "http/1.1"}})
		handshakeResult <- client.Handshake()
	}()

	report := ScanClient(serverSide, serverSide)
	if len(report.Problems) != 0 {
		t.Fatalf("problems: %v", report.Problems)
	}
	if err := <-handshakeResult; err == nil || !strings.Contains(err.Error(), "handshake failure") {
		t.Errorf("the client should have been refused with a handshake failure alert, got %v", err)
	}

	if report.ServerNameRequested != "client.test" {
		t.Errorf("server name = %q", report.ServerNameRequested)
	}
	if strings.Join(report.ALPNProtocols, ",") != "h2,http/1.1" {
		t.Errorf("ALPN = %v", report.ALPNProtocols)
	}
	if len(report.ProtocolVersions) < 2 || report.ProtocolVersions[0].Version != "TLS 1.3" {
		t.Errorf("versions = %+v", report.ProtocolVersions)
	}

	// Go offers the hybrid post-quantum group first, and sends a key for it.
	hybrid := findGroup(report.Groups, "X25519MLKEM768")
	if hybrid == nil || len(hybrid.Primitives) == 0 {
		t.Errorf("X25519MLKEM768 missing or without primitives: %+v", report.Groups)
	}
	if len(report.KeyShares) == 0 || report.KeyShares[0].Name != "X25519MLKEM768" || report.KeyShares[0].KeyBytes != 1216 {
		t.Errorf("key shares = %+v", report.KeyShares)
	}

	// Every suite and scheme Go offers should be in our tables.
	for _, suite := range report.CipherSuites {
		if strings.HasPrefix(suite.Name, "unknown") {
			t.Errorf("unknown cipher suite %s", suite.ID)
		}
	}
	for _, scheme := range report.SignatureSchemes {
		if strings.HasPrefix(scheme.Name, "unknown") {
			t.Errorf("unknown signature scheme %s", scheme.ID)
		}
		// Go offers TLS 1.3, where 0x0403 does mean P-256.
		if scheme.ID == "0x0403" && scheme.Name != "ecdsa_secp256r1_sha256" {
			t.Errorf("0x0403 from a TLS 1.3 client named %q", scheme.Name)
		}
	}
	tls13Suites := 0
	for _, suite := range report.CipherSuites {
		if suite.IsTLS13() {
			tls13Suites++
		}
	}
	if tls13Suites == 0 || tls13Suites == len(report.CipherSuites) {
		t.Errorf("expected both TLS 1.3 and older suites, got %d of %d TLS 1.3", tls13Suites, len(report.CipherSuites))
	}

	// Go's client asks for these, offers no compression, does not do
	// encrypt-then-MAC, and asks for session tickets only when it has a
	// session cache to keep them in (this one has none).
	want := tlsreport.ClientSessionFeatures{
		ExtendedMasterSecret: true, SecureRenegotiation: true, OCSPStapling: true,
		Compression: []string{"none"},
	}
	if !reflect.DeepEqual(report.SessionFeatures, want) {
		t.Errorf("session features = %+v, want %+v", report.SessionFeatures, want)
	}
}

// greaseGroup is a GREASE value, which should be left out of the report.
const greaseGroup uint16 = 0x3A3A

func TestScanClientHandBuilt(t *testing.T) {
	// A TLS 1.3 ClientHello with GREASE values, an unknown suite, the
	// renegotiation signal, and an unknown group.
	hello := buildClientHello(clientHelloOptions{
		Version:          tlsreport.VersionTLS13,
		CipherSuites:     []uint16{greaseGroup, 0x1301, 0xC02F, 0xFFF0, suiteEmptyRenegotiationInfo},
		Groups:           []uint16{greaseGroup, 0x11EC, tlsreport.GroupX25519, 0x9999},
		KeyShares:        []keyShare{{Group: tlsreport.GroupX25519, PublicKey: make([]byte, 32)}},
		SignatureSchemes: []uint16{0x0804, greaseGroup},
		ServerName:       "hand.test",
	})

	// Split it over two records, as some clients do with big ClientHellos.
	payload := hello[5:]
	split := append([]byte{22, 3, 1, 0, 10}, payload[:10]...)
	rest := payload[10:]
	split = append(split, 22, 3, 1, byte(len(rest)>>8), byte(len(rest)))
	split = append(split, rest...)

	var alert bytes.Buffer
	report := ScanClient(bytes.NewReader(split), &alert)
	if len(report.Problems) != 0 {
		t.Fatalf("problems: %v", report.Problems)
	}
	if !bytes.Equal(alert.Bytes(), handshakeFailureAlert) {
		t.Errorf("alert sent = % x", alert.Bytes())
	}

	names := []string{}
	for _, suite := range report.CipherSuites {
		names = append(names, suite.Name)
	}
	if strings.Join(names, ",") != "TLS_AES_128_GCM_SHA256,TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,unknown (0xFFF0)" {
		t.Errorf("suites = %v", names)
	}
	if len(report.Groups) != 3 || report.Groups[0].Name != "X25519MLKEM768" || report.Groups[2].Name != "unknown (0x9999)" {
		t.Errorf("groups = %+v", report.Groups)
	}
	if len(report.SignatureSchemes) != 1 || report.SignatureSchemes[0].Name != "rsa_pss_rsae_sha256" {
		t.Errorf("signature schemes = %+v", report.SignatureSchemes)
	}
	// buildClientHello also sends signature_algorithms_cert, with every
	// scheme we know.
	if len(report.CertificateSignatureSchemes) != len(tlsreport.SignatureSchemes) {
		t.Errorf("got %d certificate signature schemes, want %d", len(report.CertificateSignatureSchemes), len(tlsreport.SignatureSchemes))
	}
	signals := strings.Join(report.Signals, "\n")
	if !strings.Contains(signals, "TLS_EMPTY_RENEGOTIATION_INFO_SCSV") || !strings.Contains(signals, "GREASE") {
		t.Errorf("signals = %v", report.Signals)
	}
	if report.ServerNameRequested != "hand.test" {
		t.Errorf("server name = %q", report.ServerNameRequested)
	}
}

func TestScanClientOldClient(t *testing.T) {
	// A TLS 1.2 ClientHello has no supported_versions list, so only the
	// newest version is known, and the report should say so.
	hello := buildClientHello(clientHelloOptions{Version: tlsreport.VersionTLS12, CipherSuites: []uint16{0x002F}, Groups: []uint16{tlsreport.GroupSecp256r1},
		SignatureSchemes: []uint16{0x0403, 0x0804}})
	report := ScanClient(bytes.NewReader(hello), io.Discard)

	// Without TLS 1.3, "ecdsa_secp256r1_sha256" means ECDSA with SHA-256
	// on any curve, so P-256 must not be among its primitives.
	if len(report.SignatureSchemes) != 2 || report.SignatureSchemes[0].Name != "ecdsa_secp256r1_sha256 (TLS 1.2: ECDSA with SHA-256, on any curve)" ||
		strings.Join(report.SignatureSchemes[0].Primitives, ", ") != "ECDSA, SHA-256" || report.SignatureSchemes[1].Name != "rsa_pss_rsae_sha256" {
		t.Errorf("signature schemes = %+v", report.SignatureSchemes)
	}
	if len(report.ProtocolVersions) != 1 || report.ProtocolVersions[0].Version != "TLS 1.2" {
		t.Errorf("versions = %+v", report.ProtocolVersions)
	}
	if !strings.Contains(strings.Join(report.Notes, " "), "only its newest version is known") {
		t.Errorf("notes = %v", report.Notes)
	}

	// SSL 3.0 gets a name and a primitive, so the policy can flag it.
	if version := describeOfferedVersion(tlsreport.VersionSSL30); version.Version != "SSL 3.0" || len(version.Primitives) != 1 {
		t.Errorf("SSL 3.0 = %+v", version)
	}
}

func TestScanClientNotTLS(t *testing.T) {
	tests := []struct {
		name  string
		input []byte
		want  string
	}{
		{"SSL 2.0 hello", []byte{0x80, 0x2E, 0x01, 0x03, 0x01, 0, 0}, "SSL 2.0-style hello"},
		{"plain text", []byte("GET / HTTP/1.1\r\n"), "did not send a TLS handshake"},
		{"cut short", []byte{22, 3, 1, 0, 50, 1, 0}, "cut short"},
		{"nothing", []byte{}, "did not receive a ClientHello"},
	}
	for _, test := range tests {
		report := ScanClient(bytes.NewReader(test.input), io.Discard)
		if len(report.Problems) != 1 || !strings.Contains(report.Problems[0], test.want) {
			t.Errorf("%s: problems = %v", test.name, report.Problems)
		}
	}
}

func TestIsGREASE(t *testing.T) {
	for _, id := range []uint16{0x0A0A, 0x1A1A, 0xAAAA, 0xFAFA} {
		if !isGREASE(id) {
			t.Errorf("0x%04X should be GREASE", id)
		}
	}
	for _, id := range []uint16{0x0A1A, 0x1301, 0x001D, 0xABAB} {
		if isGREASE(id) {
			t.Errorf("0x%04X should not be GREASE", id)
		}
	}
}

// TestPreStandardGroupNames checks that the numbers ML-KEM had before
// IANA's are named when a client offers them (Bouncy Castle 1.80 offered
// MLKEM768 as 0x0768), are not counted as post-quantum, and are never
// offered by the scan itself.
func TestPreStandardGroupNames(t *testing.T) {
	group := describeOfferedGroup(0x0768)
	if group.Name != "MLKEM768 (pre-standard number)" || group.IsPostQuantum() || len(group.Primitives) != 1 || group.Primitives[0] != "Pre-standard-ML-KEM" {
		t.Errorf("0x0768 gave %+v", group)
	}
	if group := describeOfferedGroup(0x0201); group.Name != "MLKEM768" || !group.IsPostQuantum() {
		t.Errorf("the standard number 0x0201 gave %+v", group)
	}
	for _, pre := range tlsreport.PreStandardGroups {
		for _, offered := range tlsreport.GroupIDs(tlsreport.TLS13Groups) {
			if pre.ID == offered {
				t.Errorf("%s is offered by the scan", pre.Name)
			}
		}
	}
}

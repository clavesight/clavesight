package tlsscan

import (
	"bytes"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
)

// TestConvertToDTLS: everything that names TLS is renamed, and TLS 1.0, which
// has no DTLS twin, goes.
func TestConvertToDTLS(t *testing.T) {
	suite := tlsreport.CipherSuiteReport{KeyExchange: "see TLS 1.3 groups", Authentication: "see TLS 1.3 signature schemes"}
	report := &tlsreport.Report{
		ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.3", Supported: true}, {Version: "TLS 1.2"}, {Version: "TLS 1.1"}, {Version: "TLS 1.0"}},
		SessionFeatures:  &tlsreport.SessionFeatures{TestedWith: "TLS 1.2", OCSPTestedWith: "TLS 1.3"},
		CipherSuites:     []tlsreport.CipherSuiteListing{{Version: "TLS 1.3", Suites: []tlsreport.CipherSuiteReport{suite}}, {Version: "other"}},
		Notes:            []string{"TLS 1.3 signature schemes: yes", "other"},
		Problems:         []string{"TLS 1.3 signature schemes could not be read", "other"},
	}
	ConvertToDTLS(report)
	want := &tlsreport.Report{
		ProtocolVersions: []tlsreport.VersionReport{
			{Version: "DTLS 1.3", Supported: true, Primitives: []string{"DTLS-1.3"}},
			{Version: "DTLS 1.2", Primitives: []string{"DTLS-1.2"}},
			{Version: "DTLS 1.0", Primitives: []string{"DTLS-1.0"}},
		},
		SessionFeatures: &tlsreport.SessionFeatures{TestedWith: "DTLS 1.2", OCSPTestedWith: "DTLS 1.3"},
		CipherSuites: []tlsreport.CipherSuiteListing{
			{Version: "DTLS 1.3", Suites: []tlsreport.CipherSuiteReport{{KeyExchange: "see DTLS 1.3 groups", Authentication: "see DTLS 1.3 signature schemes"}}},
			{Version: "other"},
		},
		Notes:    []string{"DTLS 1.3 signature schemes: yes", "other"},
		Problems: []string{"DTLS 1.3 signature schemes could not be read", "other"},
	}
	if !reflect.DeepEqual(report, want) {
		t.Errorf("got  %+v\nwant %+v", report, want)
	}
	ConvertToDTLS(&tlsreport.Report{}) // no session features: must not fail
}

// TestOneHandshakeReport: the group goes in the list of its version, and a
// group or suite Clavesight does not know is left out.
func TestOneHandshakeReport(t *testing.T) {
	certificate := issue(t, "one.test", newTestKey(t, elliptic.P256()), false, nil, nil)
	state := tls.ConnectionState{Version: tls.VersionTLS13, CipherSuite: 0x1302, CurveID: tls.X25519MLKEM768, PeerCertificates: []*x509.Certificate{certificate}, OCSPResponse: []byte{1}}
	report := OneHandshakeReport(state, "one.test", "one.test")
	names, _ := suiteNames(report, "TLS 1.3")
	same(t, "suites", names, "TLS_AES_256_GCM_SHA384")
	same(t, "groups", groupNames(report.KeyExchange.TLS13Groups), "X25519MLKEM768")
	if len(report.KeyExchange.LegacyECDHECurves) != 0 || !report.ProtocolVersions[0].Supported || report.ProtocolVersions[0].Version != "TLS 1.3" {
		t.Errorf("report: %+v", report)
	}
	if len(report.Certificates) != 1 || !slices.Equal(report.Certificates[0].SeenDuring, []string{"one handshake"}) {
		t.Errorf("certificates: %+v", report.Certificates)
	}
	if report.SessionFeatures == nil || report.SessionFeatures.OCSPStapling == nil || !*report.SessionFeatures.OCSPStapling {
		t.Error("OCSP stapling not reported")
	}

	state.Version, state.CipherSuite, state.CurveID = tls.VersionTLS12, 0xC02F, tls.X25519
	report = OneHandshakeReport(state, "", "")
	names, _ = suiteNames(report, "TLS 1.2")
	same(t, "TLS 1.2 suites", names, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")
	same(t, "TLS 1.2 curves", groupNames(report.KeyExchange.LegacyECDHECurves), "x25519")
	if len(report.KeyExchange.TLS13Groups) != 0 || report.ProtocolVersions[0].Version != "TLS 1.2" {
		t.Errorf("TLS 1.2 report: %+v", report)
	}

	state.CipherSuite, state.CurveID = 0xFFF0, 0x9999
	report = OneHandshakeReport(state, "", "")
	if len(report.CipherSuites) != 0 || len(report.KeyExchange.LegacyECDHECurves) != 0 {
		t.Errorf("unknown numbers reported: %+v", report)
	}
}

// readBack builds a ClientHello and reads it back with ScanClient.
func readBack(options clientHelloOptions) *tlsreport.ClientReport {
	return ScanClient(bytes.NewReader(buildClientHello(options)), &bytes.Buffer{})
}

// TestClientHelloByVersion: each version is asked for in its own way, and the
// session features only where they mean something.
func TestClientHelloByVersion(t *testing.T) {
	random := buildClientHello(clientHelloOptions{Version: tlsreport.VersionTLS12})[11:43]
	if bytes.Equal(random, make([]byte, 32)) {
		t.Error("the random bytes are all zero")
	}

	has := func(report *tlsreport.ClientReport, name string) bool {
		return strings.Contains(strings.Join(report.Extensions, ","), name)
	}
	options := clientHelloOptions{Version: tlsreport.VersionTLS13, CipherSuites: []uint16{0x1301}, ServerName: "a.test", SessionFeatures: true}
	report := readBack(options)
	if len(report.ProtocolVersions) != 1 || report.ProtocolVersions[0].Version != "TLS 1.3" || len(report.ProtocolVersions[0].Primitives) == 0 {
		t.Errorf("TLS 1.3 hello offers %+v", report.ProtocolVersions)
	}
	if len(report.SessionFeatures.Compression) != 1 || has(report, "session_ticket") || report.ServerNameRequested != "a.test" {
		t.Errorf("TLS 1.3 hello: compression %q, extensions %q", report.SessionFeatures.Compression, report.Extensions)
	}

	options.Version, options.ServerName = tlsreport.VersionTLS11, "192.0.2.1"
	report = readBack(options)
	if len(report.ProtocolVersions) != 1 || report.ProtocolVersions[0].Version != "TLS 1.1" {
		t.Errorf("TLS 1.1 hello offers %+v", report.ProtocolVersions)
	}
	if has(report, "signature_algorithms") || has(report, "server_name") || !has(report, "ec_point_formats") {
		t.Errorf("TLS 1.1 hello: extensions %q (no schemes exist, and an address is not a name)", report.Extensions)
	}
	if len(report.SessionFeatures.Compression) != 2 || !report.SessionFeatures.SessionTickets || !report.SessionFeatures.EncryptThenMAC {
		t.Errorf("TLS 1.1 hello: features %+v", report.SessionFeatures)
	}

	options.Version = tlsreport.VersionTLS12
	if report = readBack(options); !has(report, "signature_algorithms (13)") {
		t.Errorf("TLS 1.2 hello has no signature schemes: %q", report.Extensions)
	}
}

// handMadeHello is a ClientHello body with placeholder values in every list.
func handMadeHello(suites []byte, extensions ...[]byte) []byte {
	body := append([]byte{3, 3}, make([]byte, 32)...)
	body = append(body, 0)
	body = append(body, withLength16(suites)...)
	body = append(body, 1, 0)
	body = append(body, withLength16(bytes.Join(extensions, nil))...)
	return body
}

func parseHandMade(body []byte) (*tlsreport.ClientReport, error) {
	report := &tlsreport.ClientReport{}
	return report, parseClientHello(body, report)
}

// TestPlaceholdersInEveryList: a GREASE value is left out of whichever list
// it is in, and noted.
func TestPlaceholdersInEveryList(t *testing.T) {
	grease := []byte{0x1A, 0x1A}
	pair := func(id uint16) []byte { return append(slices.Clone(grease), uint16Bytes(id)...) }
	for name, body := range map[string][]byte{
		"suites":              handMadeHello(pair(0x1301)),
		"extensions":          handMadeHello(uint16Bytes(0x1301), extension(0x1A1A, nil)),
		"versions":            handMadeHello(uint16Bytes(0x1301), extension(43, withLength8(pair(0x0304)))),
		"groups":              handMadeHello(uint16Bytes(0x1301), extension(10, withLength16(pair(29)))),
		"key shares":          handMadeHello(uint16Bytes(0x1301), extension(51, withLength16(append(slices.Clone(grease), 0, 1, 0)))),
		"schemes":             handMadeHello(uint16Bytes(0x1301), extension(13, withLength16(pair(0x0403)))),
		"certificate schemes": handMadeHello(uint16Bytes(0x1301), extension(50, withLength16(pair(0x0403)))),
	} {
		report, err := parseHandMade(body)
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if !strings.Contains(strings.Join(report.Signals, "\n"), "GREASE") {
			t.Errorf("%s: placeholder not noted", name)
		}
		if len(report.CipherSuites) != 1 || len(report.Extensions) > 1 || len(report.ProtocolVersions) != 1 || len(report.Groups) > 1 ||
			len(report.KeyShares) != 0 || len(report.SignatureSchemes) > 1 || len(report.CertificateSignatureSchemes) > 1 {
			t.Errorf("%s: placeholder reported: %+v", name, report)
		}
	}
	if report, _ := parseHandMade(handMadeHello(uint16Bytes(0x1301))); len(report.Signals) != 0 {
		t.Errorf("signals without cause: %q", report.Signals)
	}
}

// TestClientSignals: the marks a client leaves are each explained.
func TestClientSignals(t *testing.T) {
	report, err := parseHandMade(handMadeHello([]byte{0x56, 0, 0, 0xFF, 0xC0, 0x2F},
		extension(0, withLength16(append([]byte{7, 0, 1, 'x', 0}, withLength16([]byte("real.test"))...))),
		extension(16, withLength16([]byte{2, 'h', '2', 1, 'x'})),
		extension(extensionExtendedMasterSecret, nil), extension(extensionRenegotiationInfo, []byte{0}),
		extension(extensionStatusRequest, nil), extension(0xFE0D, nil), extension(0x7777, nil)))
	if err != nil {
		t.Fatal(err)
	}
	signals := strings.Join(report.Signals, "\n")
	for _, want := range []string{"TLS_FALLBACK_SCSV", "TLS_EMPTY_RENEGOTIATION_INFO_SCSV", "extended_master_secret", "renegotiation_info", "encrypted_client_hello"} {
		if !strings.Contains(signals, want) {
			t.Errorf("no signal %s in %q", want, report.Signals)
		}
	}
	// A name of another kind comes first and is passed over.
	if report.ServerNameRequested != "real.test" || len(report.CipherSuites) != 1 {
		t.Errorf("name %q, suites %+v", report.ServerNameRequested, report.CipherSuites)
	}
	same(t, "application protocols", report.ALPNProtocols, "h2", "x")
	if last := report.Extensions[len(report.Extensions)-1]; last != "unknown (30583)" {
		t.Errorf("last extension %q", last)
	}
	features := report.SessionFeatures
	if !features.SecureRenegotiation || !features.ExtendedMasterSecret || !features.OCSPStapling || features.SessionTickets {
		t.Errorf("features %+v", features)
	}
	// The scheme names of a client without TLS 1.3 have their older meaning.
	report, _ = parseHandMade(handMadeHello(uint16Bytes(0xC02F), extension(50, withLength16([]byte{4, 3}))))
	if name := report.CertificateSignatureSchemes[0].Name; !strings.Contains(name, "TLS 1.2") {
		t.Errorf("certificate scheme %q", name)
	}
	report, _ = parseHandMade(handMadeHello(uint16Bytes(0xC02F), extension(50, withLength16([]byte{4, 3})), extension(43, []byte{2, 3, 4})))
	if name := report.CertificateSignatureSchemes[0].Name; name != "ecdsa_secp256r1_sha256" {
		t.Errorf("certificate scheme of a TLS 1.3 client %q", name)
	}
}

// TestHelloCutShort: a ClientHello that ends early, wherever it does, is a
// problem and never a panic; the same for a record or message that lies about
// its length.
func TestHelloCutShort(t *testing.T) {
	body := handMadeHello(uint16Bytes(0x1301), extension(43, []byte{2, 3, 4}))
	noExtensions := len(body) - 2 - len(extension(43, []byte{2, 3, 4}))
	for length := range body {
		_, err := parseHandMade(body[:length])
		if (err == nil) != (length == noExtensions) { // very old clients send none
			t.Errorf("%d of %d bytes: %v", length, len(body), err)
		}
	}
	for name, test := range map[string]struct {
		sent []byte
		want string
	}{
		"empty record":      {[]byte{22, 3, 1, 0, 0}, "malformed TLS record (length 0)"},
		"record too long":   {[]byte{22, 3, 1, 0x48, 1}, "malformed TLS record (length 18433)"},
		"record cut short":  {[]byte{22, 3, 1, 0, 9, 1}, "cut short"},
		"not a ClientHello": {[]byte{22, 3, 1, 0, 4, 2, 0, 0, 0}, "not a ClientHello (type 2)"},
		"message too long":  {[]byte{22, 3, 1, 0, 4, 1, 2, 0, 1}, "implausibly long (131073 bytes)"},
		"SSL 2.0 hello":     {[]byte{0x80, 0x2E, 1, 0, 2}, "old SSL 2.0-style hello"},
	} {
		var answer bytes.Buffer
		report := ScanClient(bytes.NewReader(test.sent), &answer)
		if len(report.Problems) != 1 || !strings.Contains(report.Problems[0], test.want) {
			t.Errorf("%s: problems %q, want %q", name, report.Problems, test.want)
		}
		if answer.Len() != 0 || len(report.Notes) != 0 {
			t.Errorf("%s: answered as if a hello had come", name)
		}
	}
}

// TestServerMessagesCutShort: the same for what a server sends.
func TestServerMessagesCutShort(t *testing.T) {
	reply := &helloReply{version: tlsreport.VersionTLS12, suite: 0xC02F, extensions: []uint16{extensionSessionTicket}}
	hello := reply.bytes()[9:]
	hello = hello[:len(hello)-4-(4+3)] // without the Certificate and ServerHelloDone messages
	if _, err := parseServerHello(hello); err != nil {
		t.Fatalf("whole ServerHello: %v", err)
	}
	for length := range hello {
		_, err := parseServerHello(hello[:length])
		if (err == nil) != (length == 38) { // no extensions at all is allowed
			t.Errorf("ServerHello, %d of %d bytes: %v", length, len(hello), err)
		}
	}

	chain := withLength24(append(withLength24([]byte("one")), withLength24([]byte("two"))...))
	if got, err := parseCertificateMessage(chain); err != nil || len(got) != 2 || string(got[1]) != "two" {
		t.Errorf("Certificate: %q, %v", got, err)
	}
	for length := range chain {
		if _, err := parseCertificateMessage(chain[:length]); err == nil {
			t.Errorf("Certificate, %d of %d bytes: no error", length, len(chain))
		}
	}
	if _, err := parseCertificateMessage(withLength24([]byte{0, 0, 9, 1})); err == nil {
		t.Error("a certificate longer than its list was accepted")
	}

	exchange := slices.Concat(withLength16([]byte{0, 1, 0xFF}), withLength16([]byte{2}), withLength16([]byte{9}), []byte{4, 3})
	details, err := parseServerKeyExchange(exchange, "DHE", tlsreport.VersionTLS12)
	if err != nil || details.DHPrimeBits != 9 || details.SignatureScheme != 0x0403 {
		t.Errorf("DHE: %+v, %v", details, err)
	}
	if details, _ := parseServerKeyExchange(exchange, "DHE", tlsreport.VersionTLS11); details.SignatureScheme != 0 {
		t.Error("TLS 1.1 names no signature scheme")
	}
	for length := 0; length < len(exchange)-2; length++ {
		if _, err := parseServerKeyExchange(exchange[:length], "DHE", tlsreport.VersionTLS12); err == nil {
			t.Errorf("DHE, %d of %d bytes: no error", length, len(exchange))
		}
	}
}

// TestFindIssuer: the signature decides; without one that can be checked, the
// name and the key identifier must both match.
func TestFindIssuer(t *testing.T) {
	rootKey, otherKey, leafKey := newTestKey(t, elliptic.P256()), newTestKey(t, elliptic.P256()), newTestKey(t, elliptic.P256())
	root := issue(t, "Root", rootKey, true, nil, nil)
	impostor := issue(t, "Root", otherKey, true, nil, nil) // same name, other key
	leaf := issue(t, "leaf.test", leafKey, false, root, rootKey)

	found := findIssuer(leaf, []*x509.Certificate{leaf, impostor, root})
	if found.match != tlsreport.IssuerMatchSignature || found.fingerprint != sha256Fingerprint(root) || found.key == nil {
		t.Errorf("by signature: %+v", found)
	}
	if found := findIssuer(root, []*x509.Certificate{root, impostor}); found != (issuer{}) {
		t.Errorf("a self-signed certificate got an issuer: %+v", found)
	}

	// A signature Go will not check, as SHA-1 ones are.
	unchecked := *leaf
	unchecked.SignatureAlgorithm = x509.ECDSAWithSHA1
	found = findIssuer(&unchecked, []*x509.Certificate{leaf, impostor, root})
	if found.match != tlsreport.IssuerMatchName || found.fingerprint != sha256Fingerprint(root) {
		t.Errorf("by name: %+v", found)
	}
	otherName := *root
	otherName.RawSubject = []byte("other")
	if found := findIssuer(&unchecked, []*x509.Certificate{impostor, &otherName}); found != (issuer{}) {
		t.Errorf("matched on only one of name and key: %+v", found)
	}
	unchecked.AuthorityKeyId = nil
	noID := *root
	noID.SubjectKeyId = nil
	if found := findIssuer(&unchecked, []*x509.Certificate{&noID}); found != (issuer{}) {
		t.Errorf("matched without a key identifier: %+v", found)
	}
}

// TestCertificateNameAndRoot: a certificate for another host is not trusted,
// but its root is still found; and a certificate without names has an empty
// list, not none.
func TestCertificateNameAndRoot(t *testing.T) {
	rootKey, leafKey := newTestKey(t, elliptic.P256()), newTestKey(t, elliptic.P256())
	root := issue(t, "Root", rootKey, true, nil, nil)
	leaf := issue(t, "leaf.test", leafKey, false, root, rootKey)
	previous := trustStore
	trustStore = x509.NewCertPool()
	trustStore.AddCert(root)
	t.Cleanup(func() { trustStore = previous })

	for host, trusted := range map[string]bool{"leaf.test": true, "": true, "other.test": false} {
		report := DescribeChain([]*x509.Certificate{leaf}, host, "x")[0]
		if report.TrustedBySystem != trusted || (report.VerificationError == "") != trusted {
			t.Errorf("host %q: trusted %v, error %q", host, report.TrustedBySystem, report.VerificationError)
		}
		if len(report.Chain) != 1 || !report.Chain[0].FromTrustStore {
			t.Errorf("host %q: chain %+v", host, report.Chain)
		}
	}
	// A root the server sent is not added again.
	if chain := DescribeChain([]*x509.Certificate{leaf, root}, "", "x")[0].Chain; len(chain) != 1 || chain[0].FromTrustStore {
		t.Errorf("root sent by the server: %+v", chain)
	}
	if names := DescribeChain([]*x509.Certificate{root}, "", "x")[0].DNSNames; names == nil {
		t.Error("no names gives null, not an empty list")
	}
}

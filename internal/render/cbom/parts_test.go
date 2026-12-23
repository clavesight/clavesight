package cbom

import (
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/httpreport"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// protocolRefs gives the references of a protocol component's algorithms, keys
// and certificates.
func protocolRefs(t *testing.T, bom *BOM, ref string) []string {
	t.Helper()
	for _, c := range bom.Components {
		if c.BOMRef == ref {
			return refsOf(c.CryptoProperties.ProtocolProperties.RelatedCryptographicAssets)
		}
	}
	t.Fatalf("no component %s", ref)
	return nil
}

// TestVersionsHaveTheirOwnAlgorithms: TLS 1.3 (and DTLS 1.3) agree on groups
// and signatures by themselves, and the older versions by themselves. The
// certificates belong to all. Two primes of one size are one component, linked
// once.
func TestVersionsHaveTheirOwnAlgorithms(t *testing.T) {
	report := &tlsreport.Report{
		KeyExchange: tlsreport.KeyExchangeReport{
			TLS13Groups:       []tlsreport.GroupReport{{Name: "X25519MLKEM768", Primitives: []string{"X25519", "ML-KEM-768"}}},
			LegacyECDHECurves: []tlsreport.GroupReport{{Name: "x25519", Primitives: []string{"X25519"}}},
			LegacyDHEGroups:   []tlsreport.DHEGroupReport{{Bits: 2048, Primitives: []string{"FFDH-2048"}}, {Bits: 2048, Primitives: []string{"FFDH-2048"}}},
		},
		SignatureSchemes: tlsreport.SignatureReport{
			TLS13: []tlsreport.SchemeReport{{Name: "mldsa65", Primitives: []string{"ML-DSA-65"}}},
			TLS12: []tlsreport.SchemeReport{{Name: "rsa_pkcs1_sha256", Primitives: []string{"RSA", "PKCS1-v1.5", "SHA-256"}}},
		},
		Certificates: []tlsreport.CertificateReport{{Subject: "CN=a", Issuer: "CN=b", SHA256Fingerprint: strings.Repeat("a", 64)}},
	}
	for _, version := range []string{"TLS 1.3", "DTLS 1.3", "TLS 1.2", "DTLS 1.2"} {
		report.ProtocolVersions = append(report.ProtocolVersions, tlsreport.VersionReport{Version: version, Supported: true})
	}
	report.ProtocolVersions = append(report.ProtocolVersions, tlsreport.VersionReport{Version: "TLS 1.0"})
	b := newBuilder(list.All(), time.Now(), &Component{})
	b.addTLS(report, tlsMode{})

	certificate := "certificate:" + strings.Repeat("a", 64)
	newer := []string{"algorithm:X25519MLKEM768", "algorithm:mldsa65", certificate}
	older := []string{"algorithm:x25519", "algorithm:DHE 2048-bit prime", "algorithm:rsa_pkcs1_sha256", certificate}
	for version, want := range map[string][]string{"TLS 1.3": newer, "DTLS 1.3": newer, "TLS 1.2": older, "DTLS 1.2": older} {
		if got := protocolRefs(t, b.bom, "protocol:"+version); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", version, got, want)
		}
	}
	if _, found := b.index["protocol:TLS 1.0"]; found {
		t.Error("a version that was refused is there")
	}
}

// TestClientVersions: only TLS 1.3 can use a client's post-quantum groups, and
// TLS 1.0 and 1.1 do not agree on signatures.
func TestClientVersions(t *testing.T) {
	client := baseClientReport()
	client.TLS = &tlsreport.ClientReport{
		ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.3"}, {Version: "TLS 1.2"}, {Version: "TLS 1.1"}},
		Groups: []tlsreport.GroupReport{
			{Name: "X25519MLKEM768", Type: "hybrid post-quantum", Primitives: []string{"X25519", "ML-KEM-768"}},
			{Name: "x25519", Type: "elliptic curve", Primitives: []string{"X25519"}},
			{Name: "ffdhe2048", Type: "finite-field Diffie-Hellman", Primitives: []string{"FFDH-2048"}},
		},
		SignatureSchemes: []tlsreport.SchemeReport{{Name: "ed25519", Primitives: []string{"Ed25519"}}},
	}
	bom := BuildClient(list.All(), client)
	pq, classical, signature := "algorithm:X25519MLKEM768", []string{"algorithm:x25519", "algorithm:ffdhe2048"}, "algorithm:ed25519"
	for version, want := range map[string][]string{
		"TLS 1.3": {pq, classical[0], classical[1], signature},
		"TLS 1.2": {classical[0], classical[1], signature},
		"TLS 1.1": classical,
	} {
		if got := protocolRefs(t, bom, "protocol:"+version); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", version, got, want)
		}
	}
	if hasProperty(bom.Metadata.Component.Properties, "clavesight:server-name-requested") {
		t.Error("a client that asked for no name has one")
	}
}

// TestClientProblems: the CBOM says what went wrong with a client, once. The
// problem is the report's own if no protocol could be read, and that protocol's
// otherwise.
func TestClientProblems(t *testing.T) {
	unknown, known := baseClientReport(), baseClientReport()
	unknown.Problems = []string{"closed at once"}
	known.TLS = &tlsreport.ClientReport{Problems: []string{"closed at once"}}
	for name, client := range map[string]*netreport.Client{"unknown": unknown, "known": known} {
		want := []Property{{"clavesight:problem", "closed at once"}}
		if got := BuildClient(list.All(), client).Metadata.Properties; !slices.Equal(got, want) {
			t.Errorf("%s client: %v, want %v", name, got, want)
		}
	}
}

// TestIssuerFilledIn: a certificate added without its issuer (from a trust
// store) gets it when it is added again with it, once. One that signed itself
// has none.
func TestIssuerFilledIn(t *testing.T) {
	b := newBuilder(list.All(), time.Now(), &Component{})
	plain := x509Certificate{name: "ca", subject: "CN=ca", issuer: "CN=root", fingerprint: "aa"}
	full := plain
	full.issuerFingerprint, full.issuerMatch = "bb", "signature"
	root := x509Certificate{name: "root", subject: "CN=root", issuer: "CN=root", fingerprint: "bb", issuerFingerprint: "bb", issuerMatch: "signature"}
	for _, c := range []x509Certificate{plain, full, full, root} {
		b.addX509(c)
	}
	if got := b.bom.Components[b.index["certificate:aa"]].Properties; !reflect.DeepEqual(got, []Property{{issuedBy, "certificate:bb (signature)"}}) {
		t.Errorf("properties %v", got)
	}
	if got := b.bom.Components[b.index["certificate:bb"]].Properties; len(got) != 0 {
		t.Errorf("the root's properties: %v", got)
	}
	if want := []Dependency{{Ref: "certificate:aa", DependsOn: []string{"certificate:bb"}}}; !reflect.DeepEqual(b.bom.Dependencies, want) {
		t.Errorf("dependencies %+v", b.bom.Dependencies)
	}
}

// TestDependenciesAreUnique: CycloneDX allows a reference once in each list,
// also when both are given at once.
func TestDependenciesAreUnique(t *testing.T) {
	b := newBuilder(list.All(), time.Now(), &Component{})
	b.dependsOn("a", "x", "x")
	b.dependsOn("a", "y", "x")
	b.provides("a", "p", "p")
	b.provides("b", "q")
	want := []Dependency{{Ref: "a", DependsOn: []string{"x", "y"}, Provides: []string{"p"}}, {Ref: "b", Provides: []string{"q"}}}
	if !reflect.DeepEqual(b.bom.Dependencies, want) {
		t.Errorf("got %+v, want %+v", b.bom.Dependencies, want)
	}
}

// TestSerialNumber: a random (version 4) UUID, and another each time.
func TestSerialNumber(t *testing.T) {
	form := regexp.MustCompile(`^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	seen := map[string]bool{}
	for range 50 {
		number := newSerialNumber()
		if !form.MatchString(number) || seen[number] {
			t.Fatalf("%s: not a version 4 UUID, or not a new one", number)
		}
		seen[number] = true
	}
}

// TestSmallParts: the helpers' edges.
func TestSmallParts(t *testing.T) {
	for id, want := range map[string][]string{"0xC02F": {"0xC0", "0x2F"}, "0xC02": {"0xC02"}, "unread": {"unread"}, "": {""}} {
		if got := suiteIdentifiers(id); !slices.Equal(got, want) {
			t.Errorf("suiteIdentifiers(%q) = %q, want %q", id, got, want)
		}
	}
	if got := signatureComponentName("Ed25519", &certinfo.PublicKeyReport{Algorithm: "Ed25519"}); got != "Ed25519" {
		t.Errorf("Ed25519 signed by Ed25519 is %q", got)
	}
	critical := &certinfo.CertificateDetails{Extensions: []certinfo.ExtensionReport{{OID: "1.2.3", Critical: true}, {Name: "basicConstraints", OID: "2.5.29.19", Critical: true}}}
	got := certificateExtensions(critical, nil, "", "")
	if len(got) != 2 || got[0].CustomExtensionName != "1.2.3" || !strings.HasPrefix(got[0].CustomExtensionValue, "critical; not decoded") ||
		got[1].CommonExtensionValue != "critical; CA:FALSE" {
		t.Errorf("critical extensions: %+v", got)
	}
	for _, constraints := range []*certinfo.BasicConstraints{{}, {CA: true}} {
		want := map[bool]string{true: "CA:TRUE", false: "CA:FALSE"}[constraints.CA]
		if got := extensionValue("basicConstraints", &certinfo.CertificateDetails{BasicConstraints: constraints}, nil, "", ""); got != want {
			t.Errorf("%+v: %q, want %q", constraints, got, want)
		}
	}
	for _, c := range []struct {
		role       string
		primitives []string
		given      string // the parameter set the caller knows
		primitive  string
		set        string
	}{
		{roleEncryption, []string{"AES-128", "CCM"}, "", "ae", "128"},
		{roleEncryption, []string{"NULL-cipher"}, "", "other", ""},
		{roleKDF, []string{"SHA-256"}, "", "kdf", ""},
		{roleKeyExchange, []string{"FFDH-server-chosen"}, "", "key-agree", ""},
		{roleKeyExchange, []string{"FFDH-server-chosen"}, "3072", "key-agree", "3072"},
		{roleKeyExchange, []string{"FFDH-2048"}, "2000", "key-agree", "2000"},
		{roleEncryption, []string{"Twofish", "AES-256"}, "", "block-cipher", "256"},
	} {
		p := describeAlgorithm(c.role, c.primitives, c.given)
		if p.Primitive != c.primitive || p.ParameterSetIdentifier != c.set || len(p.CryptoFunctions) == 0 {
			t.Errorf("%v: %+v, want %s and parameter set %q", c.primitives, p, c.primitive, c.set)
		}
	}
	// What a subject knows by name it need not name again, and a suite with no
	// number has no identifiers.
	b := newBuilder(list.All(), time.Now(), &Component{})
	b.AddCertificate(subject.CertificateComponent{Name: "ours", Subject: "CN=x", Fingerprint: "aa"})
	b.AddCertificate(subject.CertificateComponent{Subject: "CN=x", Fingerprint: "bb"})
	if a, c := b.bom.Components[b.index["certificate:aa"]].Name, b.bom.Components[b.index["certificate:bb"]].Name; a != "ours" || c == "" || c == "ours" {
		t.Errorf("names %q and %q", a, c)
	}
	b.AddProtocol(subject.ProtocolComponent{Kind: "tls", Ref: "protocol:x", Name: "x", CipherSuites: []subject.CipherSuite{{Name: "S"}, {Name: "T", ID: "0x1301"}}})
	suites := b.bom.Components[b.index["protocol:x"]].CryptoProperties.ProtocolProperties.CipherSuites
	if len(suites) != 2 || suites[0].Identifiers != nil || !slices.Equal(suites[1].Identifiers, []string{"0x13", "0x01"}) {
		t.Errorf("suites %+v", suites)
	}
}

// TestScansInsideAScan: what a followed redirect and an advertised HTTP/3
// service said is kept, with the name of the server it is about, also for the
// HTTP/3 service of the server a redirect led to. A scan that got no TLS has
// nothing to add.
func TestScansInsideAScan(t *testing.T) {
	scan := func(host string, problem string) *netreport.Server {
		report := baseReport()
		report.Target = netreport.Target{Host: host, Port: 443, IPAddress: "192.0.2.9"}
		report.TLS = &tlsreport.Report{Problems: []string{problem}, ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.3", Supported: true}},
			KeyExchange: tlsreport.KeyExchangeReport{LegacyRSAKeyTransport: true}}
		report.HTTPS = &httpreport.Report{Requested: "https://" + host + "/", Status: "200 OK"}
		return report
	}
	first, next := scan("a.test", "first"), scan("b.test", "second")
	first.RedirectScan, first.QUICScan = next, scan("a.test", "third")
	next.QUICScan = scan("b.test", "fourth")
	next.HTTPS.Problem, next.HTTPS.HTTP3 = "cut off", "h3"
	bom := Build(list.All(), first)
	components := checkStructure(t, bom)
	for _, ref := range []string{"protocol:TLS 1.3", "protocol:quic:a.test:443:TLS 1.3", "protocol:redirect1:b.test:443:TLS 1.3", "protocol:quic:b.test:443:TLS 1.3"} {
		if _, found := components[ref]; !found {
			t.Errorf("%s is missing", ref)
		}
	}
	for _, want := range []Property{
		{"clavesight:problem", "first"},
		{"clavesight:problem", "redirect target b.test port 443: second"},
		{"clavesight:problem", "QUIC on a.test UDP port 443: third"},
		{"clavesight:problem", "QUIC on b.test UDP port 443: fourth"},
		{"clavesight:https-check", "https://b.test/: 200 OK (cut off), advertises HTTP/3 (h3)"},
	} {
		if !slices.Contains(bom.Metadata.Properties, want) {
			t.Errorf("no %v in %v", want, bom.Metadata.Properties)
		}
	}

	first.RedirectScan.TLS, first.QUICScan.TLS = nil, nil
	for _, c := range Build(list.All(), first).Components {
		if strings.HasPrefix(c.BOMRef, "protocol:") && c.BOMRef != "protocol:TLS 1.3" {
			t.Errorf("a scan without TLS gave %s", c.BOMRef)
		}
	}
}

// TestRSAKeyTransport: the old key exchange is one of the older versions'
// algorithms, and not of TLS 1.3's.
func TestRSAKeyTransport(t *testing.T) {
	for _, supported := range []bool{true, false} {
		b := newBuilder(list.All(), time.Now(), &Component{})
		b.addTLS(&tlsreport.Report{KeyExchange: tlsreport.KeyExchangeReport{LegacyRSAKeyTransport: supported},
			ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.3", Supported: true}, {Version: "TLS 1.2", Supported: true}}}, tlsMode{})
		if got := slices.Contains(protocolRefs(t, b.bom, "protocol:TLS 1.2"), "algorithm:RSA key transport"); got != supported {
			t.Errorf("TLS 1.2 has it: %v, want %v", got, supported)
		}
		if got := protocolRefs(t, b.bom, "protocol:TLS 1.3"); len(got) != 0 {
			t.Errorf("TLS 1.3 has %v", got)
		}
	}
}

// TestKeyDerivationFamily: HKDF is a family of CycloneDX's, and the key
// derivation of TLS 1.2, which has the same primitives, is not. Nor is a hash
// whose name happens to start like it.
func TestKeyDerivationFamily(t *testing.T) {
	b := newBuilder(list.All(), time.Now(), &Component{})
	for _, c := range []struct{ name, role, want string }{
		{"HKDF-SHA-256", roleKDF, "HKDF"}, {"TLS-PRF-SHA-256", roleKDF, ""}, {"HKDF-like", roleHash, "SHA-2"},
	} {
		ref := b.addAlgorithm(algorithm{name: c.name, role: c.role, primitives: []string{"SHA-256"}})
		if got := b.bom.Components[b.index[ref]].CryptoProperties.AlgorithmProperties.AlgorithmFamily; got != c.want {
			t.Errorf("%s: family %q, want %q", c.name, got, c.want)
		}
	}
}

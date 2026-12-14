package cbom

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/certinfo"
	"github.com/clavesight/clavesight/policy"
	"github.com/clavesight/clavesight/report/hostreport"
	"github.com/clavesight/clavesight/report/httpreport"
	"github.com/clavesight/clavesight/report/ikereport"
	"github.com/clavesight/clavesight/report/netreport"
	"github.com/clavesight/clavesight/report/oraclereport"
	"github.com/clavesight/clavesight/report/policyinfo"
	"github.com/clavesight/clavesight/report/pptpreport"
	"github.com/clavesight/clavesight/report/sshreport"
	"github.com/clavesight/clavesight/report/tlsreport"
	"github.com/clavesight/clavesight/results"
)

// baseReport is the part of a report every test shares.
func baseReport() *netreport.Server {
	return &netreport.Server{
		Target:      netreport.Target{Host: "server.test", Port: "443", IPAddress: "192.0.2.1"},
		Service:     "TLS",
		ScanStarted: time.Date(2026, 12, 5, 15, 0, 0, 0, time.UTC),
		Policy:      &policyinfo.Info{Name: "Test policy", Source: "built-in"},
	}
}

// checkStructure checks what every CBOM must get right: the header, unique
// bom-refs, and every reference pointing at a component that exists.
func checkStructure(t *testing.T, bom *BOM) map[string]Component {
	t.Helper()
	if bom.BOMFormat != "CycloneDX" || bom.SpecVersion != "1.7" || bom.Version != 1 {
		t.Errorf("header = %q %q %d", bom.BOMFormat, bom.SpecVersion, bom.Version)
	}
	if !strings.HasPrefix(bom.SerialNumber, "urn:uuid:") || len(bom.SerialNumber) != len("urn:uuid:")+36 {
		t.Errorf("serial number = %q", bom.SerialNumber)
	}

	byRef := map[string]Component{}
	for _, c := range bom.Components {
		if _, duplicate := byRef[c.BOMRef]; duplicate {
			t.Errorf("bom-ref %q is used twice", c.BOMRef)
		}
		byRef[c.BOMRef] = c
	}

	check := func(from string, refs ...string) {
		for _, ref := range refs {
			if _, found := byRef[ref]; !found && ref != "" {
				t.Errorf("%s points at %q, which is not in the BOM", from, ref)
			}
		}
	}
	for _, c := range bom.Components {
		p := c.CryptoProperties
		if p == nil {
			t.Errorf("%s has no cryptoProperties", c.BOMRef)
			continue
		}
		if p.CertificateProperties != nil {
			check(c.BOMRef, refsOf(p.CertificateProperties.RelatedCryptographicAssets)...)
		}
		if p.RelatedCryptoMaterialProperties != nil {
			check(c.BOMRef, refsOf(p.RelatedCryptoMaterialProperties.RelatedCryptographicAssets)...)
		}
		if p.ProtocolProperties != nil {
			check(c.BOMRef, refsOf(p.ProtocolProperties.RelatedCryptographicAssets)...)
			for _, suite := range p.ProtocolProperties.CipherSuites {
				check(c.BOMRef+" "+suite.Name, suite.Algorithms...)
			}
			if t := p.ProtocolProperties.IKEv2TransformTypes; t != nil {
				for _, x := range t.Encryption {
					check(c.BOMRef, x.Algorithm)
				}
				for _, x := range append(t.PRF, t.Integrity...) {
					check(c.BOMRef, x.Algorithm)
				}
				for _, x := range t.KeyExchange {
					check(c.BOMRef, x.Algorithm)
				}
			}
		}
	}
	return byRef
}

// refsOf gives the bom-refs of a list of links.
func refsOf(links []RelatedAsset) []string {
	refs := []string{}
	for _, link := range links {
		refs = append(refs, link.Ref)
	}
	return refs
}

// relatedOfType gives the bom-ref of the first link of a kind
// ("algorithm", "publicKey" ...), or "".
func relatedOfType(links []RelatedAsset, kind string) string {
	for _, link := range links {
		if link.Type == kind {
			return link.Ref
		}
	}
	return ""
}

// property returns the first value of a named property, or "".
func property(c Component, name string) string {
	for _, p := range c.Properties {
		if p.Name == name {
			return p.Value
		}
	}
	return ""
}

func TestTLS(t *testing.T) {
	report := baseReport()
	report.TLS = &tlsreport.Report{
		ProtocolVersions: []tlsreport.VersionReport{
			{Version: "TLS 1.3", Supported: true, Classification: "recommended"},
			{Version: "TLS 1.2", Supported: true, Classification: "acceptable", Reason: "TLS 1.3 is preferred"},
			{Version: "TLS 1.0", Supported: false},
		},
		KeyExchange: tlsreport.KeyExchangeReport{
			TLS13Groups: []tlsreport.GroupReport{
				{ID: "0x11EC", Name: "X25519MLKEM768", Primitives: []string{"X25519", "ML-KEM-768"}, Classification: "recommended"},
				{ID: "0x0017", Name: "secp256r1 (P-256)", Primitives: []string{"P-256"}, Classification: "recommended"},
			},
			LegacyECDHECurves: []tlsreport.GroupReport{{ID: "0x0017", Name: "secp256r1 (P-256)", Primitives: []string{"P-256"}, Classification: "recommended"}},
			LegacyDHEGroups:   []tlsreport.DHEGroupReport{{Bits: 2048, Primitives: []string{"FFDH-2048"}, Classification: "acceptable"}},
		},
		SignatureSchemes: tlsreport.SignatureReport{
			TLS13: []tlsreport.SchemeReport{{ID: "0x0804", Name: "rsa_pss_rsae_sha256", Primitives: []string{"RSA", "RSA-PSS", "SHA-256"}}},
		},
		CipherSuites: []tlsreport.CipherSuiteListing{{
			Version: "TLS 1.2",
			Suites:  []tlsreport.CipherSuiteReport{{ID: "0xC02F", Name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", Classification: "recommended"}},
		}},
		Certificates: []tlsreport.CertificateReport{{
			Subject:            "",
			DNSNames:           []string{"server.test"},
			Issuer:             "CN=Test CA",
			NotBefore:          time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
			NotAfter:           time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
			PublicKey:          certinfo.PublicKeyReport{Algorithm: "RSA", Bits: 2048, Classification: "acceptable"},
			SignatureAlgorithm: "ECDSA-SHA384",
			IssuerKey:          &certinfo.PublicKeyReport{Algorithm: "ECDSA", Bits: 384, Curve: "P-384"},
			SHA256Fingerprint:  "aa11",
			IssuerFingerprint:  "bb22",
			IssuerMatch:        tlsreport.IssuerMatchSignature,
			SerialNumber:       "1234",
			SubjectKeyID:       "0a0b",
			Details: certinfo.CertificateDetails{
				Version:          3,
				KeyUsage:         []string{"digitalSignature"},
				ExtendedKeyUsage: []string{"serverAuth"},
				Extensions: []certinfo.ExtensionReport{
					{OID: "2.5.29.15", Name: "keyUsage", Critical: true},
					{OID: "2.5.29.17", Name: "subjectAlternativeName"},
					{OID: "1.3.6.1.5.5.7.1.24", Name: "TLS Feature"},
				},
				TBSSHA256: strings.Repeat("cd", 32),
				DER:       "MIIB",
			},
			Chain: []tlsreport.ChainCertReport{{
				Subject: "CN=Test CA", Issuer: "CN=Test CA",
				PublicKey:          certinfo.PublicKeyReport{Algorithm: "ECDSA", Bits: 384, Curve: "P-384"},
				SignatureAlgorithm: "ECDSA-SHA384",
				SHA256Fingerprint:  "bb22",
				FromTrustStore:     true,
			}},
		}},
		NonCompliant: []string{"something bad"},
	}

	bom := Build(report)
	byRef := checkStructure(t, bom)

	// Only supported versions become protocol components.
	if _, found := byRef["protocol:TLS 1.0"]; found {
		t.Error("unsupported TLS 1.0 should not be listed")
	}
	tls12 := byRef["protocol:TLS 1.2"]
	if tls12.CryptoProperties == nil || tls12.CryptoProperties.ProtocolProperties.Version != "1.2" {
		t.Fatalf("TLS 1.2 protocol component missing or wrong: %+v", tls12)
	}
	suites := tls12.CryptoProperties.ProtocolProperties.CipherSuites
	if len(suites) != 1 || strings.Join(suites[0].Identifiers, ",") != "0xC0,0x2F" {
		t.Errorf("TLS 1.2 suites = %+v", suites)
	}

	// The hybrid group is a KEM at NIST level 3; P-256 is classical (0).
	hybrid := byRef["algorithm:X25519MLKEM768"].CryptoProperties.AlgorithmProperties
	if hybrid.Primitive != "kem" || hybrid.NISTQuantumSecurityLevel == nil || *hybrid.NISTQuantumSecurityLevel != 3 || hybrid.ParameterSetIdentifier != "768" {
		t.Errorf("X25519MLKEM768 = %+v", hybrid)
	}
	p256 := byRef["algorithm:secp256r1 (P-256)"].CryptoProperties.AlgorithmProperties
	if p256.Primitive != "key-agree" || p256.EllipticCurve != "nist/P-256" || p256.NISTQuantumSecurityLevel == nil || *p256.NISTQuantumSecurityLevel != 0 {
		t.Errorf("P-256 = %+v", p256)
	}
	if byRef["algorithm:DHE 2048-bit prime"].CryptoProperties.AlgorithmProperties.ParameterSetIdentifier != "2048" {
		t.Error("DHE prime size not recorded as the parameter set")
	}

	// The certificate, named by host name, points at its key and
	// signature algorithm.
	cert := byRef["certificate:aa11"]
	if cert.Name != "server.test" || relatedOfType(cert.CryptoProperties.CertificateProperties.RelatedCryptographicAssets, "publicKey") != "key:aa11" {
		t.Errorf("certificate = %+v", cert)
	}
	key := byRef["key:aa11"].CryptoProperties.RelatedCryptoMaterialProperties
	if key.Size != 2048 || relatedOfType(key.RelatedCryptographicAssets, "algorithm") != "algorithm:RSA-2048" {
		t.Errorf("certificate key = %+v", key)
	}
	if byRef["algorithm:RSA-2048"].CryptoProperties.AlgorithmProperties.Primitive != "pke" {
		t.Error("RSA key algorithm should be pke")
	}
	// The certificate's details: serial number, the hash without the
	// signature, the extensions in order and the whole certificate.
	properties := cert.CryptoProperties.CertificateProperties
	if properties.SerialNumber != "1234" || properties.Fingerprint == nil || properties.Fingerprint.Content != strings.Repeat("cd", 32) {
		t.Errorf("serial number or fingerprint = %+v", properties)
	}
	wantExtensions := []CertificateExtension{
		{CommonExtensionName: "keyUsage", CommonExtensionValue: "critical; digitalSignature"},
		{CommonExtensionName: "subjectAlternativeName", CommonExtensionValue: "DNS:server.test"},
		{CustomExtensionName: "TLS Feature (1.3.6.1.5.5.7.1.24)", CustomExtensionValue: "not decoded: the whole certificate is in the clavesight:certificate-der-base64 property"},
	}
	if !reflect.DeepEqual(properties.CertificateExtensions, wantExtensions) {
		t.Errorf("extensions = %+v", properties.CertificateExtensions)
	}
	if property(cert, "clavesight:certificate-der-base64") != "MIIB" {
		t.Error("the whole certificate is not kept")
	}
	if root := byRef["certificate:bb22"]; root.CryptoProperties.CertificateProperties.Fingerprint != nil || len(root.CryptoProperties.CertificateProperties.CertificateExtensions) != 0 {
		t.Error("a certificate without details should have no fingerprint or extensions")
	}
	if root, found := byRef["certificate:bb22"]; !found || property(root, "clavesight:certificate-source") == "" {
		t.Errorf("root from the trust store missing or not marked: %+v", root)
	}
	// The certificate names its issuer and depends on it.
	if property(cert, "clavesight:issued-by") != "certificate:bb22 (signature checked)" {
		t.Errorf("issued-by = %q", property(cert, "clavesight:issued-by"))
	}
	if len(bom.Dependencies) != 1 || bom.Dependencies[0].Ref != "certificate:aa11" || strings.Join(bom.Dependencies[0].DependsOn, ",") != "certificate:bb22" {
		t.Errorf("dependencies = %+v", bom.Dependencies)
	}
	// The signature on the server certificate is named with the key that
	// made it, and includes its curve; the root's signature on itself
	// has no issuer key, so it stays a separate component.
	signed := byRef["algorithm:ECDSA-SHA384 by ECDSA P-384"]
	if relatedOfType(cert.CryptoProperties.CertificateProperties.RelatedCryptographicAssets, "algorithm") != "algorithm:ECDSA-SHA384 by ECDSA P-384" ||
		property(signed, "clavesight:primitives") != "ECDSA, SHA-384, P-384" {
		t.Errorf("signature algorithm = %+v", signed)
	}
	if _, found := byRef["algorithm:ECDSA-SHA384"]; !found {
		t.Error("the root's own signature algorithm is missing")
	}

	noVerdicts(t, bom)

	// 0 must appear in the JSON, not be dropped as "empty".
	data, err := json.Marshal(bom)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"nistQuantumSecurityLevel":0`) {
		t.Error("nistQuantumSecurityLevel 0 missing from the JSON")
	}
}

// TestSQLServerBothModes checks that SQL Server's two TLS reports (TDS 7.x
// and strict TDS 8.0) get separate protocol components, share algorithm
// components, and have labelled findings.
func TestSQLServerBothModes(t *testing.T) {
	group := tlsreport.GroupReport{ID: "0x001D", Name: "x25519", Primitives: []string{"X25519"}, Classification: "recommended"}
	report := baseReport()
	report.StartTLS = "mssql"
	report.TLS = &tlsreport.Report{
		ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.2", Supported: true}},
		KeyExchange:      tlsreport.KeyExchangeReport{LegacyECDHECurves: []tlsreport.GroupReport{group}},
		NonCompliant:     []string{"something old"},
	}
	report.TLSStrict = &tlsreport.Report{
		ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.2", Supported: true}, {Version: "TLS 1.3", Supported: true}},
		KeyExchange:      tlsreport.KeyExchangeReport{TLS13Groups: []tlsreport.GroupReport{group}, LegacyECDHECurves: []tlsreport.GroupReport{group}},
	}

	bom := Build(report)
	components := checkStructure(t, bom)

	for _, ref := range []string{"protocol:mssql-tds7:TLS 1.2", "protocol:mssql-tds8-strict:TLS 1.2", "protocol:mssql-tds8-strict:TLS 1.3"} {
		if _, found := components[ref]; !found {
			t.Errorf("missing protocol component %q", ref)
		}
	}
	if _, found := components["protocol:mssql-tds7:TLS 1.3"]; found {
		t.Error("TDS 7.x should have no TLS 1.3 component")
	}
	if name := components["protocol:mssql-tds8-strict:TLS 1.3"].Name; name != "TLS 1.3 (SQL Server strict TDS 8.0)" {
		t.Errorf("strict TLS 1.3 name = %q", name)
	}

	// x25519 is used by both modes but must appear only once.
	count := 0
	for _, c := range bom.Components {
		if c.Name == "x25519" {
			count++
		}
	}
	if count != 1 {
		t.Errorf("x25519 appears %d times, want 1", count)
	}

	noVerdicts(t, bom)
}

func TestOracle(t *testing.T) {
	report := baseReport()
	report.Oracle = &oraclereport.Report{
		ListenerDetected: true,
		ListenerReply:    "refused the connection (error 12514: unknown service), as expected",
		Encryption:       "Native Network Encryption or none",
		Primitives:       []string{"Oracle-NNE"},
		Classification:   "non-compliant",
		Reason:           "Oracle-NNE: not quantum-safe",
	}
	bom := Build(report)
	components := checkStructure(t, bom)

	protocol, found := components["protocol:oracle-net"]
	if !found {
		t.Fatal("no Oracle Net protocol component")
	}
	if protocol.CryptoProperties.ProtocolProperties.Type != "other" {
		t.Errorf("protocol type = %q, want other", protocol.CryptoProperties.ProtocolProperties.Type)
	}
	dh, found := components["algorithm:oracle-nne-dh"]
	if !found {
		t.Fatal("no Diffie-Hellman algorithm component")
	}
	a := dh.CryptoProperties.AlgorithmProperties
	if a.Primitive != "key-agree" || a.NISTQuantumSecurityLevel == nil || *a.NISTQuantumSecurityLevel != 0 {
		t.Errorf("algorithm = %+v, want key-agree with quantum level 0", a)
	}

	// No listener: no components.
	report.Oracle = &oraclereport.Report{Primitives: []string{}}
	if components := checkStructure(t, Build(report)); len(components) != 0 {
		t.Errorf("no listener, but got components %v", components)
	}
}

func TestPPTP(t *testing.T) {
	report := baseReport()
	report.PPTP = &pptpreport.Report{
		ServerDetected:  true,
		ServerReply:     "accepted the control connection",
		ProtocolVersion: "1.0",
		Vendor:          "Linux",
		Security:        "no public-key cryptography",
		Primitives:      []string{"PPTP"},
		Classification:  "non-compliant",
		Reason:          "PPTP: broken",
	}
	components := checkStructure(t, Build(report))
	protocol, found := components["protocol:pptp"]
	if !found {
		t.Fatal("no PPTP protocol component")
	}
	if p := protocol.CryptoProperties.ProtocolProperties; p.Type != "other" || p.Version != "1.0" {
		t.Errorf("protocol properties = %+v", p)
	}
	if property(protocol, "clavesight:vendor") != "Linux" {
		t.Errorf("vendor property missing")
	}

	// No server: no components.
	report.PPTP = &pptpreport.Report{Primitives: []string{}}
	if components := checkStructure(t, Build(report)); len(components) != 0 {
		t.Errorf("no server, but got components %v", components)
	}
}

func TestSSH(t *testing.T) {
	report := baseReport()
	report.SSH = &sshreport.Report{
		ServerBanner: "SSH-2.0-Test_1.0",
		KeyExchange: []sshreport.AlgorithmReport{
			{Name: "mlkem768x25519-sha256", Primitives: []string{"ML-KEM-768", "X25519", "SHA-256"}},
			{Name: "sntrup761x25519-sha512", Primitives: []string{"sntrup761", "X25519", "SHA-512"}},
		},
		HostKeyAlgorithms: []sshreport.AlgorithmReport{{Name: "ssh-ed25519", Primitives: []string{"Ed25519"}}},
		ExtensionMarkers:  []sshreport.AlgorithmReport{{Name: "ext-info-s", Description: "extension negotiation"}},
		Encryption: []sshreport.AlgorithmReport{
			{Name: "aes256-gcm@openssh.com", Primitives: []string{"AES-256", "GCM"}},
			{Name: "none", Primitives: []string{"NULL-cipher"}, Direction: "server to client only"},
		},
		MAC:         []sshreport.AlgorithmReport{{Name: "none", Primitives: []string{"NULL-MAC"}}},
		Compression: []sshreport.AlgorithmReport{{Name: "zlib@openssh.com", Description: "zlib compression, started only after the user has logged in"}},
		HostKeys: []sshreport.HostKeyReport{{
			KeyType: "ssh-ed25519-cert-v01@openssh.com", Algorithm: "Ed25519", Bits: 256,
			SHA256Fingerprint: "SHA256:abc",
			Certificate: &sshreport.CertificateReport{
				KeyID: "host1", ValidPrincipals: []string{"server.test"},
				ValidAfter: "2026-01-01T00:00:00Z", ValidBefore: "no end limit",
				SigningKeyAlgorithm: "Ed25519", SigningKeySHA256: "SHA256:ca",
			},
		}},
	}

	byRef := checkStructure(t, Build(report))

	protocol := byRef["protocol:SSH 2.0"]
	if protocol.CryptoProperties == nil || protocol.CryptoProperties.ProtocolProperties.Type != "ssh" {
		t.Fatalf("SSH protocol component missing: %+v", protocol)
	}
	if property(protocol, "clavesight:ssh-feature") == "" {
		t.Error("extension marker not recorded")
	}
	// Ciphers and MACs are algorithm components, kept apart even when both
	// are called "none"; compression and directions are properties.
	if p := byRef["algorithm:ssh-encryption:aes256-gcm@openssh.com"].CryptoProperties; p == nil || p.AlgorithmProperties.Primitive != "ae" {
		t.Errorf("aes256-gcm@openssh.com = %+v", byRef["algorithm:ssh-encryption:aes256-gcm@openssh.com"])
	}
	if byRef["algorithm:ssh-encryption:none"].BOMRef == "" || byRef["algorithm:ssh-mac:none"].BOMRef == "" {
		t.Error("the two \"none\" algorithms are not both there")
	}
	if property(protocol, "clavesight:ssh-compression") == "" || property(protocol, "clavesight:ssh-encryption-direction") != "none: server to client only" {
		t.Errorf("protocol properties = %+v", protocol.Properties)
	}
	// sntrup761 has no NIST level, so none is given.
	if level := byRef["algorithm:sntrup761x25519-sha512"].CryptoProperties.AlgorithmProperties.NISTQuantumSecurityLevel; level != nil {
		t.Errorf("sntrup761 level = %d, want none", *level)
	}
	cert := byRef["certificate:SHA256:abc"].CryptoProperties.CertificateProperties
	if cert.CertificateFormat != "OpenSSH" || cert.NotValidBefore != "2026-01-01T00:00:00Z" || cert.NotValidAfter != "" {
		t.Errorf("SSH certificate = %+v", cert)
	}
}

func TestIKE(t *testing.T) {
	report := baseReport()
	report.IKE = &ikereport.Report{
		IKEv2Supported: true,
		IKEv1Detected:  true,
		IKEv1:          "IKEv1 is enabled",
		Encryption: []ikereport.AlgorithmReport{
			{Name: "AES-GCM-16 (256-bit key)", ID: 20, Primitives: []string{"AES-256", "GCM"}},
			{Name: "AES-CBC (256-bit key)", ID: 12, Primitives: []string{"AES-256", "CBC"}},
		},
		PRF:                    []ikereport.AlgorithmReport{{Name: "HMAC-SHA2-256", ID: 5, Primitives: []string{"HMAC-SHA-256"}}},
		Integrity:              []ikereport.AlgorithmReport{{Name: "HMAC-SHA2-256-128", ID: 12, Primitives: []string{"HMAC-SHA-256"}}},
		KeyExchange:            []ikereport.AlgorithmReport{{Name: "Curve25519", ID: 31, Primitives: []string{"X25519"}}},
		PostQuantumKeyExchange: []ikereport.AlgorithmReport{{Name: "ML-KEM-768", ID: 36, Primitives: []string{"ML-KEM-768"}}},
		SignatureHashes:        []ikereport.AlgorithmReport{{Name: "SHA2-256", ID: 2, Primitives: []string{"SHA-256"}}},
	}
	policy.Default().ApplyIKE(report.IKE)

	byRef := checkStructure(t, Build(report))

	transforms := byRef["protocol:IKEv2"].CryptoProperties.ProtocolProperties.IKEv2TransformTypes
	if len(transforms.Encryption) != 2 || len(transforms.PRF) != 1 || len(transforms.Integrity) != 1 || len(transforms.KeyExchange) != 2 {
		t.Errorf("transforms = %+v", transforms)
	}
	// 1.7's transform objects: name and key length, or group number.
	if e := transforms.Encryption[0]; e.Name != "AES-GCM-16 (256-bit key)" || e.Algorithm != "algorithm:ike-encr:AES-GCM-16 (256-bit key)" {
		t.Errorf("encryption transform = %+v", e)
	}
	if k := transforms.KeyExchange; k[0].Group != 31 || k[1].Group != 36 {
		t.Errorf("key exchange transforms = %+v", k)
	}
	gcm := byRef["algorithm:ike-encr:AES-GCM-16 (256-bit key)"].CryptoProperties.AlgorithmProperties
	cbc := byRef["algorithm:ike-encr:AES-CBC (256-bit key)"].CryptoProperties.AlgorithmProperties
	if gcm.Primitive != "ae" || gcm.Mode != "gcm" || cbc.Primitive != "block-cipher" || cbc.Mode != "cbc" {
		t.Errorf("encryption = %+v / %+v", gcm, cbc)
	}
	ikev1 := byRef["protocol:IKEv1"]
	if ikev1.CryptoProperties == nil || ikev1.Description != "IKEv1 is enabled" {
		t.Errorf("IKEv1 component = %+v", ikev1)
	}
}

// baseClientReport is the part of a client report the client tests share.
func baseClientReport() *netreport.Client {
	return &netreport.Client{
		Mode:        "client",
		ListeningOn: "127.0.0.1:8443",
		Client:      netreport.ClientAddress{IPAddress: "192.0.2.7", Port: "50000"},
		ConnectedAt: time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC),
		Policy:      &policyinfo.Info{Name: "Test policy", Source: "built-in"},
	}
}

func TestTLSClient(t *testing.T) {
	report := baseClientReport()
	report.Protocol = "tls"
	report.TLS = &tlsreport.ClientReport{
		ServerNameRequested: "www.example.test",
		ProtocolVersions: []tlsreport.VersionReport{
			{Version: "TLS 1.3", Supported: true, Classification: "recommended"},
			{Version: "TLS 1.2", Supported: true, Classification: "acceptable"},
			{Version: "SSL 3.0", Supported: true, Classification: "non-compliant"},
		},
		CipherSuites: []tlsreport.CipherSuiteReport{
			{ID: "0x1301", Name: "TLS_AES_128_GCM_SHA256", KeyExchange: "see TLS 1.3 groups"},
			{ID: "0xC02F", Name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", KeyExchange: "ECDHE", Classification: "recommended"},
		},
		Groups: []tlsreport.GroupReport{
			{ID: "0x11EC", Name: "X25519MLKEM768", Type: "hybrid post-quantum (ML-KEM + elliptic curve)", Primitives: []string{"X25519", "ML-KEM-768"}},
			{ID: "0x001D", Name: "x25519", Type: "elliptic curve", Primitives: []string{"X25519"}},
		},
		SignatureSchemes:            []tlsreport.SchemeReport{{ID: "0x0807", Name: "ed25519", Primitives: []string{"Ed25519"}}},
		CertificateSignatureSchemes: []tlsreport.SchemeReport{{ID: "0x0807", Name: "ed25519", Primitives: []string{"Ed25519"}}},
		NonCompliant:                []string{"Protocol version: SSL 3.0"},
	}

	report.StartTLS = "smtp"
	bom := BuildClient(report)
	byRef := checkStructure(t, bom)

	if bom.Metadata.Component == nil || property(*bom.Metadata.Component, "clavesight:role") != "client" ||
		property(*bom.Metadata.Component, "clavesight:server-name-requested") != "www.example.test" {
		t.Errorf("subject = %+v", bom.Metadata.Component)
	}
	if property(*bom.Metadata.Component, "clavesight:starttls") != "smtp" || bom.Metadata.Component.Description != "SMTP client (STARTTLS)" {
		t.Errorf("STARTTLS not recorded: %+v", bom.Metadata.Component)
	}

	// TLS 1.3 uses every group; TLS 1.2 only the classical ones.
	tls13 := byRef["protocol:TLS 1.3"].CryptoProperties.ProtocolProperties
	tls12 := byRef["protocol:TLS 1.2"].CryptoProperties.ProtocolProperties
	if len(tls13.RelatedCryptographicAssets) != 3 || len(tls12.RelatedCryptographicAssets) != 2 {
		t.Errorf("refs: TLS 1.3 %v, TLS 1.2 %v", tls13.RelatedCryptographicAssets, tls12.RelatedCryptographicAssets)
	}
	if len(tls13.CipherSuites) != 1 || tls13.CipherSuites[0].Name != "TLS_AES_128_GCM_SHA256" ||
		len(tls12.CipherSuites) != 1 || tls12.CipherSuites[0].Name != "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" {
		t.Errorf("suites: TLS 1.3 %+v, TLS 1.2 %+v", tls13.CipherSuites, tls12.CipherSuites)
	}
	if tls13.Type != "tls" || tls13.Version != "1.3" {
		t.Errorf("TLS 1.3 type/version = %q %q", tls13.Type, tls13.Version)
	}
	// SSL 3.0 is not a CycloneDX "tls" version.
	if ssl := byRef["protocol:SSL 3.0"].CryptoProperties.ProtocolProperties; ssl.Type != "other" {
		t.Errorf("SSL 3.0 type = %q", ssl.Type)
	}
	if level := byRef["algorithm:X25519MLKEM768"].CryptoProperties.AlgorithmProperties.NISTQuantumSecurityLevel; level == nil || *level != 3 {
		t.Errorf("X25519MLKEM768 level = %v", level)
	}

	noVerdicts(t, bom)
}

func TestSSHClient(t *testing.T) {
	report := baseClientReport()
	report.Protocol = "ssh"
	report.SSH = &sshreport.ClientReport{
		ClientBanner:      "SSH-2.0-OpenSSH_10.0",
		KeyExchange:       []sshreport.AlgorithmReport{{Name: "mlkem768x25519-sha256", Primitives: []string{"ML-KEM-768", "X25519", "SHA-256"}}},
		HostKeyAlgorithms: []sshreport.AlgorithmReport{{Name: "ssh-ed25519", Primitives: []string{"Ed25519"}}},
		ExtensionMarkers:  []sshreport.AlgorithmReport{{Name: "kex-strict-c-v00@openssh.com", Description: "strict kex"}},
	}
	bom := BuildClient(report)
	byRef := checkStructure(t, bom)
	protocol := byRef["protocol:SSH 2.0"]
	if protocol.CryptoProperties == nil || len(protocol.CryptoProperties.ProtocolProperties.RelatedCryptographicAssets) != 2 {
		t.Fatalf("SSH protocol component = %+v", protocol)
	}
	if property(protocol, "clavesight:client-banner") != "SSH-2.0-OpenSSH_10.0" || property(protocol, "clavesight:role") != "client" {
		t.Errorf("properties = %+v", protocol.Properties)
	}
}

func TestIKEClient(t *testing.T) {
	report := baseClientReport()
	report.Protocol = "ike"
	report.IKE = &ikereport.ClientReport{
		Version: "IKEv2",
		Proposals: []ikereport.ClientProposal{
			{
				Encryption:  []ikereport.AlgorithmReport{{Name: "AES-GCM-16 (256-bit key)", ID: 20, Primitives: []string{"AES-256", "GCM"}}},
				PRF:         []ikereport.AlgorithmReport{{Name: "HMAC-SHA2-256", ID: 5, Primitives: []string{"HMAC-SHA-256"}}},
				KeyExchange: []ikereport.AlgorithmReport{{Name: "Curve25519", ID: 31, Primitives: []string{"X25519"}}},
				AdditionalKeyExchanges: []ikereport.AdditionalKeyExchange{{Round: 1,
					Algorithms: []ikereport.AlgorithmReport{{Name: "ML-KEM-768", ID: 36, Primitives: []string{"ML-KEM-768"}}}}},
			},
			{ // the same group again: listed once
				Encryption:  []ikereport.AlgorithmReport{{Name: "AES-CBC (256-bit key)", ID: 12, Primitives: []string{"AES-256", "CBC"}}},
				KeyExchange: []ikereport.AlgorithmReport{{Name: "Curve25519", ID: 31, Primitives: []string{"X25519"}}},
			},
		},
		SignatureHashes: []ikereport.AlgorithmReport{{Name: "SHA2-256", ID: 2, Primitives: []string{"SHA-256"}}},
		VendorIDs:       []string{"strongSwan"},
	}
	bom := BuildClient(report)
	byRef := checkStructure(t, bom)
	ike := byRef["protocol:IKEv2"].CryptoProperties.ProtocolProperties
	if ike.Type != "ike" || len(ike.IKEv2TransformTypes.Encryption) != 2 || len(ike.IKEv2TransformTypes.KeyExchange) != 2 || len(ike.RelatedCryptographicAssets) != 1 {
		t.Errorf("IKEv2 component: %+v / %+v", ike, ike.IKEv2TransformTypes)
	}
	if level := byRef["algorithm:ike-additional-ke:ML-KEM-768"].CryptoProperties.AlgorithmProperties.NISTQuantumSecurityLevel; level == nil || *level != 3 {
		t.Errorf("ML-KEM-768 level = %v", level)
	}

	v1 := baseClientReport()
	v1.IKE = &ikereport.ClientReport{Version: "IKEv1", IKEv1Mode: "Main Mode", IKEv1Class: "non-compliant", IKEv1Transforms: []string{"AES-CBC 256-bit, SHA2-256, pre-shared key, MODP-2048"}}
	byRef = checkStructure(t, BuildClient(v1))
	if c := byRef["protocol:IKEv1"]; property(c, "clavesight:ikev1-transform") == "" {
		t.Errorf("IKEv1 component: %+v", c)
	}
}

func TestFollowedRedirect(t *testing.T) {
	group := tlsreport.GroupReport{ID: "0x001D", Name: "x25519", Primitives: []string{"X25519"}, Classification: "recommended"}
	report := baseReport()
	report.TLS = &tlsreport.Report{
		ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.3", Supported: true}},
		KeyExchange:      tlsreport.KeyExchangeReport{TLS13Groups: []tlsreport.GroupReport{group}},
	}
	report.HTTPS = &httpreport.Report{Requested: "https://server.test/", Status: "302 Found",
		Location: "https://gw.server.test/", LocationSource: "meta-refresh", RedirectNote: "scanned: see the redirect target's report"}
	next := baseReport()
	next.Target = netreport.Target{Host: "gw.server.test", Port: "443", IPAddress: "192.0.2.2"}
	next.TLS = &tlsreport.Report{
		ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.2", Supported: true}, {Version: "TLS 1.3", Supported: true}},
		KeyExchange:      tlsreport.KeyExchangeReport{TLS13Groups: []tlsreport.GroupReport{group}},
		NonCompliant:     []string{"TLS 1.2 is old"},
	}
	next.HTTPS = &httpreport.Report{Requested: "https://gw.server.test/", Status: "200 OK"}
	report.RedirectScan = next

	bom := Build(report)
	components := checkStructure(t, bom)
	for _, ref := range []string{"protocol:TLS 1.3", "protocol:redirect1:gw.server.test:443:TLS 1.2", "protocol:redirect1:gw.server.test:443:TLS 1.3"} {
		if _, found := components[ref]; !found {
			t.Errorf("missing protocol component %q", ref)
		}
	}
	properties := map[string]bool{}
	for _, p := range bom.Metadata.Properties {
		properties[p.Name+"="+p.Value] = true
	}
	for _, want := range []string{
		"clavesight:https-check=https://server.test/: 302 Found, redirects to https://gw.server.test/ (found in a meta refresh tag in the page) (scanned: see the redirect target's report)",
		"clavesight:https-check=https://gw.server.test/: 200 OK",
		"clavesight:redirect-target=gw.server.test:443 (IP address 192.0.2.2)",
	} {
		if !properties[want] {
			t.Errorf("missing property %q", want)
		}
	}
}

// TestQUICScan: the QUIC (HTTP/3) service a web server advertised gets its
// own protocol component, apart from the TCP one, and the HTTPS check says
// it was advertised and scanned.
func TestQUICScan(t *testing.T) {
	group := tlsreport.GroupReport{ID: "0x001D", Name: "x25519", Primitives: []string{"X25519"}, Classification: "recommended"}
	tls13 := func() *tlsreport.Report {
		return &tlsreport.Report{
			ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.3", Supported: true}},
			KeyExchange:      tlsreport.KeyExchangeReport{TLS13Groups: []tlsreport.GroupReport{group}},
		}
	}
	report := baseReport()
	report.TLS = tls13()
	report.HTTPS = &httpreport.Report{Requested: "https://server.test/", Status: "200 OK",
		HTTP3: `h3=":443"`, HTTP3Note: "scanned: see the QUIC report"}
	quic := baseReport()
	quic.Target = netreport.Target{Host: "server.test", Port: "443", IPAddress: "192.0.2.1"}
	quic.TLS = tls13()
	report.QUICScan = quic

	bom := Build(report)
	components := checkStructure(t, bom)
	if c, found := components["protocol:quic:server.test:443:TLS 1.3"]; !found || c.Name != "TLS 1.3 (QUIC on server.test UDP port 443)" {
		t.Errorf("QUIC protocol component: %+v", c)
	}
	if _, found := components["protocol:TLS 1.3"]; !found {
		t.Error("the TCP protocol component is missing")
	}
	properties := map[string]bool{}
	for _, p := range bom.Metadata.Properties {
		properties[p.Name+"="+p.Value] = true
	}
	for _, want := range []string{
		`clavesight:https-check=https://server.test/: 200 OK, advertises HTTP/3 (h3=":443"): scanned: see the QUIC report`,
		"clavesight:quic-scan=server.test:443 (IP address 192.0.2.1), advertised by the HTTPS server",
	} {
		if !properties[want] {
			t.Errorf("missing property %q", want)
		}
	}
}

func TestEnvironment(t *testing.T) {
	x25519 := tlsreport.GroupReport{ID: "0x001D", Name: "x25519", Primitives: []string{"X25519"}, Classification: "recommended"}
	tlsServer := func(host string) *netreport.Server {
		report := baseReport()
		report.Target = netreport.Target{Host: host, Port: "443", IPAddress: "192.0.2.1"}
		report.TLS = &tlsreport.Report{
			ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.3", Supported: true}},
			KeyExchange:      tlsreport.KeyExchangeReport{TLS13Groups: []tlsreport.GroupReport{x25519}},
			NonCompliant:     []string{host + " finding"},
		}
		return report
	}
	saved := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	servers := []results.Record{
		{Kind: results.KindServer, SavedAt: saved, ScannedFrom: "laptop", MachineID: "0123456789abcdef", MachineIDSource: "system", Server: tlsServer("a.example")},
		{Kind: results.KindServer, SavedAt: saved, Server: tlsServer("b.example")},
		// localhost on a machine at a site: both go into its name and refs.
		{Kind: results.KindServer, SavedAt: saved, ScannedFrom: "server1", MachineID: "1111111111111111", Site: "london", Server: tlsServer("localhost")},
	}
	client := baseClientReport()
	client.TLS = &tlsreport.ClientReport{
		ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.3", Supported: true}},
		Groups:           []tlsreport.GroupReport{x25519},
	}
	clients := []results.Record{{Kind: results.KindClient, SavedAt: saved, Client: client}}

	host := &hostreport.Report{Mode: "host", Machine: hostreport.Machine{HostName: "web01", OS: "linux", OSName: "Red Hat Enterprise Linux 9.9 (Plow)",
		OSVersion: "9.9", MachineID: "2222222222222222", MachineIDSource: "system", Addresses: []string{"10.0.0.5"}}}
	hosts := []results.Record{{Kind: results.KindHost, SavedAt: saved, ScannedFrom: "web01", MachineID: "2222222222222222", MachineIDSource: "system", Host: host}}

	bom := BuildEnvironment(servers, clients, hosts, []string{"c.example port 443: refused"}, "results.jsonl")

	// checkStructure expects every component to be cryptographic, so
	// check the server and client components separately.
	crypto := *bom
	crypto.Components = nil
	byRef := map[string]Component{}
	for _, c := range bom.Components {
		byRef[c.BOMRef] = c
		if c.Type == "cryptographic-asset" {
			crypto.Components = append(crypto.Components, c)
		}
	}
	checkStructure(t, &crypto)

	local := "localhost:443|site=london|machine=1111111111111111"
	for _, ref := range []string{"server:a.example:443", "server:b.example:443", "protocol:a.example:443:TLS 1.3", "protocol:b.example:443:TLS 1.3",
		"server:" + local, "protocol:" + local + ":TLS 1.3"} {
		if _, found := byRef[ref]; !found {
			t.Errorf("missing %q", ref)
		}
	}
	if name := byRef["protocol:a.example:443:TLS 1.3"].Name; name != "TLS 1.3 (a.example:443)" {
		t.Errorf("protocol name %q", name)
	}
	if l := byRef["server:"+local]; l.Name != "localhost:443 at london on server1" || property(l, "clavesight:site") != "london" {
		t.Errorf("local server: %q %+v", l.Name, l.Properties)
	}
	count := 0
	for _, c := range bom.Components {
		if c.Name == "x25519" {
			count++
		}
	}
	if count != 1 {
		t.Errorf("x25519 appears %d times, want once", count)
	}

	a := byRef["server:a.example:443"]
	if property(a, "clavesight:scanned-from") != "laptop" || property(a, "clavesight:saved-at") != "2026-12-06T10:00:00Z" ||
		property(a, "clavesight:machine-id") != "0123456789abcdef (from system)" {
		t.Errorf("server properties: %+v", a.Properties)
	}
	noVerdicts(t, bom)

	// Every server and client is in the dependencies, each pointing at
	// components that exist.
	h := byRef["host:machine=2222222222222222"]
	if h.Type != "operating-system" || h.Name != "web01" || h.Version != "9.9" || property(h, "clavesight:ip-address") != "10.0.0.5" {
		t.Errorf("host component: %+v", h)
	}
	ids := 0
	for _, p := range h.Properties {
		if p.Name == "clavesight:machine-id" {
			ids++
		}
	}
	if ids != 1 {
		t.Errorf("host has %d machine-id properties, want 1", ids)
	}

	if len(bom.Dependencies) != 4 { // the host has no libraries yet, so no dependency entry
		t.Fatalf("dependencies: %+v", bom.Dependencies)
	}
	for _, dependency := range bom.Dependencies {
		if _, found := byRef[dependency.Ref]; !found || len(dependency.DependsOn) == 0 {
			t.Errorf("dependency %+v", dependency)
		}
		for _, ref := range dependency.DependsOn {
			if _, found := byRef[ref]; !found {
				t.Errorf("%s depends on missing %q", dependency.Ref, ref)
			}
		}
	}
	if !strings.Contains(fmt.Sprint(bom.Metadata.Properties), "c.example port 443: refused") {
		t.Errorf("failed target missing: %v", bom.Metadata.Properties)
	}
}

func TestBuildHost(t *testing.T) {
	report := &hostreport.Report{Mode: "host", ScanStarted: time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC),
		Machine: hostreport.Machine{HostName: "web01", OS: "linux", Architecture: "amd64", OSName: "Red Hat Enterprise Linux 9.9 (Plow)",
			OSID: "rhel", OSVersion: "9.9", Addresses: []string{"10.0.0.5", "2001:db8::5"}, Administrator: "yes"},
		Libraries: []hostreport.Library{}, NonCompliant: []string{}, Notes: []string{"machine only"}, Problems: []string{}}
	bom := BuildHost(report)
	subject := bom.Metadata.Component
	if subject.Type != "operating-system" || subject.Name != "web01" || subject.Version != "9.9" ||
		subject.Description != "Red Hat Enterprise Linux 9.9 (Plow)" || property(*subject, "clavesight:os-id") != "rhel" {
		t.Errorf("subject: %+v", subject)
	}
	if len(bom.Components) != 0 {
		t.Errorf("components: %+v", bom.Components)
	}
	if !strings.Contains(fmt.Sprint(bom.Metadata.Properties), "machine only") {
		t.Errorf("notes missing: %v", bom.Metadata.Properties)
	}
}

func TestBuildHostWithLibrariesAndPolicy(t *testing.T) {
	report := &hostreport.Report{Mode: "host", ScanStarted: time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC),
		Machine: hostreport.Machine{HostName: "web01", OS: "linux", OSName: "Red Hat Enterprise Linux 9.9 (Plow)", OSVersion: "9.9"},
		Libraries: []hostreport.Library{{Name: "OpenSSL", UpstreamVersion: "3.5.9", Path: "/usr/lib64/libcrypto.so.3.5.9", FoundBy: "library folder",
			Package:      &hostreport.Package{Manager: "rpm", Name: "openssl-libs", Version: "1:3.5.9-1.el9_9", PURL: "pkg:rpm/redhat/openssl-libs@3.5.9-1.el9_9?arch=x86_64&epoch=1"},
			Capabilities: []string{"TLS 1.3", "ML-KEM"}, Primitives: []string{"OpenSSL-3.5-or-later"}, Classification: "recommended"}},
		Java: []hostreport.Java{{Path: "/usr/lib/jvm/java-21-openjdk", Version: "21.0.13.1", Vendor: "Red Hat, Inc.", ImageType: "JRE",
			FoundBy: "Java folder", Package: &hostreport.Package{Manager: "rpm", Name: "java-21-openjdk-headless", Version: "1:21.0.13.1.2-1.2.el9",
				PURL: "pkg:rpm/redhat/java-21-openjdk-headless@21.0.13.1.2-1.2.el9?arch=x86_64&epoch=1"},
			Capabilities: []string{"TLS 1.3"}, Primitives: []string{"Java-9-to-23"}, Classification: "acceptable",
			FollowsCryptoPolicy: "yes", SettingsFiles: []string{"/etc/crypto-policies/back-ends/java.config"}, Providers: []string{"SUN"},
			TLSDisabledAlgorithms: []string{"SSLv3"}, CertPathDisabledAlgorithms: []string{"SHA1"},
			Checks: []hostreport.JavaCheck{{Name: "TLS 1.0", Status: "allowed", Classification: "non-compliant"}}}},
		GoPrograms: []hostreport.GoProgram{{Path: "/usr/bin/docker", GoVersion: "go1.24.4", MainModule: "github.com/docker/cli", UsesTLS: true,
			DefaultGODEBUG: "tlsmlkem=0", Primitives: []string{"Go-TLS-no-post-quantum"}, Classification: "acceptable",
			Checks: []hostreport.GoCheck{{Name: "3DES cipher suites", Setting: "tls3des=1", Status: "allowed", Classification: "non-compliant"}}}},
		JavaLibraries: []hostreport.JavaLibrary{{Name: "Bouncy Castle", Version: "1.87", Archive: "/opt/shop.war", Inside: "WEB-INF/lib/bcprov.jar",
			Group: "org.bouncycastle", MavenArtifact: "bcprov-jdk18on", PURL: "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.87",
			IdentifiedBy: "pom.properties", Capabilities: []string{"ML-KEM"}}},
		DiskSearch: &hostreport.DiskSearch{Started: []string{"/"}, Folders: 10, Files: 100},
		Packages:   []hostreport.Package{{Manager: "rpm", Name: "crypto-policies", Version: "20260714-1.el9", PURL: "pkg:rpm/redhat/crypto-policies@20260714-1.el9?arch=noarch"}},
		FIPSMode:   "off", PackageManager: "rpm",
		CryptoPolicy: &hostreport.CryptoPolicy{Name: "DEFAULT", Files: []string{"/etc/crypto-policies/back-ends/opensslcnf.config"},
			TLSVersions:          []hostreport.Algorithm{{Name: "TLS 1.2", Primitives: []string{"TLS-1.2"}}, {Name: "TLS 1.3", Primitives: []string{"TLS-1.3"}}},
			TLSGroups:            []hostreport.Algorithm{{Name: "x25519", Primitives: []string{"X25519"}, Classification: "recommended"}},
			TLSSignatureSchemes:  []hostreport.Algorithm{{Name: "ed25519", Primitives: []string{"Ed25519"}, Classification: "recommended"}},
			SSHServerKeyExchange: []hostreport.Algorithm{{Name: "curve25519-sha256", Primitives: []string{"X25519", "SHA-256"}, Classification: "recommended"}}},
		NonCompliant: []string{}, NotCoveredByPolicy: []string{}, Notes: []string{}, Problems: []string{}}

	bom := BuildHost(report)
	byRef := map[string]Component{}
	crypto := *bom
	crypto.Components = nil
	for _, c := range bom.Components {
		byRef[c.BOMRef] = c
		if c.Type == "cryptographic-asset" {
			crypto.Components = append(crypto.Components, c)
		}
	}
	checkStructure(t, &crypto) // every protocol points at algorithms that exist

	library := byRef["library:/usr/lib64/libcrypto.so.3.5.9@1:3.5.9-1.el9_9"]
	if library.Type != "library" || library.Version != "3.5.9" || library.Purl == "" {
		t.Errorf("library: %+v", library)
	}
	noVerdicts(t, bom)
	if p := byRef["package:pkg:rpm/redhat/crypto-policies@20260714-1.el9?arch=noarch"]; p.Name != "crypto-policies" || p.Purl == "" {
		t.Errorf("package: %+v", p)
	}
	java := byRef["java:/usr/lib/jvm/java-21-openjdk@1:21.0.13.1.2-1.2.el9"]
	if java.Type != "framework" || java.Version != "21.0.13.1" || java.Purl == "" || property(java, "clavesight:check") != "TLS 1.0: allowed" {
		t.Errorf("Java: %+v", java)
	}
	if g := byRef["go:/usr/bin/docker@go1.24.4"]; g.Type != "application" || g.Name != "docker" || property(g, "clavesight:check") != "3DES cipher suites: allowed (tls3des=1)" {
		t.Errorf("Go program: %+v", g)
	}
	if j := byRef["jar:/opt/shop.war!WEB-INF/lib/bcprov.jar@1.87"]; j.Type != "library" || j.Purl != "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.87" {
		t.Errorf("Java library: %+v", j)
	}
	if !strings.HasPrefix(property(*bom.Metadata.Component, "clavesight:disk-search"), "searched /; 10 folders, 100 files") {
		t.Errorf("disk search property: %+v", bom.Metadata.Component.Properties)
	}
	if baseName(`C:\Program Files\App\tool.exe`) != "tool.exe" || baseName("/usr/bin/docker") != "docker" {
		t.Error("baseName")
	}
	tls13 := byRef["protocol:crypto-policy:TLS 1.3"]
	if tls13.Name != "TLS 1.3 (allowed by crypto policy DEFAULT)" || len(tls13.CryptoProperties.ProtocolProperties.RelatedCryptographicAssets) != 2 {
		t.Errorf("TLS 1.3: %+v", tls13)
	}
	if _, found := byRef["protocol:crypto-policy:SSH server"]; !found {
		t.Error("no SSH server protocol")
	}
	if property(*bom.Metadata.Component, "clavesight:crypto-policy") != "DEFAULT" || property(*bom.Metadata.Component, "clavesight:fips-mode") != "off" {
		t.Errorf("host properties: %+v", bom.Metadata.Component.Properties)
	}

	// In an environment CBOM, two hosts with the same library share one
	// component, and each host depends on it.
	record := func(id string) results.Record {
		return results.Record{Kind: results.KindHost, MachineID: id, Host: report}
	}
	env := BuildEnvironment(nil, nil, []results.Record{record("1111111111111111"), record("2222222222222222")}, nil, "results.jsonl")
	// Java, whose settings can differ, is each host's own.
	count, javas := 0, 0
	for _, c := range env.Components {
		if c.Type == "library" && c.Name == "OpenSSL" {
			count++
		}
		if c.Type == "framework" {
			javas++
		}
	}
	// Three dependency entries: the two hosts, and what the shared
	// OpenSSL 3.5.9 provides (once, although both hosts have it).
	if count != 1 || javas != 2 || len(env.Dependencies) != 3 {
		t.Errorf("OpenSSL components %d (want 1), Java components %d (want 2), dependencies %+v", count, javas, env.Dependencies)
	}
	for _, dependency := range env.Dependencies {
		if !strings.HasPrefix(dependency.Ref, "host:") {
			if !strings.HasPrefix(dependency.Ref, "library:/usr/lib64/libcrypto.so.3.5.9") || strings.Join(dependency.Provides, ",") != "algorithm:X25519MLKEM768" ||
				len(dependency.DependsOn) != 0 {
				t.Errorf("provides entry: %+v", dependency)
			}
			continue
		}
		if refs := strings.Join(dependency.DependsOn, " "); !strings.Contains(refs, "library:/usr/lib64/libcrypto.so.3.5.9") || !strings.Contains(refs, "java:"+strings.TrimPrefix(dependency.Ref, "host:")+":/usr/lib/jvm/java-21-openjdk@") ||
			!strings.Contains(refs, "go:/usr/bin/docker@go1.24.4") || !strings.Contains(refs, "jar:/opt/shop.war") {
			t.Errorf("%s does not depend on the library: %v", dependency.Ref, dependency.DependsOn)
		}
	}
}

// TestBuildHostWindows checks the Windows parts of a host CBOM: SChannel's
// TLS versions as protocol components pointing at shared algorithm
// components, Windows' cryptography files, and installed programs, which
// have no purl.
func TestBuildHostWindows(t *testing.T) {
	enabled := "enabled"
	report := &hostreport.Report{Mode: "host", ScanStarted: time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC),
		Machine:  hostreport.Machine{HostName: "winserver1", OS: "windows", OSName: "Windows Server 2025 Standard 24H2 (build 26100.33650)", OSID: "windows", OSVersion: "26100.33650"},
		FIPSMode: "off", PackageManager: "Windows installed programs",
		Packages: []hostreport.Package{{Manager: "windows", Name: "Microsoft Edge", Version: "158.0.4370.61", Publisher: "Microsoft Corporation"}},
		SChannel: &hostreport.SChannel{WindowsBuild: 26100,
			Protocols: []hostreport.SChannelEntry{
				{Name: "TLS 1.0", Side: "server", Status: enabled, Setting: "Windows default (build 26100)", Classification: "non-compliant", Reason: "TLS-1.0: deprecated"},
				{Name: "TLS 1.0", Side: "client", Status: "disabled", Setting: "Enabled=0 in ..."},
				{Name: "TLS 1.3", Side: "server", Status: enabled, Classification: "recommended"},
				{Name: "TLS 1.3", Side: "client", Status: enabled, Classification: "recommended"},
				{Name: "SSL 3.0", Side: "server", Status: "disabled"},
				{Name: "DTLS 1.2", Side: "server", Status: enabled},
			},
			CipherSuites: []hostreport.SChannelEntry{
				{Name: "TLS_AES_256_GCM_SHA384", Status: enabled, Classification: "recommended"},
				{Name: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", Status: enabled, Classification: "non-compliant", Reason: "HMAC-SHA-1"},
				{Name: "TLS_RSA_WITH_NULL_SHA256", Status: "only if an application asks for it", Classification: "non-compliant"},
				{Name: "TLS_RSA_WITH_3DES_EDE_CBC_SHA", Status: "disabled"},
			},
			Groups:           []hostreport.SChannelEntry{{Name: "x25519", WindowsName: "curve25519", Status: enabled, Primitives: []string{"X25519"}, Classification: "recommended"}},
			SignatureSchemes: []hostreport.SChannelEntry{{Name: "rsa_pss_rsae_sha256", WindowsName: "RSAE-PSS/SHA256", Status: enabled, Primitives: []string{"RSA-PSS", "SHA-256"}}},
		},
		WindowsCrypto: &hostreport.WindowsCrypto{
			SystemFiles:   []hostreport.WindowsFile{{Name: "bcryptprimitives.dll", Path: `C:\WINDOWS\System32\bcryptprimitives.dll`, Version: "10.0.26100.33648", Role: "CNG"}},
			CNGAlgorithms: []hostreport.CNGAlgorithm{{Name: "ML-KEM", Kind: "key encapsulation"}, {Name: "RSA", Kind: "encryption"}},
			Capabilities:  []string{"ML-KEM"},
		},
	}
	bom := BuildHost(report)
	byRef := map[string]Component{}
	for _, c := range bom.Components {
		if _, twice := byRef[c.BOMRef]; twice {
			t.Errorf("bom-ref %q twice", c.BOMRef)
		}
		byRef[c.BOMRef] = c
	}

	// Only TLS versions on for at least one side: TLS 1.0 (server) and 1.3.
	tls10, found := byRef["protocol:schannel:TLS 1.0"]
	if !found {
		t.Fatalf("no TLS 1.0 component; have %v", keys(byRef))
	}
	if _, found := byRef["protocol:schannel:SSL 3.0"]; found {
		t.Error("disabled SSL 3.0 has a component")
	}
	if _, found := byRef["protocol:schannel:DTLS 1.2"]; found {
		t.Error("DTLS has a TLS protocol component")
	}
	suites := tls10.CryptoProperties.ProtocolProperties.CipherSuites
	if len(suites) != 2 || suites[0].Name != "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA" || fmt.Sprint(suites[0].Identifiers) != "[0xC0 0x13]" ||
		suites[1].Name != "TLS_RSA_WITH_NULL_SHA256" {
		t.Errorf("TLS 1.0 suites = %+v", suites)
	}
	if !strings.Contains(fmt.Sprint(tls10.Properties), "server: enabled (Windows default (build 26100))") ||
		!strings.Contains(fmt.Sprint(tls10.Properties), "only if an application asks for it") {
		t.Errorf("TLS 1.0 properties = %v", tls10.Properties)
	}
	tls13 := byRef["protocol:schannel:TLS 1.3"]
	if s := tls13.CryptoProperties.ProtocolProperties.CipherSuites; len(s) != 1 || s[0].Name != "TLS_AES_256_GCM_SHA384" {
		t.Errorf("TLS 1.3 suites = %+v", s)
	}
	for _, ref := range refsOf(tls13.CryptoProperties.ProtocolProperties.RelatedCryptographicAssets) {
		if _, found := byRef[ref]; !found {
			t.Errorf("TLS 1.3 points at missing %q", ref)
		}
	}
	if _, found := byRef["algorithm:x25519"]; !found {
		t.Errorf("no shared x25519 algorithm component; have %v", keys(byRef))
	}

	file := byRef[`library:C:\WINDOWS\System32\bcryptprimitives.dll@10.0.26100.33648`]
	if file.Type != "library" || !strings.Contains(property(file, "clavesight:cng-algorithms"), "ML-KEM (key encapsulation)") ||
		property(file, "clavesight:capability") != "ML-KEM" {
		t.Errorf("system file = %+v", file)
	}
	edge := byRef["package:windows:Microsoft Edge@158.0.4370.61"]
	if edge.Type != "application" || edge.Purl != "" || edge.Publisher != "Microsoft Corporation" {
		t.Errorf("program = %+v", edge)
	}
}

// keys lists a map's bom-refs, for error messages.
func keys(byRef map[string]Component) []string {
	list := []string{}
	for ref := range byRef {
		list = append(list, ref)
	}
	return list
}

// TestBuildHostTrustStores checks that only the roots needing attention
// (here a key below NIST's 112 bits, whatever the policy said of it), or
// added locally, become certificate components, and that the host
// depends on them in the environment CBOM.
func TestBuildHostTrustStores(t *testing.T) {
	later := time.Date(2035, 1, 1, 0, 0, 0, 0, time.UTC)
	root := func(subject, fingerprint, classification string) hostreport.TrustedRoot {
		return hostreport.TrustedRoot{Subject: subject, SHA256Fingerprint: fingerprint, NotAfter: later, SignatureAlgorithm: "ECDSA-SHA256",
			PublicKey: certinfo.PublicKeyReport{Algorithm: "ECDSA", Bits: 256, Curve: "P-256", Classification: classification},
			Source:    hostreport.SourceDistribution}
	}
	fine := root("CN=Fine Root", strings.Repeat("a", 64), "recommended")
	bad := root("CN=RSA 1024 Root", strings.Repeat("b", 64), "recommended")
	bad.PublicKey = certinfo.PublicKeyReport{Algorithm: "RSA", Bits: 1024, Classification: "recommended"}
	fine.PublicKey.Classification = "non-compliant" // the policy's verdict no longer decides
	local := root("CN=Corporate Root", strings.Repeat("c", 64), "recommended")
	local.Source, local.AddedFrom = hostreport.SourceAddedLocally, "/etc/pki/ca-trust/source/anchors/corp.pem"
	report := &hostreport.Report{Mode: "host", ScanStarted: time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC),
		Machine: hostreport.Machine{HostName: "web01", OS: "linux", OSName: "Test Linux", MachineID: "3333333333333333", MachineIDSource: "system"},
		TrustStores: []hostreport.TrustStore{{Kind: "system", Path: "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
			AlsoAt: []string{"/etc/pki/tls/cert.pem"}, Roots: []hostreport.TrustedRoot{fine, bad, local}, AddedLocally: 1, ExpiredLeftOut: 2}},
		RefusedCAs: []hostreport.RefusedCAs{{Path: "/etc/pki/ca-trust/source/blocklist", Count: 1}}}

	bom := BuildHost(report)
	checkStructure(t, bom)
	refs := map[string]bool{}
	for _, c := range bom.Components {
		refs[c.BOMRef] = true
	}
	if !refs["certificate:"+fine.SHA256Fingerprint] || !refs["certificate:"+bad.SHA256Fingerprint] || !refs["certificate:"+local.SHA256Fingerprint] {
		t.Errorf("certificate components: %v", refs)
	}
	host := fmt.Sprint(bom.Metadata.Component.Properties)
	if strings.Count(host, "clavesight:trusted-root") != 1 {
		t.Errorf("want one clavesight:trusted-root property (the root added locally): %s", host)
	}
	for _, want := range []string{
		"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem (system): 3 roots, 1 added locally, 2 expired and 0 not self-signed left out; same list at /etc/pki/tls/cert.pem",
		"certificate:" + local.SHA256Fingerprint + " in /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem; added locally from /etc/pki/ca-trust/source/anchors/corp.pem",
		"/etc/pki/ca-trust/source/blocklist: 1"} {
		if !strings.Contains(host, want) {
			t.Errorf("missing %q in %s", want, host)
		}
	}

	hosts := []results.Record{{Kind: results.KindHost, SavedAt: report.ScanStarted, MachineID: "3333333333333333", MachineIDSource: "system", Host: report}}
	environment := BuildEnvironment(nil, nil, hosts, nil, "results.jsonl")
	if len(environment.Dependencies) != 1 || !strings.Contains(fmt.Sprint(environment.Dependencies[0].DependsOn), "certificate:"+bad.SHA256Fingerprint) {
		t.Errorf("dependencies: %+v", environment.Dependencies)
	}
}

// TestLinkRoots checks that the environment CBOM joins a server's chain
// to a root that a host scan found, when the server did not send the
// root and the scanning machine did not trust it.
func TestLinkRoots(t *testing.T) {
	later := time.Date(2035, 1, 1, 0, 0, 0, 0, time.UTC)
	key := certinfo.PublicKeyReport{Algorithm: "ECDSA", Bits: 256, Curve: "P-256", Classification: "recommended"}
	hostRoot := func(subject, fingerprint, keyID string) hostreport.TrustedRoot {
		return hostreport.TrustedRoot{Subject: subject, SHA256Fingerprint: fingerprint, SubjectKeyID: keyID, NotAfter: later,
			SignatureAlgorithm: "ECDSA-SHA256", PublicKey: key, Source: hostreport.SourceDistribution}
	}
	corp := hostRoot("CN=Corp Root", strings.Repeat("c", 64), "aa")
	other := hostRoot("CN=Corp Root", strings.Repeat("d", 64), "bb") // same name, another key: must not match
	public := hostRoot("CN=Public Root", strings.Repeat("e", 64), "ee")
	unused := hostRoot("CN=Unused Root", strings.Repeat("f", 64), "ff")

	server := func(host string, certificate tlsreport.CertificateReport) results.Record {
		report := baseReport()
		report.Target = netreport.Target{Host: host, Port: "443", IPAddress: "192.0.2.1"}
		report.TLS = &tlsreport.Report{ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.3", Supported: true}},
			Certificates: []tlsreport.CertificateReport{certificate}}
		return results.Record{Kind: results.KindServer, SavedAt: later, Server: report}
	}
	// Server A: an internal server whose issuer the scanning machine
	// did not know, so its chain stops at the leaf.
	leafA := tlsreport.CertificateReport{Subject: "CN=a.internal", Issuer: "CN=Corp Root", AuthorityKeyID: "aa", NotAfter: later,
		PublicKey: key, SignatureAlgorithm: "ECDSA-SHA256", SHA256Fingerprint: strings.Repeat("1", 64), Chain: []tlsreport.ChainCertReport{}}
	// Server B: a public server whose chain already ends at a root the
	// host also trusts.
	leafB := tlsreport.CertificateReport{Subject: "CN=b.example", Issuer: "CN=Public Root", NotAfter: later, PublicKey: key,
		SignatureAlgorithm: "ECDSA-SHA256", SHA256Fingerprint: strings.Repeat("2", 64), IssuerFingerprint: public.SHA256Fingerprint,
		IssuerMatch: tlsreport.IssuerMatchSignature,
		Chain: []tlsreport.ChainCertReport{{Subject: "CN=Public Root", Issuer: "CN=Public Root", NotAfter: later, PublicKey: key,
			SignatureAlgorithm: "ECDSA-SHA256", SHA256Fingerprint: public.SHA256Fingerprint, FromTrustStore: true}}}
	servers := []results.Record{server("a.internal", leafA), server("b.example", leafB)}

	report := &hostreport.Report{Mode: "host", Machine: hostreport.Machine{HostName: "web01", OS: "linux", MachineID: "4444444444444444"},
		TrustStores: []hostreport.TrustStore{{Kind: "system", Path: "/etc/ssl/certs/ca-certificates.crt",
			Roots: []hostreport.TrustedRoot{corp, other, public, unused}}}}
	hosts := []results.Record{{Kind: results.KindHost, SavedAt: later, MachineID: "4444444444444444", Host: report}}

	bom := BuildEnvironment(servers, nil, hosts, nil, "results.jsonl")
	byRef := map[string]Component{}
	for _, c := range bom.Components {
		byRef[c.BOMRef] = c
	}
	dependsOn := map[string][]string{}
	for _, dependency := range bom.Dependencies {
		dependsOn[dependency.Ref] = dependency.DependsOn
		for _, ref := range dependency.DependsOn {
			if _, found := byRef[ref]; !found {
				t.Errorf("%s depends on missing %q", dependency.Ref, ref)
			}
		}
	}

	corpRef, publicRef := "certificate:"+corp.SHA256Fingerprint, "certificate:"+public.SHA256Fingerprint
	leafRef := "certificate:" + leafA.SHA256Fingerprint
	if !slices.Contains(dependsOn[leafRef], corpRef) || len(dependsOn[leafRef]) != 1 {
		t.Errorf("leaf A depends on %v, want only %s", dependsOn[leafRef], corpRef)
	}
	if want := corpRef + " (issuer name and key identifier (signature not checked); a root found by a host scan)"; property(byRef[leafRef], "clavesight:issued-by") != want {
		t.Errorf("issued-by %q", property(byRef[leafRef], "clavesight:issued-by"))
	}
	// Leaf B's link to its root comes from the scan itself.
	if !slices.Contains(dependsOn["certificate:"+leafB.SHA256Fingerprint], publicRef) {
		t.Errorf("leaf B depends on %v", dependsOn["certificate:"+leafB.SHA256Fingerprint])
	}
	hostRef := "host:machine=4444444444444444"
	if got := dependsOn[hostRef]; !slices.Contains(got, corpRef) || !slices.Contains(got, publicRef) {
		t.Errorf("host depends on %v", got)
	}
	// Every root the host trusts is listed and linked to it, used by a
	// server or not; the root with the same name but another key is not
	// taken as leaf A's issuer (checked above: leaf A depends on corp only).
	for _, root := range []hostreport.TrustedRoot{other, unused} {
		if got := dependsOn[hostRef]; !slices.Contains(got, "certificate:"+root.SHA256Fingerprint) {
			t.Errorf("host does not depend on %s (%v)", root.Subject, got)
		}
	}
}

// TestReadinessAndProvides checks that the post-quantum readiness answers
// (opinions) are left out, and that the standard "provides" links, from
// which a reader can work out readiness itself, are there, in a host CBOM
// and in the environment CBOM.
func TestReadinessAndProvides(t *testing.T) {
	report := &hostreport.Report{Mode: "host", ScanStarted: time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC),
		Machine: hostreport.Machine{HostName: "web01", OS: "linux", MachineID: "5555555555555555"},
		Libraries: []hostreport.Library{
			{Name: "GnuTLS", UpstreamVersion: "3.8.10", Path: "/usr/lib64/libgnutls.so.30", Capabilities: []string{"TLS 1.3", "ML-KEM"}, Primitives: []string{}},
			{Name: "GnuTLS", UpstreamVersion: "3.8.9", Path: "/opt/old/libgnutls.so.30", Capabilities: []string{"TLS 1.3"}, Primitives: []string{}},
			{Name: "libssh", UpstreamVersion: "0.12.2", Path: "/usr/lib64/libssh.so.4", Capabilities: []string{"ML-KEM", "sntrup761"}, Primitives: []string{}},
		},
		Java: []hostreport.Java{{Path: "/opt/jdk-27", Version: "27.0.1.1", Capabilities: []string{"TLS 1.3", "ML-KEM in TLS"}, Primitives: []string{}}},
		GoPrograms: []hostreport.GoProgram{{Path: "/usr/bin/tool", GoVersion: "go1.25.3", UsesTLS: true, Primitives: []string{"Go-TLS-ML-KEM"},
			Capabilities: []string{}, CryptoModules: []string{}}},
		PQReadiness: &hostreport.PQReadiness{TLS: hostreport.ReadyPartly, SSH: hostreport.ReadyYes, Parts: []hostreport.PQPart{
			{Protocol: "TLS", What: "GnuTLS 3.8.9", Path: "/opt/old/libgnutls.so.30", PostQuantum: "no", Why: "built without ML-KEM"}}},
	}
	bom := BuildHost(report)
	byRef := map[string]Component{}
	for _, c := range bom.Components {
		byRef[c.BOMRef] = c
	}
	noVerdicts(t, bom)

	provides := map[string]string{}
	for _, dependency := range bom.Dependencies {
		provides[dependency.Ref] = strings.Join(dependency.Provides, ",")
		for _, ref := range dependency.Provides {
			if c, found := byRef[ref]; !found || c.CryptoProperties == nil || c.CryptoProperties.AlgorithmProperties == nil {
				t.Errorf("%s provides %q, which is not an algorithm component", dependency.Ref, ref)
			}
		}
	}
	gnutls := libraryComponent(report.Libraries[0]).BOMRef
	javaRef := javaComponent(report.Java[0]).BOMRef
	goRef := goComponent(report.GoPrograms[0]).BOMRef
	want := map[string]string{
		gnutls: "algorithm:X25519MLKEM768",
		libraryComponent(report.Libraries[2]).BOMRef: "algorithm:mlkem768x25519-sha256,algorithm:sntrup761x25519-sha512",
		javaRef: "algorithm:X25519MLKEM768",
		goRef:   "algorithm:X25519MLKEM768",
	}
	for ref, refs := range want {
		if provides[ref] != refs {
			t.Errorf("%s provides %q, want %q", ref, provides[ref], refs)
		}
	}
	if _, found := provides[libraryComponent(report.Libraries[1]).BOMRef]; found {
		t.Error("GnuTLS without ML-KEM provides something")
	}
	if level := byRef["algorithm:X25519MLKEM768"].CryptoProperties.AlgorithmProperties.NISTQuantumSecurityLevel; level == nil || *level != 3 {
		t.Errorf("X25519MLKEM768 quantum level %v", level)
	}

	// The environment CBOM: Java's provides follow its per-host ref, and
	// the hosts are not counted by their readiness answer.
	old := *report
	old.PQReadiness = nil
	hosts := []results.Record{
		{Kind: results.KindHost, MachineID: "5555555555555555", Host: report},
		{Kind: results.KindHost, MachineID: "6666666666666666", Host: &old},
	}
	env := BuildEnvironment(nil, nil, hosts, nil, "results.jsonl")
	envProvides := map[string]string{}
	for _, dependency := range env.Dependencies {
		envProvides[dependency.Ref] = strings.Join(dependency.Provides, ",")
	}
	ownJava := "java:machine=5555555555555555:" + strings.TrimPrefix(javaRef, "java:")
	if envProvides[ownJava] != "algorithm:X25519MLKEM768" || envProvides[gnutls] != "algorithm:X25519MLKEM768" {
		t.Errorf("environment provides: %v", envProvides)
	}
	if _, found := envProvides[javaRef]; found {
		t.Error("Java's provides kept its one-host ref")
	}
	noVerdicts(t, env)
}

// noVerdicts checks that a CBOM holds no opinions: none of the security
// policy's verdicts, no policy name and no post-quantum readiness answers.
func noVerdicts(t *testing.T, bom *BOM) {
	t.Helper()
	data, err := json.Marshal(bom)
	if err != nil {
		t.Fatal(err)
	}
	for _, opinion := range []string{"clavesight:classification", "clavesight:non-compliant", "clavesight:not-covered-by-policy",
		`"clavesight:policy`, "clavesight:pq-readiness"} {
		if strings.Contains(string(data), opinion) {
			t.Errorf("the CBOM has %s", opinion)
		}
	}
}

// TestBuildHostMachineCertificates: a machine's own certificates become
// certificate components with their issuers, and a host property says
// where each is and which service uses it.
func TestBuildHostMachineCertificates(t *testing.T) {
	later := time.Date(2035, 1, 1, 0, 0, 0, 0, time.UTC)
	rsa := certinfo.PublicKeyReport{Algorithm: "RSA", Bits: 2048, Classification: "acceptable"}
	leaf := strings.Repeat("1", 64)
	intermediate := strings.Repeat("2", 64)
	root := strings.Repeat("3", 64)
	report := &hostreport.Report{Mode: "host", ScanStarted: time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC),
		Machine: hostreport.Machine{HostName: "web01", OS: "linux", OSName: "Test Linux", MachineID: "5555555555555555", MachineIDSource: "system"},
		Certificates: []hostreport.MachineCertificate{{
			Store: "/srv/tls/web.pem", Owner: "machine", Subject: "CN=web.example", Issuer: "CN=Issuing CA", NotAfter: later,
			SHA256Fingerprint: leaf, PublicKey: rsa, SignatureAlgorithm: "SHA256-RSA", KeyLocation: "key file next to it",
			Chain: []hostreport.CertificateLink{
				{Subject: "CN=Issuing CA", SHA256Fingerprint: intermediate, PublicKey: rsa, SignatureAlgorithm: "SHA256-RSA"},
				{Subject: "CN=Root CA", SHA256Fingerprint: root, Root: true, PublicKey: rsa, SignatureAlgorithm: "SHA256-RSA"},
			},
			ChainComplete: true, PostQuantum: hostreport.ReadyNo,
			UsedBy: []hostreport.CertificateService{{Service: "nginx", Config: "/etc/nginx/conf.d/ssl.conf", Use: hostreport.UseListening}},
		}}}

	bom := BuildHost(report)
	checkStructure(t, bom)
	refs := map[string]Component{}
	for _, c := range bom.Components {
		refs[c.BOMRef] = c
	}
	for _, fingerprint := range []string{leaf, intermediate, root} {
		if _, found := refs["certificate:"+fingerprint]; !found {
			t.Errorf("no component for %s", fingerprint[:1])
		}
	}
	// Each certificate points at its issuer.
	dependencies := fmt.Sprint(bom.Dependencies)
	for _, want := range []string{"certificate:" + leaf + " [certificate:" + intermediate, "certificate:" + intermediate + " [certificate:" + root} {
		if !strings.Contains(dependencies, want) {
			t.Errorf("missing dependency %q in %s", want, dependencies)
		}
	}
	host := fmt.Sprint(bom.Metadata.Component.Properties)
	want := "certificate:" + leaf + " in /srv/tls/web.pem (machine); private key: key file next to it; used by nginx (named in /etc/nginx/conf.d/ssl.conf), running; post-quantum: no"
	if !strings.Contains(host, want) {
		t.Errorf("missing %q in %s", want, host)
	}
}

// DTLS has its own CycloneDX protocol type since 1.7, "dtls".
func TestDTLS(t *testing.T) {
	report := baseReport()
	report.Protocol = netreport.ProtocolDTLS
	report.TLS = &tlsreport.Report{
		ProtocolVersions: []tlsreport.VersionReport{{Version: "DTLS 1.2", Supported: true}, {Version: "DTLS 1.0"}},
		CipherSuites: []tlsreport.CipherSuiteListing{{
			Version: "DTLS 1.2",
			Suites:  []tlsreport.CipherSuiteReport{{ID: "0xC0A8", Name: "TLS_PSK_WITH_AES_128_CCM_8"}},
		}},
	}
	byRef := checkStructure(t, Build(report))
	c, found := byRef["protocol:DTLS 1.2"]
	if !found {
		t.Fatalf("no DTLS 1.2 component: %v", byRef)
	}
	p := c.CryptoProperties.ProtocolProperties
	if p.Type != "dtls" || p.Version != "1.2" || len(p.CipherSuites) != 1 {
		t.Errorf("protocol properties: %+v", p)
	}
	if _, found := byRef["protocol:DTLS 1.0"]; found {
		t.Error("a component for an unsupported version")
	}
}

func TestBuildHostCertificateAndKeyFiles(t *testing.T) {
	fingerprint := strings.Repeat("4", 64)
	report := &hostreport.Report{Mode: "host", ScanStarted: time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC),
		Machine: hostreport.Machine{HostName: "web01", OS: "linux", OSName: "Test Linux", MachineID: "5555555555555555", MachineIDSource: "system"},
		CertificateFiles: []hostreport.CertificateFile{
			{Path: "/home/alice/app/server.crt", Owner: "user alice", Format: "PEM", Subject: "CN=app.example", Issuer: "CN=app.example",
				NotAfter: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC), SelfSigned: true, SHA256Fingerprint: fingerprint,
				PublicKey: &certinfo.PublicKeyReport{Algorithm: "ECDSA", Bits: 256, Curve: "P-256"}, SignatureAlgorithm: "ECDSA-SHA256",
				PrivateKey: "key file next to it: server.key"},
			{Path: "/srv/store.p12", Owner: "machine", Format: "PKCS #12", NotRead: "its certificates are encrypted with a password, which is not guessed"},
		},
		StoreCertificates: []hostreport.CertificateFile{
			{Path: `HKLM\SOFTWARE\Microsoft\SystemCertificates\CA`, Owner: "machine", Format: "Windows certificate store",
				Store: "Intermediate Certification Authorities", Subject: "CN=Issuing CA", Issuer: "CN=Root", CA: true,
				NotAfter: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC), SHA256Fingerprint: strings.Repeat("5", 64),
				PublicKey: &certinfo.PublicKeyReport{Algorithm: "RSA", Bits: 2048}, SignatureAlgorithm: "SHA256-RSA"},
		},
		KeyFiles: []hostreport.KeyFile{
			{Path: "/home/alice/.ssh/id_ed25519", Owner: "user alice", Format: "SSH", Algorithm: "Ed25519", SSHType: "ssh-ed25519",
				SHA256Fingerprint: "SHA256:abc", DescribedFrom: "/home/alice/.ssh/id_ed25519.pub"},
			{Path: "/srv/secret.p8", Owner: "machine", Format: "PKCS #8", Encrypted: "yes"},
		}}
	bom := BuildHost(report)
	checkStructure(t, bom)
	refs := map[string]Component{}
	for _, c := range bom.Components {
		refs[c.BOMRef] = c
	}
	if _, found := refs["certificate:"+fingerprint]; !found {
		t.Error("no certificate component")
	}
	key, found := refs["private-key:/home/alice/.ssh/id_ed25519"]
	if !found || key.CryptoProperties.RelatedCryptoMaterialProperties.Type != "private-key" ||
		key.CryptoProperties.RelatedCryptoMaterialProperties.ID != "SHA256:abc" {
		t.Errorf("key component: %+v", key)
	}
	texts := []string{}
	for _, p := range bom.Metadata.Component.Properties {
		if p.Name == "clavesight:certificate-file" || p.Name == "clavesight:key-file" || p.Name == "clavesight:store-certificate" {
			texts = append(texts, p.Value)
		}
	}
	joined := strings.Join(texts, "\n")
	for _, want := range []string{"certificate:" + fingerprint + " in /home/alice/app/server.crt (user alice, PEM); private key: key file next to it: server.key",
		"/srv/store.p12 (machine, PKCS #12): not read", "private-key:/home/alice/.ssh/id_ed25519 in /home/alice/.ssh/id_ed25519 (user alice, SSH)",
		"/srv/secret.p8 (machine, PKCS #8, password: yes): the kind of key is not known",
		"certificate:" + strings.Repeat("5", 64) + ` in Windows store Intermediate Certification Authorities (HKLM\SOFTWARE\Microsoft\SystemCertificates\CA)`} {
		if !strings.Contains(joined, want) {
			t.Errorf("no %q in:\n%s", want, joined)
		}
	}
}

// TestBuildHostWithPartsMissing: a host record from a damaged or hand-edited
// results file may lack a key that a fresh scan always fills in. The CBOM
// is still made, and lists each item.
func TestBuildHostWithPartsMissing(t *testing.T) {
	report := &hostreport.Report{Mode: "host", Machine: hostreport.Machine{HostName: "web01", OS: "linux"},
		// A certificate without its public key.
		CertificateFiles: []hostreport.CertificateFile{{Path: "/etc/app.crt", Owner: "machine", Format: "PEM",
			Subject: "CN=app", SHA256Fingerprint: strings.Repeat("6", 64)}},
		// A signing key with neither a fingerprint nor the file it is in.
		SigningKeys: []hostreport.SigningKey{{Manager: "pkg", Algorithm: "RSA", Bits: 4096}},
		// Secure Boot keys without their public keys, one of each kind.
		SecureBoot: &hostreport.SecureBootReport{Keys: []hostreport.SecureBootKey{
			{Variable: "db", Kind: "X.509", Subject: "CN=Signer", SHA256Fingerprint: strings.Repeat("7", 64)},
			{Variable: "MokListRT", Kind: "RSA-2048", SHA256Fingerprint: strings.Repeat("8", 64)},
		}},
	}
	bom := BuildHost(report)
	properties := map[string]int{}
	for _, property := range bom.Metadata.Component.Properties {
		properties[property.Name]++
	}
	for name, want := range map[string]int{"clavesight:certificate-file": 1, "clavesight:secure-boot-key": 2} {
		if properties[name] != want {
			t.Errorf("%d %s properties, want %d", properties[name], name, want)
		}
	}
}

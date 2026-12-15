package cbom

import (
	"github.com/clavesight/clavesight/internal/subject/list"
	"reflect"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/judge/certinfo"
)

// TestCertificateExtensionValues checks how each of the extensions
// CycloneDX names is written, in OpenSSL's style.
func TestCertificateExtensionValues(t *testing.T) {
	zero := 0
	details := &certinfo.CertificateDetails{
		BasicConstraints:       &certinfo.BasicConstraints{CA: true, MaxPathLength: &zero},
		KeyUsage:               []string{"digitalSignature", "keyCertSign"},
		ExtendedKeyUsage:       []string{"serverAuth", "clientAuth"},
		IPAddresses:            []string{"192.0.2.1"},
		EmailAddresses:         []string{"admin@example.com"},
		URIs:                   []string{"https://example.com/"},
		OCSPServers:            []string{"http://ocsp.example"},
		IssuingCertificateURLs: []string{"http://ca.example/ca.cer"},
		CRLDistributionPoints:  []string{"http://ca.example/ca.crl"},
		CertificatePolicies:    []string{"2.23.140.1.2.1"},
		SignedCertificateTimestamps: []certinfo.SCTReport{
			{LogID: "AAEC", Timestamp: time.Date(2026, 12, 1, 10, 30, 0, 0, time.UTC)},
		},
	}
	names := []string{"basicConstraints", "keyUsage", "extendedKeyUsage", "subjectAlternativeName",
		"authorityKeyIdentifier", "subjectKeyIdentifier", "authorityInformationAccess",
		"certificatePolicies", "crlDistributionPoints", "signedCertificateTimestamp", "nameConstraints"}
	for _, name := range names {
		details.Extensions = append(details.Extensions, certinfo.ExtensionReport{Name: name, OID: "1.2"})
	}

	got := certificateExtensions(details, []string{"example.com"}, "0a0b", "")
	want := []CertificateExtension{
		{CommonExtensionName: "basicConstraints", CommonExtensionValue: "CA:TRUE, pathlen:0"},
		{CommonExtensionName: "keyUsage", CommonExtensionValue: "digitalSignature, keyCertSign"},
		{CommonExtensionName: "extendedKeyUsage", CommonExtensionValue: "serverAuth, clientAuth"},
		{CommonExtensionName: "subjectAlternativeName", CommonExtensionValue: "DNS:example.com, IP:192.0.2.1, email:admin@example.com, URI:https://example.com/"},
		{CommonExtensionName: "authorityKeyIdentifier", CommonExtensionValue: "(empty)"},
		{CommonExtensionName: "subjectKeyIdentifier", CommonExtensionValue: "0a0b"},
		{CommonExtensionName: "authorityInformationAccess", CommonExtensionValue: "OCSP - URI:http://ocsp.example, CA Issuers - URI:http://ca.example/ca.cer"},
		{CommonExtensionName: "certificatePolicies", CommonExtensionValue: "2.23.140.1.2.1"},
		{CommonExtensionName: "crlDistributionPoints", CommonExtensionValue: "URI:http://ca.example/ca.crl"},
		{CommonExtensionName: "signedCertificateTimestamp", CommonExtensionValue: "log AAEC at 2026-12-01T10:30:00Z"},
		{CustomExtensionName: "nameConstraints (1.2)", CustomExtensionValue: "not decoded: the whole certificate is in the clavesight:certificate-der-base64 property"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d extensions, want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		if !reflect.DeepEqual(got[i], want[i]) {
			t.Errorf("extension %d: got %+v, want %+v", i, got[i], want[i])
		}
	}
}

// TestCertificateDetailsFilledIn checks that a certificate added first
// without its details (as a host's trust store lists it) gets them when
// the same certificate is added again with them (as the host's own
// certificate), instead of the second copy being dropped.
func TestCertificateDetailsFilledIn(t *testing.T) {
	b := newBuilder(list.All(), time.Now(), &Component{Type: "application", Name: "test"})
	plain := x509Certificate{name: "CN=server", subject: "CN=server", issuer: "CN=ca", fingerprint: "abcd"}
	full := plain
	full.serialNumber = "0102"
	full.details = &certinfo.CertificateDetails{
		TBSSHA256: "ef01",
		DER:       "MIIB",
	}
	first := b.addX509(plain)
	second := b.addX509(full)
	if first != second {
		t.Fatalf("two components for one certificate: %s and %s", first, second)
	}
	c := b.bom.Components[b.index[first]]
	p := c.CryptoProperties.CertificateProperties
	if p.SerialNumber != "0102" || p.Fingerprint == nil || p.Fingerprint.Content != "ef01" {
		t.Errorf("details not filled in: %+v", p)
	}
	der := 0
	for _, property := range c.Properties {
		if property.Name == "clavesight:certificate-der-base64" {
			der++
		}
	}
	if der != 1 {
		t.Errorf("%d DER properties, want 1", der)
	}
	// A third copy changes nothing more.
	b.addX509(full)
	if n := len(b.bom.Components[b.index[first]].Properties); n != len(c.Properties) {
		t.Errorf("properties grew from %d to %d", len(c.Properties), n)
	}
}

package cbom

import (
	"reflect"
	"testing"
	"time"

	"github.com/clavesight/clavesight/protocols/tlsscan"
)

// TestCertificateExtensionValues checks how each of the extensions
// CycloneDX names is written, in OpenSSL's style.
func TestCertificateExtensionValues(t *testing.T) {
	zero := 0
	details := &tlsscan.CertificateDetails{
		BasicConstraints:       &tlsscan.BasicConstraints{CA: true, MaxPathLength: &zero},
		KeyUsage:               []string{"digitalSignature", "keyCertSign"},
		ExtendedKeyUsage:       []string{"serverAuth", "clientAuth"},
		IPAddresses:            []string{"192.0.2.1"},
		EmailAddresses:         []string{"admin@example.com"},
		URIs:                   []string{"https://example.com/"},
		OCSPServers:            []string{"http://ocsp.example"},
		IssuingCertificateURLs: []string{"http://ca.example/ca.cer"},
		CRLDistributionPoints:  []string{"http://ca.example/ca.crl"},
		CertificatePolicies:    []string{"2.23.140.1.2.1"},
		SignedCertificateTimestamps: []tlsscan.SCTReport{
			{LogID: "AAEC", Timestamp: time.Date(2026, 12, 1, 10, 30, 0, 0, time.UTC)},
		},
	}
	names := []string{"basicConstraints", "keyUsage", "extendedKeyUsage", "subjectAlternativeName",
		"authorityKeyIdentifier", "subjectKeyIdentifier", "authorityInformationAccess",
		"certificatePolicies", "crlDistributionPoints", "signedCertificateTimestamp", "nameConstraints"}
	for _, name := range names {
		details.Extensions = append(details.Extensions, tlsscan.ExtensionReport{Name: name, OID: "1.2"})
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

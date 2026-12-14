package certinfo

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"net"
	"net/url"
	"reflect"
	"testing"
	"time"
)

// sctExtensionValue builds the value of a Certificate Transparency
// extension holding one timestamp from the log logID at the given time,
// in the layout parseSCTList reads (see there).
func sctExtensionValue(t *testing.T, logID [32]byte, at time.Time) []byte {
	t.Helper()
	sct := []byte{0} // version 1
	sct = append(sct, logID[:]...)
	sct = binary.BigEndian.AppendUint64(sct, uint64(at.UnixMilli()))
	sct = append(sct, 0, 0)             // no extensions
	sct = append(sct, 4, 3, 0, 1, 0xAA) // a pretend signature

	entry := binary.BigEndian.AppendUint16(nil, uint16(len(sct)))
	entry = append(entry, sct...)
	list := binary.BigEndian.AppendUint16(nil, uint16(len(entry)))
	list = append(list, entry...)

	value, err := asn1.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

// TestDescribeDetails makes a certificate with most extensions filled in
// and checks that DescribeDetails reports each one.
func TestDescribeDetails(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var logID [32]byte
	for i := range logID {
		logID[i] = byte(i)
	}
	logged := time.Date(2026, 12, 1, 10, 30, 0, 0, time.UTC)
	policy, err := x509.ParseOID("2.23.140.1.2.1")
	if err != nil {
		t.Fatal(err)
	}
	site, _ := url.Parse("https://example.com/")

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(4660),
		Subject:               pkix.Name{CommonName: "details.example"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
		DNSNames:              []string{"details.example"},
		IPAddresses:           []net.IP{net.ParseIP("192.0.2.1")},
		EmailAddresses:        []string{"admin@details.example"},
		URIs:                  []*url.URL{site},
		OCSPServer:            []string{"http://ocsp.example"},
		IssuingCertificateURL: []string{"http://ca.example/ca.cer"},
		CRLDistributionPoints: []string{"http://ca.example/ca.crl"},
		Policies:              []x509.OID{policy},
		ExtraExtensions: []pkix.Extension{
			{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}, Value: sctExtensionValue(t, logID, logged)},
			{Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Critical: true, Value: []byte{5, 0}},
		},
	}
	// Go refuses to read a certificate with an unknown critical
	// extension only when verifying, so ParseCertificate is fine here.
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	details := DescribeDetails(certificate)

	if details.Version != 3 {
		t.Errorf("version %d, want 3", details.Version)
	}
	checkList := func(what string, got, want []string) {
		t.Helper()
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %q, want %q", what, got, want)
		}
	}
	checkList("key usage", details.KeyUsage, []string{"digitalSignature", "keyCertSign"})
	checkList("extended key usage", details.ExtendedKeyUsage, []string{"serverAuth", "clientAuth"})
	checkList("IP addresses", details.IPAddresses, []string{"192.0.2.1"})
	checkList("email addresses", details.EmailAddresses, []string{"admin@details.example"})
	checkList("URIs", details.URIs, []string{"https://example.com/"})
	checkList("OCSP", details.OCSPServers, []string{"http://ocsp.example"})
	checkList("issuing certificate", details.IssuingCertificateURLs, []string{"http://ca.example/ca.cer"})
	checkList("CRL", details.CRLDistributionPoints, []string{"http://ca.example/ca.crl"})
	checkList("policies", details.CertificatePolicies, []string{"2.23.140.1.2.1"})

	if c := details.BasicConstraints; c == nil || !c.CA || c.MaxPathLength == nil || *c.MaxPathLength != 0 {
		t.Errorf("basic constraints %+v, want CA with a path length of 0", c)
	}

	if len(details.SignedCertificateTimestamps) != 1 {
		t.Fatalf("got %d timestamps, want 1", len(details.SignedCertificateTimestamps))
	}
	sct := details.SignedCertificateTimestamps[0]
	if sct.LogID != base64.StdEncoding.EncodeToString(logID[:]) || !sct.Timestamp.Equal(logged) {
		t.Errorf("timestamp %+v, want log %x at %v", sct, logID, logged)
	}

	// Every extension is listed, known ones by name; the made-up one by
	// its number only, and as critical.
	names := map[string]ExtensionReport{}
	for _, extension := range details.Extensions {
		names[extension.OID] = extension
	}
	if len(details.Extensions) != len(certificate.Extensions) {
		t.Errorf("got %d extensions, want %d", len(details.Extensions), len(certificate.Extensions))
	}
	if names["2.5.29.19"].Name != "basicConstraints" || !names["2.5.29.19"].Critical {
		t.Errorf("basic constraints extension %+v, want named and critical", names["2.5.29.19"])
	}
	if unknown := names["1.2.3.4"]; unknown.Name != "" || !unknown.Critical {
		t.Errorf("made-up extension %+v, want no name and critical", unknown)
	}

	tbs := sha256.Sum256(certificate.RawTBSCertificate)
	if details.TBSSHA256 != hex.EncodeToString(tbs[:]) {
		t.Error("hash without the signature is wrong")
	}
	if details.DER != base64.StdEncoding.EncodeToString(der) {
		t.Error("the whole certificate is not kept")
	}
}

// TestParseSCTListDamaged checks that a damaged timestamp list gives what
// could be read and does not fail.
func TestParseSCTListDamaged(t *testing.T) {
	if got := parseSCTList([]byte{1, 2, 3}); len(got) != 0 {
		t.Errorf("not an octet string: got %v, want nothing", got)
	}
	var logID [32]byte
	value := sctExtensionValue(t, logID, time.Unix(0, 0))
	// Cut the last bytes off, inside the octet string as well.
	var list []byte
	if _, err := asn1.Unmarshal(value, &list); err != nil {
		t.Fatal(err)
	}
	cut, _ := asn1.Marshal(list[:len(list)-10])
	if got := parseSCTList(cut); len(got) != 0 {
		t.Errorf("cut short: got %v, want nothing", got)
	}
}

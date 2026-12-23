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
	"encoding/json"
	"math/big"
	"net"
	"net/url"
	"reflect"
	"slices"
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

// TestImpossibleTimestamp: the time in a Certificate Transparency timestamp is
// 64 bits that a server's certificate can set to anything. JSON has no way to
// write a year after 9999, so one such time would stop the whole report from
// being saved.
func TestImpossibleTimestamp(t *testing.T) {
	entry := func(milliseconds uint64) []byte {
		sct := make([]byte, 41)
		binary.BigEndian.PutUint64(sct[33:], milliseconds)
		return append([]byte{0, byte(len(sct))}, sct...)
	}
	list := slices.Concat(entry(1<<60), entry(1<<63+5), entry(1_700_000_000_000))
	value, err := asn1.Marshal(append([]byte{0, byte(len(list))}, list...))
	if err != nil {
		t.Fatal(err)
	}
	got := parseSCTList(value)
	if len(got) != 1 || got[0].Timestamp.Year() != 2023 {
		t.Errorf("read %+v, want only the one from 2023", got)
	}
	if _, err := json.Marshal(got); err != nil {
		t.Error(err)
	}
}

// TestRarerDetails: key purposes without a common name, and certificates that
// say nothing, or something other than usual, about being an authority.
func TestRarerDetails(t *testing.T) {
	got := DescribeDetails(&x509.Certificate{
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, 99},
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 99}},
	})
	if want := []string{"serverAuth", "unknown (99)", "1.3.6.1.5.5.7.3.99"}; !slices.Equal(got.ExtendedKeyUsage, want) {
		t.Errorf("purposes %q, want %q", got.ExtendedKeyUsage, want)
	}
	if got.BasicConstraints != nil {
		t.Errorf("a certificate that says nothing about it: %+v", got.BasicConstraints)
	}
	three := 3
	for _, c := range []struct {
		name        string
		certificate x509.Certificate
		want        BasicConstraints
	}{
		{"an authority without a limit", x509.Certificate{IsCA: true, MaxPathLen: -1}, BasicConstraints{CA: true}},
		{"an authority with one", x509.Certificate{IsCA: true, MaxPathLen: 3}, BasicConstraints{CA: true, MaxPathLength: &three}},
		{"not an authority", x509.Certificate{MaxPathLen: 3, MaxPathLenZero: true}, BasicConstraints{}},
	} {
		c.certificate.BasicConstraintsValid = true
		if got := DescribeDetails(&c.certificate).BasicConstraints; !reflect.DeepEqual(got, &c.want) {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
}

// TestSCTListOddities: entries this reader does not know are passed over, and
// what follows the list is not part of it.
func TestSCTListOddities(t *testing.T) {
	entry := func(version byte, length int) []byte {
		sct := make([]byte, length)
		sct[0] = version
		return append([]byte{0, byte(length)}, sct...)
	}
	list := slices.Concat(entry(1, 41), entry(0, 40), entry(0, 41)) // a later version, one too short, a good one
	inside := append([]byte{0, byte(len(list))}, list...)
	value, err := asn1.Marshal(slices.Concat(inside, entry(0, 41)))
	if err != nil {
		t.Fatal(err)
	}
	if got := parseSCTList(value); len(got) != 1 {
		t.Errorf("%d timestamps, want 1: %+v", len(got), got)
	}
	for _, text := range [][]byte{nil, {4, 0}, {4, 1, 0}, []byte("not ASN.1")} {
		if got := parseSCTList(text); len(got) != 0 {
			t.Errorf("%x: %+v", text, got)
		}
	}
}

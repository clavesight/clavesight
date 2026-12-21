package certinfo

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"strings"
	"testing"
)

func TestDistinguishedNameWithDomainComponent(t *testing.T) {
	name := pkix.Name{CommonName: "CA", ExtraNames: []pkix.AttributeTypeAndValue{
		{Type: asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 25}, Value: "test"},
	}}
	if got := DistinguishedName(name); got != "DC=test,CN=CA" && got != "CN=CA,DC=test" {
		t.Errorf("name = %q", got)
	}
}

// TestDistinguishedNameWithEmailAddress checks the name from the Alma test
// machine: Go writes the email address's number, and it should be the short
// name.
func TestDistinguishedNameWithEmailAddress(t *testing.T) {
	name := pkix.Name{CommonName: "localhost", Organization: []string{"Unspecified"}, ExtraNames: []pkix.AttributeTypeAndValue{
		{Type: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1}, Value: "root@localhost.localdomain"},
	}}
	got := DistinguishedName(name)
	if !strings.Contains(got, "emailAddress=root@localhost.localdomain") || strings.Contains(got, "1.2.840") {
		t.Errorf("name = %q", got)
	}
}

// TestFriendlyNames checks the names saved by earlier versions, and that a
// value holding a number is left alone.
func TestFriendlyNames(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"CN=a,1.2.840.113549.1.9.1=root@x.y", "CN=a,emailAddress=root@x.y"},
		{"1.2.840.113549.1.9.1=root@x.y", "emailAddress=root@x.y"},
		{"CN=a+1.2.840.113549.1.9.1=b@c.d,O=o", "CN=a+emailAddress=b@c.d,O=o"},
		{"2.5.4.97=VATDE-1,1.3.6.1.4.1.311.60.2.1.3=DE", "organizationIdentifier=VATDE-1,jurisdictionC=DE"},
		{"CN=about 1.2.840.113549.1.9.1=x", "CN=about 1.2.840.113549.1.9.1=x"}, // inside a value
		{"CN=plain", "CN=plain"},
		{"", ""},
	} {
		if got := FriendlyNames(c.in); got != c.want {
			t.Errorf("FriendlyNames(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

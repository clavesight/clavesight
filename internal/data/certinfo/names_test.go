package certinfo

import (
	"crypto/x509/pkix"
	"encoding/asn1"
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

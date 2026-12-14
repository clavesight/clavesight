package certinfo

import (
	"crypto/x509/pkix"
	"strings"
)

// DistinguishedName writes a certificate's subject or issuer as text, for
// example "CN=Issuing CA,DC=example,DC=com".
//
// Go does not know the short name "DC" (domain component), which every
// Active Directory certificate authority uses, and writes its long number
// instead. This puts "DC" back.
func DistinguishedName(name pkix.Name) string {
	return strings.ReplaceAll(name.String(), "0.9.2342.19200300.100.1.25=", "DC=")
}

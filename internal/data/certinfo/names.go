package certinfo

import (
	"crypto/x509/pkix"
	"regexp"
	"strings"
)

// attributeNames are the parts of a certificate's name that Go does not know
// a short name for, and so writes as a long number ("1.2.840.113549.1.9.1=a@b.c").
// The short names are the ones OpenSSL and Active Directory use.
var attributeNames = []struct{ oid, name string }{
	{"1.2.840.113549.1.9.1", "emailAddress"},
	{"0.9.2342.19200300.100.1.25", "DC"}, // domain component: every Active Directory CA uses it
	{"0.9.2342.19200300.100.1.1", "UID"},
	{"2.5.4.97", "organizationIdentifier"},
	{"2.5.4.15", "businessCategory"},
	{"1.3.6.1.4.1.311.60.2.1.1", "jurisdictionL"}, // the three of an EV certificate
	{"1.3.6.1.4.1.311.60.2.1.2", "jurisdictionST"},
	{"1.3.6.1.4.1.311.60.2.1.3", "jurisdictionC"},
}

// attributePatterns find each number where a part of a name starts, so that
// a value which happens to hold one is left alone.
var attributePatterns = func() []*regexp.Regexp {
	patterns := []*regexp.Regexp{}
	for _, a := range attributeNames {
		patterns = append(patterns, regexp.MustCompile(`(^|[,+])`+regexp.QuoteMeta(a.oid)+`=`))
	}
	return patterns
}()

// DistinguishedName writes a certificate's subject or issuer as text, for
// example "CN=Issuing CA,DC=example,DC=com", with the short names of
// FriendlyNames.
func DistinguishedName(name pkix.Name) string {
	return FriendlyNames(name.String())
}

// FriendlyNames puts the short name ("emailAddress", "DC") in place of the
// long number Go writes for a part of a name it does not know, in a name
// already written as text: also one saved by an earlier version.
func FriendlyNames(name string) string {
	if !strings.Contains(name, "=") {
		return name
	}
	for i, pattern := range attributePatterns {
		name = pattern.ReplaceAllString(name, "${1}"+attributeNames[i].name+"=")
	}
	return name
}

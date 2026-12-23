package vncreport

import (
	"slices"
	"strings"
	"testing"
)

// TestNumbersAsPublished has the security types by the numbers of the IANA
// registry, and VeNCrypt's subtypes by those of its own document. The number
// decides whether a server is said to encrypt, so a wrong one is a wrong
// answer.
func TestNumbersAsPublished(t *testing.T) {
	const open = "VNC-no-encryption"
	for number, want := range map[byte]struct {
		name  string
		plain bool // nothing after the login is encrypted
	}{
		1: {"None", true}, 2: {"VNC password", true}, 5: {"RSA-AES", false}, 6: {"RSA-AES, login only", true},
		16: {"Tight", true}, 18: {"TLS (anonymous)", false}, 19: {"VeNCrypt", false}, 30: {"Apple Diffie-Hellman", true},
		129: {"RSA-AES-256", false}, 130: {"RSA-AES-256, login only", true},
	} {
		got := DescribeType(number)
		if got.Name != want.name || slices.Contains(got.Primitives, open) != want.plain {
			t.Errorf("type %d: %+v", number, got)
		}
	}
	for number, name := range map[uint32]string{256: "Plain", 257: "TLSNone", 258: "TLSVnc", 259: "TLSPlain", 260: "X509None", 261: "X509Vnc", 262: "X509Plain"} {
		got := DescribeSubtype(number)
		if got.Name != "VeNCrypt "+name || slices.Contains(got.Primitives, open) != (name == "Plain") {
			t.Errorf("subtype %d: %+v", number, got)
		}
		if strings.HasPrefix(name, "X509") != slices.Contains(CertificateSubtypes, number) || strings.HasPrefix(name, "TLS") != slices.Contains(AnonymousSubtypes, number) {
			t.Errorf("subtype %d is in the wrong list", number)
		}
	}
	if len(CertificateSubtypes) != 3 || len(AnonymousSubtypes) != 3 {
		t.Error("a subtype list has a number of another kind")
	}
}

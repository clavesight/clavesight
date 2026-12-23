package tlsreport

import (
	"crypto/tls"
	"strings"
	"testing"
)

// TestNumbersAgreeWithGo checks the numbers against those of crypto/tls, which
// were written by others: groups and cipher suites here are what the scan
// offers, so a wrong number would silently test something else.
func TestNumbersAgreeWithGo(t *testing.T) {
	for id, name := range map[tls.CurveID]string{
		tls.X25519MLKEM768: "X25519MLKEM768", tls.SecP256r1MLKEM768: "SecP256r1MLKEM768", tls.SecP384r1MLKEM1024: "SecP384r1MLKEM1024",
		tls.X25519: "x25519", tls.CurveP256: "secp256r1", tls.CurveP384: "secp384r1", tls.CurveP521: "secp521r1",
	} {
		found := ""
		for _, group := range append(append([]GroupInfo{}, TLS13Groups...), LegacyCurves...) {
			if group.ID == uint16(id) {
				found = shortName(group.Name)
			}
		}
		if found != name {
			t.Errorf("group %#x is %q, want %q", uint16(id), found, name)
		}
	}
	for _, suite := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		got, found := FindLegacyCipherSuite(suite.ID)
		if !found {
			got, found = FindTLS13CipherSuite(suite.ID)
		}
		// Go keeps two old names, without their hash.
		if !found || !strings.HasPrefix(got.Name, suite.Name) {
			t.Errorf("cipher suite %#x is %q, want %q", suite.ID, got.Name, suite.Name)
		}
	}
}

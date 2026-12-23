package layout

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
)

// TestSignatureNote checks the sentence under the signature schemes heading
// for a classical certificate, a post-quantum one, and both.
func TestSignatureNote(t *testing.T) {
	classical := tlsreport.SchemeReport{Name: "ecdsa_secp256r1_sha256", Primitives: []string{"ECDSA", "P-256"}}
	post := tlsreport.SchemeReport{Name: "mldsa65", Primitives: []string{"ML-DSA-65"}}
	cases := []struct {
		schemes []tlsreport.SchemeReport
		want    string
	}{
		{[]tlsreport.SchemeReport{classical}, "No post-quantum certificate was presented"},
		{[]tlsreport.SchemeReport{post}, "A post-quantum certificate was presented."},
		{[]tlsreport.SchemeReport{post, classical}, "also accepted"},
	}
	for _, c := range cases {
		if got := signatureNote(c.schemes); !strings.Contains(got, c.want) {
			t.Errorf("signatureNote = %q, want it to contain %q", got, c.want)
		}
	}
}

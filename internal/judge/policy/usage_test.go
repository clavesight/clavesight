package policy

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/clavesight/clavesight/internal/subject/list"
)

// TestUnusedRules: rules of the file that decided nothing are listed; rules
// that decided something, and built-in ones added by extends_default, are
// not.
func TestUnusedRules(t *testing.T) {
	file := filepath.Join(t.TempDir(), "p.json")
	text := `{"name": "t", "extends_default": true,
	  "primitives": {"P-256": {"classification": "non-compliant"}, "P-257": {"classification": "compliant-not-preferred"}},
	  "uses": {"certificate-authority": {"P-256": {"classification": "compliant-not-preferred"}}},
	  "algorithms": {"tls": {"NoSuchGroup": {"classification": "compliant-not-preferred"}, "Other": {"classification": "compliant-not-preferred"}}}}`
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := Load(file, list.All())
	if err != nil {
		t.Fatal(err)
	}
	p.TrackUse()
	p.ClassifyAs(ProtocolTLS, UseEndEntity, "ecdsa", []string{"P-256"}) // the general P-256 rule
	p.ClassifyAs(ProtocolTLS, "", "NoSuchGroup", nil)                   // an algorithm rule
	p.ClassifyAs(ProtocolTLS, "", "x", []string{"SHA-256"})             // a built-in rule: never listed
	want := []string{"primitive P-256, for use certificate-authority", "primitive P-257", "tls algorithm Other"}
	if got := p.UnusedRules(); !reflect.DeepEqual(got, want) {
		t.Errorf("unused rules:\n got %v\nwant %v", got, want)
	}

	// A use rule that applies is used, and the general rule then is not.
	p.TrackUse()
	p.ClassifyAs(ProtocolTLS, UseCertificateAuthorityIntermediate, "intermediate", []string{"P-256"})
	for _, line := range p.UnusedRules() {
		if line == "primitive P-256, for use certificate-authority" {
			t.Errorf("the use rule applied but is listed: %v", p.UnusedRules())
		}
	}
}

package servicesettings

import (
	"slices"
	"testing"
)

// Apache and ProFTPD write a list of versions alike and read it differently:
// in Apache a name with no sign replaces those before it.
func TestVersionLists(t *testing.T) {
	for _, test := range []struct {
		value           string
		apache, proftpd []string
	}{
		{"TLSv1.3 TLSv1.2", []string{"TLSv1.2"}, []string{"TLSv1.3", "TLSv1.2"}},
		{"TLSv1.2 TLSv1.3", []string{"TLSv1.3"}, []string{"TLSv1.2", "TLSv1.3"}},
		{"all TLSv1.2", []string{"TLSv1.2"}, apacheAll},
		{"TLSv1.2 +TLSv1.3", []string{"TLSv1.2", "TLSv1.3"}, []string{"TLSv1.2", "TLSv1.3"}},
		{"+tlsv1.2 +tlsv1.3", []string{"TLSv1.2", "TLSv1.3"}, []string{"TLSv1.2", "TLSv1.3"}},
		{"all -TLSv1 -TLSv1.1", []string{"TLSv1.2", "TLSv1.3"}, []string{"TLSv1.2", "TLSv1.3"}},
	} {
		if got := apacheVersions(test.value); !slices.Equal(got, test.apache) {
			t.Errorf("Apache, %q: got %q, want %q", test.value, got, test.apache)
		}
		if got := proftpdVersions(test.value); !slices.Equal(got, test.proftpd) {
			t.Errorf("ProFTPD, %q: got %q, want %q", test.value, got, test.proftpd)
		}
	}
	if why, _ := versionList("TLSv1.3 TLSv1.2", apacheVersions); why != noTLS13 {
		t.Errorf("Apache with TLS 1.3 replaced: got %q", why)
	}
}

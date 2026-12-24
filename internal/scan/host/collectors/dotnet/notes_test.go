package dotnet

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/dotnetreport"
)

// The notes name the newest programs that stay below TLS 1.3.
func TestNotes(t *testing.T) {
	for _, test := range []struct{ version, system, strong, want string }{
		{"4.8", "", "", "built for 4.5.2 or older"},
		{"4.8", "0", "", "built for 4.5.2 or older"},
		{"4.8", "", "1", ""},
		{"4.8", "1", "", ""},
		{"4.8", "", "0", "built for 4.6.2 or older|allowing weak cryptography"},
		{"4.8", "0", "0", "allowing weak cryptography"},
		{"4.7.2", "", "1", "built for 4.6.2 or older"},
		{"4.7.2", "0", "1", ""},
	} {
		notes := dotNetNotes(&dotnetreport.Framework{Version: test.version, Settings: []dotnetreport.Setting{
			{Runtime: "v4.0.30319", Programs: "64-bit", SystemDefaultTLSVersions: test.system, SchUseStrongCrypto: test.strong}, {Runtime: "v2.0.50727", SchUseStrongCrypto: "0"}}})
		want := strings.FieldsFunc(test.want, func(r rune) bool { return r == '|' })
		ok := len(notes) == len(want)
		for i := range want {
			ok = ok && strings.Contains(notes[i], want[i])
		}
		if !ok {
			t.Errorf("%+v: %q", test, notes)
		}
	}
}

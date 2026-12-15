package dotnet

import (
	"testing"

	"github.com/clavesight/clavesight/internal/scan/host/sysconfig"
)

// fakeRegistry is a registry made of maps, for the tests.
type fakeRegistry struct{ integers map[string]uint64 }

func (r fakeRegistry) Integer(key, name string) (uint64, bool) {
	v, ok := r.integers[key+"|"+name]
	return v, ok
}
func (fakeRegistry) Strings(key, name string) ([]string, bool) { return nil, false }
func (fakeRegistry) SubKeys(key string) []string               { return nil }

var _ sysconfig.Registry = fakeRegistry{}

func TestRead(t *testing.T) {
	r := fakeRegistry{integers: map[string]uint64{
		dotNetSetupKey + `\v4\Full|Release`:                  528449,
		dotNetKey32 + `\v4.0.30319|SystemDefaultTlsVersions`: 0,
		dotNetKey + `\v4.0.30319|SchUseStrongCrypto`:         1,
	}}
	d := Read(r, true)
	if d.Version != "4.8" || d.Has35 || len(d.Settings) != 2 {
		t.Fatalf("%+v", d)
	}
	if d.Settings[0].SchUseStrongCrypto != "1" || d.Settings[0].SystemDefaultTLSVersions != "" || d.Settings[1].SystemDefaultTLSVersions != "0" {
		t.Errorf("%+v", d.Settings)
	}
	if Read(fakeRegistry{}, true) != nil {
		t.Error("nothing installed should give nil")
	}
}

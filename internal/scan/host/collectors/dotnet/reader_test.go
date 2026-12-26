package dotnet

import (
	"testing"

	"github.com/clavesight/clavesight/internal/scan/host/sysconfig"
)

// fakeRegistry is a registry made of maps, for the tests.
type fakeRegistry struct {
	integers map[string]uint64
	texts    map[string]string
}

func (r fakeRegistry) Integer(key, name string) (uint64, bool) {
	v, ok := r.integers[key+"|"+name]
	return v, ok
}
func (r fakeRegistry) Strings(key, name string) ([]string, bool) {
	text, found := r.texts[key+"|"+name]
	return []string{text}, found
}
func (fakeRegistry) SubKeys(key string) []string { return nil }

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
	// Both runtimes, on 32-bit Windows; and 3.5 alone.
	r.integers[dotNetSetupKey+`\v3.5|Install`] = 1
	if d := Read(r, false); !d.Has35 || len(d.Settings) != 2 || d.Settings[0].Programs != "32-bit" || d.Settings[0].Runtime != "v4.0.30319" || d.Settings[1].Runtime != "v2.0.50727" {
		t.Errorf("both, 32-bit: %+v", d)
	}
	delete(r.integers, dotNetSetupKey+`\v4\Full|Release`)
	if d := Read(r, true); d == nil || d.Version != "" || len(d.Settings) != 2 || d.Settings[0].Runtime != "v2.0.50727" {
		t.Errorf("3.5 alone: %+v", d)
	}
	if Read(fakeRegistry{}, true) != nil {
		t.Error("nothing installed should give nil")
	}
}

// The switches of the AppContext key: only "true" and "false" count.
func TestAppContext(t *testing.T) {
	const off = `\AppContext|Switch.System.Net.DontEnableSystemDefaultTlsVersions`
	r := fakeRegistry{integers: map[string]uint64{dotNetSetupKey + `\v4\Full|Release`: 533320, dotNetSetupKey + `\v3.5|Install`: 1},
		texts: map[string]string{dotNetKey + off: "TRUE", dotNetKey32 + off: "yes", dotNetKey32 + `\AppContext|Switch.System.Net.DontEnableSchUseStrongCrypto`: "false"}}
	s := Read(r, true).Settings
	if len(s) != 4 || s[0].AppContextSystemDefault != "0" || s[0].AppContextStrongCrypto != "" || s[1].AppContextSystemDefault != "" || s[1].AppContextStrongCrypto != "1" || s[2].AppContextSystemDefault != "" {
		t.Errorf("%+v", s)
	}
}

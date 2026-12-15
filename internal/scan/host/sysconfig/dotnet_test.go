package sysconfig

import "testing"

func TestReadDotNet(t *testing.T) {
	r := fakeRegistry{integers: map[string]uint64{
		dotNetSetupKey + `\v4\Full|Release`:                  528449,
		dotNetKey32 + `\v4.0.30319|SystemDefaultTlsVersions`: 0,
		dotNetKey + `\v4.0.30319|SchUseStrongCrypto`:         1,
	}}
	d := ReadDotNet(r, true)
	if d.Version != "4.8" || d.Has35 || len(d.Settings) != 2 {
		t.Fatalf("%+v", d)
	}
	if d.Settings[0].SchUseStrongCrypto != "1" || d.Settings[0].SystemDefaultTLSVersions != "" || d.Settings[1].SystemDefaultTLSVersions != "0" {
		t.Errorf("%+v", d.Settings)
	}
	if ReadDotNet(fakeRegistry{}, true) != nil {
		t.Error("nothing installed should give nil")
	}
}

package sysconfig

import "testing"

// fakeRegistry is a registry made of maps, for the tests.
type fakeRegistry struct {
	integers map[string]uint64   // key + "|" + name
	strings  map[string][]string // key + "|" + name
	subKeys  map[string][]string
}

func (r fakeRegistry) Integer(key, name string) (uint64, bool) {
	v, ok := r.integers[key+"|"+name]
	return v, ok
}
func (r fakeRegistry) Strings(key, name string) ([]string, bool) {
	v, ok := r.strings[key+"|"+name]
	return v, ok
}
func (r fakeRegistry) SubKeys(key string) []string { return r.subKeys[key] }

func TestWindowsFIPS(t *testing.T) {
	if got := WindowsFIPS(fakeRegistry{}); got != FIPSOff {
		t.Errorf("not set: %q", got)
	}
	on := fakeRegistry{integers: map[string]uint64{WindowsFIPSKey + "|Enabled": 1}}
	if got := WindowsFIPS(on); got != FIPSOn {
		t.Errorf("set: %q", got)
	}
}

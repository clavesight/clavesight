package protocol

import "testing"

// madeUpCarrier has only the methods the set asks for.
type madeUpCarrier struct {
	Carrier
	name            string
	fallback, probe []string
}

func (c madeUpCarrier) Protocol() string        { return c.name }
func (c madeUpCarrier) FallbackPorts() []string { return c.fallback }
func (c madeUpCarrier) ProbePorts() []string    { return c.probe }

// TestFindingByPort: what a port is taken for. One that no carrier claims gives
// nothing, not the first in the list.
func TestFindingByPort(t *testing.T) {
	set := Carriers{
		madeUpCarrier{name: "first", fallback: []string{"443"}},
		madeUpCarrier{name: "second", fallback: []string{"4433"}, probe: []string{"1194"}},
	}
	name := func(c Carrier) string {
		if c == nil {
			return ""
		}
		return c.Protocol()
	}
	for _, c := range []struct{ what, got, want string }{
		{"by name", name(set.Named("second")), "second"},
		{"by a name not there", name(set.Named("other")), ""},
		{"fallback 4433", name(set.OnFallbackPort("4433")), "second"},
		{"fallback 1194", name(set.OnFallbackPort("1194")), ""},
		{"probe 1194", name(set.OnProbePort("1194")), "second"},
		{"probe 443", name(set.OnProbePort("443")), ""},
	} {
		if c.got != c.want {
			t.Errorf("%s: %q, want %q", c.what, c.got, c.want)
		}
	}
}

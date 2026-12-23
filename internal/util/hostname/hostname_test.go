package hostname

import "testing"

func TestNames(t *testing.T) {
	for _, c := range []struct {
		host        string
		address     bool
		ask, noZone string
	}{
		{"www.example.com", false, "www.example.com", "www.example.com"},
		{"www.example.com.", false, "www.example.com", "www.example.com."},
		{"192.0.2.10", true, "", "192.0.2.10"},
		{"2001:db8::1", true, "", "2001:db8::1"},
		{"fe80::1%eth0", true, "", "fe80::1"},
		{"", false, "", ""},
	} {
		if IsAddress(c.host) != c.address || ToAskFor(c.host) != c.ask || WithoutZone(c.host) != c.noZone {
			t.Errorf("%q: address %v, ask for %q, without zone %q", c.host, IsAddress(c.host), ToAskFor(c.host), WithoutZone(c.host))
		}
	}
}

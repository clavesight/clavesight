package tlsport

import "testing"

// Each port is listed once, in order, and none is both asked for a web page
// and known never to have one.
func TestTableIsConsistent(t *testing.T) {
	last := 0
	for _, p := range ports {
		if p.Number <= last {
			t.Errorf("port %d is out of order, or listed twice", p.Number)
		}
		last = p.Number
		if p.Web && p.NeverHTTP {
			t.Errorf("port %d is both a web port and never HTTP", p.Number)
		}
	}
	if got := Lookup("993").Service; got != "IMAPS (TLS)" {
		t.Errorf("993: %q", got)
	}
	if got := Lookup("1"); got != (Port{}) {
		t.Errorf("an unlisted port: %+v", got)
	}
}

package machineid

import (
	"net"
	"testing"

	"github.com/clavesight/clavesight/internal/data/results"
)

func TestThisMachine(t *testing.T) {
	if o := ThisMachine("  lab-vm-3 "); o != (results.Origin{Name: "lab-vm-3", ID: "lab-vm-3", IDSource: results.IDFromOption}) {
		t.Errorf("chosen name: %+v", o)
	}
	// Whatever this machine is, it should be found by one of the ways, and
	// the ID should be a 16-character hash, not the raw value.
	o := ThisMachine("")
	if len(o.ID) != 16 || o.IDSource == "" {
		t.Errorf("this machine: %+v", o)
	}
	if hashID("ABC") != hashID(" abc\n") {
		t.Error("hashID should ignore case and spaces")
	}
}

// TestLowestOf: only a real card's address counts, and the lowest of them.
func TestLowestOf(t *testing.T) {
	card := func(address string, flags net.Flags) net.Interface {
		mac, err := net.ParseMAC(address)
		if err != nil {
			t.Fatal(err)
		}
		return net.Interface{HardwareAddr: mac, Flags: flags}
	}
	none := []net.Interface{
		{},                           // a tunnel has no address
		card("00:00:00:00:00:00", 0), // nor, in effect, has this
		card("00:11:22:33:44:01", net.FlagLoopback),
		card("02:42:ac:11:00:02", 0),       // Docker makes up its own
		card("00:00:00:00:00:00:00:01", 0), // InfiniBand or the like
	}
	if got := lowestOf(none); got != "" {
		t.Errorf("no real card, but got %q", got)
	}
	cards := append(none, card("a4:bb:6d:00:00:09", net.FlagUp), card("00:1b:21:00:00:07", 0), card("00:1b:21:00:00:08", 0))
	if got := lowestOf(cards); got != "00:1b:21:00:00:07" {
		t.Errorf("got %q", got)
	}
}

// TestOriginOf: the best identity there is gets used, and its source is named.
func TestOriginOf(t *testing.T) {
	const id, mac = "0123456789abcdef0123456789abcdef", "00:1b:21:00:00:07"
	for _, c := range []struct{ name, id, mac, from, source string }{
		{"Web01", id, mac, id, results.IDFromSystem},
		{"Web01", "", mac, mac, results.IDFromMAC},
		{"Web01", "", "", "web01", results.IDFromHostName},
	} {
		want := results.Origin{Name: c.name, ID: hashID(c.from), IDSource: c.source}
		if got := originOf(c.name, c.id, c.mac); got != want {
			t.Errorf("%s: %+v, want %+v", c.source, got, want)
		}
	}
	if got := originOf("", "", ""); got != (results.Origin{}) {
		t.Errorf("nothing known: %+v", got)
	}
}

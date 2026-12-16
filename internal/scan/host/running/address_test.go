package running

import (
	"net"
	"reflect"
	"testing"
)

func TestNoteAddress(t *testing.T) {
	var addresses map[int]string
	for _, listening := range []string{"::", "192.0.2.9", "192.0.2.1", "2001:db8::1"} {
		addresses = noteAddress(addresses, 443, net.ParseIP(listening))
	}
	addresses = noteAddress(addresses, 25, net.ParseIP("0.0.0.0"))
	addresses = noteAddress(addresses, 80, net.ParseIP("::"))
	addresses = noteAddress(addresses, 81, nil)
	want := map[int]string{443: "192.0.2.1", 25: "127.0.0.1", 80: "::1"}
	if !reflect.DeepEqual(addresses, want) {
		t.Errorf("got %v, want %v", addresses, want)
	}
}

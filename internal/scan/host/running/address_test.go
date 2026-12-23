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

// FuzzSockets reads a listening-socket list that is not as expected.
func FuzzSockets(f *testing.F) {
	f.Add("root nginx 7 3 tcp4 *:443 *:*")
	f.Add("root x 7 3 tcp6 [::1]:5432 *:*\nroot x y 3 tcp6 ]:[ *:*\nroot x 7 3 tcp4 :99999999999 *:*")
	f.Fuzz(func(t *testing.T, sockets string) {
		parseFreeBSD("7 1 0 /usr/sbin/nginx", "", "", sockets, sockets, 0)
	})
}

// procParse is net.ParseIP, under a name that says the address may be wrong.
func procParse(text string) net.IP { return net.ParseIP(text) }
